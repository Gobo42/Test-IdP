package web

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"time"

	"testidp/internal/activity"
	"testidp/internal/logging"
	"testidp/internal/samlidp"
	"testidp/internal/sessions"
	"testidp/internal/users"
)

type interstitialData struct {
	Warning      string
	SignedInAs   string
	SPName       string
	ACSURL       string
	NameID       string
	Attributes   []samlidp.Attribute
	SAMLResponse string
	RelayState   string
}

func (h *handler) sso(response http.ResponseWriter, request *http.Request) {
	correlationID, err := randomToken()
	if err != nil {
		http.Error(response, "Unable to start SAML flow", http.StatusInternalServerError)
		return
	}
	ctx := logging.WithCorrelationID(request.Context(), correlationID)
	h.deps.Activity.Record(activity.Event{Kind: activity.SPRequestReceived})
	h.deps.Logger.Auth(ctx, "request received")
	decoded, err := samlidp.DecodeAuthnRequest(response, request, 2<<20)
	if err != nil {
		h.samlError(response, ctx, err, http.StatusBadRequest)
		return
	}
	validated, signature, err := h.deps.Validator.Validate(ctx, decoded, h.deps.SPs.Snapshot())
	signatureFields := []logging.Field{
		logging.String("authn_request_signature_status", string(signature.Status)),
		logging.String("sp_name", signature.SPName),
		logging.String("sp_entity_id", signature.SPEntityID),
	}
	if signature.Status == samlidp.SignatureInvalid {
		signatureFields = append(signatureFields,
			logging.String("signature_reason", signature.Reason))
	}
	h.deps.Logger.Auth(ctx, "AuthnRequest signature assessed", signatureFields...)
	h.deps.Activity.Record(activity.Event{
		Kind:       activity.AuthnRequestSignatureAssessed,
		SPName:     signature.SPName,
		SPEntityID: signature.SPEntityID,
		Detail:     string(signature.Status),
	})
	if err != nil {
		h.samlError(response, ctx, err, http.StatusBadRequest)
		return
	}
	h.deps.Logger.Auth(ctx, "request validated", logging.String("sp_entity_id", validated.SP.EntityID))
	h.deps.Activity.Record(activity.Event{
		Kind: activity.SPValidated, SPName: validated.SP.Name,
		SPEntityID: validated.SP.EntityID,
		Summary:    validated.SP.Name + " requested authentication",
	})
	force := decoded.AuthnRequest.ForceAuthn != nil && *decoded.AuthnRequest.ForceAuthn
	if session, ok := h.deps.Sessions.Get(request); ok && !force {
		if user, exists := h.deps.Users.Snapshot().Users[session.Username]; exists {
			h.deps.Logger.Auth(ctx, "session reused",
				logging.String("username", session.Username))
			h.deps.Activity.Record(activity.Event{
				Kind: activity.SessionReused, Username: session.Username,
				SPName: validated.SP.Name, SPEntityID: validated.SP.EntityID,
				Summary: "Existing session reused for " + session.Username + " → " + validated.SP.Name,
			})
			h.renderSAMLResponse(response, request.WithContext(ctx), validated, user, session)
			return
		}
		h.deps.Sessions.Delete(response, request)
	}
	pending, err := h.storePending(validated, correlationID)
	if err != nil {
		h.samlError(response, ctx, err, http.StatusInternalServerError)
		return
	}
	h.renderLogin(response, request, pending, "", http.StatusOK)
}

func (h *handler) renderSAMLResponse(
	response http.ResponseWriter,
	request *http.Request,
	validated *samlidp.ValidatedRequest,
	user users.User,
	session *sessions.Session,
) {
	ctx := request.Context()
	identity, err := samlidp.BuildIdentity(h.deps.Users.Snapshot(), user, validated.SP)
	if err != nil {
		h.samlError(response, ctx, err, http.StatusBadRequest)
		return
	}
	result, err := samlidp.BuildResponse(
		ctx, samlidp.EntityID(h.deps.BaseURL), validated, identity,
		h.deps.ActiveCertificate(), session.CreatedAt, session.ID,
		h.deps.Clock().UTC(),
	)
	if err != nil {
		h.samlError(response, ctx, err, http.StatusInternalServerError)
		return
	}
	h.deps.Logger.Auth(ctx, "response signed",
		logging.String("signing_mode", string(validated.SP.SigningMode)))
	h.deps.Logger.Auth(ctx, "ACS handoff prepared",
		logging.String("sp_entity_id", validated.SP.EntityID),
		logging.String("signing_mode", string(validated.SP.SigningMode)),
		logging.String("released_attributes", attributeNames(result.Identity.Attributes)))
	h.deps.Activity.Record(activity.Event{
		Kind: activity.SAMLHandoff, Username: user.Username,
		SPName: validated.SP.Name, SPEntityID: validated.SP.EntityID,
		Summary: "Response prepared for " + user.Username + " → " + validated.SP.Name,
	})
	render(response, h.templates, "saml_interstitial.html", http.StatusOK, interstitialData{
		Warning:    "Test Identity Provider — Not for Production",
		SignedInAs: displayName(user.DisplayName, user.Username),
		SPName:     result.SPName, ACSURL: result.ACSURL,
		NameID: result.Identity.NameID, Attributes: result.Identity.Attributes,
		SAMLResponse: result.Encoded, RelayState: result.RelayState,
	})
}

func attributeNames(attributes []samlidp.Attribute) string {
	names := make([]string, 0, len(attributes))
	for _, attribute := range attributes {
		names = append(names, attribute.FriendlyName+"=>"+attribute.Name)
	}
	return strings.Join(names, ",")
}

func (h *handler) metadata(response http.ResponseWriter, request *http.Request) {
	body, err := samlidp.GenerateMetadata(h.deps.BaseURL, h.deps.ActiveCertificate())
	if err != nil {
		h.deps.Logger.Debug(request.Context(), "IdP metadata generation failed",
			logging.String("error", err.Error()))
		http.Error(response, "Unable to generate metadata", http.StatusInternalServerError)
		return
	}
	response.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = response.Write(body)
}

func (h *handler) storePending(request *samlidp.ValidatedRequest, correlationID string) (string, error) {
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	now := h.deps.Clock()
	h.pendingMu.Lock()
	defer h.pendingMu.Unlock()
	for existing, pending := range h.pending {
		if !now.Before(pending.ExpiresAt) {
			delete(h.pending, existing)
		}
	}
	h.pending[token] = pendingRequest{
		Request: request, CorrelationID: correlationID, ExpiresAt: now.Add(5 * time.Minute),
	}
	return token, nil
}

func (h *handler) takePending(token string) (pendingRequest, bool) {
	if token == "" {
		return pendingRequest{}, false
	}
	h.pendingMu.Lock()
	defer h.pendingMu.Unlock()
	pending, exists := h.pending[token]
	delete(h.pending, token)
	return pending, exists && h.deps.Clock().Before(pending.ExpiresAt)
}

func (h *handler) samlError(response http.ResponseWriter, ctx context.Context, err error, status int) {
	category := samlFailureCategory(err)
	h.deps.Activity.Record(activity.Event{
		Kind: activity.SAMLFailed, Detail: category,
		Summary: "SAML failed · " + category,
	})
	h.deps.Logger.Auth(ctx, "SAML flow failed", logging.String("error", err.Error()))
	render(response, h.templates, "error.html", status, struct {
		Warning, Error, CorrelationID string
	}{
		Warning:       "Test Identity Provider — Not for Production",
		Error:         "The SAML request could not be completed.",
		CorrelationID: logging.CorrelationID(ctx),
	})
}

func randomToken() (string, error) {
	value := make([]byte, 24)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", value), nil
}
