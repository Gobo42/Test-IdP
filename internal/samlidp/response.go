package samlidp

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"

	"testidp/internal/certs"
	"testidp/internal/sps"
)

// Response is the prepared POST response and its exact preview identity.
type Response struct {
	XML         []byte
	Encoded     string
	RelayState  string
	ACSURL      string
	SPName      string
	Identity    Identity
	Certificate *x509.Certificate
}

// BuildResponse constructs and signs one SAML response.
func BuildResponse(
	ctx context.Context,
	entityID string,
	validated *ValidatedRequest,
	identity Identity,
	pair certs.Pair,
	sessionCreated time.Time,
	sessionIndex string,
	now time.Time,
) (*Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if validated == nil || validated.Request == nil || validated.SP == nil {
		return nil, fmt.Errorf("validated request is required")
	}
	issuer := entityID
	assertionID, err := randomID()
	if err != nil {
		return nil, err
	}
	responseID, err := randomID()
	if err != nil {
		return nil, err
	}
	expires := now.Add(5 * time.Minute)
	attributes := make([]saml.Attribute, 0, len(identity.Attributes))
	for _, attribute := range identity.Attributes {
		values := make([]saml.AttributeValue, 0, len(attribute.Values))
		for _, value := range attribute.Values {
			values = append(values, saml.AttributeValue{Type: "xs:string", Value: value})
		}
		attributes = append(attributes, saml.Attribute{
			FriendlyName: attribute.FriendlyName,
			Name:         attribute.Name,
			NameFormat:   attribute.NameFormat,
			Values:       values,
		})
	}
	assertion := &saml.Assertion{
		ID: assertionID, IssueInstant: now, Version: "2.0",
		Issuer: saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  issuer,
		},
		Subject: &saml.Subject{
			NameID: &saml.NameID{
				Format: identity.NameIDFormat, NameQualifier: issuer,
				SPNameQualifier: validated.SP.EntityID, Value: identity.NameID,
			},
			SubjectConfirmations: []saml.SubjectConfirmation{{
				Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
				SubjectConfirmationData: &saml.SubjectConfirmationData{
					InResponseTo: validated.Request.AuthnRequest.ID,
					NotOnOrAfter: expires, Recipient: validated.ACS.Location,
				},
			}},
		},
		Conditions: &saml.Conditions{
			NotBefore: now.Add(-2 * time.Minute), NotOnOrAfter: expires,
			AudienceRestrictions: []saml.AudienceRestriction{{
				Audience: saml.Audience{Value: validated.SP.EntityID},
			}},
		},
		AuthnStatements: []saml.AuthnStatement{{
			AuthnInstant: sessionCreated, SessionIndex: sessionIndex,
			AuthnContext: saml.AuthnContext{
				AuthnContextClassRef: &saml.AuthnContextClassRef{
					Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
				},
			},
		}},
		AttributeStatements: []saml.AttributeStatement{{Attributes: attributes}},
	}
	responseModel := &saml.Response{
		ID: responseID, InResponseTo: validated.Request.AuthnRequest.ID,
		Version: "2.0", IssueInstant: now, Destination: validated.ACS.Location,
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  issuer,
		},
		Status:    saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
		Assertion: assertion,
	}
	response := responseModel.Element()
	attachedAssertion := response.FindElement("./Assertion")
	if attachedAssertion == nil {
		return nil, fmt.Errorf("build response: attached assertion is missing")
	}
	signing, err := dsig.NewSigningContext(pair.Signer, [][]byte{pair.Certificate.Raw})
	if err != nil {
		return nil, err
	}
	signing.IdAttribute = "ID"
	if err := signing.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		return nil, err
	}
	canonicalizationMethod := validated.SP.CanonicalizationMethod
	if canonicalizationMethod == "" {
		canonicalizationMethod = sps.DefaultCanonicalizationMethod
	}
	signing.Canonicalizer, err = canonicalizerFor(canonicalizationMethod)
	if err != nil {
		return nil, err
	}
	if validated.SP.SigningMode == sps.SignAssertion || validated.SP.SigningMode == sps.SignBoth {
		signedAssertion, signErr := signing.SignEnveloped(attachedAssertion)
		if signErr != nil {
			return nil, fmt.Errorf("sign assertion: %w", signErr)
		}
		if err := placeDirectSignature(
			attachedAssertion, signedAssertion, "Issuer",
		); err != nil {
			return nil, fmt.Errorf("sign assertion: %w", err)
		}
	}
	if validated.SP.SigningMode == sps.SignResponse || validated.SP.SigningMode == sps.SignBoth {
		signedResponse, signErr := signing.SignEnveloped(response)
		if signErr != nil {
			return nil, fmt.Errorf("sign response: %w", signErr)
		}
		if err := placeDirectSignature(
			response, signedResponse, "Issuer",
		); err != nil {
			return nil, fmt.Errorf("sign response: %w", err)
		}
	}
	document := etree.NewDocument()
	document.SetRoot(response)
	xmlBytes, err := document.WriteToBytes()
	if err != nil {
		return nil, err
	}
	return &Response{
		XML: xmlBytes, Encoded: base64.StdEncoding.EncodeToString(xmlBytes),
		RelayState: validated.Request.RelayState, ACSURL: validated.ACS.Location,
		SPName: validated.SP.Name, Identity: identity,
		Certificate: pair.Certificate,
	}, nil
}

func placeDirectSignature(
	element *etree.Element,
	signed *etree.Element,
	afterTag string,
) error {
	if element == nil {
		return fmt.Errorf("signed destination is missing")
	}
	signature, err := directSignature(signed)
	if err != nil {
		return err
	}
	after := element.FindElement("./" + afterTag)
	if after == nil || after.Parent() != element {
		return fmt.Errorf("signature placement child %q is missing", afterTag)
	}
	element.InsertChildAt(after.Index()+1, signature)
	return nil
}

func directSignature(signed *etree.Element) (*etree.Element, error) {
	if signed == nil {
		return nil, fmt.Errorf("signed element is missing")
	}
	children := signed.ChildElements()
	if len(children) == 0 || children[len(children)-1].Tag != "Signature" {
		return nil, fmt.Errorf("generated direct signature is missing")
	}
	return children[len(children)-1], nil
}

func randomID() (string, error) {
	value := make([]byte, 20)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return fmt.Sprintf("_%x", value), nil
}
