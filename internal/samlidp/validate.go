package samlidp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"testidp/internal/sps"
)

const (
	rsaSHA256             = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	rsaSHA512             = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	xmlSignatureNamespace = "http://www.w3.org/2000/09/xmldsig#"
)

// SignatureStatus describes the observed AuthnRequest signature state.
type SignatureStatus string

const (
	SignatureValid    SignatureStatus = "valid"
	SignatureInvalid  SignatureStatus = "invalid"
	SignatureUnsigned SignatureStatus = "unsigned"
)

// SignatureAssessment is the immutable signature result for one decoded request.
type SignatureAssessment struct {
	Status     SignatureStatus
	Reason     string
	SPName     string
	SPEntityID string
}

// ValidatedRequest binds one request to an exact SP and POST ACS.
type ValidatedRequest struct {
	Request *Request
	SP      *sps.ServiceProvider
	ACS     sps.ACSEndpoint
}

// ReplayCache atomically consumes request IDs until their expiry.
type ReplayCache interface {
	Use(id string, expires time.Time) bool
}

// MemoryReplayCache is a process-local replay detector.
type MemoryReplayCache struct {
	mu    sync.Mutex
	used  map[string]time.Time
	clock func() time.Time
}

// NewReplayCache creates an empty replay cache.
func NewReplayCache(clock func() time.Time) *MemoryReplayCache {
	if clock == nil {
		clock = time.Now
	}
	return &MemoryReplayCache{used: make(map[string]time.Time), clock: clock}
}

// Use returns false when id has already been consumed and has not expired.
func (c *MemoryReplayCache) Use(id string, expires time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	for usedID, expiry := range c.used {
		if !now.Before(expiry) {
			delete(c.used, usedID)
		}
	}
	if expiry, exists := c.used[id]; exists && now.Before(expiry) {
		return false
	}
	c.used[id] = expires
	return true
}

// Validator validates protocol fields and registered SP policy.
type Validator struct {
	ssoURL string
	replay ReplayCache
	clock  func() time.Time
}

// NewValidator constructs a request validator.
func NewValidator(ssoURL string, replay ReplayCache, clock func() time.Time) *Validator {
	if clock == nil {
		clock = time.Now
	}
	return &Validator{ssoURL: ssoURL, replay: replay, clock: clock}
}

// Validate returns one immutable exact SP/ACS selection and signature assessment.
func (v *Validator) Validate(_ context.Context, request *Request, snapshot *sps.Snapshot) (*ValidatedRequest, SignatureAssessment, error) {
	assessment := SignatureAssessment{
		Status: SignatureInvalid,
		Reason: "request or SP configuration is unavailable",
	}
	if request == nil || snapshot == nil {
		return nil, assessment, fmt.Errorf("request and SP snapshot are required")
	}
	authn := &request.AuthnRequest
	var sp *sps.ServiceProvider
	if authn.Issuer != nil {
		sp = snapshot.ByEntity[authn.Issuer.Value]
	}
	assessment = assessRequestSignature(request, sp)
	if authn.Version != "2.0" {
		return nil, assessment, fmt.Errorf("SAML version must be 2.0")
	}
	if authn.ID == "" {
		return nil, assessment, fmt.Errorf("request ID is required")
	}
	now := v.clock().UTC()
	if authn.IssueInstant.Before(now.Add(-7*time.Minute)) ||
		authn.IssueInstant.After(now.Add(2*time.Minute)) {
		return nil, assessment, fmt.Errorf("issue instant is outside the allowed window")
	}
	if authn.Destination != v.ssoURL {
		return nil, assessment, fmt.Errorf("destination %q does not match %q", authn.Destination, v.ssoURL)
	}
	if authn.Issuer == nil || authn.Issuer.Value == "" {
		return nil, assessment, fmt.Errorf("issuer is required")
	}
	sp, exists := snapshot.ByEntity[authn.Issuer.Value]
	if !exists {
		return nil, assessment, fmt.Errorf("unknown service provider %q", authn.Issuer.Value)
	}
	acs, err := selectACS(authn.AssertionConsumerServiceURL, authn.AssertionConsumerServiceIndex, sp)
	if err != nil {
		return nil, assessment, err
	}
	if authn.ProtocolBinding != "" && authn.ProtocolBinding != sps.HTTPPostBinding {
		return nil, assessment, fmt.Errorf("unsupported response binding %q", authn.ProtocolBinding)
	}
	if sp.RequireSignedAuthnRequest && assessment.Status != SignatureValid {
		return nil, assessment, fmt.Errorf(
			"verify AuthnRequest signature: %s", assessment.Reason,
		)
	}
	if v.replay != nil && !v.replay.Use(authn.ID, now.Add(7*time.Minute)) {
		return nil, assessment, fmt.Errorf("request ID has already been used")
	}
	return &ValidatedRequest{Request: request, SP: cloneSP(sp), ACS: acs}, assessment, nil
}

func assessRequestSignature(request *Request, sp *sps.ServiceProvider) SignatureAssessment {
	assessment := SignatureAssessment{}
	if request.AuthnRequest.Issuer != nil {
		assessment.SPEntityID = request.AuthnRequest.Issuer.Value
	}
	if sp != nil {
		assessment.SPName = sp.Name
		assessment.SPEntityID = sp.EntityID
	}
	if !requestHasSignature(request) {
		assessment.Status = SignatureUnsigned
		assessment.Reason = "request is unsigned"
		return assessment
	}
	if sp == nil {
		assessment.Status = SignatureInvalid
		assessment.Reason = "signature cannot be verified for an unknown service provider"
		return assessment
	}
	if len(sp.SigningCertificates) == 0 {
		assessment.Status = SignatureInvalid
		assessment.Reason = "no SP signing certificates are configured"
		return assessment
	}
	if err := verifyRequestSignature(request, sp.SigningCertificates); err != nil {
		assessment.Status = SignatureInvalid
		assessment.Reason = safeSignatureReason(err)
		return assessment
	}
	assessment.Status = SignatureValid
	return assessment
}

func requestHasSignature(request *Request) bool {
	if request == nil {
		return false
	}
	if request.Binding == RedirectBinding {
		return request.RawSigAlg != "" || request.RawSignature != ""
	}
	decoder := xml.NewDecoder(bytes.NewReader(request.XML))
	depth := 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			return false
		}
		switch typed := token.(type) {
		case xml.StartElement:
			depth++
			if depth == 2 &&
				typed.Name.Local == "Signature" &&
				typed.Name.Space == xmlSignatureNamespace {
				return true
			}
		case xml.EndElement:
			depth--
		}
	}
}

func safeSignatureReason(err error) string {
	message := err.Error()
	switch {
	case message == "Redirect signature is required":
		return "Redirect signature parameters are incomplete"
	case message[:min(len(message), len("unsupported signature algorithm"))] ==
		"unsupported signature algorithm":
		return "unsupported Redirect signature algorithm"
	default:
		return "signature verification failed"
	}
}

func selectACS(location, index string, sp *sps.ServiceProvider) (sps.ACSEndpoint, error) {
	if location != "" {
		for _, endpoint := range sp.ACS {
			if endpoint.Location == location && endpoint.Binding == sps.HTTPPostBinding {
				return endpoint, nil
			}
		}
		return sps.ACSEndpoint{}, fmt.Errorf("ACS is not registered: %q", location)
	}
	if index != "" {
		value, err := strconv.Atoi(index)
		if err != nil {
			return sps.ACSEndpoint{}, fmt.Errorf("invalid ACS index")
		}
		for _, endpoint := range sp.ACS {
			if endpoint.Index == value && endpoint.Binding == sps.HTTPPostBinding {
				return endpoint, nil
			}
		}
		return sps.ACSEndpoint{}, fmt.Errorf("ACS index is not registered")
	}
	for _, endpoint := range sp.ACS {
		if endpoint.IsDefault && endpoint.Binding == sps.HTTPPostBinding {
			return endpoint, nil
		}
	}
	return sps.ACSEndpoint{}, fmt.Errorf("AuthnRequest does not select a registered ACS")
}

func verifyRequestSignature(request *Request, certificates []*x509.Certificate) error {
	if len(certificates) == 0 {
		return fmt.Errorf("no SP signing certificates")
	}
	if request.Binding == RedirectBinding {
		return verifyRedirectSignature(request, certificates)
	}
	document := etree.NewDocument()
	if err := document.ReadFromBytes(request.XML); err != nil {
		return err
	}
	validation := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: certificates})
	validation.IdAttribute = "ID"
	validated, err := validation.Validate(document.Root())
	if err != nil {
		return err
	}
	if validated.SelectAttrValue("ID", "") != request.AuthnRequest.ID {
		return fmt.Errorf("validated XML ID does not match request ID")
	}
	return nil
}

func verifyRedirectSignature(request *Request, certificates []*x509.Certificate) error {
	if request.RawSigAlg == "" || request.RawSignature == "" {
		return fmt.Errorf("Redirect signature is required")
	}
	algorithm, err := url.QueryUnescape(request.RawSigAlg)
	if err != nil {
		return err
	}
	signatureText, err := url.QueryUnescape(request.RawSignature)
	if err != nil {
		return err
	}
	signature, err := base64.StdEncoding.DecodeString(signatureText)
	if err != nil {
		return err
	}
	signed := "SAMLRequest=" + request.RawSAMLRequest
	if request.RawRelayState != "" {
		signed += "&RelayState=" + request.RawRelayState
	}
	signed += "&SigAlg=" + request.RawSigAlg

	var hash crypto.Hash
	var digest []byte
	switch algorithm {
	case rsaSHA256:
		sum := sha256.Sum256([]byte(signed))
		hash, digest = crypto.SHA256, sum[:]
	case rsaSHA512:
		sum := sha512.Sum512([]byte(signed))
		hash, digest = crypto.SHA512, sum[:]
	default:
		return fmt.Errorf("unsupported signature algorithm %q", algorithm)
	}
	for _, certificate := range certificates {
		publicKey, ok := certificate.PublicKey.(*rsa.PublicKey)
		if ok && rsa.VerifyPKCS1v15(publicKey, hash, digest, signature) == nil {
			return nil
		}
	}
	return fmt.Errorf("signature does not match a configured certificate")
}

func cloneSP(sp *sps.ServiceProvider) *sps.ServiceProvider {
	copy := *sp
	copy.ACS = append([]sps.ACSEndpoint(nil), sp.ACS...)
	copy.AttributeMappings = append([]sps.AttributeMapping(nil), sp.AttributeMappings...)
	copy.ReleasedAttributes = append([]string(nil), sp.ReleasedAttributes...)
	copy.CertificateFiles = append([]string(nil), sp.CertificateFiles...)
	copy.SigningCertificates = append([]*x509.Certificate(nil), sp.SigningCertificates...)
	return &copy
}
