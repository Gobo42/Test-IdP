package samlidp_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"

	"testidp/internal/certs"
	"testidp/internal/samlidp"
	"testidp/internal/sps"
	"testidp/internal/storage"
)

func TestBuildResponseSigningModes(t *testing.T) {
	for _, test := range []struct {
		mode                        sps.SigningMode
		wantAssertion, wantResponse bool
	}{
		{sps.SignAssertion, true, false},
		{sps.SignResponse, false, true},
		{sps.SignBoth, true, true},
	} {
		t.Run(string(test.mode), func(t *testing.T) {
			result, pair := buildResponseFixture(t, test.mode)
			document := etree.NewDocument()
			if err := document.ReadFromBytes(result.XML); err != nil {
				t.Fatal(err)
			}
			assertion := document.Root().FindElement(".//Assertion")
			if assertion == nil {
				t.Fatal("assertion missing")
			}
			if got := hasDirectSignature(assertion); got != test.wantAssertion {
				t.Fatalf("assertion signed=%v", got)
			}
			if got := hasDirectSignature(document.Root()); got != test.wantResponse {
				t.Fatalf("response signed=%v", got)
			}
			context := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{
				Roots: []*x509.Certificate{pair.Certificate},
			})
			context.IdAttribute = "ID"
			if test.wantAssertion {
				if _, err := context.Validate(assertion); err != nil {
					t.Fatalf("assertion signature: %v", err)
				}
				assertSignatureAlgorithms(t, assertion)
			}
			if test.wantResponse {
				if _, err := context.Validate(document.Root()); err != nil {
					t.Fatalf("response signature: %v", err)
				}
				assertSignatureAlgorithms(t, document.Root())
			}
		})
	}
}

func TestBuildResponseCanonicalizesAssertionInAttachedContext(t *testing.T) {
	for _, method := range []string{
		sps.CanonicalizationExclusive10,
		sps.CanonicalizationInclusive11,
		sps.CanonicalizationInclusive10,
	} {
		t.Run(method, func(t *testing.T) {
			result, _ := buildResponseFixtureWithCanonicalization(
				t, sps.SignBoth, method,
			)
			document := etree.NewDocument()
			if err := document.ReadFromBytes(result.XML); err != nil {
				t.Fatal(err)
			}
			assertion := document.Root().FindElement("./Assertion")
			if assertion == nil {
				t.Fatal("assertion missing")
			}
			signature := assertion.FindElement("./Signature")
			if signature == nil {
				t.Fatal("assertion signature missing")
			}
			canonicalizationMethod := signature.FindElement(
				"./SignedInfo/CanonicalizationMethod",
			)
			transforms := signature.FindElements(
				"./SignedInfo/Reference/Transforms/Transform",
			)
			if canonicalizationMethod == nil ||
				canonicalizationMethod.SelectAttrValue("Algorithm", "") != method {
				t.Fatalf(
					"CanonicalizationMethod=%v want %q",
					canonicalizationMethod,
					method,
				)
			}
			if len(transforms) == 0 ||
				transforms[len(transforms)-1].
					SelectAttrValue("Algorithm", "") != method {
				t.Fatalf("Transforms=%v want final %q", transforms, method)
			}
			stored := signature.FindElement(
				"./SignedInfo/Reference/DigestValue",
			)
			if stored == nil {
				t.Fatal("DigestValue missing")
			}
			calculated := attachedReferenceDigest(
				t, document.Root(), method,
			)
			if stored.Text() != calculated {
				t.Fatalf(
					"attached Assertion digest=%q want %q",
					stored.Text(),
					calculated,
				)
			}
			mutated := document.Root().Copy()
			mutated.CreateAttr("xmlns:outer-test", "urn:test:outer")
			afterAncestorChange := attachedReferenceDigest(
				t, mutated, method,
			)
			if method == sps.CanonicalizationExclusive10 {
				if afterAncestorChange != stored.Text() {
					t.Fatalf(
						"exclusive digest changed with unused ancestor namespace: %q",
						afterAncestorChange,
					)
				}
			} else if afterAncestorChange == stored.Text() {
				t.Fatal("inclusive digest ignored added ancestor namespace")
			}
		})
	}
}

func TestBuildResponseUsesSharedCanonicalizationForEverySigningMode(t *testing.T) {
	for _, method := range []string{
		sps.CanonicalizationExclusive10,
		sps.CanonicalizationInclusive11,
		sps.CanonicalizationInclusive10,
	} {
		for _, mode := range []sps.SigningMode{
			sps.SignAssertion,
			sps.SignResponse,
			sps.SignBoth,
		} {
			t.Run(method+"/"+string(mode), func(t *testing.T) {
				result, _ := buildResponseFixtureWithCanonicalization(
					t, mode, method,
				)
				document := etree.NewDocument()
				if err := document.ReadFromBytes(result.XML); err != nil {
					t.Fatal(err)
				}
				for _, element := range []*etree.Element{
					document.Root(),
					document.Root().FindElement("./Assertion"),
				} {
					if element == nil {
						t.Fatal("signed element missing")
					}
					signature := element.FindElement("./Signature")
					if signature == nil {
						continue
					}
					canonicalization := signature.FindElement(
						"./SignedInfo/CanonicalizationMethod",
					)
					if canonicalization == nil ||
						canonicalization.SelectAttrValue("Algorithm", "") != method {
						t.Fatalf(
							"CanonicalizationMethod=%v want %q",
							canonicalization,
							method,
						)
					}
				}
			})
		}
	}
}

func assertSignatureAlgorithms(t *testing.T, element *etree.Element) {
	t.Helper()
	signatureMethod := element.FindElement(
		"./Signature/SignedInfo/SignatureMethod",
	)
	if signatureMethod == nil ||
		signatureMethod.SelectAttrValue("Algorithm", "") !=
			dsig.RSASHA256SignatureMethod {
		t.Fatalf("SignatureMethod=%v", signatureMethod)
	}
	digestMethod := element.FindElement(
		"./Signature/SignedInfo/Reference/DigestMethod",
	)
	const sha256Digest = "http://www.w3.org/2001/04/xmlenc#sha256"
	if digestMethod == nil ||
		digestMethod.SelectAttrValue("Algorithm", "") != sha256Digest {
		t.Fatalf("DigestMethod=%v", digestMethod)
	}
}

func TestBuildResponsePlacesDirectSignaturesInSAMLChildOrder(t *testing.T) {
	for _, test := range []struct {
		mode                            sps.SigningMode
		assertionChildren, rootChildren []string
	}{
		{
			mode: sps.SignAssertion,
			assertionChildren: []string{
				"Issuer", "Signature", "Subject", "Conditions",
				"AuthnStatement", "AttributeStatement",
			},
			rootChildren: []string{"Issuer", "Status", "Assertion"},
		},
		{
			mode: sps.SignResponse,
			assertionChildren: []string{
				"Issuer", "Subject", "Conditions",
				"AuthnStatement", "AttributeStatement",
			},
			rootChildren: []string{"Issuer", "Signature", "Status", "Assertion"},
		},
		{
			mode: sps.SignBoth,
			assertionChildren: []string{
				"Issuer", "Signature", "Subject", "Conditions",
				"AuthnStatement", "AttributeStatement",
			},
			rootChildren: []string{"Issuer", "Signature", "Status", "Assertion"},
		},
	} {
		t.Run(string(test.mode), func(t *testing.T) {
			result, _ := buildResponseFixture(t, test.mode)
			document := etree.NewDocument()
			if err := document.ReadFromBytes(result.XML); err != nil {
				t.Fatal(err)
			}
			assertion := document.Root().FindElement("./Assertion")
			if assertion == nil {
				t.Fatal("assertion missing")
			}
			if got := directChildTags(assertion); !reflect.DeepEqual(got, test.assertionChildren) {
				t.Fatalf("Assertion children:\nwant %#v\ngot  %#v", test.assertionChildren, got)
			}
			if got := directChildTags(document.Root()); !reflect.DeepEqual(got, test.rootChildren) {
				t.Fatalf("Response children:\nwant %#v\ngot  %#v", test.rootChildren, got)
			}
		})
	}
}

func TestBuildResponseUsesCanonicalEntityIDForIssuersAndQualifier(t *testing.T) {
	result, _ := buildResponseFixture(t, sps.SignBoth)
	document := etree.NewDocument()
	if err := document.ReadFromBytes(result.XML); err != nil {
		t.Fatal(err)
	}
	const want = "http://idp.example.test/entity"
	for _, path := range []string{"./Issuer", "./Assertion/Issuer"} {
		element := document.Root().FindElement(path)
		if element == nil || element.Text() != want {
			t.Fatalf("%s=%v want %q", path, element, want)
		}
	}
	nameID := document.Root().FindElement("./Assertion/Subject/NameID")
	if nameID == nil {
		t.Fatal("NameID missing")
	}
	if got := nameID.SelectAttrValue("NameQualifier", ""); got != want {
		t.Fatalf("NameQualifier=%q want %q", got, want)
	}
}

func directChildTags(element *etree.Element) []string {
	children := element.ChildElements()
	tags := make([]string, 0, len(children))
	for _, child := range children {
		tags = append(tags, child.Tag)
	}
	return tags
}

func TestBuildResponseEmitsExactMappedAttributeMetadataAndOrder(t *testing.T) {
	result, _ := buildResponseFixture(t, sps.SignAssertion)
	document := etree.NewDocument()
	if err := document.ReadFromBytes(result.XML); err != nil {
		t.Fatal(err)
	}
	elements := document.Root().FindElements(".//Attribute")
	if len(elements) != len(result.Identity.Attributes) {
		t.Fatalf("XML attributes=%d identity=%d", len(elements), len(result.Identity.Attributes))
	}
	for index, want := range result.Identity.Attributes {
		element := elements[index]
		if got := element.SelectAttrValue("FriendlyName", ""); got != want.FriendlyName {
			t.Fatalf("attribute %d FriendlyName=%q want %q", index, got, want.FriendlyName)
		}
		if got := element.SelectAttrValue("Name", ""); got != want.Name {
			t.Fatalf("attribute %d Name=%q want %q", index, got, want.Name)
		}
		if got := element.SelectAttrValue("NameFormat", ""); got != want.NameFormat {
			t.Fatalf("attribute %d NameFormat=%q want %q", index, got, want.NameFormat)
		}
		values := element.FindElements("./AttributeValue")
		if len(values) != len(want.Values) {
			t.Fatalf("attribute %d values=%d want %d", index, len(values), len(want.Values))
		}
		for valueIndex, value := range values {
			if value.Text() != want.Values[valueIndex] {
				t.Fatalf("attribute %d value %d=%q want %q", index, valueIndex, value.Text(), want.Values[valueIndex])
			}
		}
	}
}

func buildResponseFixture(t *testing.T, mode sps.SigningMode) (*samlidp.Response, certs.Pair) {
	t.Helper()
	return buildResponseFixtureWithCanonicalization(
		t, mode, sps.DefaultCanonicalizationMethod,
	)
}

func buildResponseFixtureWithCanonicalization(
	t *testing.T,
	mode sps.SigningMode,
	method string,
) (*samlidp.Response, certs.Pair) {
	t.Helper()
	now := time.Now().UTC()
	snapshot, alice := identityFixture(t)
	sp := validSPForResponse()
	sp.SigningMode = mode
	sp.CanonicalizationMethod = method
	request := decodedRequest(t, authnXML(now, "_response-request", validIssuer, validACS, validSSO))
	validated := &samlidp.ValidatedRequest{
		Request: request, SP: sp, ACS: sp.ACS[0],
	}
	identity, err := samlidp.BuildIdentity(snapshot, alice, sp)
	if err != nil {
		t.Fatal(err)
	}
	layout := storage.NewLayout(filepath.Join(t.TempDir(), "config.toml"))
	store, err := certs.Open(layout, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	pair := store.Active()
	response, err := samlidp.BuildResponse(
		context.Background(), "http://idp.example.test/entity",
		validated, identity, pair,
		now.Add(-time.Minute), "_session", now,
	)
	if err != nil {
		t.Fatal(err)
	}
	return response, pair
}

func attachedReferenceDigest(
	t *testing.T,
	response *etree.Element,
	method string,
) string {
	t.Helper()
	root := response.Copy()
	assertion := root.FindElement("./Assertion")
	if assertion == nil {
		t.Fatal("assertion missing")
	}
	if signature := assertion.FindElement("./Signature"); signature != nil {
		assertion.RemoveChild(signature)
	}
	parentContext, err := etreeutils.NSBuildParentContext(assertion)
	if err != nil {
		t.Fatal(err)
	}
	detached, err := etreeutils.NSDetatch(parentContext, assertion)
	if err != nil {
		t.Fatal(err)
	}
	var canonicalizer dsig.Canonicalizer
	switch method {
	case sps.CanonicalizationExclusive10:
		canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	case sps.CanonicalizationInclusive11:
		canonicalizer = dsig.MakeC14N11Canonicalizer()
	case sps.CanonicalizationInclusive10:
		canonicalizer = dsig.MakeC14N10RecCanonicalizer()
	default:
		t.Fatalf("unsupported canonicalization method %q", method)
	}
	canonical, err := canonicalizer.Canonicalize(detached)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	return base64.StdEncoding.EncodeToString(digest[:])
}

func hasDirectSignature(element *etree.Element) bool {
	for _, child := range element.ChildElements() {
		if child.Tag == "Signature" {
			return true
		}
	}
	return false
}
