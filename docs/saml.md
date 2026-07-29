# SAML integration

TestIdP implements a deliberately small SAML 2.0 Identity Provider for test
infrastructure. The first release supports **SP-initiated** Web Browser SSO. It
does not provide IdP-initiated SSO, single logout, assertion encryption, or
production security controls.

## IdP endpoints

URLs are constructed from `public_base_url`:

| Purpose | Path |
| --- | --- |
| IdP Entity ID and well-known metadata | `/entity` |
| Metadata download compatibility alias | `/saml/metadata` |
| Single sign-on service | `/saml/sso` |

The metadata advertises AuthnRequest reception with both
`urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect` and
`urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST`. TestIdP always sends the SAML
response to the SP with the HTTP-POST binding,
`urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST`.

Use the complete `/entity` URL as the IdP **Entity ID**. Import metadata from
either `/entity` or `/saml/metadata` whenever possible; both routes return the
same document containing the canonical `/entity` identifier, current signing
certificate, and SSO endpoints.

`/entity` follows SAML's well-known-location model: the HTTP(S) Entity ID is
also dereferenceable as metadata. `/saml/metadata` remains a download alias,
not a second issuer.

## Configure a service provider

Create or import an SP in `/admin`, then verify:

1. The SP Entity ID exactly matches the AuthnRequest issuer.
2. Every allowed **ACS** URL is registered with its index and default status.
   Response delivery supports only HTTP-POST ACS entries.
3. The SP's NameID value source and NameID format match what the application
   expects.
4. At least one of **Sign Assertion** and **Sign Response** is selected.
   Assertion-only, Response-only, and Both are valid; strict or unfamiliar SP
   plugins should start with Both.
5. If signed requests are required, the SP signing certificate is loaded.
6. The **Send** checklist and outgoing claim mappings contain the attributes
   needed by the application.

New manual and newly imported SPs default to signing both Assertion and
Response. Import uses the first `NameIDFormat` advertised in SP metadata,
falling back to unspecified when none is present.
`AuthnRequestsSigned="true"` enables signed-request enforcement. These
normalized values remain editable per SP.

See [Compatibility and migration](compatibility.md) only when loading older
persisted SP fields or correcting a former issuer value.

## AuthnRequest handling

An SP sends a `SAMLRequest` to `/saml/sso` with HTTP-Redirect or HTTP-POST.
TestIdP validates the SAML version, request ID, issue time, issuer, Destination,
requested response binding, and selected ACS. Matching of the issuer,
Destination, and ACS URL is exact. Requests outside the accepted clock window
or a replayed request ID are rejected.

`RelayState` is accepted up to 80 bytes and returned unchanged with the
response. If the SP policy requires a signed AuthnRequest, TestIdP verifies the
Redirect query signature or POST XML signature against a configured SP
certificate. Redirect signatures support RSA-SHA256 and RSA-SHA512.

Every decoded request is assessed as `valid`, `invalid`, or `unsigned` against
the matched SP certificate and written to `data/logs/auth.log`. The Dashboard
keeps three corresponding since-restart counters in memory. When **Require
signed AuthnRequests** is off, invalid/unverifiable and unsigned requests
continue through all other protocol checks; when it is on, only `valid`
continues.

A valid existing TestIdP login session is reused. `ForceAuthn` bypasses that
reuse and displays the login form again. A request without an explicit ACS URL
may select a registered HTTP-POST endpoint by index or use its configured
default.

## NameID and attribute release

The per-SP NameID value source can be Name Identifier, Username, Display Name,
Email, UPN, or a custom claim. This choice is independent of the Send
checklist. An empty selected value prevents response construction. The raw
NameID format field is emitted exactly as configured.

The admin labels the controls **NameID value source** and **NameID format**.
Unspecified/Persistent presets and the common-format dialog replace only the
raw format field. Persistent format requires Name Identifier as the source.
Active Name Identifiers are globally unique; changed and deleted values remain
retired in `data/persistent-nameids.toml` until an operator explicitly clears
retired history from the Users Actions section. IdP metadata advertises the
persistent format used by these assertions.

The six standard outgoing mappings are enabled for a newly created SP:

| Name | Claim | Format |
| --- | --- | --- |
| `nameIdentifier` | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier` | `urn:oasis:names:tc:SAML:2.0:attrname-format:uri` |
| `username` | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` | `urn:oasis:names:tc:SAML:2.0:attrname-format:uri` |
| `displayName` | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname` | `urn:oasis:names:tc:SAML:2.0:attrname-format:uri` |
| `email` | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` | `urn:oasis:names:tc:SAML:2.0:attrname-format:uri` |
| `upn` | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn` | `urn:oasis:names:tc:SAML:2.0:attrname-format:uri` |
| `Group` | `http://schemas.xmlsoap.org/claims/Group` | `urn:oasis:names:tc:SAML:2.0:attrname-format:uri` |

`Name` is TestIdP's stable internal field. `Claim` becomes the SAML Attribute
`Name`, and `Format` becomes `NameFormat`. The internal Name is also emitted as
`FriendlyName`. Group is multi-valued and includes only defined memberships.
An enabled attribute with no value is omitted.

Custom claims follow the standard fields in claim-definition order. A custom
claim added after an SP was created is blank and unchecked for that SP until an
operator maps and enables it. At least one attribute must be enabled. Enabled
mappings require Claim and Format, and enabled Claim values must be unique.
Stale mappings to removed custom claims are ignored.

For example, a Display Name mapping can produce:

```xml
<saml:Attribute
    FriendlyName="displayName"
    Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"
    NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
  <saml:AttributeValue xsi:type="xs:string">Alice Example</saml:AttributeValue>
</saml:Attribute>
```

## Response and signing behavior

TestIdP builds a bearer assertion for the selected ACS and audience, preserves
request correlation in `InResponseTo`, and uses a five-minute assertion
validity window. The global IdP key pair signs the assertion, response, or both
according to the two independent SP selections. Selecting neither is rejected
when the SP is saved. Responses are not encrypted.

Signatures are emitted in SAML schema order: an Assertion signature follows
its Issuer and precedes Subject, while a Response signature follows its Issuer
and precedes Status. Direct signatures use RSA-SHA256 with SHA-256 reference
digests.

One shared per-SP **Canonicalization** choice applies to both signatures:

- **Exclusive C14N 1.0** is recommended by SAML and is the default.
- **Inclusive C14N 1.1** is an explicit compatibility option.
- **Inclusive C14N 1.0** is an explicit legacy option.

TestIdP constructs the complete XML tree, signs the Assertion while attached
to its final Response context, and signs the Response last. It serializes and
Base64-encodes those exact bytes without later mutation. Do not manually
reorder, pretty-print, indent, parse-and-reserialize, or otherwise modify a
signed message before validating it.

Changing only **Sign Assertion**, **Sign Response**, or Canonicalization does
not change the certificate, so the SP does not need to re-import IdP metadata
solely for that change. Certificate rotation still requires the SP's metadata
or trust to be refreshed. After changing the signing policy, begin a fresh
SP-initiated login; refreshing or resubmitting an old ACS POST may fail because
SP request state is commonly single-use.

After authentication, the browser displays **Signed in as _user_**, the
destination, NameID, and every assertion attribute. It waits **ten seconds**
before submitting `SAMLResponse` and RelayState to the ACS. **Continue now**
submits immediately.

## Integration checklist

- Fetch `/entity` or `/saml/metadata` and confirm the `/entity` Entity ID and
  certificate.
- Register the exact SP issuer and HTTP-POST ACS in TestIdP.
- Check the public URL used in the AuthnRequest Destination.
- Choose the NameID value source and format, the **Sign Assertion**/**Sign
  Response** selections, Canonicalization, and Send mappings.
- Keep SP and IdP clocks reasonably synchronized.
- Start authentication at the SP and inspect `auth.log` if validation fails.
