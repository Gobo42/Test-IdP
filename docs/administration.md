# Administration

> **Test Identity Provider — Not for Production.** The `/admin` portal requires
> no authentication. Anyone who can reach the listener can view logs, change
> identities and service providers, and replace signing keys. Restrict access at
> the host, network, or reverse proxy.

The administration portal uses the same navigation and sectioned forms on every
screen. Successful changes are written to the flat files before the running
configuration is replaced. Invalid input returns an error without a partial
write or partial in-memory update.

## Dashboard

The **Dashboard** is an at-a-glance view of the current process:

- Live gauges show loaded users, groups, custom claims, service providers,
  disabled service providers, and active sessions.
- Counters accumulated **since restart** separate login and SAML **success**
  from **failure**. They also summarize unique users and SPs, session reuse, and
  received and validated SAML requests.
- AuthnRequest signature counters separately show **valid**,
  **invalid/unverifiable**, and **unsigned** requests.
- The activity area shows the **ten** newest sanitized, high-level events, such
  as which user logged in and which SP attempted authentication.

Dashboard counters and activity are held **in memory** only and reset when the
process restarts. While the page is open, a dedicated WebSocket connection
updates the metrics and recent activity without reloading the page. These
summaries are separate from the append-only log files.

[![Admin dashboard with configuration, login, SAML, and recent activity panels](images/admin/dashboard.png)](images/admin/dashboard.png)

_Dashboard overview. Select the image to open the full-resolution screenshot._

## Users

The Users screen edits every identity in a sectioned form. Each user has these
standard fields:

1. **Name Identifier**
2. **Username**
3. **Plaintext password**
4. **Display Name**
5. **Email**
6. **UPN**
7. **Group** memberships
8. Ordered custom-claim values
9. An end-of-entry comment

[![Users table with login-field selection and persistent NameID reset controls](images/admin/users.png)](images/admin/users.png)

_Users overview and actions. Select the image for full resolution._

Name Identifier and UPN are mandatory user fields. Group membership is selected
from the groups currently defined in the file. A membership naming an unknown
group is ignored when a hand-edited file is loaded.

[![Sectioned Add user form with account, group, custom claim, and comment fields](images/admin/user-add.png)](images/admin/user-add.png)

_Add user form. Passwords are intentionally visible because TestIdP is test-only._

The password field is an ordinary, unobscured text box on both Add and Edit
forms. Edit displays the currently stored plaintext password for inspection
and copy/paste. Password is required on every save; clearing it rejects the
whole update without changing the users file. Validation and storage errors
retain the submitted password so the attempted record remains inspectable.
Anyone who can reach the unauthenticated admin portal can therefore view
stored user passwords.

The global **login field** is selected on this screen. Login matching is exact
and case-sensitive. TestIdP takes the first matching nonblank value in file
order; later duplicates and blank values never match. Saving validates the
complete form before overwriting the users file.

Name Identifier is globally unique and backed by
`data/persistent-nameids.toml`. Replacing or deleting a value retires it
against reassignment; renaming Username with the same Name Identifier
transfers ownership. The **Actions** section can clear retired history for a
deliberate disposable-test reset, but requires confirmation and preserves all
active reservations.

## Groups

Groups are maintained in one editable table. Use **Add group row** to append a
row, the row's Remove action to delete it, and **Save groups** to validate and
write the whole table.

Adding, editing, removing, or reordering rows remains browser-local until Save
groups succeeds. Renaming or removing a group does not rewrite user membership;
unknown memberships are ignored on the next load.

[![Editable Groups table with add, remove, and save controls](images/admin/groups.png)](images/admin/groups.png)

_Groups editor. Rows remain browser-local until Save groups succeeds._

## Claims

Custom claims are maintained in an ordered table. Use **Add claim row**, the
per-row Remove action, drag controls to reorder entries, and **Save claims** to
commit the complete table.

Claim order defines the order of custom fields in each user and their generated
format comment. When claims reorder, TestIdP must preserve each user's value
with its claim and reorder that value with the claim. Renaming likewise
preserves values; a new claim gives existing users a blank value, and removal
takes effect only after a successful save.

## Service providers

Create an SP manually or import its metadata. The operator supplies its Name;
TestIdP uses a storage identifier **derived** from that name. There is no
separate slug field. If the derived identifier conflicts with another SP, use a
different Name. Renaming an SP also renames its associated file artifacts.

[![Service providers list and metadata import form](images/admin/service-providers.png)](images/admin/service-providers.png)

_Service provider overview and metadata import._

Each SP has an attribute-mapping table with these columns:

| Column | Purpose |
| --- | --- |
| **Send** | Include this attribute in assertions for this SP. |
| **Name** | Internal TestIdP field identifier, emitted as FriendlyName. |
| **Claim** | SAML Attribute `Name` sent to the SP. |
| **Format** | SAML Attribute `NameFormat`. |
| **Description** | Read-only operator help for the source field. |

All six standard attributes are checked by default. Custom claims added later
appear blank and unchecked on existing SPs. At least one row must have Send
checked. Enabled mappings require a Claim and Format, and duplicate enabled
Claim values prevent saving. Stale mappings for deleted claims are ignored when
loading and dropped on the next successful save.

Outbound signing uses independent **Sign Assertion** and **Sign Response**
checkboxes. Either checkbox or both may be selected; saving with neither is
rejected without changing the SP file. New manual and imported SPs select both
by default. **Require signed AuthnRequests** is a separate inbound policy.

One shared **Canonicalization** dropdown controls both outbound signatures for
that SP:

- **Exclusive C14N 1.0 — Recommended** is the SAML-oriented default.
- **Inclusive C14N 1.1** is available for compatibility testing.
- **Inclusive C14N 1.0 — Legacy** supports older integrations.

Comment-preserving variants are intentionally omitted. Changing
Canonicalization does not rotate the IdP certificate or require metadata
re-import. Begin a fresh SP login after changing it.

Other per-SP controls cover entity ID, ACS endpoints and bindings, the
AuthnRequest certificate, **NameID value source**, and **NameID format**.
Question-mark help explains the short labels. The format is a raw text field
because an SP may require an exact value. The compact **Unspecified** and
**Persistent** controls replace only that field; **More formats…** opens an
in-page list of eight common values with an official OASIS link. Persistent
format requires Name Identifier as its value source. NameID selection remains
independent of the Send checklist.

[![Sectioned service provider editor with NameID, signing, request policy, and attribute mappings](images/admin/service-provider-edit.png)](images/admin/service-provider-edit.png)

_Complete SP contract editor. Select the image to inspect the full mapping table._

## Signing certificates and metadata

TestIdP uses one global signing certificate and private key. **Archive and regenerate**
moves the current pair into the certificate archive and generates a replacement.
**Restore** (shown as “Restore this key pair”) archives the current pair and
activates the selected historical pair.

[![Signing certificate details with download, archive, regenerate, and restore controls](images/admin/signing-certificates.png)](images/admin/signing-certificates.png)

_Active and archived IdP signing-key management._

Changing the signing key changes IdP metadata. Export and redistribute current
metadata to every SP that trusts the old certificate. SP metadata can be
imported when creating an SP, and IdP metadata can be downloaded from the
portal or its SAML metadata endpoint.

[![Generated IdP metadata with XML preview and download action](images/admin/metadata.png)](images/admin/metadata.png)

_IdP metadata generated from the active signing certificate._

## Storage and reload

The Storage screen shows the active flat-file locations and provides **Reload
users** and **Reload service providers** actions. Reload replaces only data that
validates: malformed user, group, or claim entries are ignored, while an
invalid SP is marked unloadable without preventing valid SPs from loading.
Configuration-file changes still require a process restart.

[![Storage status with user and service-provider reload controls](images/admin/storage.png)](images/admin/storage.png)

_Storage paths and explicit reload actions._

## Logs

The Logs screen tails two append-only files:

- `debug.log` records startup errors, file and validation details, reload
  results, and other diagnostics.
- `auth.log` records detailed SAML authentication flow, correlation, request
  validation, certificate checks, failure reasons, and one `valid`,
  `invalid`, or `unsigned` AuthnRequest signature assessment for every decoded
  request. Assessment is logged even when the SP does not require a signature.

New lines arrive through a WebSocket while the page is open. They are also
written to disk, so monitor disk usage and rotate or remove old files as
appropriate for disposable test infrastructure.
