# Configuration

> **Test Identity Provider — Not for Production.** TestIdP serves HTTP, stores
> plaintext passwords, and provides no authentication for `/admin`. Bind it
> only to networks intended for disposable identity testing.

TestIdP reads TOML from the path selected by `-config`:

```bash
./testidp -config "$HOME/testidp/config.toml"
```

The root [`config.toml.example`](../config.toml.example) is the canonical
commented template.

## Configuration keys

| Key | Required or default | Validation and effect |
|---|---|---|
| `port` | Required | TCP port from 1 through 65535 |
| `listen_address` | `127.0.0.1` | An IP address or `localhost`; controls where the HTTP server listens |
| `public_base_url` | `http://localhost:<port>` | Absolute HTTP URL without credentials, query, or fragment; optional path segments must be clean and URL-unreserved, and `/admin` is reserved |
| `login_field` | `username` | Exactly `nameIdentifier`, `username`, `email`, or `upn` |

Unknown login-field values, invalid ports, malformed TOML, and invalid
listener or public URLs prevent startup.

## Listener address and public URL

`listen_address` is a network binding. `public_base_url` is the externally
visible endpoint base used in IdP metadata, the canonical
`<public_base_url>/entity` issuer, and SAML request Destination validation.
They are independent: a reverse proxy can receive browser traffic at the
public URL while TestIdP listens on loopback.

An optional path prefix is preserved. For example,
`public_base_url = "http://idp.example.test/test-idp"` exposes the canonical
metadata and SSO routes at `/test-idp/entity`,
`/test-idp/saml/metadata`, and `/test-idp/saml/sso`. Root-relative SAML routes
remain available for existing integrations and reverse proxies that strip the
external prefix. Path segments may contain ASCII letters, digits, `-`, `.`,
`_`, or `~`; internal empty segments, `.`/`..`, spaces, encoded separators,
wildcards, and `/admin` or its descendants are rejected. A trailing slash is
normalized.

The safe local default is:

```toml
port = 8080
listen_address = "127.0.0.1"
public_base_url = "http://localhost:8080"
```

To reach TestIdP from another host on an isolated test network:

```toml
port = 8080
listen_address = "0.0.0.0"
public_base_url = "http://test-idp.example:8080"
```

`0.0.0.0` exposes the HTTP listener, including unauthenticated `/admin`, on
every reachable interface. Do not use it on an untrusted or production
network. TestIdP has no built-in TLS. An operator may configure HTTPS
separately at a reverse proxy, but the application remains test-only.

## Login field

`login_field` selects one global identity value accepted by the public login
form:

```toml
login_field = "username"
```

Matching is exact and case-sensitive; values are not normalized. A blank
submitted identifier never matches a blank user field. Users are examined in
flat-file order, so only the first duplicate value can authenticate. If that
record's password fails, TestIdP does not continue to a later duplicate.

Name Identifier and UPN are mandatory canonical user values. Email may be
blank, in which case that user cannot log in while `email` is selected.
Sessions always retain the matched user's canonical username regardless of
the selected login field.

An operator can change the active value from **Admin → Users**. That action
atomically rewrites the configuration and applies to the next login without a
restart. A manual edit to `config.toml` requires a process restart. The Users
and SP **Reload** actions do not reload process configuration.

## Minimal configuration

Only the port is required:

```toml
port = 8080
```

The omitted values then use the defaults in the key table.

## Data location

All mutable state is placed beneath `data/` beside the selected configuration
file. For example, `-config "$HOME/testidp/config.toml"` uses
`$HOME/testidp/data/`. There is no `data_dir` setting.

The runtime account needs read/write access to that self-contained directory.
Owner-only `0700` directory and `0600` state-file permissions are recommended.
The generated `persistent-nameids.toml` belongs to the same logical dataset as
`users.txt`: it reserves active Name Identifiers and prevents reuse of retired
values. Back up and restore both together. The hidden owner-only NameID
transaction file is temporary recovery state and may contain encoded
plaintext user data.

## Service Provider canonicalization

Canonicalization is stored per SP rather than in `config.toml`. The admin
portal provides one shared dropdown for Assertion and Response signatures:
**Exclusive C14N 1.0**, **Inclusive C14N 1.1**, or legacy
**Inclusive C14N 1.0**. Exclusive C14N 1.0 is the recommended default.

An unsupported explicit value disables only that SP and writes the validation
reason to `debug.log`. See [Compatibility and migration](compatibility.md)
only for older persisted SP fields.

## Startup and validation failures

Invalid process configuration is fatal and TestIdP does not open the HTTP
listener. When run as the sample user service, inspect:

```bash
systemctl --user status testidp.service
journalctl --user-unit testidp.service -n 50 --no-pager
```

Startup failures are written to stderr (and therefore the user journal) and
are attempted in `data/logs/debug.log`. Create `data/logs` before foreground
startup so persistent diagnostics can be opened.
