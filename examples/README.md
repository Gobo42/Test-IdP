# Runnable Examples

All credentials and URLs here are public test data. Never use these examples
for production identity infrastructure.

## Local

Copy `local/` to a writable directory and run:

```sh
go run ./cmd/testidp -config /path/to/copied/local/config.toml
```

This variant listens only on `127.0.0.1`.

## Isolated network

The `isolated-network/` variant binds to `0.0.0.0`. Its unauthenticated admin
portal is visible to every host that can reach the listener. Use it only on an
isolated test network and change `public_base_url` to the hostname used by
your test SP.

## Before SAML login

Replace the fictional entity ID and ACS URL in
`data/service-providers/example-sp.toml` with values from your SP. On first
start, Test IdP generates `data/certificates/idp.crt` and `idp.key`. Give the
SP the IdP metadata from `/entity` or `/saml/metadata`. Both return the same
document and advertise the canonical `/entity` IdP Entity ID.

In the admin portal, enter only the SP Name; its internal storage identifier is
derived automatically. ASCII letters are lowercased, runs outside
`[a-z0-9]` become one hyphen, and outer hyphens are removed. Thus `Example SP`
becomes `example-sp`. The persisted example TOML still contains
`slug = "example-sp"` because the identifier is part of the internal file
format.

Editing Name through the portal renames the related definition, metadata, and
certificate paths. If another Name already derives to the same identifier, or
the Name has no ASCII letter or number, correct Name and save again; TestIdP
does not invent a suffix.

The sample users are `alice` and `bob`; both use the plaintext password
`password123`.

## nginx HTTP reverse proxy

[`nginx/testidp.conf`](nginx/testidp.conf) is a `conf.d`-style HTTP reverse
proxy example. It includes the upgrade headers and extended read timeout
needed by the live log WebSocket at `/admin/logs/ws`.

Before installing it:

1. Change `server_name` to the hostname used by browsers and test SPs.
2. Change `proxy_pass` if TestIdP is not listening on `127.0.0.1:8080`.
3. Set TestIdP's `public_base_url` to the matching externally visible HTTP
   origin, for example `http://test-idp.example`.
4. Copy the file into a location included from nginx's `http` block, commonly
   `/etc/nginx/conf.d/`, and reload nginx.

This sample does not configure HTTPS. The TestIdP `/admin` portal has no
authentication, so only expose this proxy on an isolated test network.

## nginx HTTPS termination

[`nginx/testidp-https.conf`](nginx/testidp-https.conf) terminates HTTPS,
redirects HTTP clients, forwards the external origin, and preserves the live
dashboard and log WebSocket connections. Replace its hostname and
administrator-managed certificate paths before installation, run `nginx -t`,
and reload nginx only after validation succeeds.

Set TestIdP to `listen_address = "127.0.0.1"` and set `public_base_url` to
the exact HTTPS origin. TLS does not authenticate `/admin`; restrict the
proxy to a trusted test network.

## Per-user systemd

[`systemd/testidp.service`](systemd/testidp.service) is a sample per-user
systemd unit for a self-contained `%h/testidp` runtime directory. Install and
control it with `systemctl --user`; it does not add HTTPS or authentication to
the admin portal.

See the [installation guide](../docs/installation.md) for copyable build,
installation, service lifecycle, upgrade, and uninstall commands.
