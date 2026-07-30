# Operations

TestIdP is self-contained test infrastructure. The examples below assume the
runtime tree is `~/testidp` and the optional per-user systemd unit is installed.

## Process lifecycle

Stop a foreground process with Ctrl+C. `SIGINT` and `SIGTERM` start a graceful
HTTP shutdown with a **ten seconds** application deadline. The sample user unit
allows 15 seconds before systemd forcibly stops the process.

Operate the user service without root:

```bash
systemctl --user start testidp.service
systemctl --user stop testidp.service
systemctl --user restart testidp.service
systemctl --user status testidp.service
journalctl --user-unit testidp.service -n 50 --no-pager
```

## Reload versus restart

Use the portal's **Reload users** or **Reload service providers** action after
editing those files outside TestIdP. A reload parses a fresh candidate and
keeps usable data available when another entry or SP is invalid. New log lines
append and stream live without Reload.

Manual changes to `config.toml` require a process **restart**. A login-field
change saved from the Users screen applies immediately because the portal
writes and activates that setting atomically. Restarting clears sessions,
replay history, and all memory-only dashboard metrics and events.

## Service-provider file ownership

An SP Name is operator-managed; its hidden storage identifier is derived from
that Name. A collision is a Name validation error and no numeric suffix is
invented. When an existing SP Name changes, TestIdP renames its definition,
retained metadata, certificate directory, certificate paths, and stored
identifier together. Include all of those owned files in backup and restore
operations.

## Permissions and backup

Keep the runtime account's directories owner-only (`0700`) and its
configuration, state, certificates, private keys, and logs owner-only (`0600`).
The sample service enforces `UMask=0077`.

For a consistent backup or restore, stop TestIdP and copy the complete
`~/testidp` tree **while stopped**. This keeps the configuration, users, SP
definitions and metadata, SP certificates, active and archived IdP key pairs,
the persistent NameID registry, and logs together:

```bash
systemctl --user stop testidp.service
cp -a "$HOME/testidp" "$HOME/testidp.backup"
systemctl --user start testidp.service
```

Treat every copy as sensitive because it contains plaintext passwords and
private signing keys. Restore the full tree while stopped rather than mixing
state from different backups.

`data/persistent-nameids.toml` and `data/users.txt` are one logical identity
dataset and must be backed up or restored together. A temporary
`.persistent-nameid-transaction.toml` may contain a Base64 representation of
the complete plaintext users file while an update is in progress. It is mode
`0600`, is never logged or displayed, and is rolled forward and removed after
an interruption.

## Signing-key lifecycle

TestIdP has one active global IdP certificate and key:
`data/certificates/idp.crt` and `data/certificates/idp.key`.

- **Archive and regenerate** archives the active pair, creates a new pair, and
  immediately changes IdP metadata and all subsequent signatures.
- **Restore this key pair** archives the current pair and reactivates one
  complete archived pair.

After either operation, refresh metadata or the trusted signing certificate at
every affected SP. Keep archive files paired; do not independently exchange a
certificate or private key.

## Logs and disk use

`data/logs/debug.log` and `data/logs/auth.log` are persistent, **append-only**
files with no built-in rotation, retention limit, or size cap. Monitor free
**disk** space. To archive, truncate, or remove old logs safely, stop the
service, operate on the files while stopped, and then restart it.

The Dashboard is not an audit log. Its gauges, success/failure counters, and
valid/invalid/unsigned AuthnRequest signature counters, plus ten recent
high-level events live only in memory and **reset** on every process restart.
Each signature assessment is also persisted in `auth.log`.

## nginx HTTPS and WebSocket proxying

When HTTPS is required, terminate TLS at nginx and keep TestIdP's
unauthenticated HTTP listener bound to loopback:

```toml
port = 8080
listen_address = "127.0.0.1"
public_base_url = "https://test-idp.example"
```

The public base URL must be the exact HTTPS origin used by browsers and SPs.
TestIdP continues to receive HTTP only from nginx on the same host.

[`examples/nginx/testidp-https.conf`](../examples/nginx/testidp-https.conf)
contains this complete configuration:

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 80;
    server_name test-idp.example;
    return 301 https://test-idp.example$request_uri;
}

server {
    listen 443 ssl;
    server_name test-idp.example;

    ssl_certificate /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;

        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 1h;
    }
}
```

The `map` belongs in nginx's `http` context. The common `location /` proxies
every TestIdP route, including `/admin/logs/ws` and
`/admin/dashboard/ws`; its explicit Upgrade and Connection headers preserve
both WebSocket streams.

Before enabling the configuration:

1. Replace every `test-idp.example` with the hostname used by browsers and
   test SPs.
2. Replace the certificate and private-key paths with files issued and
   managed by the administrator.
3. Copy the file into a location included from nginx's `http` block, commonly
   `/etc/nginx/conf.d/`.
4. Run `nginx -t`.
5. Reload nginx only after validation succeeds.

See nginx's official
[HTTPS server configuration](https://nginx.org/en/docs/http/configuring_https_servers.html)
and [WebSocket proxying](https://nginx.org/en/docs/http/websocket.html)
documentation for directive details.

TLS protects transport only. It does not authenticate `/admin`, remove
plaintext passwords, or make TestIdP production-safe. Restrict the proxy to a
trusted test network.

For an isolated network that does not need TLS,
[`examples/nginx/testidp.conf`](../examples/nginx/testidp.conf) remains the
HTTP-only reverse-proxy example.
