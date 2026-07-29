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

## nginx and WebSocket proxying

[`examples/nginx/testidp.conf`](../examples/nginx/testidp.conf) is an HTTP-only
**nginx** reverse-proxy example. Its common `location /` proxies every route,
including `/admin/logs/ws` and `/admin/dashboard/ws`, with HTTP/1.1
`Upgrade` and `Connection` headers required by each **WebSocket** stream.

If an operator adds HTTPS at nginx, set `public_base_url` to the exact URL seen
by browsers and SPs. TLS termination does not add authentication to `/admin`,
remove plaintext passwords, or make TestIdP production-safe.
