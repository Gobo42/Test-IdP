# TestIdP Operator Documentation

> **Test Identity Provider — Not for Production.** TestIdP is disposable test
> infrastructure. It serves HTTP, stores plaintext passwords, and deliberately
> provides no authentication for `/admin`.

- [Installation](installation.md) — build and run TestIdP in a self-contained
  home-directory deployment, either in the foreground or as a per-user systemd
  service.
- [Configuration](configuration.md) — configure the listener, SAML-visible
  public URL, TCP port, and global login identity.
- [Administration](administration.md) — operate the dashboard and flat-file
  editors, manage SPs and signing keys, reload data, and inspect logs.
- [SAML integration](saml.md) — configure SP-initiated SSO, exact endpoints,
  request validation, NameID, attribute mappings, signature selections, and
  per-SP canonicalization.
- [Operations](operations.md) — manage lifecycle, reloads, backups, signing
  keys, append-only logs, dashboard reset, and nginx WebSocket proxying.
- [Troubleshooting](troubleshooting.md) — diagnose startup, connectivity,
  storage, SAML, session, certificate, WebSocket, and disk symptoms.
- [Compatibility and migration](compatibility.md) — secondary guidance only
  for older persisted disposable test data.
