# Troubleshooting

Start with the process output and persistent logs. The user service writes
startup stderr to:

```bash
journalctl --user-unit testidp.service -n 100 --no-pager
```

`data/logs/debug.log` contains startup, storage, reload, and validation detail.
`data/logs/auth.log` traces SAML authentication and includes correlation IDs
that connect request validation with response construction.

| Symptom | Inspect | Corrective action |
| --- | --- | --- |
| Service **cannot start** | User journal; `-config` path; TOML syntax; port ownership; existence and permissions of `data/logs`; completeness of `data/certificates/idp.crt` and `idp.key` | Correct the reported configuration or filesystem error. Restore a complete matching active key pair, or move both broken active files aside while stopped so test keys can be regenerated. |
| Browser **cannot connect** | `systemctl --user status testidp.service`; `listen_address`; host firewall; URL and port | Use `127.0.0.1` locally or `0.0.0.0` only on the intended isolated test network. Permit the selected port through that test network's firewall. |
| Metadata, issuer, or Destination uses the wrong origin | `public_base_url`, downloaded metadata, browser-visible reverse-proxy URL, and `auth.log` | Set `public_base_url` to the exact HTTP origin and optional path used by browsers and SPs. Restart after a manual config edit, then redistribute metadata. |
| Login reports an **invalid user** or an external user edit will not reload | `debug.log`; `[groups]`, `[claims]`, and `[users]` layout; generated format comments; quoting; mandatory Name Identifier and UPN; global login field | Correct the diagnosed entry and Reload users again. Invalid entries are ignored, and a failed complete candidate keeps the prior usable snapshot. Matching is exact, case-sensitive, and first in file order. |
| A Name Identifier is reported as **reserved** or **retired** | `debug.log`; `data/users.txt`; `data/persistent-nameids.toml`; whether the value belonged to a changed or deleted test user | Choose a new globally unique value. For a deliberate disposable-test reset, use Users → Actions → Clear retired NameID history; active values remain reserved. Do not edit the sidecar independently of `users.txt`. |
| Admin shows a **disabled SP** or an SP cannot load | `debug.log`; that SP file's entity ID, HTTP-POST ACS, mappings, NameID fields, and certificate paths | Correct that individual file or use the validated admin form, then Reload service providers. Other valid SPs remain loaded. |
| An SP Name cannot be saved or renamed | The Name validation message, existing SP Names, and `debug.log` | Change Name so its derived hidden storage identifier is nonblank and does not collide. A successful rename moves the definition, retained metadata, and certificate artifacts together; never enter an identifier or suffix manually. |
| Request fails with **unknown Entity ID** | AuthnRequest issuer and the matching correlation ID in `auth.log` | Make the issuer exactly equal to one enabled SP Entity ID, or correct the SP registration. |
| Request has a rejected **Destination** or **ACS** | AuthnRequest values, IdP SSO URL, registered HTTP-POST endpoints, ACS index/default, and correlated `auth.log` lines | Use the exact `/saml/sso` Destination from current metadata and select a registered HTTP-POST ACS. |
| Request is stale or replayed | AuthnRequest issue time and ID; host clocks; correlated `auth.log` error | Synchronize test clocks, generate a fresh request ID, and start a new SP flow. |
| A required **signed AuthnRequest** fails | Binding, signature algorithm, raw Redirect parameters or POST XML signature, configured SP certificate, `auth.log` signature status, and the Dashboard valid/invalid/unsigned counters | Configure the current SP signing certificate and ensure the SP signs the unmodified request with a supported algorithm. If signatures are optional, the same status is logged but all other request validation still runs. |
| An SP rejects the SAML Response or reports a missing signature | Correlated `auth.log` lines; **Sign Assertion**, **Sign Response**, and canonicalization for that SP; the SP's signature policy | Select the combination the SP requires; choose both for strict or unfamiliar plugins. Start with Exclusive C14N 1.0. Changing only the combination or canonicalization does not require metadata re-import because the certificate is unchanged. Start a fresh SP login instead of refreshing or resubmitting an old ACS POST. |
| A signature digest changes after decoding or only validates after whitespace removal | Compare the exact Base64-decoded bytes with the XML passed to verification; inspect any decoder, logger, proxy, or plugin XML handling | Validate the original compact XML. Never pretty-print, indent, or parse-and-reserialize a signed Response before signature verification because whitespace and namespace mutations can invalidate it. |
| Dashboard or log **WebSocket** does not update | Browser console; proxy route; origin; nginx HTTP/1.1 `Upgrade` and `Connection` headers; current reconnect state | Apply the supplied nginx WebSocket headers to all routes, correct the visible URL, and reload the page to reconnect. |
| A removed or changed user remains signed in | Browser cookie and current **session**; dashboard session count | Sign out and log in again. A process restart clears every in-memory session. |
| IdP **certificate** rotation breaks SP trust | Current `/saml/metadata`, active certificate, SP trust store, and signature error in `auth.log` | Import refreshed metadata or trust the new certificate. If necessary, Restore the previous archived pair and then coordinate rotation. |
| Logs consume excessive **disk** space | Sizes of `data/logs/debug.log` and `data/logs/auth.log`; free space | Stop TestIdP, archive or remove old append-only logs while stopped, then restart. Configure external monitoring appropriate to the test host. |

For symptoms involving older persisted user rows, SP release fields, or a
former issuer value, use the secondary
[Compatibility and migration](compatibility.md) guide.
