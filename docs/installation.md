# Installation

> **Test Identity Provider — Not for Production.** TestIdP is for disposable
> test infrastructure only. It stores plaintext passwords, serves HTTP, and
> leaves `/admin` unauthenticated.

## Prerequisites

- Go 1.26 or later for source builds.
- A normal user account with a writable home directory.
- systemd only when using the optional per-user service.

No root privileges are required for the normal installation or service
lifecycle.

## Self-contained layout

The runtime installation is entirely beneath the account that runs it:

```text
~/testidp/
  testidp
  config.toml
  data/
```

TestIdP creates its `data/` state beside the configuration selected with
`-config`. It does not require project files under `/usr`, `/etc`, or `/var`.
Keep this directory private because it contains plaintext passwords and
signing keys.

## Foreground startup

From the source checkout, build and copy a private runtime installation:

```bash
go build -o testidp ./cmd/testidp
install -d -m 700 "$HOME/testidp"
install -m 700 ./testidp "$HOME/testidp/testidp"
install -m 600 config.toml.example "$HOME/testidp/config.toml"
install -d -m 700 "$HOME/testidp/data/logs"
```

Edit `~/testidp/config.toml` before starting. The listener defaults to
`127.0.0.1`; use `0.0.0.0` only on an isolated test network, and set
`public_base_url` to the HTTP URL used by browsers and service providers.

Run TestIdP in the foreground:

```bash
cd "$HOME/testidp"
./testidp -config "$HOME/testidp/config.toml"
```

First start creates the remaining data directories and the IdP signing pair.
Open `http://localhost:8080/` for login and
`http://localhost:8080/admin` for the unauthenticated admin portal when using
the default local settings. Stop the foreground process with Ctrl+C.

## Per-user systemd

From the source checkout, install the sample user unit:

```bash
install -d -m 700 "$HOME/.config/systemd/user"
install -m 600 examples/systemd/testidp.service \
  "$HOME/.config/systemd/user/testidp.service"
systemctl --user daemon-reload
systemctl --user enable --now testidp.service
systemctl --user status testidp.service
journalctl --user-unit testidp.service -n 50 --no-pager
```

The unit uses `%h/testidp`, where `%h` is the current account's home
directory. `UMask=0077` makes newly created files private to that account. Its
lightweight sandbox directives reduce accidental filesystem access, but they
are not a production security boundary and do not add authentication or TLS.

Common lifecycle commands are:

```bash
systemctl --user restart testidp.service
systemctl --user stop testidp.service
systemctl --user start testidp.service
```

## Start without an interactive login

A user service normally runs as part of that user's login session. A host
administrator may optionally enable lingering:

```bash
loginctl enable-linger "$USER"
```

This is an administrator-controlled host setting and is not required for
ordinary login-session use. Follow the host's policy for requesting it.

## Upgrade

Preserve `~/testidp/config.toml` and the complete `~/testidp/data/` tree,
including `users.txt` and its generated `persistent-nameids.toml` registry.
Replace only the binary while the service is stopped:

```bash
systemctl --user stop testidp.service
go build -o testidp ./cmd/testidp
install -m 700 ./testidp "$HOME/testidp/testidp"
systemctl --user start testidp.service
systemctl --user status testidp.service
journalctl --user-unit testidp.service -n 50 --no-pager
```

## Uninstall

Remove the per-user service without deleting configuration or test state:

```bash
systemctl --user disable --now testidp.service
rm "$HOME/.config/systemd/user/testidp.service"
systemctl --user daemon-reload
systemctl --user reset-failed
```

These commands preserve `~/testidp/config.toml` and
`~/testidp/data/`. Remove the self-contained runtime directory separately only
when its test users, signing keys, SP definitions, and logs are no longer
needed.
