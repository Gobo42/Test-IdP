# Installation

> **Test Identity Provider — Not for Production.** TestIdP is for disposable
> test infrastructure only. It stores plaintext passwords, serves HTTP, and
> leaves `/admin` unauthenticated.

## Choose an installation method

The prebuilt release requires Linux AMD64 and standard `curl` and `tar`
tools; Go is not required. A source build requires Go 1.26 or later.
Neither path requires root for the normal self-contained installation.
A normal user account with a writable home directory is sufficient, and
systemd is needed only for the optional per-user service.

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

## Install a binary release

Download `testidp-1.0.0.tar.gz` from
[GitHub Releases](https://github.com/Gobo42/Test-IdP/releases) in a browser,
or download it from a shell:

```bash
version=1.0.0
curl --fail --location --remote-name \
  "https://github.com/Gobo42/Test-IdP/releases/download/v${version}/testidp-${version}.tar.gz"
```

Extract the archive, verify its version, and install it into a private runtime
directory. The conditional configuration copy preserves an existing
`~/testidp/config.toml`:

```bash
version=1.0.0
tar -xzf "testidp-${version}.tar.gz"
cd "testidp-${version}"
./testidp -version
install -d -m 700 "$HOME/testidp"
install -m 700 ./testidp "$HOME/testidp/testidp"
if ! test -e "$HOME/testidp/config.toml"; then
  install -m 600 config.toml.example "$HOME/testidp/config.toml"
fi
install -d -m 700 "$HOME/testidp/data/logs"
```

The version command should print `testidp 1.0.0`.

## Build from source

From the source checkout, build and copy a private runtime installation:

```bash
go build -o testidp ./cmd/testidp
./testidp -version
install -d -m 700 "$HOME/testidp"
install -m 700 ./testidp "$HOME/testidp/testidp"
if ! test -e "$HOME/testidp/config.toml"; then
  install -m 600 config.toml.example "$HOME/testidp/config.toml"
fi
install -d -m 700 "$HOME/testidp/data/logs"
```

## Foreground startup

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

From an extracted release or source checkout, install the sample user unit:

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
Extract the new release separately, then replace only the verified executable
while the service is stopped:

```bash
version=1.0.0
systemctl --user stop testidp.service
cd "/path/to/extracted/testidp-${version}"
./testidp -version
install -m 700 ./testidp "$HOME/testidp/testidp"
systemctl --user start testidp.service
systemctl --user status testidp.service
journalctl --user-unit testidp.service -n 50 --no-pager
```

This does not replace `~/testidp/config.toml` or anything under
`~/testidp/data/`.

To upgrade from a source checkout instead, build the new executable before
stopping the service:

```bash
go build -o testidp ./cmd/testidp
./testidp -version
systemctl --user stop testidp.service
install -m 700 ./testidp "$HOME/testidp/testidp"
systemctl --user start testidp.service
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
