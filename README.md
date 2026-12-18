# FortiClient CLI by Solutio

`fctvpn` — a **macOS** CLI that connects, disconnects and queries a **FortiClient**
VPN by command — with multiple profiles, secret isolation in the Keychain and an
interactive wizard to create profiles. Built for automation: one command per action,
clear exit codes, optional JSON output.

> `fctvpn` drives a profile that already exists in FortiClient by talking to its
> local control service. It does not replace FortiClient nor talk to the gateway
> directly; it orchestrates the connection and verifies it.

> The package (repo and Homebrew formula) is called `forticlient-vpn-cli`; the
> installed command is called `fctvpn`.

> **Breaking change in 0.20.0:** the command was renamed to `fctvpn` (previously
> `vpn`). Anyone who installed `0.19.0` should run `brew upgrade
> forticlient-vpn-cli` and invoke `fctvpn`; the old `vpn` is no longer installed.
> If you had scripts or aliases calling `vpn`, update them (or create your own
> alias: `alias vpn=fctvpn`).

## Requirements

- macOS with `zsh` (the default interpreter).
- **Xcode Command Line Tools** (`swiftc`): `fctvpn` compiles a small Swift helper
  on first use. Install with `xcode-select --install` if missing.
- FortiClient installed, with the VPN profile to control.

## Installation

### Homebrew (recommended)

```sh
brew tap solutio-me/forticlient-vpn-cli
brew trust solutio-me/forticlient-vpn-cli   # Homebrew asks for explicit trust on third-party taps
brew install forticlient-vpn-cli
```

(`brew trust` is requested once per tap, as of Homebrew 7.)

### Manual

```sh
git clone https://github.com/solutio-me/forticlient-vpn-cli.git
ln -s "$PWD/forticlient-vpn-cli/bin/fctvpn" /usr/local/bin/fctvpn   # or another directory in your PATH
```

`bin/fctvpn` locates the helper at `libexec/fct-msg.swift` relative to itself;
keep the `bin/` + `libexec/` structure.

## Getting started

```sh
fctvpn profile create -i work     # wizard: asks each profile option
fctvpn up                         # connects the active profile and waits for "Connected"
fctvpn status                     # current state (+ tunnel detection)
fctvpn down                       # disconnects
```

A profile is created in **real mode** by default (`FORTICLIENT_MODE=real`): `up`
and `down` act for real. To test without touching the daemon, set
`FORTICLIENT_MODE=dry-run` (the commands show what they would do and exit with
code 11, sending nothing): `fctvpn profile edit <name> FORTICLIENT_MODE=dry-run`.

## Commands

```
fctvpn up     [-p NAME] [-t|--timeout SEC] [-q]   connects and waits for "Connected"; checks route and DNS
fctvpn down   [-p NAME] [-t|--timeout SEC] [-q]   disconnects and waits for "Disconnected"
fctvpn status [-p NAME] [--json] [-q]             backend state + tunnel detection
fctvpn config [-p NAME]                           validates and shows the effective configuration
fctvpn version
fctvpn help | -h | --help
```

`-p NAME` selects the profile for that command only; without `-p` the active
profile is used.

## Profiles

Each connection is a named **profile** in `~/.config/vpn-cli/profiles/<name>`
(mode 600). `up`, `down`, `status` and `config` operate on the **active profile**
or on the one given with `-p`.

```sh
fctvpn profile list                     # lists the profiles (* marks the active one)
fctvpn profile create <name> [-i] [--use] [KEY=value ...]
fctvpn profile edit <name> [KEY=value ...]   # without keys opens $EDITOR
fctvpn profile use <name>               # sets the active profile
fctvpn profile show [<name>]            # effective configuration (the username is redacted)
fctvpn profile current                  # name of the active profile
fctvpn profile rm <name> [-f]           # deletes a profile
fctvpn profile migrate                  # converts a legacy ~/.config/vpn-cli/config into the "default" profile
```

- The first profile created becomes active right away; `create --use` forces
  another one to be active.
- A profile has **all** the keys from [`config.example`](config.example), with
  their default values; edit it to set your own.

### Interactive wizard (`-i`)

`fctvpn profile create -i <name>` asks the profile options, one at a time, with
the default value pre-filled (**Enter** accepts). Each answer is validated on the
spot; an invalid value is asked again. At the end it shows a summary and asks for
confirmation before saving. **Secrets are never asked** in the wizard: only
Keychain references (service/account) are stored — if you choose to create the
entry on the spot, `security` itself prompts for the secret, with no echo and no
logging.

Authentication is driven by **SSO first**: the "Enable Single Sign On (SSO) for
VPN Tunnel" question comes before everything else in authentication. With SSO on,
the (EAP) username is the machine `fctUID` and the password is the SSO token —
there is no username or XAuth question (XAuth/EAP is a protocol detail, enabled
automatically). Without SSO, the wizard asks for the **Username**: with a username
set it enables EAP user/password authentication; empty = PSK only. The wizard no
longer asks for the mode: a new profile is always `FORTICLIENT_MODE=real` (to test
without touching the daemon, set `fctvpn profile edit <name> FORTICLIENT_MODE=dry-run`).

```text
$ fctvpn profile create -i work
Profile creation wizard for 'work' (Enter accepts the default value).
Secrets (PSK/password) are never asked here: they stay in the Keychain.

-- Basic --
  Description (FORTICLIENT_DESCRIPTION) [empty]:
  Connection Name (FORTICLIENT_VPNNAME) [empty]: work-vpn
  Remote Gateway (host or host:port) (FORTICLIENT_SERVER) [empty]: vpn.example.com
  ...

-- Authentication --
  Enable Single Sign On (SSO) for VPN Tunnel (FORTICLIENT_SAML) [yes] (yes/no): yes
  ...
Save this profile? [y/N]: y
```

## Configuration

All the keys are documented in [`config.example`](config.example): server and
redundant gateways, authentication (password or SSO/SAML), XAuth, timers, and the
FortiClient "Advanced Settings" parameters (IKE version, mode, address assignment,
Phase 1/2 — proposals, DH groups, key life, PFS, DPD, NAT-T).

`fctvpn config` validates the profile and shows the effective configuration (the
username is always redacted).

### Secrets in the Keychain

The **PSK** and the user **password** **never** go in the profile file: they stay
in the macOS Keychain and are only read in real mode, at the moment of `up`. By
default the item account is the **profile name** (it isolates profiles from each
other). To store them:

```sh
security add-generic-password -s vpn-cli-forticlient-psk      -a <profile> -w
security add-generic-password -s vpn-cli-forticlient-password -a <profile> -w
```

(`security` asks for the value without showing it.) A key that looks like a secret
(`PSK`, `PASSWORD`, `TOKEN`, …) in a profile is rejected.

### SSO / SAML

With `FORTICLIENT_AUTH=saml`, `fctvpn` runs the SSO flow through the system browser
(it listens on `127.0.0.1`, opens the gateway login URL and collects the token).
It requires `FORTICLIENT_XAUTH=yes`. See the `FORTICLIENT_SAML_*` keys in
`config.example`.

## Exit codes

| Code | Meaning |
|---|---|
| 0  | success / connected (status) |
| 1  | backend error |
| 2  | invalid usage |
| 3  | missing or invalid configuration |
| 4  | disconnected (status) |
| 5  | timeout |
| 6  | connected, but a check (route/DNS) failed |
| 7  | FortiClient tunnel active, or another `up` in progress |
| 8  | backend unavailable |
| 9  | no permission (real send not authorized) |
| 10 | connecting / disconnecting (status) |
| 11 | dry-run mode: shown, nothing sent |

## Development

The test suite is offline and does not connect any real VPN:

```sh
zsh tests/run.zsh
```

## License

MIT — see [LICENSE](LICENSE).
