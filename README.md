# amp-port-sync

A small Python prototype that reconciles one AMP game instance state with one
UPnP UDP port mapping.

## Current status

Prototype checkpoint: it manages only **TF2-Test01 UDP 27015** to the internal
publication target configured in the temporary source constants, with
description `AMP-LIVE:TF2-Test01:game`.

The source is a live-tested TF2-only checkpoint, not a general multi-game
synchroniser.

## Supported

- AMP AppState source of truth
- Dry-run default
- Explicit `--live` mode
- `--once` and foreground loop polling
- Three-poll stopped-state debounce
- Exact-owned UDP 27015 add, refresh and delete
- Foreign-mapping conflict protection
- Fresh list verification after every mutation
- Clean Ctrl+C shutdown

## Unsupported

- General AMP instance discovery
- Automatic game-port approval
- TCP 27015, UDP 27020 or UDP 27005
- AMP web, SFTP, metrics or RCON ports
- Firewall, Podman, DNS or Caddy changes
- Notifications or dashboards
- Debian packaging
- Systemd service setup

## Prerequisites

- Ubuntu Linux
- Python 3.10 or newer
- AMP ADS on `127.0.0.1:8088`
- `miniupnpc`/`upnpc`
- A dedicated least-privilege AMP account

Create or choose an AMP account specifically for this synchroniser. Grant it
read/manage access only for the AMP instances it should observe. Do not reuse
an administrator account. Review which actions remain granted or denied.

No Python third-party dependencies are required.

## Run modes

```text
python3 src/amp_port_sync.py --once
python3 src/amp_port_sync.py
```

Dry-run is always the default. Live changes require the explicit flag:

```text
python3 src/amp_port_sync.py --live --once
python3 src/amp_port_sync.py --live
```

Live mode should only be used after review of the staged source and local
router/instance configuration.

## Setup

Users should not hand-edit a credential file. The future `amp-port-sync setup`
command will prompt invisibly for the chosen AMP username and password, securely
write and validate configuration, verify permissions, and start in dry-run mode.
It must never print credentials or write them to Git.

Real credentials and generated local configuration must remain outside the
repository and must never be committed.

## Manual installation

Before the future setup command exists, installation is manual and requires
root access. Review the staged script before copying it:

```text
sudo install -o root -g root -m 0755 \
  src/amp_port_sync.py /usr/local/libexec/amp_port_sync.py
```

Credential setup must prompt invisibly in the user's terminal for both the AMP
username and password. Do not pass either on a command line or paste a password
into shell history or source.

## Security warnings

- Live mode can change the router mapping.
- Only the exact verified UDP mapping is mutation-compatible.
- A foreign or mismatched mapping at UDP 27015 causes no mutation.
- API and parsing failures must not trigger deletion.
- A process restart begins stopped debounce again from observation 1.

## Future work

- Move TF2 constants into validated configuration before release.
- Implement `amp-port-sync setup` with invisible username/password prompts.
- Add explicit per-instance/per-port approval review.
- Add an approval inbox workflow.
- Add optional ntfy integration.
- Add Debian packaging with `python3` and `miniupnpc` dependencies.
- Support additional instances only after separate review.
