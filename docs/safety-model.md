# Safety model

## Prototype scope

This repository is a prototype checkpoint for one AMP instance and one mapping:
TF2-Test01 UDP 27015 to an explicitly configured internal publication target,
description `AMP-LIVE:TF2-Test01:game`. Those values are temporary constants,
not a general configuration system.

## Operating modes

Dry-run is the default. A mutating UPnP command can run only when `--live` is
explicitly supplied on the command line. Loop and `--once` modes support both
dry-run and live operation.

## Exact ownership

Mutation requires protocol UDP, external port 27015, an exact internal target,
and the exact description `AMP-LIVE:TF2-Test01:game`. A matching prefix is never
enough.

Before refresh or deletion, the script reads `upnpc -l` again and revalidates
exact ownership. A foreign or mismatched external mapping produces a conflict
and no mutation.

## Fail closed

AMP API errors, login failures, unknown states, malformed JSON, missing
instances, UPnP discovery/list failures and parsing failures never cause
deletion or conflict resolution.

## Stopped state

State 0 requires three consecutive successful stopped observations before
desired-unmapped. One or two observations retain mapping. A process restart
begins a fresh debounce at observation 1.

## Leases and refresh

The live mapping requests a 900-second lease. The synchroniser refreshes only
when the reported remaining lease is at or below 600 seconds. A successful add
or refresh is verified with a fresh `upnpc -l` read. A successful delete is
likewise verified absent.

## Secrets

Passwords and session IDs remain outside source control and logs. Configuration
must be stored outside the repository with restrictive permissions. Never
commit environment files, private keys or session data.

## Future scope

Multi-instance support, validated configuration migration, approval inbox
review, notifications and Debian packaging are future milestones. They are not
implemented here.
