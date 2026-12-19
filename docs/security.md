# TIXSEC Security Guide

## Local-only operation

TIXSEC does not require registration, cloud services, external databases, or external security products.

## Permissions

- Local user state: directories `0700`, files `0600`
- System state `/var/lib/tixsec`: directories `0755`, files `0644` for readable status and evidence metadata
- Service binary `/usr/local/sbin/tixsec`: `0750`, owned by `root:root`
- CLI binary `/usr/local/bin/tixsec`: `0755`, owned by `root:root`
- Compatibility link `/usr/bin/tixsec`: symbolic link to `/usr/local/bin/tixsec`
- Platform service definitions (Linux systemd, Windows SCM, macOS launchd): system/administrator-owned
- Process enforcement: root or process owner

## Evidence integrity

Events use per-record SHA-256 checksums and are linked into a SHA-256 evidence chain. Export verification detects modified event files, modified chains, missing records, and manifest mismatches.

A local hash chain does not protect against an unrestricted root attacker rewriting all local artifacts.

## Enforcement

Only reversible process containment is currently implemented:

- `SIGSTOP` to contain
- `SIGCONT` to release
- Kernel identity verification before action
- Post-action state verification

No automatic enforcement is triggered by detections.
