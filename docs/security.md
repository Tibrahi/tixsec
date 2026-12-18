# TIXSEC Security Guide

## Local-only operation

TIXSEC does not require registration, cloud services, external databases, or external security products.

## Permissions

- State root: `0700`
- State files: `0600`
- System service: root-owned binary and unit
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
