# TIXSEC Security Policy

## Local-only operation

TIXSEC is local-first. It does not require registration, cloud services, external databases,
or external security products. All detection, correlation, incident reconstruction, and
evidence handling run on the protected computer.

## Permissions

- Local user state: directories `0700`, files `0600`.
- System state `/var/lib/tixsec`: directories `0755`, files `0644` so normal-user status
  commands can read health and evidence metadata.
- Service binary `/usr/local/sbin/tixsec`: `0750`, owned by `root:root`.
- CLI binary `/usr/local/bin/tixsec`: `0755`, owned by `root:root`.
- Compatibility command link `/usr/bin/tixsec`: symbolic link to `/usr/local/bin/tixsec` so
  `tixsec` and `sudo tixsec` resolve consistently.
- Platform service definitions (Linux systemd, Windows SCM, macOS launchd): owned by the
  system/administrator and not writable by unprivileged users.
- Process enforcement: permitted only for root or the process owner, with explicit
  confirmation and kernel identity verification.

## Evidence integrity

Events use per-record SHA-256 checksums and are linked into a SHA-256 evidence chain.
Verification detects modified event files, modified chains, missing records, and manifest
mismatches.

A local hash chain does not protect against an unrestricted root attacker rewriting all
local artifacts.

## Enforcement

Only reversible process containment and network blocking are implemented:

- `SIGSTOP` to contain a process and `SIGCONT` to release it.
- Kernel identity verification before action and post-action state verification.
- Explicit `--yes` approval for containment, release, block, and unblock operations.

No automatic enforcement is triggered by detections.

## Reporting

Report security issues privately to the repository owner instead of opening a public issue
with exploit details.

See the detailed security guide in [docs/security.md](docs/security.md).
