# TIXSEC

TIXSEC is a native Rust endpoint-security and forensic platform with an independent
background engine named **SENTINEL**. It is local-first, deterministic, and evidence-driven.

## General

### What TIXSEC does

- Continuously observes system processes, network activity, protected files, and
  authentication events.
- Persists events with SHA-256 integrity and a hash-linked evidence chain.
- Evaluates deterministic detection rules and reconstructs incidents from evidence.
- Explains protection state through mandatory gates: `ACTIVE` only when all gates pass;
  otherwise `DEGRADED` with explicit reasons.
- Provides reversible process containment and network blocking with explicit approval.
- Includes a native X11/XWayland dashboard and complete terminal administration.

### Current status

- **Implemented:** native Rust foundation, SENTINEL engine, Linux collectors, evidence chain,
  deterministic detection and correlation, incident lifecycle, approved response actions,
  Linux service integration, terminal administration, self-tests, packaging, and responsive
  native dashboard. A running engine does not mean protection is active; inspect
  `tixsec status` and `tixsec protect gates` on the installed machine.
- **Dashboard:** responsive native X11 dashboard with DPI-aware layout, live resize,
  scrolling, Overview, History, Incidents, Profile, and Settings pages, plus a consistent
  box model for card padding, margins, radii, shadows, and panel spacing.
- **Isolation:** `tixsec test login`, `test file`, `test logout`, `test stop`, and
  `test show` use isolated runtime storage and never modify production records.
- **Security controls:** logind lifecycle signals, file/startup/network baselines,
  malicious-file indicators, attempt analysis, privilege-change monitoring, passive network
  discovery, and explicitly approved reversible process/network actions where OS permissions
  allow. Automatic enforcement and general full-device control are not implemented. Native
  operator re-authentication remains pending.
- **Platforms:** native Rust targets Linux, Windows, and macOS. Platform modules, service
  definitions, and installers are included for all three; Linux systemd integration is the
  most complete runtime, while Windows and macOS runtime validation remains on the roadmap.

### Non-negotiable constraints

- All TIXSEC application logic is implemented in Rust.
- No third-party Rust crates are used.
- No external database, cloud service, account system, AI/ML, or external security product
  is required.
- Linux systemd integration uses a native D-Bus client implemented with standard-library
  Unix sockets; no service-helper command is invoked.
- Roboto and Font Awesome assets are embedded locally.

### Known limitations

- Protection reports `DEGRADED` until every mandatory gate passes.
- Monitoring is snapshot-based where the kernel exposes snapshots rather than event streams.
- Windows and macOS collector and GUI runtime validation remain pending; platform modules
  and installers are present and compile-checked.
- A local evidence hash chain cannot defend against an unrestricted root attacker rewriting
  all local artifacts.

See [Known limitations](docs/known-limitations.md) and [Capability assessment](docs/capability-assessment.md).

## Installation

### Requirements

- Linux, Windows, or macOS
- `curl` or `wget` on Linux/macOS, or PowerShell on Windows
- `sudo`, root, or administrator privileges for system-wide installation
- Rust only when building from source

### One-command install (Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/Tibrahi/tixsec/main/install | sudo bash -s tixsec
```

The installer downloads the latest published release archive, verifies its SHA-256
checksum, extracts `tixsec` safely with `--no-same-owner`, checks that the binary runs, and
installs the service and command system-wide.

On Linux, the installer writes:

- `/usr/local/sbin/tixsec` — service binary
- `/usr/local/bin/tixsec` — CLI binary
- `/usr/bin/tixsec` — compatibility link so `tixsec` and `sudo tixsec` resolve
- `/etc/systemd/system/tixsec-sentinel.service` — systemd unit
- `/var/lib/tixsec` — readable system state

Install and upgrade preserve existing configuration, evidence, events, and incidents; they do
not reset `/var/lib/tixsec`. The installer reports the records currently present so an upgrade
is not mistaken for a clean application state.

After installation, refresh the shell command cache if needed:

```bash
hash -r
tixsec status
```

### Platform installers

macOS (built binary or release binary path):

```bash
sudo ./scripts/install-macos.sh /path/to/tixsec
```

Windows (elevated PowerShell):

```powershell
.\scripts\install-windows.ps1
```

You can pass a binary path with `TIXSEC_BINARY` on both platforms.

### Install from a saved archive

If the release archive was already downloaded, install it without downloading again:

```bash
sudo bash install tixsec /path/to/tixsec-linux-x86_64.tar
```

The checksum is read from `/path/to/tixsec-linux-x86_64.tar.sha256` when present, or fetched
from the configured release base URL. You can also set `TIXSEC_ARCHIVE_SHA256` explicitly.
These are temporary, per-command environment settings; no permanent shell configuration is
needed. The regular public `curl | sudo bash` installation needs no environment variables.

You can also run the release installer directly:

```bash
sudo env TIXSEC_ARCHIVE=/path/to/tixsec-linux-x86_64.tar \
  TIXSEC_ARCHIVE_SHA256=/path/to/tixsec-linux-x86_64.tar.sha256 \
  ./scripts/install-release.sh
```

If `TIXSEC_STATE_DIR` is exported for local testing, remove it for system installation:

```bash
sudo env -u TIXSEC_STATE_DIR TIXSEC_ARCHIVE=/path/to/tixsec-linux-x86_64.tar \
  ./scripts/install-release.sh
```

For a prebuilt archive without Rust:

```bash
./scripts/install-prebuilt.sh /path/to/tixsec-linux-x86_64.tar
```

When run as root, `install-prebuilt.sh` installs system-wide. When run as a normal user, it
installs to `~/.local/bin/tixsec` and prints PATH guidance.

### Build from source

```bash
cargo fmt --check
cargo test
cargo build --release
./target/release/tixsec install
```

The `install` command requires root and installs the system service and readable state.

### Update

```bash
tixsec update --check   # check for a newer published release
sudo /usr/local/bin/tixsec update
```

On Linux, `tixsec update` downloads the release archive with `curl` or `wget`, verifies
SHA-256, extracts the binary with the built-in USTAR reader, compares versions, installs,
and restarts the systemd service while preserving configuration and state. On platforms
without automatic update support, TIXSEC reports the exact platform limitation and directs
you to the published release. Set `TIXSEC_UPDATE_URL` for a custom release mirror.

### Uninstall

Linux:

```bash
sudo /usr/local/bin/tixsec uninstall
```

This stops and removes the systemd unit, installed binaries, compatibility link, system
state, and the invoking user's local TIXSEC launcher/state. On Windows, use the service
removal path from the elevated installer; on macOS, remove the launchd service and installed
binary. If `sudo tixsec` cannot find the command because of sudo's secure PATH, use the
absolute path shown above.

### Publish a release

```bash
./scripts/publish-release.sh
```

When the GitHub CLI (`gh`) is authenticated, the script creates or updates the GitHub release
`v<version>` with `tixsec-linux-x86_64.tar`, `tixsec-linux-aarch64.tar`, and `.sha256`
checksum files. Without `gh`, push the commit and a `v<version>` tag; the workflow in
`.github/workflows/release.yml` builds and publishes the same assets. The workflow also
supports manual dispatch with a tag input.

The repository and published release assets must be public for unauthenticated install and
update commands. See [Troubleshooting](docs/troubleshooting.md) for 404, permission, and
command-resolution fixes.

## Commands

### Everyday commands

```bash
tixsec setup            # initialize and start locally
tixsec status           # short protection status
tixsec gui              # native graphical dashboard
tixsec dashboard        # clean terminal dashboard
tixsec activity         # recent security activity
tixsec check            # health and evidence check
tixsec start
tixsec stop
sudo /usr/local/bin/tixsec install     # install or update system-wide
sudo /usr/local/bin/tixsec uninstall   # remove system-wide
```

### Protection commands

```bash
tixsec protect                         # protection status, baselines, backups
tixsec protect baseline add <path>     # approve a file or folder baseline
tixsec protect baseline verify         # compare files against approved baselines
tixsec protect scan <path>             # deterministic malicious-file indicators
tixsec protect startup baseline|verify # startup integrity baseline
tixsec protect network baseline|verify # network configuration baseline
tixsec protect backup add|verify       # backup manifest integrity checks
tixsec protect auth on|off             # require OS auth for sensitive actions
tixsec protect gates                   # detailed ACTIVE/DEGRADED gate report
tixsec monitor                         # collector health and monitoring gaps
tixsec attempts [count]                # sign-in attempt history and patterns
tixsec logs [count]                    # plain-language security records
tixsec block <ip> --yes                # verified reversible network block
tixsec unblock <ip> --yes
tixsec network blocks
tixsec maintenance compact --yes       # safe evidence retention compaction
tixsec test evaluate                   # deterministic protection evaluation suite
tixsec test login | file | logout | stop | show
tixsec operator verify                 # verify operator through native OS auth
tixsec platform                        # platform and capability status
```

### Protected workspace

```bash
sudo /usr/local/bin/tixsec mkdir finance
sudo /usr/local/bin/tixsec del dir finance
sudo /usr/local/bin/tixsec unlock dir finance
```

Creation reports the same delete and unlock commands for the installed environment. Deletion
asks you to type exactly `delete folder finance`, then asks once for the device owner's native
operating-system password. A mismatch fails immediately.

If the operating system cannot delete the folder, TIXSEC restores the folder and its protection
records, marks it locked, and shows a dashboard popup with the exact cause and unlock command.
After closing the application using the folder, run the authenticated `unlock dir` command and
retry deletion. TIXSEC does not force-close applications or break operating-system file locks.

### Advanced commands

```bash
tixsec help
tixsec version
tixsec profile
tixsec config show
tixsec config validate
tixsec sentinel start|stop|status
tixsec events status|verify|tail 10
tixsec doctor
tixsec selftest
tixsec package
tixsec maintenance
tixsec collectors
tixsec gaps
tixsec alerts 20
tixsec correlations 20
tixsec enforcement
tixsec contain <identity> --yes
tixsec release <identity> --yes
tixsec evidence verify
tixsec evidence export /tmp/tixsec-export
tixsec evidence check-export /tmp/tixsec-export
tixsec incidents
tixsec incident show <id>
tixsec incident investigate|resolve|close <id>
tixsec rules
tixsec rules validate
tixsec network status
tixsec network policy show|validate
tixsec network history 20
tixsec file history 20
tixsec process history 20
tixsec process ancestry <identity>
tixsec auth history 20
tixsec auth investigate 3
tixsec service unit-preview|status
```

`tixsec sentinel run` is the internal engine entry point used by service integration.

### Local testing and demo

```bash
./scripts/test-all-local.sh
```

Runs every locally available feature in an isolated state directory, including auth demo,
file integrity, process containment, evidence export, incidents, packaging, and optional GUI.

For the isolated authentication demo:

```bash
./scripts/auth-demo.sh clean
./scripts/auth-demo.sh start
./scripts/auth-demo.sh attack
./scripts/auth-demo.sh file
./scripts/auth-demo.sh show
./scripts/auth-demo.sh gui
./scripts/auth-demo.sh stop
```

See [Local authentication demo](docs/local-auth-demo.md) for the full safety notes and cleanup.

## Security

TIXSEC is local-only and evidence-driven. See the root [Security Policy](SECURITY.md) and the
detailed [Security Guide](docs/security.md) for permissions, evidence integrity, enforcement,
and reporting guidance.

Key points:

- Local state is private to its owner; system state is readable for status inspection.
- Service binary is root-owned and service-only; CLI is world-executable.
- Events and evidence are SHA-256 protected and verified before export.
- Enforcement requires explicit approval and verifies process identity before acting.
- No automatic enforcement is triggered by detections.

## Documentation

- [Security Policy](SECURITY.md)
- [Security Guide](docs/security.md)
- [User Guide](docs/user-guide.md)
- [Administrator Guide](docs/admin-guide.md)
- [System Guide](docs/system-guide.md)
- [Architecture](docs/architecture.md)
- [Requirement Traceability](docs/requirement-traceability.md)
- [Capability Assessment](docs/capability-assessment.md)
- [Risk Register](docs/risk-register.md)
- [Implementation Plan](docs/implementation-plan.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Known Limitations](docs/known-limitations.md)
- [Release Notes](docs/release-notes.md)
- [Process Monitoring](docs/process-monitoring.md)
- [Local Authentication Demo](docs/local-auth-demo.md)
