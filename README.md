# TIXSEC

TIXSEC is a native Rust endpoint-security and forensic platform under phased development.

Current status:

- **Phases 0–17 complete:** native Rust foundation, SENTINEL engine, Linux collectors,
  SHA-256 event store and evidence chain, deterministic rules, correlation, incidents,
  reversible process containment, systemd service integration, dashboard, terminal
  administration, self-tests, packaging, and documentation.
- **Responsive dashboard complete:** `tixsec gui` detects screen size and DPI, opens at a
  screen-aware size, handles live window resizing (`ConfigureNotify`), scrolls with mouse
  wheel and arrow keys, and reflows between wide, medium, and compact layouts with
  professional data visualisation (KPI rings, monitoring health bars, activity donut chart,
  24-hour activity bars, scrollbars). `tixsec dashboard` and history views adapt to terminal
  width.
- **Test-session isolation complete:** `tixsec test login`, `test file`, `test logout`,
  `test stop`, and `test show` use temporary storage under `runtime/test-session/`; simulated
  events and incidents never touch production records, and the dashboard shows a simulation
  banner while a session is active.
- **Storage hardening complete:** integrity-checked stores for approved file baselines,
  startup baselines, network configuration baselines, attempt history, recovery checkpoints,
  backup manifests, and network blocks; retention compaction (`tixsec maintenance compact
  --yes`) archives pruned events and writes a retention header that keeps evidence
  verification valid; multi-process event appends are serialised with a native file lock.
- **Protection domains extended:** deterministic malicious-file inspection and bad-hash list,
  directory/file baselines and permission/owner/delete/new-executable rules, credential-abuse
  attempt analysis (changing usernames), privilege-change monitoring, memory and system
  activity thresholds, startup integrity verification, removable-media/mount monitoring,
  UDP and traffic-counter network observation, passive network device discovery, network
  configuration baseline verification, deterministic port-scan/beaconing/traffic-volume
  rules, and verified reversible network blocking via native netlink blackhole routes.
- **Evaluation harness complete:** `tixsec test evaluate` runs a deterministic synthetic
  attack and benign-control suite in isolated temporary storage and reports detection rate,
  false-positive rate, response accuracy, and resource consumption.
- **Operator authentication and lifecycle signals complete:** native OS re-authentication
  via PAM (Linux/macOS) and `LogonUserW` (Windows), gated by `require_operator_auth`;
  native logind D-Bus monitor for suspend/resume and session lock/unlock with clock-gap
  fallback; `tixsec operator verify` and `tixsec protect auth on|off`.
- **Cross-platform foundation compile-verified:** `src/platform` provides platform helpers
  and a capability registry; Windows (`GetComputerNameW`, `GetUserNameW`,
  `GlobalMemoryStatusEx`, `LogonUserW`, SCM service install) and macOS (`sysctlbyname`,
  `libproc`, launchd plist) native modules pass `cargo check` for `x86_64-pc-windows-gnu`,
  `x86_64-apple-darwin`, and `aarch64-apple-darwin`. Installers: `scripts/install-windows.ps1`
  and `scripts/install-macos.sh`. `tixsec platform` shows capability status.
- **Truthful ACTIVE gating:** protection reports `ACTIVE` only when all mandatory gates pass
  (installation/policies valid, engine running, deployment verified, protection enabled, all
  four domain collectors operational, evidence chain valid). `tixsec protect gates` shows the
  exact PASS/FAIL table; otherwise the state is `DEGRADED` with the failing gate reasons.
  Fresh `tixsec setup` enables protection by default and reaches `ACTIVE` when every mandatory
  collector is operational. Monitoring limitations (snapshot polling, unreadable files,
  unavailable privileged sources) remain listed explicitly in `tixsec gaps`.
- **Dashboard relayout and system deployment complete:** the native Rust GUI now uses a
  consistent box model across Overview, History, Incidents, Profile, and Settings with no
  clipped panels at 1366×768, 1024×768, and 800×600; `tixsec test login` hides both username
  and password input and compares them against local device accounts and the OS credential
  service; `sudo tixsec install` installs the service binary, `/usr/local/bin/tixsec`
  command, systemd unit, and readable system state, while `sudo tixsec uninstall` removes
  the service, binaries, system state, and invoking user's local TIXSEC files.
- **Still pending:** Windows/macOS collector and native GUI runtime validation on those
  operating systems, interactive PAM success validation with a real OS password, and
  privileged systemd/reboot validation on a root host.

TIXSEC persists events, evaluates deterministic detection rules, preserves hash-linked
forensic evidence, supports authorized reversible process containment and network blocking,
and provides a responsive native X11/XWayland dashboard. Protection state is computed from
mandatory gates: `ACTIVE` when all pass, otherwise `DEGRADED` with explicit reasons.

## Non-negotiable constraints

- All TIXSEC application logic is implemented in Rust.
- No third-party Rust crates are used.
- No external database, security product, cloud service, account system, AI/ML, or external partnership is used.
- No service-helper command is invoked; systemd integration uses a native D-Bus client implemented with Rust standard-library Unix sockets.
- Google Fonts Roboto is embedded for native dashboard typography; Font Awesome icons are embedded as a native bitmap atlas.

## Build and test

Rust is required only to build from source. The installed binary has no runtime dependency on Rust.

```sh
cargo fmt --check
cargo test
cargo build --release
cargo test -- --ignored   # local Unix socket / systemd-dependent tests where permitted
```

To install a prebuilt Linux archive without Rust:

```sh
./scripts/install-prebuilt.sh /path/to/tixsec-0.1.0-linux-x86_64.tar
tixsec setup
```

## Simple user commands

```sh
tixsec setup        # initialize and start locally
tixsec gui          # native graphical dashboard
tixsec dashboard    # clean terminal dashboard
tixsec history      # detailed plain-language action history
tixsec activity     # recent activity
tixsec check        # health and evidence check
tixsec start
tixsec stop
sudo tixsec install   # install or update TIXSEC system-wide
sudo tixsec uninstall # remove TIXSEC system-wide
```

`tixsec gui` opens the responsive native X11/XWayland dashboard with Roboto typography, the original animated TIXSEC GIF logo, Font Awesome icons, dark/light themes, live resize support, DPI scaling, scrolling, and Overview, History, Incidents, Profile, and Settings pages. `tixsec dashboard` is the clean terminal view and adapts to terminal width.

Additional protection commands:

```sh
tixsec protect                         # protection status, baselines, backups
tixsec protect baseline add <path>     # approve a file or folder baseline
tixsec protect baseline verify         # compare files against approved baselines
tixsec protect scan <path>             # deterministic malicious-file indicators
tixsec protect startup baseline|verify # startup integrity baseline
tixsec protect network baseline|verify # network configuration baseline
tixsec protect backup add|verify       # backup manifest integrity checks
tixsec monitor                         # collector health and monitoring gaps
tixsec attempts [count]                # sign-in attempt history and patterns
tixsec logs [count]                    # plain-language security records
tixsec block <ip> --yes                # verified reversible network block
tixsec unblock <ip> --yes
tixsec network blocks
tixsec maintenance compact --yes       # safe evidence retention compaction
tixsec test evaluate                   # deterministic protection evaluation suite
tixsec test logout | stop | show       # manage the isolated simulation session
tixsec install                         # elevated native service installation
tixsec platform                        # platform and native capability status
tixsec operator verify                 # verify operator via native OS auth
tixsec protect auth on|off             # require OS auth for sensitive actions
```

For the full feature and command guide, see [Complete system guide](docs/system-guide.md).

## Publish, install, and update releases

Build and publish the current version:

```sh
./scripts/publish-release.sh
```

When the GitHub CLI (`gh`) is authenticated, the script creates/updates the GitHub release
`v<version>` with stable assets `tixsec-linux-x86_64.tar`, `tixsec-linux-aarch64.tar`, and
their `.sha256` checksum files. Without `gh`, commit, push, and push a `v<version>` tag — the
workflow in `.github/workflows/release.yml` builds and publishes the same assets.

Download and install with one command (public repository, Linux):

```sh
curl -fsSL https://raw.githubusercontent.com/Tibrahi/tixsec/main/install | sudo bash -s tixsec
```

The repository and published release assets must be public for this unauthenticated
command and for `tixsec update`. If the command returns `404`, see
[Troubleshooting](docs/troubleshooting.md#one-command-installer-returns-404).

The installer downloads the latest release archive, verifies its SHA-256 checksum, extracts
the binary, and runs `tixsec install` system-wide.

Update an installed system:

```sh
tixsec update --check   # check whether a newer release is published
sudo tixsec update      # download, verify SHA-256, and install the latest release
```

`tixsec update` uses the system `curl` or `wget` for HTTPS download (no third-party Rust
crates), verifies the published SHA-256 checksum, extracts the binary with the built-in
USTAR reader, compares versions, and restarts the systemd service while preserving
configuration and state. Set `TIXSEC_UPDATE_URL` to point at a custom release mirror.

## Local authentication demo

For a screen-recording demo that does not log out the current user and does not modify system authentication logs:

```sh
./scripts/auth-demo.sh clean
./scripts/auth-demo.sh start
./scripts/auth-demo.sh attack
./scripts/auth-demo.sh file
./scripts/auth-demo.sh show
./scripts/auth-demo.sh gui
./scripts/auth-demo.sh stop
```

See [Local authentication demo](docs/local-auth-demo.md) for the full manual flow, safety notes, and cleanup.

To run every locally available feature in one isolated state directory, including auth, file integrity, process containment, evidence export, incidents, packaging, and optional GUI:

```sh
./scripts/test-all-local.sh
```

Short local checks:

```sh
tixsec test system   # check that the installation is working
tixsec test login    # safe device sign-in test without signing out
tixsec test file     # protected file create/read/update/delete test
tixsec test          # choose a test interactively
```

## Advanced terminal commands

```sh
./target/release/tixsec help
./target/release/tixsec version
./target/release/tixsec init
./target/release/tixsec status
./target/release/tixsec profile
./target/release/tixsec config show
./target/release/tixsec config validate
./target/release/tixsec sentinel start
./target/release/tixsec sentinel stop
./target/release/tixsec sentinel status
./target/release/tixsec events status
./target/release/tixsec events verify
./target/release/tixsec events tail 10
./target/release/tixsec doctor
./target/release/tixsec selftest
./target/release/tixsec package
./target/release/tixsec maintenance
./target/release/tixsec collectors
./target/release/tixsec gaps
./target/release/tixsec alerts 20
./target/release/tixsec correlations 20
./target/release/tixsec enforcement
./target/release/tixsec contain <identity> --yes
./target/release/tixsec release <identity> --yes
./target/release/tixsec evidence verify
./target/release/tixsec evidence export /tmp/tixsec-export
./target/release/tixsec evidence check-export /tmp/tixsec-export
./target/release/tixsec incidents
./target/release/tixsec incident show <id>
./target/release/tixsec rules
./target/release/tixsec network status
./target/release/tixsec network policy show
./target/release/tixsec network policy validate
./target/release/tixsec network history 20
./target/release/tixsec file history 20
./target/release/tixsec process history 20
./target/release/tixsec process ancestry <identity>
./target/release/tixsec auth history 20
./target/release/tixsec auth investigate 3
./target/release/tixsec service unit-preview
./target/release/tixsec service status
sudo ./target/release/tixsec install
sudo ./target/release/tixsec uninstall
```

`tixsec sentinel run` is the internal engine entry point used by start/service integration; it is not intended for normal administrative use.

## Documentation

- [Architecture specification](docs/architecture.md)
- [Technical capability assessment](docs/capability-assessment.md)
- [Requirement traceability](docs/requirement-traceability.md)
- [Risk register](docs/risk-register.md)
- [Implementation plan](docs/implementation-plan.md)
- [Phase 1 acceptance report](docs/phase-01-report.md)
- [Phase 2 engineering report](docs/phase-02-report.md)
- [Phase 3 engineering report](docs/phase-03-report.md)
- [Phase 4 engineering report](docs/phase-04-report.md)
- [Phase 5 engineering report](docs/phase-05-report.md)
- [Process monitoring design](docs/process-monitoring.md)
- [Phase 6 engineering report](docs/phase-06-report.md)
- [Phase 7 engineering report](docs/phase-07-report.md)
- [Phase 8 engineering report](docs/phase-08-report.md)
- [Phase 9 engineering report](docs/phase-09-report.md)
- [Phase 10 engineering report](docs/phase-10-report.md)
- [Phase 11 engineering report](docs/phase-11-report.md)
- [Phase 12 engineering report](docs/phase-12-report.md)
- [Phase 13 engineering report](docs/phase-13-report.md)
- [Phase 14 engineering report](docs/phase-14-report.md)
- [Phase 15 engineering report](docs/phase-15-report.md)
- [Phase 16 engineering report](docs/phase-16-report.md)
- [Phase 17 engineering report](docs/phase-17-report.md)
- [User guide](docs/user-guide.md)
- [Administrator guide](docs/admin-guide.md)
- [Security guide](docs/security.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Known limitations](docs/known-limitations.md)
- [Release notes](docs/release-notes.md)
- [Local authentication demo](docs/local-auth-demo.md)
- [Complete system guide](docs/system-guide.md)
