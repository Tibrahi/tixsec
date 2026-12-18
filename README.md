# TIXSEC

TIXSEC is a native Rust endpoint-security and forensic platform under phased development.

Current status:

- **Phase 0 complete:** architecture, capability assessment, traceability, risk register, and implementation plan.
- **Phase 1 complete:** Rust foundation, configuration, profiles, lifecycle, and terminal foundation.
- **Phase 2 implemented:** independent SENTINEL engine and native systemd service integration; root installation and reboot validation remain pending.
- **Phase 3 complete as initial collector layer:** real Linux process/network snapshot collectors and explicit monitoring gaps.
- **Phase 4 complete:** SHA-256-verified append-oriented event storage, restart recovery, and corruption detection.
- **Phase 5 complete for supported Linux authentication sources:** OpenSSH `sshd` logs plus native `wtmp`/`btmp` records, persistent tailing, and evidence-based repeated-failure investigation.
- **Phase 6 complete for snapshot-based process lifecycle tracking:** stable process-instance identity, PID-reuse detection, parent-child evidence, and historical process investigation. Event-driven process-connector ingestion remains an explicit gap.
- **Phase 7 complete for protected-file integrity:** configurable protected paths, metadata and streaming SHA-256 observations, native inotify events, and persistent file history.
- **Phase 8 complete for network observation and policy evaluation:** real `/proc/net` connections, socket-inode process association, deterministic local policies, and persistent network/policy events. Enforcement remains observation-only.
- **Phase 9 complete for deterministic detection:** versioned rules, thresholds, time windows, evidence-backed findings, persistent detections, and alert commands.
- **Phase 10 complete for event correlation:** evidence-referenced relationships, confidence levels, non-causal weak associations, and persistent correlation records.
- **Phase 11 complete for incident reconstruction:** persistent incidents, ordered timelines, evidence references, missing-information reporting, and lifecycle commands.
- **Phase 12 complete for forensic evidence:** SHA-256 hash-linked evidence chain, continuity verification, tamper detection, and verifiable evidence export.
- **Phase 13 complete for controlled process containment:** explicit `--yes` approval, stable identity verification, `SIGSTOP` containment, `SIGCONT` rollback, post-action verification, and audit records.
- **Phase 14 complete for native dashboard:** direct X11 native graphical dashboard with live read-only TIXSEC data and no third-party UI crates.
- **Phase 15 complete for terminal administration:** diagnostics, maintenance, rule/policy validation, collector/gap views, and administrative commands for every implemented subsystem.
- **Phase 16 complete for validation:** non-destructive self-tests, corruption/recovery checks, evidence tamper tests, deterministic detection/correlation tests, and enforcement approval tests.
- **Phase 17 implemented for Linux release preparation:** native USTAR packaging, safe upgrade command, user/admin/security/troubleshooting documentation. Privileged service installation and reboot validation remain pending.

TIXSEC now persists events, evaluates deterministic detection rules, preserves hash-linked forensic evidence, supports authorized reversible process containment, and provides a native X11/XWayland dashboard. Protection remains `DEGRADED`, never `ACTIVE`, because privileged deployment validation and some capabilities remain incomplete.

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
sudo tixsec enable  # install native systemd service
sudo tixsec disable # remove native systemd service
```

`tixsec gui` opens the native X11/XWayland dashboard with Roboto typography, the original animated TIXSEC GIF logo, Font Awesome icons, dark/light themes, and Overview, History, Incidents, Profile, and Settings pages. `tixsec dashboard` is the clean terminal view.

For the full feature and command guide, see [Complete system guide](docs/system-guide.md).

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
sudo ./target/release/tixsec service install
sudo ./target/release/tixsec service uninstall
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
