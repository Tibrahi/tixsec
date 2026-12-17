# TIXSEC

TIXSEC is a native Rust endpoint-security and forensic platform under phased development. This repository currently contains **Phase 1 only**: the native Rust foundation, core lifecycle, validated local configuration, local machine/administrator profiles, and the initial terminal interface.

It does **not** yet provide continuous protection, monitoring, detection, evidence preservation, enforcement, or a dashboard. Those capabilities are deliberately reported as not implemented so no security state is fabricated.

## Non-negotiable constraints

- All TIXSEC application logic is implemented in Rust.
- No third-party Rust crates are used.
- No external database, security product, cloud service, account system, AI/ML, or external partnership is used.
- Core functionality must operate locally.
- Google Fonts and Font Awesome are the only permitted presentation resources, and they are not used in Phase 1.

## Build and test

```sh
cargo fmt --check
cargo test
cargo build --release
```

The toolchain used for initial development is Rust 1.100.1 on Linux.

## Initial terminal commands

```sh
./target/release/tixsec help
./target/release/tixsec version
./target/release/tixsec init
./target/release/tixsec status
./target/release/tixsec profile
./target/release/tixsec config show
./target/release/tixsec config validate
```

Local state is created under `TIXSEC_STATE_DIR` when set. Otherwise, an effective root process uses `/var/lib/tixsec`; a non-root process uses `XDG_STATE_HOME/tixsec` or `$HOME/.local/state/tixsec`. The alternate unprivileged location is for Phase 1 foundation initialization and does not imply background protection.

## Documentation

- [Architecture specification](docs/architecture.md)
- [Technical capability assessment](docs/capability-assessment.md)
- [Requirement traceability](docs/requirement-traceability.md)
- [Risk register](docs/risk-register.md)
- [Implementation plan](docs/implementation-plan.md)
- [Phase 1 acceptance report](docs/phase-01-report.md)
