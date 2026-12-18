# TIXSEC 0.1.0 Release Notes

## Included

- Native Rust foundation with zero third-party crates
- Independent SENTINEL background engine
- Linux process, network, file, and authentication observation
- Persistent SHA-256 event storage and evidence chain
- Deterministic detection and evidence-backed correlation
- Incident reconstruction and lifecycle management
- Authorized reversible process containment
- Native X11 dashboard and complete terminal administration
- Native release packaging via `tixsec package`

## Important

This release is not a complete production protection release. Protection reports `DEGRADED`, and privileged service installation/reboot validation remains outstanding.

## Hardening update (responsive UI and domain completion)

- Responsive native X11 dashboard with automatic screen-size/DPI layout, live resize,
  scrolling, and richer data visualisation (rings, health bars, donut chart, 24-hour bars).
- Isolated simulation sessions: `test login`, `test file`, `test logout`, `test stop`,
  `test show`, and dashboard `SIMULATION` banner; production records are never modified.
- New protection commands: `protect`, `monitor`, `attempts`, `logs`, `install`, `block`,
  `unblock`, `network blocks`, `maintenance compact`, `test evaluate`.
- New deterministic protection modules: file baselines, malicious-file inspection, backup
  verification, attempt analysis, privilege-change monitoring, memory/system monitoring,
  startup integrity, removable-media monitoring, UDP/counters, passive device discovery,
  network configuration baseline, port-scan/beaconing/volume rules, reversible netlink
  network blocking.
- Storage hardening: integrity stores, recovery checkpoints, retention compaction with
  evidence-chain compatibility, and `flock`-serialised event appends.
- Deterministic evaluation harness (`tixsec test evaluate`): 20 attack and 5 benign control
  scenarios with detection, false-positive, response accuracy, and resource metrics.

Still pending: Windows/macOS support, PAM/OS operator re-authentication, logind D-Bus signal
subscription, and privileged systemd/reboot validation. Protection remains `DEGRADED`.
