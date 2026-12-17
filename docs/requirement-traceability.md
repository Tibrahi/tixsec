# Requirement Traceability

## Phase 0–2 requirements

| Requirement | Status |
|---|---|
| Full specification analysis and architecture | Complete |
| Native Rust foundation | Complete |
| Zero third-party crates | Complete and tested |
| Validated local configuration/profile/state | Complete |
| Independent SENTINEL process lifecycle | Complete |
| Engine health, failure, and controlled shutdown | Complete |
| Native systemd D-Bus integration | Implemented; root/reboot validation pending |

## Phase 3 requirements

| Requirement | Implementation / evidence | Status |
|---|---|---|
| Use native Linux event sources | `/proc`, `/proc/net/tcp`, `/proc/net/tcp6`, authentication log probes | Complete |
| Collect real supported system observations | Process snapshots, network snapshots, authentication source availability | Complete |
| Validate source availability | Collector state and source status | Complete |
| Detect unavailable sources | Missing process/network/auth source tests and runtime gap reporting | Complete |
| Detect partial or malformed collection | Unreadable process records and unparsable network records are counted and reported | Complete |
| Track collector health and last success | `CollectorStatus` and SENTINEL health snapshot | Complete |
| Report monitoring gaps explicitly | `monitoring_gap` records and terminal output | Complete |
| Do not claim complete visibility | Snapshot-based process/network gaps are always reported | Complete |
| Integrate with SENTINEL | Collector set executes each health interval | Complete |
| Preserve privacy | Process command-line arguments are not collected | Complete |
| Do not fabricate attribution | Network process association remains unknown | Complete |
| Phase 3 tests | Unit and integration coverage in `src/core/observation.rs` and `tests/foundation.rs` | Complete |

## Requirements not yet implemented

| Requirement | Planned phase |
|---|---|
| Unified event model and durable storage | 4 |
| Authentication event parsing/investigation | 5 |
| Process lifecycle event reconstruction | 6 |
| File integrity/history | 7 |
| Network policy evaluation | 8 |
| Deterministic detection | 9 |
| Correlation | 10 |
| Incident reconstruction | 11 |
| Forensic evidence | 12 |
| Enforcement | 13 |
| Desktop dashboard | 14 |
| Complete terminal administration | 15 |
| Comprehensive validation | 16 |
| Linux release | 17 |
| Windows/macOS expansion | 18 |
