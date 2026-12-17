# Technical Capability Assessment

This assessment is Linux-first. No capability is considered operational beyond its validated scope.

## A. Implemented and validated

| Capability | Native interface | Result |
|---|---|---|
| Rust application foundation | Rust standard library | Implemented with zero third-party crates |
| Configuration validation and atomic replacement | Rust `std::fs`, Unix mode control, rename | Implemented |
| Machine/administrator profiles | `/etc`, `/proc` | Implemented; no credentials stored |
| Independent background engine | Native process/session/signal interfaces | Implemented and tested |
| Engine identity verification | `/proc/<pid>/stat`, `/proc/<pid>/exe` | Implemented and tested |
| Controlled stop verification | Native `SIGTERM`, identity, health, PID checks | Implemented and tested |
| Real process snapshot collection | `/proc/<pid>/{stat,status,exe}` | Implemented and tested |
| Real network snapshot collection | `/proc/net/tcp`, `/proc/net/tcp6` | Implemented and tested |
| Authentication source probing | `/var/log/auth.log`, `/var/log/secure` | Implemented; parsing deferred to Phase 5 |
| Collector health | SENTINEL health snapshots | Implemented and tested |
| Monitoring-gap reporting | Collector status and health snapshot | Implemented and tested |
| Native systemd D-Bus protocol | Rust `UnixStream` | Implemented; isolated and read-only real bus tests passed |
| Native service definition | systemd unit file | Implemented; root installation pending |

## B. Current capability limitations

| Capability | Limitation |
|---|---|
| Process collection | Snapshot-based; short-lived creation/termination can be missed until Phase 6 |
| Network collection | Snapshot-based; short-lived connections can be missed until Phase 8 |
| Network process attribution | Socket inode to process mapping is not implemented |
| Authentication | Source availability is probed, but authentication events are not parsed until Phase 5 |
| Observation persistence | Phase 4 event store is not implemented |
| Detection | No rules engine exists until Phase 9 |
| Evidence | No forensic hash chain exists until Phase 12 |
| Enforcement | No OS restriction engine exists until Phase 13 |
| Service startup | Root installation and reboot validation remain pending |

## C. Required later Linux capabilities

| Capability | Candidate native interface | Feasibility and limitation |
|---|---|---|
| Authentication observation | Linux audit or supported authentication logs | Distribution and permission differences must be reported as gaps |
| Process lifecycle events | Linux task APIs or higher-resolution native interfaces | Required to reduce snapshot gaps |
| File integrity | Protected-path metadata/content inspection, inotify-style APIs, or Linux audit | Process attribution is not guaranteed |
| Network policy | `/proc/net/*`, netlink, native policy interfaces | Enforcement requires explicit authorization and verification |
| Deterministic rules | Rust-native rules and scenarios | Feasible without crates |
| SHA-256 and hash chain | Rust-native implementation with official vectors | Feasible; requires extensive validation |
| Enforcement | Native process/network/OS restrictions | Requires root and result verification |
| Desktop UI | Native Linux display protocol | Technically difficult; deferred until backend capabilities are real |
| Cross-platform expansion | Windows/macOS native APIs | Deferred until Linux release is complete |
