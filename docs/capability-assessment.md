# Technical Capability Assessment

This assessment is Linux-first. No capability below is considered operational until its implementation and validation phase is complete.

## A. Implemented and validated in Phase 1

| Capability | Native interface | Result |
|---|---|---|
| Rust application foundation | Rust standard library and Cargo package metadata | Implemented with zero third-party crates |
| Configuration validation and atomic replacement | Rust `std::fs`, Unix mode control, same-directory rename | Implemented |
| Machine profile | `/etc/os-release`, `/proc/sys/kernel/*`, `/etc/machine-id` | Implemented; unavailable values are explicit |
| Administrator profile | `/proc/self/status`, `/etc/passwd` | Implemented; no credentials stored |
| Initial terminal interface | Rust standard input/output | Implemented |
| Foundation health reporting | Internal verified state plus explicit not-implemented capabilities | Implemented |
| Controlled command lifecycle | Core state machine and local snapshot | Implemented; no continuous daemon claimed |

## B. Required later Linux capabilities

| Capability | Candidate native interface | Feasibility and limitation |
|---|---|---|
| Background engine | Native Linux service manager integration and process lifecycle | Feasible, but installation requires root and exact service-manager validation. Not implemented. |
| Authentication observation | Linux audit subsystem where available, supported authentication logs, or direct supported OS APIs | Partially feasible. Sources vary by distribution. Coverage gaps must be reported. No source will be silently assumed. |
| Process observation | `/proc` snapshots and/or Linux task APIs | Feasible for observed states. Short-lived processes can be missed between polls; reliable lifecycle coverage requires a kernel-supported event interface. |
| File observation | Protected-path metadata/content inspection, inotify-style kernel APIs, or Linux audit | Feasible with gaps. Polling can miss transient states; attribution of the writing process is not guaranteed. |
| Network observation | `/proc/net/*` snapshots and/or netlink sockets | Feasible with gaps. Polling can miss short connections. Netlink requires direct native OS integration and permission testing. |
| Service/startup observation | Service-manager native APIs and protected configuration files | Feasible, but each service manager and desktop startup mechanism requires separate validation. |
| Deterministic rules | Rust-native rules and validated test scenarios | Feasible without crates. Must include reproducible rule IDs, versions, evidence, exceptions, and policy. |
| SHA-256 and hash chain | Rust-native implementation validated with public FIPS test vectors | Feasible. Cryptography must be test-vector validated and must not be a custom algorithm. |
| Enforcement | Native process/network/OS restriction interfaces and verified postchecks | Feasible only with documented root-level OS mechanisms. Every result must be verified. |
| Desktop UI | Native Linux display protocol integration without UI crates | Technically challenging under zero third-party-library restrictions. A native protocol choice and accessibility plan must be resolved before Phase 14. |
| Cross-platform expansion | Windows and macOS native APIs | Deferred until Linux release is complete. Capability claims must never be reused across platforms. |

## C. Conflicts and decisions

1. **Reliable event observation versus no external products:** TIXSEC will use only documented OS interfaces implemented directly in Rust. If a needed kernel interface is unavailable, TIXSEC must report a monitoring gap rather than substitute simulated events.
2. **No third-party Rust crates versus native APIs:** Rust's standard library does not expose every Linux kernel interface. Direct, narrowly scoped `extern "C"` bindings to the operating system's documented system library may be used when necessary; adding a third-party Rust crate remains prohibited.
3. **No database versus forensic reliability:** TIXSEC will use append-oriented Rust-native record formats with sequence management and hash-chain verification. A database engine will not be introduced.
4. **Desktop restriction versus product completeness:** Phase 14 is deliberately after all data/evidence foundations. A dashboard will not be built to hide missing functionality.
5. **Local authority versus root compromise:** TIXSEC must detect and record tampering where possible, but an unrestricted privileged attacker can alter local files. This limitation must remain visible.
