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
| Stable process-instance tracking | `/proc/sys/kernel/random/boot_id`, `/proc/<pid>/stat` | Implemented and tested |
| PID-reuse detection | PID + kernel start-time ticks + boot identity | Implemented and tested |
| Historical parent-child evidence | `/proc` snapshots + persistent process lifecycle events | Implemented for snapshot visibility |
| Process-connector feasibility probe | Native AF_NETLINK/NETLINK_CONNECTOR socket probe | Implemented; current non-root session cannot open socket |
| Protected-file integrity monitoring | Metadata + streaming SHA-256 + configured paths | Implemented and tested |
| Native file change events | Linux inotify | Implemented and tested |
| File history persistence | Unified event store | Implemented and tested |
| Network process association | `/proc/net/*` inode + `/proc/<pid>/fd/*` | Implemented and tested |
| Network policy evaluation | Local deterministic policy engine | Implemented; observation-only |
| Deterministic detection rules | Native rule engine + persistent detection events | Implemented and tested |
| Evidence-based correlation | Native deterministic correlation engine + persistent correlation events | Implemented and tested |
| Incident reconstruction | Persistent incident records + event-store timeline reconstruction | Implemented and tested |
| Forensic evidence hash chain | SHA-256 linked evidence chain + export verification | Implemented and tested |
| Authorized process containment | Identity verification + SIGSTOP + state verification + rollback | Implemented and tested |
| Native graphical dashboard | Direct X11 protocol over Rust Unix sockets | Implemented; validated under isolated Xvfb |
| Complete terminal administration | Native Rust CLI + diagnostics/maintenance | Implemented and tested |
| Native self-test suite | `tixsec selftest` | Implemented and validated |
| Native release packaging | Rust USTAR writer | Implemented and tested |
| Safe service upgrade | Native D-Bus service manager + `--replace` path | Implemented; root validation pending |

## B. Current capability limitations

| Capability | Limitation |
|---|---|
| Process collection | Snapshot-based; stable instances and PID reuse are handled, but short-lived creation/termination can be missed until connector ingestion is active |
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
| Process lifecycle events | Linux process-connector netlink (`CONFIG_PROC_EVENTS=y`) | Correct solution identified; privileged ingestion and validation remain pending |
| File integrity | Protected-path metadata/content inspection, inotify-style APIs, or Linux audit | Process attribution is not guaranteed |
| Network policy | `/proc/net/*`, local deterministic policy engine | Observation/evaluation implemented; enforcement requires Phase 13 |
| Netlink connection events | Native Linux netlink sockets | Potential future improvement to reduce snapshot gaps |
| Deterministic rules | Rust-native rules and scenarios | Feasible without crates |
| SHA-256 and hash chain | Rust-native implementation with official vectors | Feasible; requires extensive validation |
| Enforcement | Native process/network/OS restrictions | Requires root and result verification |
| Desktop UI | Direct native X11 protocol | Implemented read-only; Wayland-native rendering remains future work |
| Cross-platform expansion | Windows/macOS native APIs | Deferred until Linux release is complete |

## D. Hardening pass additions (verified in the development session)

| Capability | Native interface | Result |
|---|---|---|
| Responsive X11 dashboard | X11 setup screen dimensions, DPI, ConfigureNotify, clipping | Implemented and visually validated under Xvfb |
| Terminal responsive output | `TIOCGWINSZ` ioctl | Implemented |
| Isolated test sessions | Temporary integrity stores under `runtime/test-session/` | Implemented and tested |
| File baseline approval/verification | Metadata + streaming SHA-256 | Implemented and tested |
| Deterministic malicious-file indicators | Magic bytes, permissions, extensions, local bad-hash list | Implemented and tested |
| Backup manifest verification | SHA-256 manifest checks | Implemented and tested |
| Attempt history and changing-username detection | Authentication events + sliding window | Implemented and tested |
| Privilege configuration/transition monitoring | `/etc` snapshots + `/proc/<pid>/status` | Implemented |
| Memory and process-count thresholds | `/proc/meminfo`, `/proc` | Implemented and tested |
| Startup integrity baseline | Startup directories/files hashed | Implemented |
| Removable media/mount monitoring | `/sys/block`, `/proc/mounts` | Implemented |
| UDP + traffic counters | `/proc/net/udp*`, `/proc/net/dev` | Implemented |
| Passive network device discovery | `/proc/net/arp` | Implemented and tested |
| Network configuration baseline | Routes, DNS, hosts, interfaces digest | Implemented and tested |
| Deterministic network anomalies | Port scan, beaconing, volume thresholds | Implemented and tested |
| Reversible network blocking | Native netlink blackhole route | Implemented; privileged live test pending |
| Retention compaction | Archive + retention header + evidence compatibility | Implemented and tested |
| Concurrent event append safety | Native `flock` serialisation | Implemented and verified |
| Deterministic evaluation suite | `tixsec test evaluate` | Implemented; 20 attack + 5 benign scenarios |
| Cross-platform Windows/macOS | Not implemented | Remaining |

## E. Phase 19 additions

| Capability | Native interface | Result |
|---|---|---|
| Operator re-authentication (Linux/macOS) | PAM via dynamic OS library loading + termios hidden prompt | Implemented; library probe and error paths tested |
| Operator re-authentication (Windows) | `LogonUserW` + console mode hidden prompt | Implemented; compile-verified |
| logind lifecycle signals | Native D-Bus system-bus client (`PrepareForSleep`, `Lock`, `Unlock`) | Implemented; live connection verified outside sandbox |
| Platform abstraction | `src/platform` helpers + capability registry | Implemented and compile-verified on 4 targets |
| Windows native probes | `GetComputerNameW`, `GetUserNameW`, `GlobalMemoryStatusEx`, SCM service install | Compile-verified |
| macOS native probes | `sysctlbyname`, `libproc`, launchd plist generation | Compile-verified |
| Platform status command | `tixsec platform` | Implemented |
