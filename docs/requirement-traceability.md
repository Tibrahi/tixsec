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

## new.md alignment (responsive + remaining-build pass)

| new.md requirement | Implementation | Status |
|---|---|---|
| Native Rust, zero crates, offline, no DB, no AI/ML | `Cargo.toml` empty dependencies; all modules under `src/core/` | Complete and tested |
| Local visual dashboard with professional data visualisation | `src/gui.rs` (screen/DPI detection, ConfigureNotify resize, scrolling) + `src/gui/dashboard.rs` (responsive Layout, KPI rings, health bars, donut chart, 24h bars) | Complete (X11/XWayland); Wayland-native remains a gap |
| Auto screen-size responsive UI | `parse_display_info` screen px/mm, `compute_scale`, `initial_window_size`, `Layout` breakpoints (wide/medium/compact), `handle_configure`, terminal `TIOCGWINSZ` width | Complete and validated under Xvfb (1920×1080, 1024×768, 800×560) |
| File & Folder Protection: integrity, modification, access, malicious file, directory, deletion, backup | `src/core/file_monitor.rs`, `src/core/baselines.rs`, `src/core/file_inspection.rs`, `src/core/backup.rs`, `tixsec protect ...` | Implemented; access monitoring is opt-in (`monitor_file_access`) |
| Device Protection: identity, process, access, credential abuse, privilege change, memory/system, startup integrity, device activity | `src/core/process_monitor.rs`, `src/core/attempts.rs`, `src/core/device_monitor.rs`, `src/core/system_monitor.rs`, `src/core/lifecycle_monitor.rs`, `src/core/sentinel.rs` | Implemented; native OS re-authentication (PAM/LogonUser/Authorization) remains pending |
| Network Protection: traffic, suspicious connections, discovery, configuration, deterministic anomalies, offline, response | `src/core/observation.rs` (TCP/UDP v4/v6), `src/core/network_monitor.rs`, `src/core/network_policy.rs`, `src/core/network_block.rs` | Implemented; passive discovery limited to neighbor cache; network block requires root/CAP_NET_ADMIN |
| Central TixSec engine coordination | `src/core/sentinel.rs` runs lifecycle, domain checks, detection, correlation, incidents, evidence | Implemented; state is `ACTIVE` when all mandatory gates pass, otherwise `DEGRADED` with reasons |
| Device identity and owner recognition | `src/core/profile.rs` + `src/core/test_session.rs` owner info; native auth re-verification pending | Partially implemented |
| Attempt detection system (changing usernames, thresholds, windows) | `src/core/attempts.rs` (`detect_changing_usernames`), rule `TIXSEC-AUTH-002`, `tixsec attempts` | Implemented and tested |
| Operating system lifecycle (startup, running, locked, sleep, hibernation, shutdown, restart) | `src/core/lifecycle_monitor.rs` (boottime/monotonic suspend gap, boot_id, logind session state), SIGTERM flush in sentinel | Implemented (polling-based); logind D-Bus signal subscription pending |
| CLI commands from new.md §7 | `src/terminal/mod.rs`: install, uninstall, status, profile, protect, monitor, incidents, attempts, logs, test, test login/logout/stop, dashboard | Implemented and verified |
| Testing architecture (temporary simulation, no production writes) | `src/core/test_session.rs`, `src/terminal/local_tests.rs`, dashboard simulation banner | Implemented and tested |
| Local storage engine (profiles, policies, baselines, events, evidence, attempts, recovery, retention) | `src/core/storage.rs`, `src/core/events.rs`, `src/core/store.rs`, `src/core/baselines.rs`, `src/core/attempts.rs`, `src/core/recovery.rs`, `src/core/maintenance.rs` | Implemented and tested |
| 95% objective measurement basis | `src/core/evaluation.rs`, `tixsec test evaluate` | Implemented; synthetic suite result 100% detection / 0% FP on 20 attack + 5 benign scenarios; not a guarantee |
| Cross-platform Windows/macOS architecture | Not implemented in this pass | Remaining (Prompts 10–11) |
| Installation without Rust/Git/package manager/database/runtime | Prebuilt archive + `scripts/install-prebuilt.sh` + `tixsec install` (root) | Linux implemented; root/reboot validation pending |

## Phase 19 additions

| Requirement | Implementation | Status |
|---|---|---|
| Native OS operator authentication | `src/core/operator_auth.rs` (PAM via dlopen on Unix), `src/platform/windows.rs` (`LogonUserW`) | Implemented; interactive PAM verification pending real-password session |
| Configurable requirement for sensitive actions | `require_operator_auth` in `src/core/config.rs`; gates `contain`, `release`, `block`, `unblock` | Implemented and tested |
| logind D-Bus lifecycle signals | `src/core/logind.rs` + sentinel lifecycle checks | Implemented; live connection verified outside sandbox |
| Cross-platform platform layer | `src/platform/{mod,windows,macos}.rs` | Compile-verified for Windows x86_64 and macOS x86_64/aarch64 |
| Cross-platform installers | `scripts/install-windows.ps1`, `scripts/install-macos.sh` | Added; runtime validation pending on target OS |
| Native GUI parity (Windows/macOS) | Not implemented | Remaining |

## Phase 20 additions

| Requirement | Implementation | Status |
|---|---|---|
| Truthful ACTIVE/DEGRADED protection gating | `src/core/gates.rs`, `lifecycle.rs`, `sentinel.rs` | Implemented and unit-tested |
| Gate visibility in CLI/GUI | `tixsec protect gates`, `tixsec status`, dashboard gate summary | Implemented |
| Verified network block/unblock | netlink route dump verification (`src/core/network_block.rs`) | Live-verified in isolated namespace |
| Native Windows GUI | `src/gui_win32.rs` | Compile-verified (runtime pending) |
| Native macOS GUI | `src/gui_macos.rs` | Compile-verified (runtime pending) |
