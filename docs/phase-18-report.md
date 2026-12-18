# Phase 18 Engineering Report — Responsive UI and Protection Domain Completion

## Implemented

### Responsive dashboard and data visualisation
- `src/gui.rs`: reads screen pixel/mm dimensions from the X11 setup reply, optional
  `Xft.dpi` from `RESOURCE_MANAGER`, computes a UI scale, sizes and centers the window
  (85% of screen, clamped 800×560..1440×900), sets `WM_NORMAL_HINTS`, handles
  `ConfigureNotify` live resizing, mouse-wheel/arrow/Page Up-Down scrolling.
- `src/gui/dashboard.rs`: single responsive `Layout` engine with wide (≥1100), medium
  (760–1099), and compact (<760) breakpoints; all drawing and click hit-testing share the
  same layout rects; clipping and scrollbars; dynamic visible row counts; text wrapping and
  width-aware truncation; scaled fonts/icons/logo.
- Professional visualisations from real data: protection status ring, KPI cards, monitoring
  health bars, recent alert cards, activity-mix donut chart with legend, 24-hour activity
  bars, capability progress bars, and simulation banner.
- `src/gui/canvas.rs`: clipping, vertical gradients, arc drawing, scaled RGBA drawing.
- `src/terminal/mod.rs`: `TIOCGWINSZ`-based terminal width detection and wrapped/truncated
  dashboard and history output.

### Isolated test-session architecture
- `src/core/test_session.rs`: temporary session metadata and event/incident storage under
  `runtime/test-session/`; start/load/logout/stop/secure-clear; deterministic rule
  evaluation and incident creation in the test store only.
- `src/terminal/local_tests.rs`: `test login`, `test file`, `test logout`, `test stop`,
  `test show`; no production config edits, no production event/incident writes.
- Dashboard switches to test-session data and shows `SIMULATION` while a session is active.

### Storage completion
- `src/core/store.rs`: integrity-checked line store (SHA-256 per record, atomic private
  writes, escaped fields).
- `src/core/baselines.rs`: approved file/directory baselines, startup baselines, network
  configuration baselines.
- `src/core/attempts.rs`: attempt history store and changing-username sliding-window
  detection.
- `src/core/recovery.rs`: recovery checkpoints.
- `src/core/maintenance.rs`: per-store status and safe retention compaction.
- `src/core/events.rs`: retention header support, archive-on-compaction, and `flock`
  serialisation of multi-process appends.
- `src/core/evidence.rs`: retention-aware chain verification matching retained events from
  the retention start sequence while still validating full chain continuity.

### Protection domains
- `src/core/file_inspection.rs`: deterministic indicators (magic bytes, extension mismatch,
  double extension, setuid/setgid, world-writable, hidden executable, local bad-hash list).
- `src/core/backup.rs`: backup manifest storage and verification.
- `src/core/device_monitor.rs`: privilege configuration snapshot/diff, privilege transition
  scan, removable media and mount capture.
- `src/core/system_monitor.rs`: memory, process count, load, OOM snapshot and thresholds.
- `src/core/network_monitor.rs`: interface traffic counters, volume threshold, ARP neighbor
  discovery, known-device store, port-scan and beaconing detection.
- `src/core/network_block.rs`: native netlink `RTN_BLACKHOLE` add/delete/verify with
  recorded rollback and enforcement events.
- `src/core/lifecycle_monitor.rs`: `CLOCK_BOOTTIME` vs `CLOCK_MONOTONIC` suspend gap,
  boot ID change, logind session lock state from `/run/systemd/sessions`.
- `src/core/observation.rs`: UDP/udp6 network sources; opt-in file access monitoring.
- `src/core/sentinel.rs`: lifecycle checks and domain checks wired into the engine loop.
- `src/core/detection.rs` / `src/core/humanize.rs`: 20 additional deterministic rules and
  plain-language labels/reasons.

### CLI completion
- `install` (root system service install/replace), `protect` (status/enable/disable/baseline/
  startup/network/backup/scan), `monitor`, `attempts` (`investigate`), `logs`, `block`,
  `unblock`, `network blocks`, `maintenance compact --yes`, `test evaluate`,
  `test logout/stop/show`.
- Clear validation errors for missing `--yes` approval and invalid arguments.

### Evaluation harness
- `src/core/evaluation.rs` + `tixsec test evaluate`: 20 deterministic attack scenarios and
  5 benign control scenarios in isolated temporary state; reports detection rate,
  false-positive rate, response accuracy, CPU ticks, peak RSS, and writes human and
  machine-readable reports in the temp directory.

## Validation

```text
cargo fmt --check      -> pass
cargo test             -> 112 unit tests passed, 23 integration tests passed,
                          2 unit + 1 integration ignored (environment-dependent)
cargo build --release  -> pass
```

Functional CLI verification in an isolated state directory (`TIXSEC_STATE_DIR`):

- `protect baseline add/verify` detected a content change after tampering.
- `protect scan` flagged an ELF payload with a `.pdf` extension (`extension_magic_mismatch`).
- `protect backup add/verify` verified a SHA-256 manifest.
- `protect startup baseline/verify` captured 400 entries and matched the baseline.
- `protect network baseline/verify` captured interfaces/DNS/route digest and matched.
- `attempts`, `logs`, `monitor`, `maintenance` produced real data from the state directory.
- `evidence verify` reported `Chain continuity valid: yes`, `Event match valid: yes` after
  concurrent CLI + engine appends (flock fix verified).
- `maintenance compact --yes` ran with 0 pruned records at 365-day retention and chain stayed
  valid.
- `test evaluate`: detection rate 100.0% (20/20), false-positive rate 0.0% (0/5), response
  accuracy 100.0% (20/20), cpu_ticks=0, peak_rss_kb=3900 on the synthetic suite.
- `test login` created 3 simulated failures, a test detection and test incident; `test show`
  displayed them; `test stop` cleared the test directory; production records were unchanged.

GUI visual validation under Xvfb:

- 1920×1080 screen: window 1440×900 centered; Overview, Profile, Settings, Incidents
  rendered; scrollbar and panel layout verified.
- 1024×768 screen: window 870×652; stacked layout, History/Incidents/Settings/Profile
  pages and wheel scrolling verified.
- 1366×768 screen: window 1161×652; side-by-side History layout and simulation banner
  (`SIMULATION` pill, footer simulation notice) verified with a live test session.
- Live resize to 800×560 verified compact 2×2 KPI layout, shortened tab labels, and compact
  footer.

Environment-limited checks:

- `./scripts/test-all-local.sh` passed setup/status/uninstall sections and then stopped at
  the demo `sshd` start step because the sandbox denies local socket creation; this is an
  environment limitation, not a code failure.
- Live `tixsec block <ip> --yes` could not be executed in the sandbox (requires
  CAP_NET_ADMIN/root and netlink); encoding/parsing unit tests pass.

## Limitations

- Windows and macOS are not implemented; the platform abstraction layer remains future work.
- Operator re-authentication through PAM/`LogonUserW`/macOS Authorization Services is not
  wired yet.
- logind D-Bus signal subscription is not implemented; lifecycle detection is polling-based.
- Live network blocking and privileged systemd/reboot validation remain pending.
- Protection remains `DEGRADED` (truthful gate).

## Acceptance

**Phase 18 accepted for the Linux responsive UI, isolated simulation sessions, storage
hardening, protection-domain completion, CLI completion, and deterministic evaluation
harness. Cross-platform and privileged acceptance remain pending.**
