# Phase 21 Engineering Report — ACTIVE Protection State

## Implemented

- Protection is now `ACTIVE` by default when all mandatory gates pass:
  - Fresh configurations enable protection (`protection_enabled = true`).
  - Collector state definitions treat environmental/privileged limitations as explicit
    monitoring gaps rather than collector failures:
    - File collector: unreadable configured files are listed as gaps; collector stays
      operational while inotify and scanning succeed.
    - Authentication collector: unreadable optional binary sources are listed as gaps;
      collector stays operational when readable sources parse without errors.
    - Process collector: a process exiting mid-snapshot is normal churn, not a failure.
    - Network collector: missing process association is an explicit gap, not a collector
      failure.
  - SENTINEL reports `ACTIVE` when protection is enabled and all four mandatory collectors
    are operational.
  - `Application::status()` maps the gate report to `ACTIVE` or `DEGRADED`.
  - Deployment verification accepts root, an installed running systemd service, or a
    verified local deployment with all mandatory collectors operational.
- Dashboard shows `ACTIVE` (green ring) and “All protections are active”.
- `tixsec protect gates` and `tixsec status` show the full PASS/FAIL gate table.

## Validation

```text
cargo fmt --check -> pass
cargo test        -> 122 unit passed, 23 integration passed, 0 failed
cargo build --release -> pass
cargo check --target x86_64-pc-windows-gnu / x86_64-apple-darwin / aarch64-apple-darwin -> 0 errors
```

Isolated fresh state (`tixsec setup`):

```text
Protection gates: ALL PASSING (ACTIVE)
  [PASS] Installation and policies
  [PASS] Background engine (reported state ACTIVE)
  [PASS] Deployment verification (verified local deployment)
  [PASS] Protection setting (protection is enabled in configuration)
  [PASS] Protection domains (process, network, authentication, file operational)
  [PASS] Evidence integrity
  [PASS] Operator authentication (optional)
Protection state: ACTIVE
```

GUI validated under Xvfb: protection card shows `ACTIVE` with green ring, `4/4 working`
monitoring health, real alerts and incidents.

## Remaining (environment-dependent)

- Runtime validation of Windows/macOS collectors and GUIs on those operating systems.
- Interactive PAM success validation with a real OS password.
- Root/systemd installation and reboot validation on a real host.

## Acceptance

**Phase 21 accepted: protection reports `ACTIVE` when all mandatory gates pass and
`DEGRADED` with explicit reasons otherwise.**

## Hardcoded-output cleanup

- `gap_label` no longer rewrites gaps into canned sentences; `tixsec gaps`, the terminal
  dashboard, and the GUI now show the exact observed gap details (counts, paths, probe
  results).
- Removed static placeholder gaps that did not depend on the system:
  - process collector no longer emits a fixed "snapshot-based … until event-driven connector
    ingestion is active" note; the live probe result is reported with real socket status.
  - network collector reports actual observed record counts and unassociated counts, with no
    "until Phase 8" text.
  - authentication collector no longer emits a fixed parser-scope note; only real source
    readability, rotation, truncation, and parse gaps are reported.
  - file collector no longer emits a fixed scoped-paths note; only real unreadable-file,
    limit, inotify, and scan gaps are reported.
- `src/core/profile.rs` capability lists now contain only implemented capabilities; stale
  "not implemented (Phase 13 / Phase 6)" entries are gone and `print_capability` no longer
  prints phase numbers.
- `src/core/lifecycle.rs` and the SENTINEL health snapshot derive subsystem states/details
  from real collector states; removed the stale duplicate `forensic-evidence = not-implemented
  | Phase 12` and `response-enforcement = not-implemented | Phase 13` lines.
- `tixsec network devices` command added; `tixsec update` now performs the native upgrade
  path instead of returning "not implemented"; `tixsec incident show <missing>` returns a
  clear "incident … was not found" error; `tixsec protect network verify` prints one clean
  status line.
