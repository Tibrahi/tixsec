# Phase 14 Engineering Report

## Implemented

- Native graphical TIXSEC dashboard.
- Direct X11 protocol implementation using Rust standard-library Unix sockets.
- No GUI framework, no third-party Rust crates, and no external UI library.
- X11 authentication support through `MIT-MAGIC-COOKIE-1` / `.Xauthority`.
- Native window creation, title, close protocol, color allocation, font loading, drawing, and event handling.
- Read-only dashboard with live refresh.
- Displays actual TIXSEC data:
  - Protection state
  - SENTINEL running state and reason
  - Event count
  - Alert count
  - Incident count
  - Collector states and observation counts
  - Recent alerts
  - Monitoring gaps
- Dashboard runs independently of SENTINEL lifecycle and never starts/stops or enforces anything.
- Close controls:
  - `q`
  - `Esc`
  - window close message
- Terminal launch commands:
  - `tixsec gui`
  - `tixsec desktop`

## Validation

```text
cargo fmt --check
cargo test
cargo build --release
```

Results:

```text
54 unit tests passed
20 integration tests passed
3 environment-dependent tests ignored
0 failures
```

The native dashboard was launched against an isolated Xvfb display and captured for visual inspection. The rendered dashboard showed live TIXSEC status, collector health, event counts, monitoring gaps, and empty alert/incident state from the real local state directory.

## Limitations

- The native desktop implementation currently targets X11.
- Wayland-native rendering is not implemented; XWayland may be used by the desktop environment.
- The dashboard is read-only. Administrative actions remain in the terminal until Phase 15.
- The core X11 font is monospaced and intentionally simple.
- Long monitoring-gap text is truncated in the dashboard panel; full text remains available through terminal commands.
- Protection remains `DEGRADED`.

## Acceptance

**Phase 14 accepted for a native read-only X11 dashboard displaying real TIXSEC data.**

## Update

The native dashboard was later upgraded to use an embedded Roboto bitmap atlas generated from Google Fonts, the original animated TIXSEC GIF logo, dark/light themes, and Overview, Activity, Profile, and Settings pages. Profile data is fetched from the live device rather than from sample values.
