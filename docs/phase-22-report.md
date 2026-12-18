# Phase 22 Report — Native Dashboard Relayout, Hidden Sign-in Test, System Deployment

## Scope
1. Re-layout and box-model the native Rust-rendered dashboard (`tixsec gui`) so all pages fit
   cleanly without clipped cards or text.
2. Rework `tixsec test login` so both username and password are hidden while typed, no
   username is pre-filled or displayed, and entered credentials are compared with local device
   accounts and the native OS credential service (PAM / `LogonUserW`).
3. Complete the deployment lifecycle so `sudo tixsec install` and `sudo tixsec uninstall`
   install/remove the system service, binaries, and state as one operation.

## Native dashboard changes
- Box model: consistent card padding, header bands, gaps, and radius across Overview, History,
  Incidents, Profile, and Settings.
- Overview panels now compute their heights from their content: all four collectors are shown
  with progress bars, three recent alerts are shown, Activity Insights shows the donut, legend,
  and 24-hour chart without clipping, and Monitoring Limits wraps every gap with a visible
  "+N more" line when truncated.
- Stat cards scale their height with the detected DPI scale; the Activity card sparkline sits
  beside the value instead of clipping at the bottom.
- History and Incidents details use compact two-column key/value rows so every field fits at
  1366×768; incident rows separate the pill row from the summary line.
- Profile and Settings compute their card heights from their row counts; all 7 system settings
  and all 8 device profile rows are visible.
- Initial window size is 92% of the screen (capped 1440×960); scrollbars remain available when
  content exceeds the viewport at smaller sizes.
- Header pills are measured before the subtitle is drawn, so the subtitle never overlaps the
  status pills.
- GUI theme and device-ID visibility preferences are stored under `~/.config/tixsec` when the
  dashboard reads the system-wide `/var/lib/tixsec` state.

## Test login changes
- Removed the current-account and local-account lists from the header.
- Username and password are both read with terminal echo disabled (Linux/macOS termios,
  Windows console mode) and no default username is shown.
- The entered username is compared with local device accounts (non-Windows) and the OS
  credential service is called directly via `verify_credentials` (PAM on Unix, `LogonUserW`
  on Windows).
- Result boxes report whether the OS accepted or rejected the credentials and whether the
  username matched a local device account, without echoing the username.
- Simulation still writes only to the isolated test session; when a system-wide install is
  active, non-root tests use `$XDG_RUNTIME_DIR/tixsec-test-<uid>` so they never touch
  `/var/lib/tixsec`.

## System deployment changes
- `sudo tixsec install` (and `sudo tixsec install --replace`) installs/updates:
  - `/usr/local/sbin/tixsec` (service binary, 0750)
  - `/usr/local/bin/tixsec` (user CLI, 0755)
  - `/etc/systemd/system/tixsec-sentinel.service` with `UMask=0022`
  - `/var/lib/tixsec` state initialized for the root service
  - enables and restarts the systemd unit and verifies SENTINEL reached a live state
  - stops any previous user-local engine for `SUDO_USER` and removes its local launcher
- `/var/lib/tixsec` directories are 0755 and files 0644 so local users can view the live
  dashboard and `tixsec status` read-only without sudo; writes remain root-only.
- `StatePaths::resolve` prefers `/var/lib/tixsec` for non-root users when a readable system
  install exists; `SentinelSupervisor` verifies the root engine by PID start time when
  `/proc/<pid>/exe` is unreadable.
- `sudo tixsec uninstall` stops and removes the systemd unit, removes both installed binaries,
  removes `/var/lib/tixsec` after marker verification, and cleans up the invoking user's
  `~/.local/state/tixsec`, `~/.local/bin/tixsec`, and `~/.config/tixsec`.
- Non-root `tixsec uninstall` reports that the system-wide installation must be removed with
  `sudo tixsec uninstall`.

## Validation
- `cargo fmt --check` — pass.
- `cargo test` — 124 unit tests and 23 integration tests pass (1 ignored network test).
- Cross-target `cargo check` — `x86_64-pc-windows-gnu`, `x86_64-apple-darwin`,
  `aarch64-apple-darwin` all pass.
- Native GUI visually captured under Xvfb at 1366×768 (all five pages), 1024×768, and 800×600.
- `tixsec test login` exercised through a PTY: username/password echo disabled, no default
  username shown, local-account comparison and OS rejection reported truthfully for both an
  existing local account and a non-existent username.
- `sudo tixsec install` / `uninstall` require real root; unit definition, mode helpers, and
  command guards are covered by tests, while the live privileged deployment remains to be
  run by the device owner with sudo.
