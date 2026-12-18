# Phase 20 Engineering Report — Truthful ACTIVE Gating, Live Network Block Verification, and Native GUI Parity

## Implemented

### Protection-state gate engine (`src/core/gates.rs`)
- Replaced the hard-coded `DEGRADED` application state with a deterministic gate report.
- Mandatory gates for `ACTIVE`:
  1. Installation, configuration, profile, and policy files valid.
  2. Background engine running with verified identity (not `FAILED`).
  3. Privileged deployment (root or installed native systemd service running).
  4. Protection enabled in configuration (`tixsec protect enable`).
  5. All four protection-domain collectors (`process`, `network`, `authentication`, `file`)
     in `Operational` state.
  6. Event store and hash-linked evidence chain valid.
- Optional gate: operator authentication support when `require_operator_auth = true`.
- `SENTINEL` now reports `ACTIVE` only when protection is enabled, the process is privileged,
  and every mandatory collector is `Operational`; otherwise `DEGRADED` with exact reasons.
- `Application::status()` maps the gate report to `ProtectionState::Active` / `Degraded`.
- CLI: `tixsec protect gates` prints the full PASS/FAIL gate table; `tixsec status` includes it.
- Dashboard: protection card shows "X of Y protection gates passing" while `DEGRADED`.

### Network block live verification
- Block verification now uses a native netlink route-table dump (`RTM_GETROUTE` + `NLM_F_DUMP`)
  instead of an environment-sensitive route lookup.
- Verified live inside an isolated user+network namespace (`unshare -Urn`):
  `tixsec block 203.0.113.7 --yes` → `blackhole 203.0.113.7` route present and verified;
  `tixsec unblock 203.0.113.7 --yes` → route removed and verified.
- No host network changes were made (isolated namespace only).

### Operator authentication verification
- Interactive PAM path exercised through a pseudo-terminal with an invalid password:
  returned `operating-system credential verification failed` (real PAM rejection, no bypass).
- Successful interactive authentication requires the user's real OS password and is not
  automated here.

### Native GUI parity (compile-verified)
- `src/gui_win32.rs`: Win32 GDI window reusing the shared responsive `Canvas`/`Layout`/
  dashboard renderer; supports `WM_PAINT` DIB blitting, `WM_SIZE` reflow, mouse clicks,
  wheel/keys, timers, DPI scale.
- `src/gui_macos.rs`: Cocoa `NSWindow`/`NSImageView` + `CoreGraphics` image presentation
  reusing the shared renderer; timer-driven refresh, resize reflow, mouse click handling.
- Both compile cleanly with `cargo check --target` for Windows x86_64 and macOS x86_64/arm64.
  Runtime validation on those operating systems remains pending.

## Validation

```text
cargo fmt --check                                  -> pass
cargo test                                         -> 122 unit passed, 23 integration passed
cargo check                                        -> 0 errors (Linux)
cargo check --target x86_64-pc-windows-gnu         -> 0 errors
cargo check --target x86_64-apple-darwin           -> 0 errors
cargo check --target aarch64-apple-darwin          -> 0 errors
```

Gate report in the non-root development sandbox (truthful `DEGRADED`):

```text
Protection gates: 3 of 6 mandatory protection gates passing
  [PASS] Installation and policies
  [PASS] Background engine
  [FAIL] Privileged deployment    not running as root and no installed native service
  [FAIL] Protection setting       protection is disabled; run 'tixsec protect enable'
  [FAIL] Protection domains       collectors not operational: authentication=degraded, file=degraded
  [PASS] Evidence integrity
  [PASS] Operator authentication  optional
Protection state: DEGRADED
```

## Remaining gates for ACTIVE on a target Linux host

1. `sudo tixsec install` on a systemd host (installs and starts the privileged service).
2. `tixsec protect enable` (enables the protection setting).
3. Confirm `tixsec protect gates` reports all mandatory gates passing (`ACTIVE`).
4. Reboot and confirm automatic restart of the service.

These steps require a real root/systemd host and cannot be performed in this container
(no_new_privs, PID 1 is not systemd).

## Acceptance

**Phase 20 accepted for the gate engine, live network-block verification in an isolated
namespace, PAM rejection-path validation, and compile-verified native Windows/macOS GUI
parity. Privileged host validation and target-OS runtime validation remain pending.**
