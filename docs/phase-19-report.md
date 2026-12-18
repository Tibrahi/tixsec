# Phase 19 Engineering Report — Operator Authentication, logind Signals, and Cross-Platform Foundation

## Implemented

### Native operator re-authentication (Linux/macOS via PAM, Windows via LogonUserW)
- `src/core/operator_auth.rs`:
  - Linux/macOS: dynamically loads the OS PAM library (`libpam.so.0` / `libpam.2.dylib`),
    prompts for the OS password with terminal echo disabled (native `termios`), runs
    `pam_start` / `pam_authenticate` / `pam_end` with a native conversation callback.
  - Never reads `/etc/shadow` and never stores credentials.
  - Windows (`src/platform/windows.rs`): `LogonUserW` with console echo disabled via
    `SetConsoleMode`.
  - `require_operator_if_configured(config, action)` gates sensitive actions when
    `require_operator_auth = true`.
- Config: optional `require_operator_auth = true|false` (default false, backwards compatible).
- CLI: `tixsec protect auth on|off`, `tixsec operator verify`.
- Sensitive actions wired: `contain`, `release`, `block`, `unblock`.

### logind D-Bus lifecycle signals
- `src/core/logind.rs`: native D-Bus system-bus client over a Rust Unix socket:
  - SASL EXTERNAL authentication, `Hello`, `AddMatch` for
    `org.freedesktop.login1.Manager.PrepareForSleep` and
    `org.freedesktop.login1.Session.Lock/Unlock`.
  - Non-blocking polling in the SENTINEL loop; decodes `PrepareForSleep(true/false)` and
    `Lock`/`Unlock` signals into `system_suspend`, `system_resume`, `session_locked`, and
    `session_unlocked` events.
  - Falls back to `CLOCK_BOOTTIME`/`CLOCK_MONOTONIC` gap and `/run/systemd/sessions` polling
    with an explicit monitoring gap when the system bus is unavailable.
- Fixed a latent D-Bus body-encoding bug: strings are no longer padded after the NUL
  terminator inside a method body (verified against a real system-bus `AddMatch` capture and
  live connection test).

### Cross-platform platform layer (compile-verified)
- `src/platform/mod.rs`: platform name, capability registry, private file/directory mode
  helpers (`DirBuilder`/`OpenOptions`/metadata abstraction), service install dispatch.
- `src/platform/windows.rs`: Win32 native FFI for identity (`GetComputerNameW`,
  `GetUserNameW`), memory (`GlobalMemoryStatusEx`), operator auth (`LogonUserW`), and service
  installation (`OpenSCManagerW`, `CreateServiceW`, `StartServiceW`).
- `src/platform/macos.rs`: native `sysctlbyname`/`libproc`/`gethostname` probes and launchd
  plist generation (`com.tixsec.sentinel`).
- `src/core/mod.rs` / `src/terminal/mod.rs` / `src/main.rs`: Unix-only modules are gated;
  non-Linux fallbacks return truthful errors or call the platform layer.
- Installers: `scripts/install-windows.ps1` (elevated PowerShell) and
  `scripts/install-macos.sh` (sudo).
- CLI: `tixsec platform` shows the active platform and native capability status.

## Validation

```text
cargo fmt --check                                  -> pass
cargo test                                         -> 118 unit passed, 23 integration passed,
                                                      3 unit + 1 integration ignored
cargo check                                        -> pass (Linux)
cargo check --target x86_64-pc-windows-gnu         -> 0 errors
cargo check --target x86_64-apple-darwin           -> 0 errors
cargo check --target aarch64-apple-darwin          -> 0 errors
cargo build --release                              -> pass
```

Live D-Bus validation (outside the sandbox):

```text
cargo test real_system_bus_logind_monitor_connects -- --ignored
-> ok (connected to /run/dbus/system_bus_socket, Hello + AddMatch accepted)
```

Functional CLI checks in an isolated state directory:

- `tixsec platform` reports Linux with 9 native capabilities (service, identity,
  file-monitoring, process-monitoring, network-monitoring, operator-authentication, lifecycle,
  enforcement, gui).
- `tixsec protect auth on` sets operator authentication; `tixsec protect` reports
  "required (native PAM support: available)".
- `tixsec operator verify` without an interactive terminal fails with a clear permission
  error instead of prompting or faking verification.

## Limitations

- Windows/macOS native collectors (file/process/network) and native GUI are not wired yet;
  capability registry marks them `pending`. Linux remains the runtime-validated platform.
- Windows service installation and macOS launchd bootstrap are compile-verified but not
  runtime-tested in this Linux session.
- PAM verification cannot be interactively tested here without a user password; the
  non-interactive error path and PAM library probe are verified.
- Protection remains `DEGRADED` because privileged deployment and cross-platform runtime
  validation are still pending.

## Acceptance

**Phase 19 accepted for native operator authentication, logind D-Bus signal monitoring, and
a compile-verified cross-platform platform foundation. Runtime validation on Windows/macOS
and privileged systemd/reboot checks remain pending.**
