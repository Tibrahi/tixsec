# TIXSEC Known Limitations

- Process and network observation are snapshot-based; short-lived activity can be missed.
- Linux process-connector support is detected but event ingestion is not active.
- Authentication text parsing supports OpenSSH `sshd`; binary `wtmp`/`btmp` ingestion starts from the latest 16 records.
- Network policy evaluation is observation-only. Response actions are limited to explicitly
  approved reversible process containment and a verified single-address blackhole route; this
  is not a stateful firewall or general full-device control.
- Native GUI targets X11/XWayland and is read-only.
- A local evidence chain cannot resist unrestricted root compromise.
- Fresh-install, reboot-persistence, and rollback behavior require host-level verification on
  the target Linux distribution; unit tests alone cannot establish deployment state.
- Protection is computed from mandatory gates: `ACTIVE` when all pass, otherwise `DEGRADED` with the failing gate reasons shown by `tixsec protect gates`. A running SENTINEL process alone does not mean protection is active.

## Updated limitations after the responsive and domain-hardening pass

- The native GUI targets X11/XWayland. Wayland-native rendering is still not implemented.
- Windows and macOS modules have not received full runtime validation; platform-specific
  collectors and GUI features may be marked pending.
- Protection is not guaranteed to be `ACTIVE`; each failed mandatory gate blocks the active
  state and must be resolved on the target machine.
- Native operator authentication (PAM, `LogonUserW`, macOS Authorization Services) is not wired yet; sensitive actions still rely on explicit `--yes` approval and policy checks.
- OS suspend/resume is detected from `CLOCK_BOOTTIME` vs `CLOCK_MONOTONIC` gaps and session lock state from readable `/run/systemd/sessions` files. Direct logind D-Bus signal subscription is not implemented yet.
- Passive network device discovery only sees devices in the local ARP/neighbor cache; no active probing is performed.
- Network blocking uses a native netlink blackhole route (`RTN_BLACKHOLE`), which requires root/CAP_NET_ADMIN and blocks traffic to that remote address but is not a stateful firewall for spoofed inbound traffic to listening services. It could not be live-tested in the sandboxed session.
- Memory pressure (90%) and process count (800) thresholds are fixed defaults in this pass.
- Startup baselines are capped at 400 entries and hash readable files up to 256 MB; unreadable `/boot` files are skipped and reported as gaps.
- File access monitoring is opt-in (`monitor_file_access = false` by default) to keep resource use and privacy minimal.
- Retention compaction archives pruned event lines under `events/archive/` and writes a retention header; the evidence chain retains the full history, and verification matches retained events from the retention start sequence.
- The deterministic evaluation suite measures only its own synthetic scenarios; it is a measurement basis, not a guarantee of 95% protection.

## Phase 19 limitations

- Windows/macOS native file/process/network collectors and native GUI are not wired yet;
  `tixsec platform` marks them `pending`.
- Windows service installation and macOS launchd installation are compile-checked only.
- Operator authentication via PAM was validated for library availability and non-interactive
  error handling; interactive password verification requires a real user password session.
- The logind D-Bus monitor was validated against the local system bus outside the sandbox;
  inside restricted sandboxes the engine reports the logind gap and falls back to clock-gap
  and session-file polling.

## Phase 20 limitations

- `ACTIVE` requires valid installation/policies, a running engine, a verified deployment
  (root, installed systemd service, or a local deployment whose mandatory collectors are all
  operational), `protection_enabled = true`, all four domain collectors operational, and a
  valid evidence chain. Otherwise the state is `DEGRADED` with the exact failing gates.
- Unreadable configured files or privileged-only sources (for example `/etc/shadow` or
  `/var/log/btmp` for a non-root user) are reported as explicit monitoring gaps and remain
  visible in `tixsec gaps`.
- Native Windows/macOS GUI modules and platform probes are compile-verified only; runtime
  validation requires those operating systems.
- Network blocking was verified in an isolated user+network namespace; live host testing
  requires root/CAP_NET_ADMIN.
- Interactive PAM success cannot be automated without the user's OS password; rejection
  behavior was verified.
