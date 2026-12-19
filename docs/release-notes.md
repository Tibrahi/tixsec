# TIXSEC 0.1.13 Release Notes

## PAM authentication reliability and terminal history table

- Operator authentication now uses an installed OS PAM service instead of assuming a
  `/etc/pam.d/tixsec` file exists. It checks for `tixsec` first when configured, then falls back
  to standard services such as `sudo`, `su`, and `login`.
- PAM failures now report the account, selected service, exact PAM message, and status code
  instead of the generic `operating-system credential verification failed` text.
- This fixes every command using native owner/operator authentication, including
  `tixsec operator verify`, protected-folder delete/unlock, network block/unblock, and
  process containment/release when operator authentication is enabled.
- `tixsec history N` now renders one complete width-aware terminal table with Record, Time,
  Action, Who/Where, and Result columns; wider terminals add separate Type, Who, and Where
  columns.

# TIXSEC 0.1.12 Release Notes

## Action-only history and truthful overview charts

- History and Activity now show recorded actions only: process starts, authentication, file
  changes, denied network policy actions, enforcement, and meaningful device changes.
  Process disappearances, detection duplicates, collector health checks, correlations, and
  internal monitoring notes remain in their dedicated views.
- Replaced privilege-transition false positives. TIXSEC now reports a privilege transition only
  when the same process instance changes real/effective UID between checks, not when a new
  setuid process such as `sudo` or `fusermount3` starts.
- SENTINEL startup removes legacy `TIXSEC-PRIV-002` incidents that were created by the old
  setuid-process scan, while preserving the original event evidence.
- Removed horizontal progress bars from the dashboard. Monitoring health uses round status
  indicators, Profile capability bars use ring gauges, and activity charts render real bars
  without full-height progress tracks.

# TIXSEC 0.1.11 Release Notes

## Simulation and production dashboard consistency

- Fixed the graphical dashboard reading `<isolated-root>/events/events.log` instead of the
  active test session's actual `runtime/test-session/events.log` path. Simulated sign-in,
  file, alert, and incident records now appear in the dashboard while simulation mode is active.
- Overview panels now label data by source: live production protection, engine, monitoring
  health, and monitoring limits are explicitly marked **LIVE**, while activity, alerts,
  incidents, and history are explicitly marked **SIMULATED**.
- Empty simulation views now explain that production records are hidden and show the exact
  `tixsec test stop` command for returning to production history.
- Accepted simulated sign-ins now display as **Sign-in succeeded** instead of an unknown result.

# TIXSEC 0.1.10 Release Notes

## Visible terminal process activity

- Process starts and disappearances captured by SENTINEL are included in the shared activity
  feed, `tixsec history`, `tixsec activity`, and the graphical dashboard History view instead
  of being stored but hidden.
- Started processes use the explicit title **Process started**. Disappearances remain labeled
  as **Process no longer visible** because snapshot absence is not termination proof.
- Noisy first-snapshot discovery and parent-relationship records remain available in
  `tixsec process history` without crowding the main activity feed.
- TIXSEC records process executable paths and lifecycle observations; it does not record shell
  command arguments or keystrokes. Short-lived processes can still fall between `/proc`
  snapshots and remain covered by the reported monitoring gap.

## Authenticated protected-folder deletion

- `tixsec mkdir` now records a registry of TIXSEC-created folders. Only those folders can be
  removed with `tixsec del dir <name>`; arbitrary protected baselines are refused.
- Folder deletion requires the exact confirmation phrase `delete folder <name>`, followed by
  one native device-owner credential verification. A wrong phrase or password fails immediately
  with no retry loop.
- Deletion is transactional: the folder is staged, monitoring records are updated, and any
  failure restores the folder, configuration, baseline, and registry.
- If the operating system reports the folder busy, TIXSEC records a deletion lock and raises a
  dashboard popup with the exact cause and unlock command. `tixsec unlock dir <name>` clears
  that lock only after device-owner authentication.
- TIXSEC does not force-close applications or break operating-system file locks. Close the
  application using the folder, clear the TIXSEC lock, then retry deletion.

# TIXSEC 0.1.8 Release Notes

## Recoverable Linux service startup

- Installation now reloads systemd's unit configuration once, clears TIXSEC's failed
  start-limit state, then requests the service restart in sequence.
- SENTINEL systemd units now bound automatic retries to five starts per 60 seconds to prevent
  persistent restart storms when executable or state paths are missing.
- Startup timeouts now include the last SENTINEL identity/health observation. Rollback removes
  a stopped, TIXSEC-managed orphan unit only when the prior install had no service binary.
- Saved-archive install examples use temporary `sudo env` assignments and explain that no
  permanent environment setup is required.

# TIXSEC 0.1.7 Release Notes

## Honest installation status and simulation visibility

- System installation reports now describe verified installed/enabled state, including on
  idempotent reinstalls, rather than whether each file changed in that run. Degraded installs
  list failed protection gates and preserved pre-existing event records.
- Linux service installation performs one acknowledged system-manager reload, clears only the
  TIXSEC unit's prior start-limit failure, then restarts and verifies SENTINEL. The unit now
  caps automatic retries, and startup timeout errors include the last health/identity reason.
- Unprivileged test sessions for system-wide installs are discoverable by the dashboard.
  Their events, alerts, and incidents are explicitly labeled **SIMULATION** and remain
  separate from production evidence.
- Port-scan findings now require directly process-attributed pending TCP connection attempts;
  established browser connections and unattributed system-wide socket sets no longer trigger
  the scan rule.
- Evidence-chain full and incremental updates now serialize against the same file lock and
  reconcile concurrent writers, preventing duplicate chain records from SENTINEL and CLI
  activity racing.
- Beaconing detection now counts newly appearing, directly attributed TCP connections rather
  than repeated snapshots of one long-lived connection.
- Starting a test after a completed/logged-out session creates a fresh isolated session.

# TIXSEC 0.1.6 Release Notes

## Local time, live history, and home-directory monitoring

- GUI and terminal history now display timestamps in the system local timezone instead of
  UTC. Detail views include the local UTC offset.
- Dashboard incremental refresh now tracks the last event sequence and resets its cache when
  the event store is cleared or truncated, so new actions and folder creations appear
  immediately without stale carried-over events.
- History rows now show a second line with the affected resource path, and protected
  workspace actions have explicit titles: **Protected folder created** and **Protected file
  created**.
- The systemd unit now uses `ProtectHome=read-only` instead of `ProtectHome=true`. The engine
  can read and monitor protected folders under `/home` without being able to modify them,
  fixing false “file deletion observed” events for existing home directories.

# TIXSEC 0.1.5 Release Notes

## System-bus installation reliability and protected workspace permissions

- Systemd manager operations now use the standard system D-Bus with `Hello` first and fall
  back to the private socket only if the system bus is unavailable. This avoids the
  private-socket reply drop observed during systemd 261 reload/restart calls.
- `connect_manager()` is used for install, uninstall, and rollback, so the installer no
  longer depends on the private-socket method-reply path.
- Non-root writes to `/var/lib/tixsec` now fail before touching disk with an exact
  root-management message and recovery instruction instead of a raw permission error.
- `tixsec mkdir` and `tixsec mkfile` validate write authority before creating the target,
  preventing partial folder/file creation on permission failure.
- When run with `sudo`, protected workspace paths resolve against the invoking user's home
  directory instead of `/root`.
- Added live tests for system-bus `ReloadOrRestartUnit` and the production
  `connect_manager()` path.

# TIXSEC 0.1.4 Release Notes

## Installer safety and systemd verification

- Installation now verifies that systemd is the active PID 1 service manager and that
  `/run/systemd/system` and `/run/systemd/private` exist before modifying any system files.
- Failed installations take a filesystem and service snapshot first and roll back changed
  binaries, compatibility links, unit files, enablement links, and newly created state.
- Rollback restores a previously running TIXSEC service with the prior binary and unit, and
  avoids any systemd operation when installation failed before the service step.
- Compatibility links now refuse to overwrite an existing non-symlink file.
- Unit-file replacement, service enablement, binary replacement, and state initialization
  are idempotent for reinstalls and upgrades.
- Systemd manager errors and timeout diagnostics identify the exact operation and failure.

# TIXSEC 0.1.3 Release Notes

## Systemd installation reliability

- Installation now uses systemd's `ReloadOrRestartUnit` manager method instead of a separate
  `Reload` plus `RestartUnit` sequence. This reloads the updated unit file and restarts the
  service in one confirmed D-Bus call.
- The native systemd client no longer waits on the private-socket `Reload` reply path that
  systemd 261 drops after reloading. Uninstall uses a no-reply reload request.
- Verified against a live user systemd manager: `ReloadOrRestartUnit` returns a normal reply
  and restarts a running service with a new PID.

# TIXSEC 0.1.2 Release Notes

## Upgrade and cross-platform fixes

- Machine profiles are now migrated across versions instead of rejecting an existing
  profile when `product_version` differs from the running binary. Installation and status
  preserve `profile_created_unix` while rewriting the profile for the current version.
- Profile validation errors now include the exact stored value and expected value for
  format, product name, engine name, installation state, architecture, and timestamps.
- Platform naming and update errors are no longer hardcoded to Linux. Unsupported update
  platforms report the exact platform name and release URL, and the shell installer reports
  the correct platform installer for macOS and Windows.
- The release packaging script derives the platform asset name from the host OS instead of
  hardcoding `linux`.
- The installer verifies that `/usr/local/bin/tixsec` exists after installation and reports
  the exact missing-command cause if it does not.

# TIXSEC 0.1.1 Release Notes

## Installer and production hardening

- Native systemd D-Bus calls now use a 30-second timeout with explicit operation names and
  timeout diagnostics. Service start verification uses the same 30-second window.
- System state permissions are applied exactly and are independent of umask. Legacy
  root-only state files are relaxed on install and again at SENTINEL startup so normal-user
  status commands can read health and evidence metadata.
- Non-root commands no longer attempt to change permissions on root-owned system state.
- The one-command installer now supports saved archives through
  `sudo bash install tixsec /path/to/tixsec-linux-x86_64.tar` or `TIXSEC_ARCHIVE`.
- Checksum verification compares the actual archive hash instead of relying on the filename
  inside the checksum file, and extraction uses `--no-same-owner` with a regular-file check.
- System installation adds a managed `/usr/bin/tixsec` compatibility link so `tixsec` and
  `sudo tixsec` resolve consistently. Uninstall removes the managed link.
- Error messages now use the installed absolute path when sudo's secure PATH does not include
  `/usr/local/bin`.

## Dashboard and documentation

- Native dashboard cards and panels now use a shared box model for margins, horizontal and
  vertical padding, radii, shadows, and control spacing.
- GitHub-facing documentation is reorganized into **General**, **Installation**, **Commands**,
  and **Security**, with a root [SECURITY.md](../SECURITY.md) policy.

# TIXSEC 0.1.0 Release Notes

## Included

- Native Rust foundation with zero third-party crates
- Independent SENTINEL background engine
- Linux process, network, file, and authentication observation
- Persistent SHA-256 event storage and evidence chain
- Deterministic detection and evidence-backed correlation
- Incident reconstruction and lifecycle management
- Authorized reversible process containment
- Native X11 dashboard and complete terminal administration
- Native release packaging via `tixsec package`

## Important

This release is not a complete production protection release. Protection reports `DEGRADED`, and privileged service installation/reboot validation remains outstanding.

## Hardening update (responsive UI and domain completion)

- Responsive native X11 dashboard with automatic screen-size/DPI layout, live resize,
  scrolling, and richer data visualisation (rings, health bars, donut chart, 24-hour bars).
- Isolated simulation sessions: `test login`, `test file`, `test logout`, `test stop`,
  `test show`, and dashboard `SIMULATION` banner; production records are never modified.
- New protection commands: `protect`, `monitor`, `attempts`, `logs`, `install`, `block`,
  `unblock`, `network blocks`, `maintenance compact`, `test evaluate`.
- New deterministic protection modules: file baselines, malicious-file inspection, backup
  verification, attempt analysis, privilege-change monitoring, memory/system monitoring,
  startup integrity, removable-media monitoring, UDP/counters, passive device discovery,
  network configuration baseline, port-scan/beaconing/volume rules, reversible netlink
  network blocking.
- Storage hardening: integrity stores, recovery checkpoints, retention compaction with
  evidence-chain compatibility, and `flock`-serialised event appends.
- Deterministic evaluation harness (`tixsec test evaluate`): 20 attack and 5 benign control
  scenarios with detection, false-positive, response accuracy, and resource metrics.

Still pending: Windows/macOS support, PAM/OS operator re-authentication, logind D-Bus signal
subscription, and privileged systemd/reboot validation. Protection state is computed from mandatory gates (`ACTIVE` when all pass, otherwise `DEGRADED`).

## Phase 19 update (operator auth, lifecycle signals, cross-platform foundation)

- Native OS operator re-authentication (PAM on Linux/macOS, `LogonUserW` on Windows) with
  `tixsec protect auth on|off` and `tixsec operator verify`; sensitive actions are gated when
  enabled.
- Native logind D-Bus signal monitor for suspend/resume and session lock/unlock with
  clock-gap/session-file fallback; fixed D-Bus string body encoding.
- Cross-platform platform layer (`src/platform`) with Windows/macOS native probe modules;
  `cargo check` passes for Linux, Windows x86_64, and macOS x86_64/aarch64.
- Windows PowerShell and macOS shell installers; `tixsec platform` capability status.
- Remaining: Windows/macOS collector and GUI runtime wiring, privileged systemd/reboot
  validation, interactive PAM verification session.

## Phase 20 update (truthful ACTIVE gating and GUI parity)

- Deterministic protection-gate engine: `ACTIVE` only when installation/policies are valid,
  the engine runs, deployment is privileged, protection is enabled, all four domain
  collectors are operational, and evidence is valid; otherwise `DEGRADED` with exact reasons.
- `tixsec protect gates` and status/dashboard gate summaries.
- Network block verification now uses a native route-table dump; block/unblock live-verified
  in an isolated namespace.
- Native Win32 GDI and Cocoa/CoreGraphics dashboards added and compile-verified for Windows
  x86_64 and macOS x86_64/aarch64.

## Phase 22 update (native dashboard relayout, hidden sign-in test, system deployment)

- Native GUI box-model relayout: Overview panels size to content (all 4 collectors, 3 alerts,
  full activity donut/legend/24-hour chart, wrapped monitoring limits), compact History and
  Incident details, full Profile and Settings rows, DPI-aware stat cards, 92% initial window,
  and responsive capture at 1366×768, 1024×768, 800×600, and 1920×1080.
- `tixsec test login` now hides both username and password input, shows no default username,
  compares the entered username with local device accounts, and verifies credentials through
  PAM / `LogonUserW`; simulation stays isolated in a runtime directory when a system install
  is active.
- `sudo tixsec install` installs `/usr/local/sbin/tixsec`, `/usr/local/bin/tixsec`, the
  systemd unit, and readable `/var/lib/tixsec` state; `sudo tixsec uninstall` removes the
  service, binaries, system state, and invoking user's local TIXSEC files.

## Phase 23 update (publish, download, and update)

- Stable release assets `tixsec-linux-x86_64.tar`, `tixsec-linux-aarch64.tar` and `.sha256`
  checksums, produced by `scripts/publish-release.sh` and the GitHub Actions release workflow.
- One-command installer `install` / `scripts/install-release.sh` for
  `curl -fsSL https://raw.githubusercontent.com/Tibrahi/tixsec/main/install | sudo bash -s tixsec`.
- `tixsec update` and `tixsec update --check` download the latest published release with
  `curl`/`wget`, verify SHA-256, extract the binary with the native USTAR reader, compare
  versions, install, and restart the service. `TIXSEC_UPDATE_URL` overrides the release base
  URL for mirrors or local testing.
