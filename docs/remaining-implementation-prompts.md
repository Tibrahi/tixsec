# TixSec — Remaining-Build Prompt Pack

> **Implementation status (updated):** Prompts 1–9 and 12 have been implemented for Linux
> in the repository (responsive GUI/terminal, test-session isolation, storage completion,
> file/device/network domain completion, lifecycle checks, CLI completion, evaluation
> harness, and documentation/traceability). Prompts 10–11 (Windows/macOS platform layer and
> native GUI parity) remain future work, along with PAM/OS operator re-authentication,
> logind D-Bus signal subscription, and privileged systemd/reboot validation. See
> `docs/phase-18-report.md` for verification evidence.

This document contains the complete set of implementation prompts required to bring the
current TixSec codebase (Linux Phases 0–17) to full alignment with `new.md`, including
**automatic screen-size responsive** GUI and terminal dashboards.

**Baseline verified from the repository:**
- Native Rust, zero third-party crates (`Cargo.toml` `[dependencies]` is empty).
- Implemented: SENTINEL engine, Linux process/network/auth/file collectors, SHA-256 event
  store, deterministic detection rules (`TIXSEC-AUTH-001`, `FILE-001`, `NET-001`, `PROC-001`),
  correlation, incidents, hash-linked evidence chain + export, reversible process containment
  (`SIGSTOP`/`SIGCONT`), systemd D-Bus service integration, native X11 GUI (fixed 1200×720),
  terminal administration, self-tests, USTAR packaging, local test commands.
- Known gaps vs `new.md`: responsive GUI/terminal, test-mode isolation, storage baselines /
  retention / recovery / attempt history, full File/Device/Network protection capabilities,
  OS lifecycle events, missing CLI commands (`install`, `protect`, `monitor`, `attempts`,
  `logs`, `test logout`, `test stop`), 95% measurement harness, Windows/macOS support,
  ACTIVE-state gating.

**How to use:**
1. Run the prompts in order. Each prompt is self-contained and can be pasted into a fresh
   coding session; it assumes the repository at `/run/media/ibrahim/Cracker/tixsec`.
2. Every prompt begins with the **Global Rules** block — keep it verbatim when pasting.
3. Do not skip the verification section of any prompt. Never claim a platform, capability,
   or protection state that was not actually verified.

---

## GLOBAL RULES (include at the top of every prompt)

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.

Read /run/media/ibrahim/Cracker/tixsec/new.md completely first — it is the authoritative
system objective and boundary. Then read README.md, docs/architecture.md,
docs/capability-assessment.md, docs/requirement-traceability.md, docs/known-limitations.md,
docs/system-guide.md, and the latest docs/phase-*-report.md. Inspect the actual source under
src/ before editing. In this workspace `rg` is unavailable: use `grep` and `find`.

Non-negotiable constraints (from new.md and README):
- All application logic is native Rust using only the Rust standard library. Keep
  `[dependencies]` in Cargo.toml empty. No third-party crates, no frameworks, no external
  database, no AI/ML, no cloud service, no account system, no telemetry, no internet
  dependency for core protection.
- Device-local storage only. Use the existing private atomic write helpers in
  src/core/storage.rs (0700 directories, 0600 files, symlink rejection, fsync).
- Use native OS interfaces. Never invoke helper commands for system integration (the
  existing systemd integration uses a native D-Bus client in src/core/dbus.rs). If an
  OS-provided system library must be linked for native authentication, document it
  explicitly, link only the OS library, and never bundle third-party code.
- Truthfulness: never fabricate events, users, detections, incidents, scores, or live
  results. Never claim ACTIVE protection, root validation, reboot validation, cross-platform
  validation, or 95% protection unless it was actually verified in this session. Report
  explicit monitoring gaps instead of hiding them.
- Testing mode must never write simulated events into production records or apply simulated
  attacks to the real operating system.
- Preserve existing state formats where possible; any new on-disk format must be versioned
  (e.g. `tixsec-<name>-v1`), integrity-checked, atomically written, and crash-recoverable.
- Keep resource usage minimal: bounded queues, bounded memory, no busy loops, rate-limit
  repetitive events, avoid rewriting files every tick.
- Add unit and integration tests for every new behavior. Run:
    cargo fmt --check
    cargo test
    cargo build --release
  (If a newer Cargo generated a Cargo.lock v4, remove Cargo.lock before building with older
  toolchains, as scripts/install-local.sh already does.)
- End every task with a truthful report separating: (1) implemented, (2) verified with the
  exact commands/output, (3) unverified / environment-dependent / documented gaps.
```

---

## PROMPT 0 — MASTER PROMPT (single-session full build)

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

Objective: implement everything remaining so the system matches new.md, in this order:
1. Responsive GUI and terminal dashboard (auto screen size and resize).
2. Test-mode simulation architecture (tixsec test login / test logout / test stop).
3. Storage engine completion (baselines, attempt history, recovery info, retention,
   crash recovery, integrity).
4. File and Folder Protection completion (baselines, directory protection, access
   monitoring, malicious file identification, deletion detection, backup integrity).
5. Device Protection completion (owner recognition, process events, access monitoring,
   credential abuse / changing-username attempts, privilege-change detection, memory and
   system activity monitoring, startup integrity, unauthorized device activity).
6. Network Protection completion (UDP + counters, suspicious connection rules, passive
   device discovery, network configuration monitoring, deterministic anomaly rules,
   reversible network blocking).
7. OS lifecycle (lock/unlock, sleep/hibernation/resume, shutdown/restart) and central
   engine coordination with truthful ACTIVE/DEGRADED gating.
8. CLI completion: install, uninstall, status, profile, protect, monitor, incidents,
   attempts, logs, test, test login, test logout, test stop, dashboard — all real.
9. 95% protection objective measurement harness (deterministic attack suite + metrics).
10. Cross-platform platform layer and Windows/macOS core implementation.
11. Native Windows/macOS GUI parity.
12. Final documentation, traceability, and verification.

Before coding: write a requirement-to-code map (new.md section -> module/file -> test ->
current status) and keep it updated. Implement one phase at a time, run the full test
suite after each phase, and do not start the next phase until the previous one compiles,
passes tests, and is truthfully documented. Do not claim success for anything you could
not run in this environment; list it as pending verification.
```

---

## PROMPT 1 — RESPONSIVE GUI & TERMINAL DASHBOARD (AUTO SCREEN SIZE)

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Make `tixsec gui` (native X11/XWayland dashboard) automatically adapt to any screen size,
DPI, and live window resizing, and make `tixsec dashboard` (terminal dashboard) adapt to
terminal width. The dashboard must remain read-only, must show only real TIXSEC data, and
must keep all existing features (5 pages, dark/light theme, GIF logo animation, Font Awesome
icons, device-ID privacy toggle, 2-second refresh, keyboard and mouse controls).

CURRENT CODE FACTS (verified)
- src/gui.rs:
  - `parse_display_info(response)` parses the X11 setup reply. The screen structure starts at
    `screens_start` and currently extracts root_window (+0), black_pixel (+12),
    root_visual (+32), root_depth (+38), allowed depths (+39). It IGNORES the screen pixel
    dimensions at `screens_start + 20` (width u16 LE), `+22` (height u16 LE) and the
    millimetre dimensions at `+24` (width mm u16 LE), `+26` (height mm u16 LE).
  - `X11Connection::connect` allocates `Canvas::new(WIDTH, HEIGHT)` with fixed constants from
    src/gui/dashboard.rs (`WIDTH = 1200`, `HEIGHT = 720`), creates the window with those
    fixed dimensions, and sets event mask `0x20000` (StructureNotifyMask) — so
    ConfigureNotify (event type 22) is already delivered, but `run_dashboard` does not
    handle it. `run_dashboard` handles event 12 (Expose), 2 (KeyPress), 4 (ButtonPress),
    17/33 (exit).
  - `redraw_all()` calls `put_image(0, 0, WIDTH, HEIGHT)` with fixed dimensions.
  - `render_logo_region` draws the 64x64 decoded GIF at fixed LOGO_X/LOGO_Y/LOGO_SIZE.
- src/gui/dashboard.rs:
  - Fixed constants `WIDTH`, `HEIGHT`, `LOGO_X`, `LOGO_Y`, `LOGO_SIZE`, `LOGO_BADGE_PAD`.
  - Fixed hitbox functions `tab_rects()`, `theme_button_rect()`, `history_row_rect(index)`,
    `incident_row_rect(index)`, `machine_id_toggle_rect()`, `settings_privacy_rect()`.
  - All render functions use hardcoded coordinates (e.g., header height 88, overview cards
    274x104 at x = 28 + 290*i, content cards at fixed positions, fixed row heights).
  - `render_dashboard(...)` clears the whole canvas and dispatches to `render_header`,
    `render_navigation`, `render_overview|history|incidents|profile|settings`, `render_footer`.
- src/gui/font.rs: embedded Roboto atlas has faces at sizes [12, 14, 16, 20, 26, 34], regular
  and bold; `FontAtlas::text_width(text, size, bold)` is available for measuring text.
- src/gui/icons.rs: embedded Font Awesome atlas has faces at sizes [16, 20, 24];
  `IconAtlas::draw(canvas, x, y, size, icon, color)`.
- src/gui/gif.rs: `decode_logo(LOGO_GIF, LOGO_SIZE)` produces a 64x64 animated logo.
- src/terminal/mod.rs: `print_dashboard()` prints a fixed-width terminal dashboard.

REQUIREMENTS
1. Screen and DPI detection
   - Extend `DisplayInfo` with `screen_width: u16`, `screen_height: u16`,
     `screen_width_mm: u16`, `screen_height_mm: u16`, parsed from the offsets above.
   - Compute DPI from pixels and millimetres when mm > 0: `dpi = px * 25.4 / mm`; fall back
     to 96 DPI. Derive a UI scale: 1.0 for 96 DPI, 1.25 for >=120, 1.5 for >=144 (clamp).
   - Optionally read the `Xft.dpi` entry from the root window `RESOURCE_MANAGER` property
     using a native X11 GetProperty (opcode 20) request on `root_window` with a short timeout;
     if it is unavailable or fails, silently use the pixel/mm DPI. Never require it.
   - Select fonts from the available faces nearest to `desired_size * scale` (12/14/16/20/26/34)
     and icons from 16/20/24. Scale the logo with an integer factor (e.g., 48, 64, 80) using
     nearest-neighbour or box sampling from the decoded 64x64 frames.
2. Initial window sizing and hints
   - Compute the initial window size as 85% of the screen, clamped to minimum 800x560 and
     maximum 1440x900; center the window on the screen.
   - Set `WM_NORMAL_HINTS` (ChangeProperty opcode 18, property `WM_NORMAL_HINTS`, type
     `WM_SIZE`, 32-bit format) with a sensible minimum size (e.g., 640x480) so window
     managers respect it. Keep normal decorations (do not use override-redirect).
3. Live resize handling
   - Handle ConfigureNotify (event type 22): width is at bytes 20..22 and height at 22..24
     (u16 LE). Ignore zero or unchanged dimensions.
   - On resize: reallocate `Canvas` to the new width/height, recompute the Layout, clamp the
     selected event/incident indexes, and re-render the full frame.
   - Update `put_image` to use the current canvas dimensions. Keep the GIF logo dirty-region
     update using the current logo rect.
   - Re-render on Expose (event 12) and after theme/privacy toggles.
4. Responsive layout engine (single source of truth)
   - Introduce a `Layout` struct computed from `(width, height, scale)` that contains every
     rectangle: header (logo, title, hostname/account line, protection pill, engine pill,
     theme button), navigation tabs, content area, overview stat cards, monitoring/alerts
     panels, history list rows + detail panel, incident list rows + detail panel, profile
     fields, settings rows + privacy/theme controls, footer, and all clickable hitboxes.
   - All drawing functions and `handle_click` must consume the SAME `Layout`; remove or
     replace the fixed hitbox functions (`tab_rects`, `theme_button_rect`,
     `history_row_rect`, `incident_row_rect`, `machine_id_toggle_rect`,
     `settings_privacy_rect`) and the fixed `WIDTH`/`HEIGHT`/`LOGO_*` usage in rendering.
   - Breakpoints:
     * Wide (width >= 1100): 4 stat cards in one row; two-column content (e.g., monitoring
       health + recent alerts, history list + detail, incidents list + detail) as space allows.
     * Medium (760 <= width < 1100): 2x2 stat cards; single-column stacked panels; reduced
       padding; tabs fit in one row.
     * Compact (width < 760): single-column stat cards (or 2 compact cards); condensed
       header (smaller logo, truncated hostname/account with ellipsis); tabs shrink to
       icon + short label or wrap to two rows; details stack under the selected list item.
   - Vertical responsiveness: compute visible row counts from available height
     (`visible_rows = max(1, list_height / row_height)`), support keyboard Up/Down and mouse
     wheel (ButtonPress button 4/5) scrolling, show a "x of y" position indicator, and never
     draw outside the canvas.
   - Text: use `atlas.text_width` to wrap or truncate every dynamic string (hostname, account,
     monitoring gaps, incident summaries, event descriptions) to its available width. No text
     may overflow its panel or the window.
   - Keep hitboxes and drawing derived from the same rects so clicks always match visuals.
5. Terminal dashboard responsiveness
   - In `print_dashboard()` (src/terminal/mod.rs), read terminal width/height using
     `ioctl(TIOCGWINSZ)` through an `extern "C"` declaration (no crates). Default to 80x24
     when stdin/stdout is not a TTY or the ioctl fails.
   - Adapt box widths, wrapping, and truncation to the terminal width; make `tixsec history`,
     `tixsec activity`, `tixsec alerts`, and `tixsec incidents` output wrap/truncate cleanly
     at the terminal width.
6. Tests and validation
   - Unit-test `Layout::compute` at viewport sizes 800x560, 1024x768, 1280x720, 1366x768,
     1920x1080, 2560x1440 and scales 1.0/1.25/1.5: assert every rect is inside the viewport,
     navigation tabs do not overlap, cards fit, every hitbox matches its drawn rect, and at
     least one list row is visible.
   - Unit-test screen-dimension parsing from a synthetic X11 setup response and DPI/scale
     calculation.
   - Validate visually with Xvfb at 800x600, 1024x768, 1366x768, and 1920x1080 (capture
     screenshots and inspect them). If available, resize the window while running to confirm
     ConfigureNotify re-layout. Never claim validation you did not run.
   - Run cargo fmt --check, cargo test, cargo build --release.

ACCEPTANCE
- `tixsec gui` opens sized to the current screen, reflows correctly on resize and on small
  and large screens, never clips content, and keeps all existing controls working.
- `tixsec dashboard` adapts to terminal width.
- No new crates, no network dependency, no fabricated data.
```

---

## PROMPT 2 — TEST-MODE SIMULATION ARCHITECTURE (`tixsec test login/logout/stop`)

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Implement new.md section 8 exactly: production protection and temporary simulation must be
completely separated. Simulated events appear on the dashboard while a test session is
active, use temporary memory/temporary storage only, are never saved in production records,
and are cleared when the session stops.

CURRENT STATE (verified)
- src/terminal/local_tests.rs implements `run_test_menu`, `run_system_test`,
  `run_login_test`, `run_file_test`.
- `run_login_test` currently: creates a temporary log under /tmp, temporarily edits the
  production `config/settings.conf` (`authentication_logs`) via `TemporaryConfig`, relies on
  the running SENTINEL to ingest the temp log, and therefore writes REAL events/incidents
  into the production event store and incident store. `run_file_test` temporarily modifies
  production protected paths and relies on the running engine.
- There are no `tixsec test logout` or `tixsec test stop` commands yet.

REQUIREMENTS
1. Test session module (`src/core/test_session.rs`)
   - Session metadata at `<state_root>/runtime/test-session/session.meta` (0600) containing
     `session_id`, `started_unix`, `mode`, `pid`, `state` (active/logged_in/logged_out).
     Use versioned format `tixsec-test-session-v1`.
   - Temporary stores under `<state_root>/runtime/test-session/` (events.log using the same
     EventStore format or a versioned test format, incidents/, evidence/). These paths must
     be completely separate from production `events/`, `evidence/`, `incidents/`.
   - A guard type that removes/truncates all test-session files on stop (best-effort secure
     clear: overwrite with zeros before remove).
   - Functions: `start_session(mode)`, `load_active_session()`, `record_test_event(...)`,
     `run_test_detection_and_incidents()` (reuse `RuleSet::evaluate`, correlation, and
     incident creation logic against the test store only), `logout_session()`,
     `stop_session()` (clears all temporary files and metadata).
2. Commands
   - `tixsec test login`: enters a simulated login testing session. Generates a one-time
     4-digit code; prompts for a local account and code; `?` reveals the code; matching code
     records a simulated successful sign-in in the TEST store; wrong code records simulated
     failed attempts in the TEST store; after 3 failures the real deterministic detection
     rule (TIXSEC-AUTH-001) runs against the TEST store and creates a TEST incident; prints
     clear simulated results. It must NOT modify production config, must NOT append to the
     production auth log sources, and must NOT write production events/incidents/evidence.
   - `tixsec test logout`: ends the simulated login session (records simulated logout if a
     session is active, updates state, exits cleanly; errors clearly if no session).
   - `tixsec test stop`: terminates the active test session and deletes all temporary test
     data; works from any terminal; errors clearly if none is active.
   - `tixsec test`: menu with system check, login test, file test, logout, stop, show test
     events/incidents.
   - `tixsec test file`: perform the protected-file simulation against the TEST store (temp
     folder under /tmp or TIXSEC_TEST_DIR), never permanently modifying production config.
   - `tixsec test system`: remains a read-only production health check (allowed, no events
     written).
3. Production isolation
   - The running SENTINEL must ignore `runtime/test-session` and never ingest it.
   - Prove with a test that a production event-store hash (SHA-256 of events/events.log,
     evidence chain, incidents listing) is identical before and after a full simulated test
     session (including 3 failed attempts + incident) and that stopping clears the test dir.
4. Dashboard and terminal visibility
   - While a test session is active, `DashboardSnapshot::load()` (src/gui/dashboard.rs) must
     show a prominent "TEST SESSION — SIMULATED DATA" banner/pill and load events/incidents
     from the test store (not production). When inactive, show production data only.
   - Terminal `tixsec status` and `tixsec activity`/`incidents` must clearly indicate when a
     test session is active; add `tixsec test show` to display test events/incidents.
   - Test events must be visually distinct and never mixed into production counts.
5. Tests
   - Session lifecycle tests (start, record, detect, logout, stop, cleanup).
   - Isolation tests (production store unchanged; engine ignores test dir).
   - Invalid-state tests (logout/stop with no session; stale session metadata recovery).
   - Run cargo fmt --check, cargo test, cargo build --release.
```

---

## PROMPT 3 — STORAGE ENGINE COMPLETION (BASELINES, RETENTION, RECOVERY, ATTEMPTS)

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Complete the device-local Rust storage engine required by new.md section 11: owner profile,
device information, security policies, file integrity baselines, monitoring configuration,
security events, incident evidence, attempt history, and recovery information — with
integrity verification, atomic updates, crash recovery, and controlled retention, without
any external database.

CURRENT STATE (verified)
- src/core/storage.rs provides `StatePaths` and `write_private_atomic` /
  `write_atomic_with_mode` (0700 dirs, 0600 files, rename, fsync).
- src/core/events.rs has the append event store (`tixsec-event-v1`, SHA-256 per record,
  interrupted-tail recovery, verification).
- src/core/evidence.rs has the hash-linked evidence chain and export/verify.
- src/core/incident.rs persists incident records.
- `Config.evidence_retention_days` exists in src/core/config.rs and is displayed in UI and
  CLI, but is NOT enforced anywhere.
- There are no baseline stores, attempt-history store, or recovery checkpoint store.

REQUIREMENTS
1. Storage engine abstraction (`src/core/store.rs` or extend storage.rs)
   - Define a small, reusable, versioned store contract for append or replace stores:
     header/format version, SHA-256 integrity per record or per snapshot, atomic replacement,
     fsync of file and parent directory, crash recovery for truncated trailing fragments,
     corruption reporting, symlink rejection, 0700/0600 permissions.
   - Integrate it with `StatePaths` (add paths for new stores without breaking existing
     state layouts; existing state directories must still open).
2. New stores under the state root
   - `baselines/file-baselines.log` — approved file/directory baseline entries
     (`tixsec-file-baseline-v1`): baseline_id, path, entry_type (file/dir), size, mode, uid,
     gid, mtime, inode, sha256, recorded_unix, approved (true/false).
   - `baselines/startup-baselines.log` — approved startup entries (path, type, sha256, mode,
     recorded_unix).
   - `baselines/network-config-baselines.log` — approved network configuration snapshot
     (interfaces, addresses, routes, dns, hosts digest, recorded_unix).
   - `attempts/attempts.log` — attempt history (`tixsec-attempts-v1`): observed_unix, source
     (service), actor/username, source_address, result, reason, event_id.
   - `recovery/checkpoints.log` — recovery information (`tixsec-recovery-v1`): checkpoint
     time, last event sequence, last evidence chain hash, baseline IDs, open incident IDs.
3. Controlled retention
   - Enforce `evidence_retention_days`: implement safe compaction that NEVER removes events
     referenced by open incidents, correlations, or evidence chain integrity. Design an
     explicit retention scheme (e.g., append a `retention_checkpoint` record to the evidence
     chain with the retained start sequence and hash, prune only unreferenced older event
     records, and verify the chain across the retained range). Document the exact scheme in
     docs/architecture.md.
   - Add `tixsec maintenance` per-store status (path, records, bytes, integrity, retention
     cutoff) and `tixsec maintenance compact --yes` (requires explicit approval) that applies
     retention safely and records the action.
   - Ensure retention never silently drops evidence; report skipped/pruned counts.
4. Crash recovery and integrity
   - On engine startup and `tixsec check`, verify every store; recover truncated tails;
     quarantine corrupt files under a recovery/ directory with an explicit error; never
     silently discard data.
   - Add recovery checkpoints after successful baseline updates and incident state changes.
5. Tests
   - Atomic write, truncation recovery, corruption detection, symlink rejection, retention
     preserving open-incident evidence, chain validity after compaction, attempt history
     round-trip, checkpoint restore validation.
   - Run cargo fmt --check, cargo test, cargo build --release.
```

---

## PROMPT 4 — FILE & FOLDER PROTECTION COMPLETION

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Complete new.md section 2.1 (FILE SECURITY ENGINE): file integrity monitoring, unauthorized
modification detection, file access monitoring, malicious file identification, directory
protection, data deletion detection, and backup integrity verification.

CURRENT STATE (verified)
- src/core/file_monitor.rs: `FileCollector` watches configured paths via Linux inotify
  (masks include IN_ACCESS, IN_MODIFY, IN_ATTRIB, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE,
  IN_DELETE_SELF, IN_MOVED_FROM, IN_MOVED_TO), computes metadata + streaming SHA-256,
  records `file_content_changed`, `file_delete_event_observed`, `file_access_observed`, etc.
  Explicitly records `snapshot_absence_not_deletion_proof` and overflow gaps.
- Config `protected_paths` defaults to a small list; paths are files or directories as
  configured. There is no approved baseline store yet (see Prompt 3), no directory-specific
  protection policy, no malicious-file inspection, and no backup manifest verification.

REQUIREMENTS
1. Approved baselines (use the storage store from Prompt 3)
   - `tixsec protect baseline add <path>` (file or directory, recursive with symlink-safe
     traversal and bounded watch count), `tixsec protect baseline remove <path>`,
     `tixsec protect baseline list`, `tixsec protect baseline verify [path]`.
   - Baselines record metadata (size, mode, uid, gid, mtime, inode) and SHA-256 content hash.
   - Config `protected_paths` continues to define watched paths; baselines define approved
     state. `tixsec test system` and `tixsec check` verify baseline store integrity.
2. Unauthorized modification detection
   - Compare observed metadata/content against approved baselines; emit events for content
     change, permission/mode change, owner change, new executable in protected directory,
     and rename/delete. Rules (add to RuleSet::default() and rules.conf format):
     TIXSEC-FILE-001 (content change, exists), TIXSEC-FILE-002 (permission/owner change),
     TIXSEC-FILE-003 (new executable in protected directory), TIXSEC-FILE-004 (deletion of
     protected baseline file). Keep them versioned, explainable, and evidence-referenced.
3. Directory protection
   - Recursive directory watching with watch-descriptor accounting, symlink-escape
     prevention, inotify queue-overflow reporting, and an explicit gap when watch limits or
     kernel limits are reached. Pair IN_MOVED_FROM/IN_MOVED_TO into rename events when both
     are visible; never claim a deletion from snapshot absence alone.
4. File access monitoring
   - Add config `monitor_file_access = true|false` (default false to keep resource usage and
     privacy minimal). When true, emit rate-limited/batched access events for protected paths
     (path, operation, actor/process if reliably attributable — never infer attribution).
     Never collect file contents; metadata/path only.
5. Malicious file identification (deterministic, offline — no AI/ML)
   - New module `src/core/file_inspection.rs`:
     * magic-byte inspection (ELF `7f 45 4c 46`, PE `4d 5a`, Mach-O, `#!` scripts, mismatch
       between extension and magic), executable bit + hidden name, setuid/setgid bits,
       world-writable in protected directories, double extensions.
     * local known-bad SHA-256 list in `config/bad-hashes.conf` (`tixsec-bad-hashes-v1`:
       `sha256 | label`), loaded and validated; unknown/absent file is fine.
     * deterministic findings become events and rules TIXSEC-FILE-005 ("malicious file
       indicator") — each finding lists the exact indicator(s) as evidence.
   - Report only by default. Optional `tixsec protect quarantine <path> --yes`: move the
     file into a private quarantine directory (`<state_root>/quarantine/`, 0700) recording
     original path, hash, and metadata as evidence, with `tixsec protect restore <id> --yes`
     to restore. Never auto-delete.
6. Data deletion detection
   - Distinguish delete vs move vs snapshot absence; emit deletion events with baseline
     evidence; rule TIXSEC-FILE-004 opens an incident; never overclaim.
7. Backup integrity verification
   - Manifest format `tixsec-backup-manifest-v1` (relative path, size, sha256 per line,
     versioned header). Commands: `tixsec protect backup add <name> <manifest-path>`,
     `tixsec protect backup verify [name]`, `tixsec protect backup list`.
   - Verify manifest against actual files and against the approved baseline; report missing,
     modified, and unexpected files; store last verification result; rule TIXSEC-FILE-006 on
     failure.
8. Tests
   - Baseline add/verify/tamper, permission change, directory recursive watch, rename pairing,
     access monitoring on/off, magic-byte and bad-hash findings, quarantine/restore,
     backup manifest verify (valid/missing/modified), deletion vs absence semantics.
   - Run cargo fmt --check, cargo test, cargo build --release.
```

---

## PROMPT 5 — DEVICE PROTECTION COMPLETION

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Complete new.md section 2.2 (DEVICE SECURITY ENGINE): device identity verification, process
monitoring, access monitoring, credential abuse detection, privilege-change detection,
memory and system activity monitoring, startup integrity verification, and unauthorized
device activity detection.

CURRENT STATE (verified)
- src/core/profile.rs: MachineProfile from /etc/os-release, /proc/sys/kernel/*,
  /etc/machine-id; AdministratorProfile from /proc/self/status and /etc/passwd. No
  credentials stored. No owner binding or OS re-authentication interface yet.
- src/core/process_monitor.rs: snapshot-based ProcessTracker with stable identity (boot_id +
  pid + start-time ticks), PID-reuse detection, parent-child evidence, and a netlink
  process-connector feasibility probe (not ingested).
- src/core/auth.rs: OpenSSH sshd log parsing (failed password, invalid user, accepted
  password/publickey), wtmp/btmp binary records, repeated-failure investigation.
- No privilege-change detection, no memory/system activity collector, no startup integrity
  verification, no removable-media/device-activity monitoring.

REQUIREMENTS
1. Device identity verification and owner recognition (new.md section 4)
   - Bind the owner profile to the device: owner account name/uid, device_id, boot_id,
     hostname, OS/kernel. `tixsec profile` displays the authorized owner profile.
   - Implement `verify_operator()` using native OS authentication interfaces only (never read
     /etc/shadow or compare stored passwords):
     * Linux: PAM via FFI to the OS-provided libpam (`pam_start`, `pam_authenticate`,
       `pam_end`) with a silent conversation; if libpam is unavailable, return an explicit
       unavailable error/gap.
     * Windows: `LogonUserW` (see Prompt 10 platform layer).
     * macOS: Authorization Services / PAM (see Prompt 10).
   - Add config `require_operator_auth = true|false` (default true for sensitive actions
     when a TTY is available; `--yes` alone is never a substitute for OS authentication when
     the policy requires it). Sensitive actions (process containment, quarantine, network
     block, baseline changes) must verify the operator according to policy.
2. Event-driven process monitoring (Linux)
   - Implement netlink process connector ingestion (`NETLINK_CONNECTOR`, `CN_IDX_PROC`,
     `PROC_CN_MCAST_LISTEN`) in a native Rust module when the process has CAP_NET_ADMIN/root;
     parse fork/exec/exit events, keep stable process identity, and fall back to snapshots
     with an explicit monitoring gap when unavailable. Preserve the privacy rule: do not
     collect command-line arguments.
   - Add rules: TIXSEC-PROC-002 (suspicious parent-child relationship, deterministic and
     configurable), TIXSEC-PROC-003 (executable replaced or deleted while running).
3. Access monitoring
   - Session lock/unlock and login/logout events from logind D-Bus (reuse native D-Bus client
     in src/core/dbus.rs; subscribe to signals if supported) and wtmp/utmp; record
     session_locked/session_unlocked/session_started/session_ended events with source quality.
   - Denied/successful access attempts to protected resources where natively observable
     (e.g., auth log entries, file access events); never invent access data.
4. Credential abuse detection (new.md section 5)
   - Extend auth parsing: sudo/su failures, PAM/faillock-style lines if present, wtmp/btmp.
   - Persist attempt history (Prompt 3 store) and add `tixsec attempts [count]` and
     `tixsec attempts investigate [threshold]`.
   - Implement changing-username correlation: rule TIXSEC-AUTH-002 — e.g., 3+ distinct
     usernames failing from the same source identity/address within 300 seconds (configurable
     threshold/window). Distinguish legitimate single mistakes using thresholds, time
     windows, and source identity. Never treat an account name as authenticated identity.
   - Apply the configured protection policy on a suspicious attempt pattern (record the
     incident, raise the detection, apply the enforcement policy) and notify the device
     owner through local mechanisms only (incident alert, dashboard alert/banner, terminal
     status/notification file); no external network notification channel.
5. Privilege-change detection
   - Monitor /etc/passwd, /etc/group, /etc/sudoers, /etc/sudoers.d via inotify + baseline;
     parse auth log sudo/su command lines; scan /proc for uid != euid / saved-setuid /
     capability differences (CapEff/CapPrm) on Linux.
   - Rules TIXSEC-PRIV-001 (account/privilege configuration changed) and TIXSEC-PRIV-002
     (privilege transition observed); events include evidence references.
6. Memory and system activity monitoring
   - New `src/core/system_monitor.rs`: read /proc/meminfo (MemTotal, MemAvailable, SwapTotal,
     SwapFree), /proc/stat (cpu totals), /proc/loadavg, /proc/vmstat (oom_kill), process
     counts, and bounded top-process RSS/VMS from /proc/<pid>/statm.
   - Configurable deterministic thresholds (e.g., memory_warning_percent,
     process_count_threshold); record bounded snapshots only on threshold crossing or
     periodic summary (avoid disk churn); rules TIXSEC-SYS-001 (memory pressure threshold)
     and TIXSEC-SYS-002 (process count anomaly); `tixsec monitor system` output.
7. Startup integrity verification
   - Baseline and verify startup entries: systemd units (/etc/systemd/system,
     /usr/lib/systemd/system, ~/.config/systemd/user), /etc/rc.local, cron (/etc/crontab,
     /etc/cron.*, user crontabs), XDG autostart (.desktop), init scripts, /etc/ld.so.preload,
     and readable /boot kernel/initramfs files (hash if readable; explicit gap if not).
   - Commands: `tixsec protect startup baseline`, `tixsec protect startup verify`.
     Verify on engine startup and periodically; rule TIXSEC-START-001 on change.
8. Unauthorized device activity detection
   - Monitor removable media (/sys/block/*/removable, /proc/partitions diff, /proc/mounts
     diff) and USB device changes (/sys/bus/usb/devices diff) where readable.
   - Rules TIXSEC-DEV-001 (new removable media), TIXSEC-DEV-002 (mount/device change);
     explicit gaps where interfaces are unreadable.
9. Tests
   - Process connector parsing tests with synthetic netlink messages; attempt-history and
     changing-username rule tests; privilege-change fixture tests; memory threshold tests;
     startup baseline tamper tests; removable media diff tests; PAM wrapper unit tests where
     the library is available (otherwise explicit unavailable test).
   - Run cargo fmt --check, cargo test, cargo build --release.
```

---

## PROMPT 6 — NETWORK PROTECTION COMPLETION

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Complete new.md section 2.3 (NETWORK SECURITY ENGINE): network traffic monitoring,
suspicious connection detection, device discovery, network configuration monitoring,
deterministic traffic anomaly detection, offline network monitoring, and network incident
response.

CURRENT STATE (verified)
- src/core/observation.rs: `NetworkCollector` reads /proc/net/tcp and /proc/net/tcp6
  snapshots; `NetworkObservation` has connection fields; socket inode to process association
  via /proc/<pid>/fd/* is implemented in observation/sentinel code.
- src/core/network_policy.rs: deterministic first-match policy (`observe`/`allow`/`deny`),
  observation-only; events record `enforcement=false`.
- No UDP observation, no byte/packet counters, no passive device discovery, no network
  configuration baseline/diff, no network blocking/response.

REQUIREMENTS
1. Extended network observation
   - Read TCP + UDP for IPv4 and IPv6 from /proc/net/{tcp,tcp6,udp,udp6}.
   - Read interface counters from /proc/net/dev (bytes/packets/errors rx/tx) and compute
     bounded per-interval rates; record snapshots only on meaningful change/threshold.
   - Keep socket-inode process association with explicit gaps when attribution is unavailable.
2. Deterministic anomaly and suspicious-connection detection
   - New rules (versioned, explainable, evidence-referenced):
     TIXSEC-NET-002: port-scan pattern (same process/actor connecting to >= N distinct
     ports or hosts within a configurable window).
     TIXSEC-NET-003: beaconing pattern (repeated connections to the same remote endpoint at
     regular intervals with low variance — deterministic calculation, configurable).
     TIXSEC-NET-004: traffic volume anomaly (rate above configurable deterministic threshold
     vs baseline).
   - Ensure offline operation: no external lookups, no DNS resolution required, no cloud.
3. Passive device discovery
   - New `src/core/network_discovery.rs`: read neighbor tables from /proc/net/arp and native
     netlink `RTM_GETNEIGH` (NETLINK_ROUTE) where permitted; inventory interfaces from
     /sys/class/net/* (MAC, operstate, MTU) and /proc/net/dev.
   - Maintain a known-device store (`tixsec-devices-v1`: MAC, IP, interface, first_seen,
     last_seen) under the state root; emit events for new device and MAC/IP change;
     rules TIXSEC-NET-005 (new network device) and TIXSEC-NET-006 (device address changed).
   - Passive only: do not send probe packets; explicitly report that discovery is limited to
     cached neighbors/ARP visibility.
   - Command: `tixsec network devices [count]`.
4. Network configuration monitoring
   - Baseline and monitor interfaces, addresses, routes (/proc/net/route,
     /proc/net/ipv6_route), DNS (/etc/resolv.conf), /etc/hosts, and optionally
     NetworkManager state via native D-Bus if present. Detect changes and record diff
     evidence.
   - Commands: `tixsec network config [baseline|verify|history]`; rule TIXSEC-NET-007 on
     configuration change; baseline stored via Prompt 3.
5. Network incident response (reversible, explicit approval)
   - Implement native, helper-free blocking on Linux via netlink route socket:
     `RTM_NEWROUTE` with route type `RTN_BLACKHOLE` for the remote IPv4/IPv6 address
     (dst_len 32/128), verify via `RTM_GETROUTE` / lookup, rollback via `RTM_DELROUTE`.
     Requires root/CAP_NET_ADMIN; report an explicit permission gap otherwise.
   - Commands: `tixsec block <ip> --yes`, `tixsec unblock <ip> --yes`,
     `tixsec network blocks`. Every action verifies operator policy, records an enforcement
     audit event, stores the block record for rollback, and sets `enforcement=true` only
     after post-action verification. Keep observation-only as the default policy.
   - Document the limitation truthfully: a local blackhole route blocks traffic to that
     remote address but is not a full stateful firewall for spoofed inbound traffic to
     listening services; if full filtering via native nftables netlink is feasible, add it
     behind the same approval/verification/rollback contract, otherwise document the gap.
6. Tests
   - Parse fixtures for tcp/udp/dev/route/arp files; rule evaluation tests for scan/beacon/
     volume; neighbor/netlink encode tests; baseline/diff tests; block request encode and
     rollback state tests (no privileged action in unit tests); explicit gap tests.
   - Run cargo fmt --check, cargo test, cargo build --release.
```

---

## PROMPT 7 — OS LIFECYCLE, POWER/SESSION EVENTS, AND CENTRAL ENGINE GATING

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Implement new.md sections 3 and 6: one coordinated central TixSec engine across the File,
Device, and Network domains, and native OS lifecycle handling for startup, running, locked,
sleep, hibernation, shutdown, and restart — with truthful protection-state gating.

CURRENT STATE (verified)
- src/core/sentinel.rs: `SentinelEngine::run` runs a single loop (collect → persist →
  detect → correlate → incidents → evidence), writes health snapshots, handles SIGTERM/SIGINT
  via `request_stop`, detaches a session. State is always `DEGRADED`; there are no
  per-domain engines, no suspend/resume/lock events, and no boot/session lifecycle records.
- src/core/lifecycle.rs: `ProtectionState` enum includes Active/Degraded/Stopped/Failed;
  `Application::status()` computes Degraded when sentinel is running and Failed on errors.
- src/core/service.rs + src/core/dbus.rs: native systemd service install/uninstall via D-Bus.
- src/core/subsystem.rs: `SubsystemState` vocabulary.

REQUIREMENTS
1. Domain engines and central coordination
   - Refactor SENTINEL into three domain engines (FileEngine, DeviceEngine, NetworkEngine)
     plus the central coordinator. Each domain reports state (Operational/Degraded/
     Unavailable/NotImplemented), collector health, observation counts, last success, and
     explicit gaps.
   - Central coordinator runs: collection → normalization → deterministic detection →
     cross-domain correlation (e.g., file change + process + network link) → incident
     reconstruction → evidence chain sync → response policy → recovery records.
   - Keep the existing event/evidence/incident formats and commands working.
2. Protection state gating
   - ACTIVE only when every mandatory domain is Operational, healthy, has no mandatory
     monitoring gaps, and privileged deployment is verified; otherwise DEGRADED (or
     FAILED/STOPPED as appropriate) with the exact list of reasons.
   - Never report ACTIVE in a non-root/development session. Update `tixsec status`,
     `tixsec details`, the GUI badge, README, and docs to match the real computation.
3. OS lifecycle events (Linux implementation; platform hooks for Windows/macOS in Prompt 10)
   - Subscribe to logind D-Bus signals (`PrepareForSleep`, session `Lock`/`Unlock` where
     available) using the native D-Bus client; add graceful fallback if the bus or signals
     are unavailable.
   - Detect suspend/resume gaps independently via `clock_gettime(CLOCK_BOOTTIME)` vs
     `CLOCK_MONOTONIC` (extern "C" FFI) when the D-Bus signal is missing.
   - On suspend/sleep: flush event store and evidence chain, write `system_suspend` event;
     on resume: re-verify process identity/profile, refresh collectors and baselines, write
     `system_resume`; on lock: continue protection and write `session_locked`; on unlock:
     write `session_unlocked`; on SIGTERM/shutdown: flush state and write `system_shutdown`;
     on boot/restart: detect boot_id change and write `system_boot`.
   - Ensure systemd restart (existing unit Restart=on-failure) and clean shutdown preserve
     all records; add tests for event ordering and flush behavior.
4. Adaptive resource control
   - Per-domain configurable intervals (keep health_check_interval_ms compatible), bounded
     queues (`event_queue_capacity`), event flood protection, avoid rewriting health every
     tick if unchanged, and measure CPU/RSS in self-test.
5. Tests
   - State-gating matrix tests (all domains operational vs one degraded vs gap present);
     lifecycle event emission tests with injected clocks/signals; boot_id change test;
     coordinator pipeline test with synthetic events.
   - Run cargo fmt --check, cargo test, cargo build --release.
```

---

## PROMPT 8 — CLI COMPLETION (ALL `new.md` COMMANDS)

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Make the `tixsec` command line complete and truthful for every command in new.md section 7,
while keeping all existing commands working.

CURRENT STATE (verified)
- src/terminal/mod.rs dispatches commands: help, version, gui/desktop, setup, start, stop,
  restart, uninstall, dashboard/view, activity, history, test (menu/system/login/file),
  alerts, evidence (status/verify/export/check-export), contain/release, enforcement,
  incidents/incident show/investigate/contain/resolve/close/reopen, collectors, gaps,
  doctor, selftest, maintenance, events (status/verify/tail), rules, policy, correlations,
  detect, check/health, menu, details, package, upgrade, enable, disable, init, status,
  sentinel, network (status/policy/history), file history, process history/ancestry,
  auth history/investigate, service (unit-preview/status/install/uninstall), profile,
  config (show/validate).
- Missing from new.md section 7: `tixsec install`, `tixsec protect`, `tixsec monitor`,
  `tixsec attempts`, `tixsec logs`, `tixsec test logout`, `tixsec test stop`.

REQUIREMENTS
1. Add missing commands (real implementations only — no placeholders):
   - `tixsec install`: elevated system-wide install. Linux: require root (clear message if
     not), copy the current executable to `/usr/local/sbin/tixsec` atomically, create
     `/var/lib/tixsec` (0700), initialize config/profile/policies, install and start the
     native systemd service using the existing `ServiceManager` (support `--replace` for
     upgrade). Windows/macOS equivalents are documented and wired to the platform layer in
     Prompt 10. Non-root runs must fail with a clear instruction (`sudo tixsec install`).
   - `tixsec uninstall`: root mode stops/disables the service, removes the unit, removes the
     installed binary; preserves data unless `--purge` is passed; local mode keeps the
     existing local-state removal behavior.
   - `tixsec protect`: subcommands for protection management (status, enable/disable,
     baseline add/remove/list/verify, startup baseline/verify, backup add/verify/list,
     quarantine/restore, block/unblock, policy show/validate) delegating to the real modules
     from Prompts 4–6.
   - `tixsec monitor`: per-domain collector health, intervals, observation counts, last
     success, and explicit gaps (file/device/network/system).
   - `tixsec attempts [count]` and `tixsec attempts investigate [threshold]`: suspicious
     attempt history and changing-username patterns (Prompt 5).
   - `tixsec logs [count]`: plain-language security records view with optional filters
     (`--category`, `--result`, `--since`, `--count`), backed by the real event store.
   - `tixsec test logout`, `tixsec test stop`, `tixsec test show`: Prompt 2 session commands.
2. Command quality
   - Validate argument counts and values; return nonzero exit status with clear messages on
     invalid input (no panics, no index-out-of-bounds).
   - Update `USAGE` in src/terminal/mod.rs and docs/system-guide.md so every command is
     documented and grouped sensibly.
   - Ensure `tixsec help` stays concise and truthful; advanced commands remain available.
3. Tests
   - Dispatch tests for every new command path and invalid-argument cases.
   - Integration test for `install`/`uninstall` refusal as non-root (must not mutate system
     state) and local install/uninstall behavior with TIXSEC_STATE_DIR.
   - Run cargo fmt --check, cargo test, cargo build --release.
```

---

## PROMPT 9 — 95% PROTECTION OBJECTIVE MEASUREMENT HARNESS

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Implement a truthful, repeatable measurement basis for new.md section 12: detection rate
across a specified deterministic attack test suite, false-positive rate, response accuracy,
and resource consumption — without claiming a guaranteed 95%.

REQUIREMENTS
1. Isolated evaluation harness (`tixsec test evaluate` or `tixsec test suite`)
   - Runs entirely in a temporary state directory under /tmp (or TIXSEC_TEST_DIR) and uses
     the test-session storage from Prompt 2. Never touches production state or the real OS
     (no real logins, no real process kills, no real network blocks).
   - Deterministic attack scenarios (at least):
     * authentication guessing: same-user threshold, changing-username pattern, invalid user;
     * file tamper: protected content change, permission change, deletion, new executable;
     * malicious-file indicators: bad hash list hit, setuid bit, hidden executable, magic
       mismatch;
     * process: PID reuse, suspicious parent-child;
     * privilege change: sudoers/passwd modification, privilege transition event;
     * startup integrity: modified startup entry;
     * network: policy deny, port-scan pattern, beaconing pattern, volume threshold;
     * system: memory threshold, process count anomaly;
     * device activity: new removable media, mount change;
     * backup integrity: manifest tamper/missing file.
   - Benign control scenarios for false positives: normal file write, normal single failed
     login, routine network connections, normal process start/stop, normal memory usage.
2. Metrics and report
   - Detection rate = detected attack scenarios / total attack scenarios.
   - False-positive rate = flagged benign scenarios / total benign scenarios.
   - Response accuracy = correct rule/severity/incident mapping for detected scenarios.
   - Resource consumption: CPU time (from /proc/self/stat utime+stime), peak RSS
     (/proc/self/status VmHWM), state directory bytes, event rate.
   - Output a human-readable report and a machine-readable `tixsec-test-report-v1` in the
     temp directory (never in production). Include the measurement basis, scenario list,
     and limitations.
3. Truthfulness
   - Document in docs/architecture.md and docs/known-limitations.md that this is a
     measurement basis, not a guarantee, and that results apply only to the tested suite on
     the tested OS.
   - Run the harness on Linux and record the actual numbers in a phase report; do not
     fabricate numbers if a scenario cannot run.
4. Tests
   - Unit tests for metric computation and report rendering; deterministic repeatability
     test (same results on repeated runs in the same environment).
   - Run cargo fmt --check, cargo test, cargo build --release.
```

---

## PROMPT 10 — CROSS-PLATFORM PLATFORM LAYER + WINDOWS/MACOS CORE (PHASE 18A)

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Implement new.md sections 1, 9, and 10 for Windows and macOS: shared Rust core with
platform-specific native OS integration, native service integration, native installation,
and per-OS prebuilt distribution — while keeping Linux behavior and validation intact.

CURRENT STATE (verified)
- The code is Linux-only: `std::os::unix` imports exist in src/core/storage.rs,
  src/core/events.rs, src/terminal/local_tests.rs, src/gui.rs; collectors read /proc,
  /proc/net, inotify; service integration targets systemd; GUI is direct X11.

REQUIREMENTS
1. Platform abstraction layer (`src/platform/mod.rs` + `linux.rs`, `windows.rs`, `macos.rs`)
   - Move all OS-specific code behind `#[cfg(target_os = "linux")]`,
     `#[cfg(target_os = "windows")]`, `#[cfg(target_os = "macos")]` modules with common
     traits/contracts:
     * ServiceManager (install/uninstall/start/stop/status/upgrade)
     * IdentityProvider (device identity, owner, current operator, OS auth verification)
     * FileWatcher (recursive file events + metadata/content hashing hooks)
     * ProcessSource (snapshot + optional event stream)
     * NetworkSource (connections, counters, neighbors, configuration)
     * PowerSessionSource (lock/unlock/suspend/resume/shutdown/boot)
     * EnforcementBackend (process contain/release, network block/unblock, quarantine)
     * AccessControl (permission/capability checks before enforcement: Linux uid/capabilities,
       Windows security interfaces/token privileges, macOS permissions/authorization)
   - Linux implementation wraps the existing modules with no regression. Ensure the Linux
     build still passes all existing tests.
2. Windows implementation (native FFI to OS DLLs only — no crates, no helper commands)
   - Service: Win32 Service Control Manager (`OpenSCManagerW`, `CreateServiceW`,
     `StartServiceW`, `ControlService`, `DeleteService`, `ChangeServiceConfig2W`).
   - Identity: `GetUserNameW`, `GetComputerNameExW`, `NetUserGetInfo`, `LookupAccountNameW`,
     `GetTokenInformation`; operator auth via `LogonUserW` (never store passwords).
   - File monitoring: `ReadDirectoryChangesW` (recursive, overlapped or worker thread) with
     metadata + SHA-256 baselines.
   - Process monitoring: `CreateToolhelp32Snapshot`, `Process32FirstW/NextW`,
     `QueryFullProcessImageNameW`, `GetProcessTimes` (creation time as stable identity).
   - Network monitoring: `GetExtendedTcpTable` / `GetExtendedUdpTable`
     (OWNER_PID_ALL), `GetAdaptersAddresses`, `GetIpNetTable`, `GetIfTable`.
   - System activity: `GlobalMemoryStatusEx`, `GetSystemTimes`.
   - Startup integrity: registry Run/RunOnce keys, services, startup folders; scheduled tasks
     if feasible via documented OS interface (otherwise explicit gap).
   - Power/session: `WM_POWERBROADCAST` (suspend/resume), `WTSRegisterSessionNotification`
     (lock/unlock/logon/logoff).
   - Installation: `tixsec install` must require elevation and install the service; provide
     an elevated PowerShell install script in scripts/.
   - Enforcement: process suspend/resume via `NtSuspendProcess`/`NtResumeProcess` (documented
     ntdll) or documented gap; network block via Windows Filtering Platform (WFP) or a
     documented blackhole-route equivalent with verification and rollback; explicit gap if
     not implemented.
3. macOS implementation (native system interfaces only — no crates, no package managers)
   - Service: launchd plist under /Library/LaunchDaemons (write + load via documented
     launchd/launchctl interface; document that OS tool usage explicitly and do not use any
     third-party tool).
   - Identity: `getpwuid`/`getgrgid`/`sysctl`; operator auth via Authorization Services or
     PAM (OS-provided).
   - File monitoring: FSEvents (CoreServices FFI).
   - Process monitoring: `sysctl` KERN_PROC / libproc `proc_pidinfo` / `proc_pidpath`.
   - Network monitoring: `sysctl` NET_RT_IFLIST2 / PCB tables and `proc_pidfdinfo`; neighbor
     table via `sysctl` NET_RT_FLAGS (RTF_LLINFO).
   - Power/session: IORegisterForSystemPower / NSWorkspace notifications via objc runtime FFI
     (or documented polling fallback).
   - Installation: `sudo tixsec install` copies binary to /usr/local/sbin, creates
     /var/lib/tixsec, installs launchd plist; provide a shell installer.
   - Enforcement: process SIGSTOP/SIGCONT (POSIX) works; network block via documented native
     interface with verification/rollback or explicit gap.
4. Packaging and build
   - Extend `tixsec package` to produce per-OS/per-arch archives containing the binary,
     docs, install scripts, and service definitions.
   - Document build targets and toolchain requirements for each OS (Rust needed only to
     build; no Rust/Git/package manager/DB/runtime needed by end users).
   - Do not claim Windows/macOS validation unless you actually ran on that OS. Report
     platform capability states and gaps truthfully in `tixsec status`/`tixsec gaps`/docs.
5. Tests
   - Platform-agnostic contract tests; cfg-gated parsing tests for each platform's native
     structures with synthetic buffers; Linux regression suite must stay green.
   - Run cargo fmt --check, cargo test, cargo build --release on Linux.
```

---

## PROMPT 11 — NATIVE WINDOWS/MACOS GUI PARITY

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Bring the responsive dashboard from Prompt 1 to Windows and macOS using native OS GUI
interfaces and the existing `Canvas` pixel buffer + responsive `Layout` engine, without
third-party UI frameworks.

REQUIREMENTS
1. Shared rendering: keep `src/gui/canvas.rs`, `font.rs`, `icons.rs`, `gif.rs`,
   `dashboard.rs` platform-independent. The platform layer only creates a native window,
   blits the Canvas pixels, forwards input/resize/timer events, and handles DPI scaling.
2. Windows (Win32 GDI via FFI):
   - Register window class, CreateWindowExW, WM_PAINT with StretchDIBits/SetDIBitsToDevice
     of the Canvas BGRA buffer, WM_SIZE re-layout, WM_LBUTTONDOWN hit testing, WM_KEYDOWN
     key mapping, WM_MOUSEWHEEL scrolling, WM_TIMER animation/data refresh, WM_CLOSE.
   - DPI awareness via `SetProcessDpiAwarenessContext` (fallback `SetProcessDPIAware`) and
     scale factor from `GetDpiForWindow`.
   - Initial size from `GetSystemMetrics(SM_CXSCREEN/SM_CYSCREEN)`, clamped and centered.
3. macOS (Cocoa/CoreGraphics via objc runtime FFI or documented CoreGraphics APIs):
   - NSApplication/NSWindow/NSView with `drawRect:` drawing the Canvas via CGImage/CGContext,
     `setFrameSize:`/window resize re-layout, mouse/key events, scroll wheel, NSTimer for
     animation/refresh, NSScreen backingScaleFactor for DPI.
   - Initial size from NSScreen visibleFrame, clamped and centered.
4. Commands and behavior: `tixsec gui` opens the native dashboard on each platform; if a
   platform GUI cannot be implemented, return a clear error and keep `tixsec dashboard`
   working, documenting the gap truthfully.
5. Validation: only claim visual validation on an OS where you actually ran it. Provide
   unit tests for event-to-action mapping and layout reuse.
```

---

## PROMPT 12 — FINAL TRACEABILITY, DOCUMENTATION, AND VERIFICATION

```text
You are working on TixSec at /run/media/ibrahim/Cracker/tixsec.
Follow the GLOBAL RULES block from docs/remaining-implementation-prompts.md.

OBJECTIVE
Close the loop against new.md sections 1–13 with evidence, documentation, and truthful
status reporting.

REQUIREMENTS
1. Requirement-to-code traceability
   - Update docs/requirement-traceability.md with a row for EVERY requirement in new.md
     sections 1–13: requirement, implementation file/function, tests, evidence, status
     (implemented / implemented-unverified / gap).
   - Verify every row against the actual source; remove stale "not implemented" claims and
     never mark anything verified without a command/output.
2. Documentation updates
   - Update README.md, docs/architecture.md, docs/capability-assessment.md,
     docs/known-limitations.md, docs/risk-register.md, docs/system-guide.md,
     docs/user-guide.md, docs/admin-guide.md, docs/security.md, docs/troubleshooting.md,
     docs/release-notes.md, and docs/implementation-plan.md.
   - Document new state formats, new CLI commands, responsive GUI behavior, test-session
     isolation, retention scheme, and cross-platform status.
   - Add phase reports (e.g., docs/phase-18-report.md onward) with real test output.
3. Full verification run
   - cargo fmt --check
   - cargo test
   - cargo build --release
   - ./scripts/test-all-local.sh
   - GUI screenshots via Xvfb at 800x600, 1024x768, 1366x768, 1920x1080
   - tixsec selftest, tixsec check, tixsec test evaluate (Prompt 9), tixsec package
   - Record actual counts/outputs. Mark privileged/systemd/reboot/cross-OS checks as pending
     when they cannot be run here.
4. Final truthfulness check
   - Protection state must remain DEGRADED unless every mandatory gate in Prompt 7 is
     actually verified; do not weaken the gate to force ACTIVE.
   - Confirm no fabricated data, no new crates, and no helper-command dependencies.
```

---

## QUICK MAPPING — `new.md` SECTION → PROMPT

| new.md section | Gap closed by |
|---|---|
| 1. Core principles (minimal resources, offline, native, local dashboard) | Prompts 1, 7, 10 |
| 2.1 File & Folder Protection | Prompt 4 |
| 2.2 Device Protection | Prompt 5 |
| 2.3 Network Protection | Prompt 6 |
| 3. Central TixSec engine | Prompt 7 |
| 4. Device identity & owner recognition | Prompt 5 (+10 per OS) |
| 5. Attempt detection system | Prompt 5 |
| 6. Operating system lifecycle | Prompt 7 (+10 per OS) |
| 7. Command-line interface | Prompt 8 |
| 8. Testing architecture (temporary simulation) | Prompt 2 |
| 9. Cross-platform architecture | Prompt 10 (+11 GUI) |
| 10. Installation & distribution | Prompt 8 (+10 per OS) |
| 11. Local storage | Prompt 3 |
| 12. 95% protection objective | Prompt 9 |
| 13. Final understanding / identity | Prompt 12 |
| Auto screen-size responsive UI (user requirement) | Prompt 1 (+11 for Win/macOS) |
