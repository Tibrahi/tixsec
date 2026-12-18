# Phased Implementation Plan

## Phase 0 — Project analysis and engineering preparation

**Status: complete**

## Phase 1 — Rust foundation

**Status: complete and accepted**

## Phase 2 — SENTINEL background engine

**Status: implemented; privileged service validation pending**

Implemented:

- Independent SENTINEL process.
- Native session detachment and signal handling.
- Identity verification.
- Health monitoring and failure records.
- Controlled shutdown and recovery.
- Native systemd D-Bus integration and service definition.

Remaining:

- Root service installation/start validation.
- Reboot startup validation.
- Controlled service uninstall validation.

## Phase 3 — Real Linux event collectors and monitoring-gap reporting

**Status: complete as initial snapshot collector layer**

Implemented:

- Real process snapshot collection from `/proc`.
- Real network snapshot collection from `/proc/net/tcp` and `/proc/net/tcp6`.
- Authentication source availability probing.
- Collector health and observation counts.
- Last-success tracking.
- Explicit monitoring-gap reporting.
- SENTINEL interval integration.
- Terminal collector status reporting.
- Snapshot-visibility limitations.

Explicit limitations:

- Snapshot polling can miss short-lived process and network changes.
- Authentication events are not parsed until Phase 5.
- Observations are not persisted until Phase 4.

## Phase 4 — Event normalization and storage

**Status: complete**

Implemented unified event records, stable IDs, SHA-256 per-record integrity, append storage, restart recovery, interrupted-tail preservation, and corruption reporting.

## Phase 5 — Authentication monitoring

**Status: complete for supported Linux authentication sources**

Implemented real `sshd` log parsing, native `wtmp`/`btmp` record parsing, persistent tailing, authentication event persistence, and deterministic repeated-failure investigation. Other authentication services and syslog year normalization remain limitations.

## Phase 6 — Process lifecycle monitoring

**Status: complete for snapshot-based process-instance tracking**

Implemented stable boot/PID/start-time identity, PID-reuse detection, lifecycle observations, parent-child evidence, historical process investigation, and a native process-connector feasibility probe. Event-driven connector ingestion remains pending.

## Phase 7 — File origin, history, and integrity tracking

**Status: complete for configured protected paths**

Implemented metadata and streaming SHA-256 observations, native inotify event capture, persistent history, protected-path configuration, and explicit permission/overflow gaps. Process attribution is not claimed.

## Phase 8 — Network observation and policy evaluation

**Status: complete for observation and policy evaluation**

Implemented real connection observation, socket-inode process association, deterministic policy rules, and persistent policy decisions. Network enforcement remains Phase 13.

Sequence: authentication, process lifecycle, file integrity, network policy. Each phase must use real observations and report attribution and coverage limits.

## Phase 9 — Deterministic detection rule engine

**Status: complete**

Implemented versioned rules, exact matching, result lists/exclusions, thresholds, time windows, deterministic findings, persistent detection events, and alert/rules commands.

## Phase 10 — Evidence-based event correlation

**Status: complete**

Implemented deterministic evidence references, process-network correlation, parent-child correlation, detection-evidence links, weak shared-address correlation, confidence levels, and duplicate prevention.

## Phase 11 — Incident footprint and timeline reconstruction

**Status: complete**

Implemented persistent incident records, deterministic timelines, evidence references, lifecycle states, missing-evidence reporting, and terminal incident reports.

## Phase 12 — SHA-256 forensic evidence

**Status: complete**

Implemented hash-linked evidence records, continuity verification, event-store matching, tamper detection, export metadata, and export verification.

## Phase 13 — Response and enforcement

**Status: complete for reversible process containment**

Implemented explicit authorization, identity verification, policy checks, SIGSTOP/SIGCONT enforcement, post-action verification, rollback records, and audit events. Network/config enforcement remains future work.

Sequence: deterministic rules, correlation, footprint reconstruction, forensic evidence, verified enforcement.

## Phases 14–15 — Interfaces

**Status: not started**

The desktop will be built only after real backend capabilities exist. It must display actual SENTINEL data and cannot control engine lifecycle.

## Phases 16–18 — Validation, release, and cross-platform expansion

**Status: not started**

## Hardening pass (new.md alignment)

**Status: implemented for Linux; cross-platform remaining**

- Responsive GUI and terminal dashboard (auto screen size, DPI, resize, scroll).
- Isolated test-session architecture (`test login/logout/stop/show`).
- Storage baselines, attempt history, recovery checkpoints, retention compaction, and
  multi-process append locking.
- File/Folder, Device, and Network protection capability completion on Linux.
- CLI completion for new.md section 7.
- Deterministic evaluation harness for new.md section 12.
- Remaining: Windows/macOS platform layer and native GUI parity, operator OS authentication,
  logind D-Bus signal subscription, privileged service/reboot validation.
