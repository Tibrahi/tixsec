# Phased Implementation Plan

## Phase 0 — Project analysis and engineering preparation

**Status: complete**

Deliverables:

- Full specification review.
- Architecture specification.
- Linux capability assessment.
- Risk register.
- Requirement traceability.
- Phase-by-phase plan.

## Phase 1 — Rust foundation

**Status: complete**

Implemented:

- Native Rust binary with no third-party crates.
- Core error model.
- Core application lifecycle.
- Strict configuration parsing, validation, and atomic replacement.
- Local state path resolution.
- Actual Linux machine profile.
- Actual administrator profile.
- Initial terminal interface.
- Explicit not-implemented health reporting.
- Unit and integration tests.

Acceptance: the application builds with Rust 1.100.1, uses no third-party crates, and tests pass.

## Phase 2 — SENTINEL background engine

**Status: not started**

Required work:

- Independent background process lifecycle.
- Native Linux service installation/startup integration.
- Health monitoring.
- Controlled shutdown and restart.
- Failure and restart reporting.
- Exact tests proving operation independent of the terminal/dashboard.

## Phase 3 — Event collection

**Status: not started**

Required work:

- Initial Linux collectors.
- Native source availability probes.
- Real observations only.
- Collector degradation and monitoring-gap records.
- Source-specific integration tests.

## Phase 4 — Event normalization and storage

**Status: not started**

Required work:

- Unified event contract.
- Original observation preservation.
- Sequence management.
- Append-oriented local storage.
- Restart recovery and integrity validation.

## Phases 5–8 — Security observation

**Status: not started**

Sequence: authentication, process, file, network. Each phase must use actual observations and explicitly prove collection and attribution limitations.

## Phase 9–13 — Detection through response

**Status: not started**

Sequence: deterministic rules, correlation, footprint reconstruction, forensic evidence, verified enforcement. Detections and response states must be reproducible and evidence-backed.

## Phase 14–15 — Interfaces

**Status: not started**

The desktop must present actual SENTINEL data and cannot control engine lifecycle. Terminal management must become complete before release.

## Phase 16–18 — Validation, release, and cross-platform expansion

**Status: not started**

Security validation, release preparation, Linux release, then separately validated Windows/macOS integrations.
