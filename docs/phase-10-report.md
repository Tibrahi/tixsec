# Phase 10 Engineering Report

## Implemented

- Deterministic correlation engine, version 1.
- Correlation relationships:
  - Detection to supporting evidence.
  - Process parent-child relationships.
  - Network connection to process instance using direct `/proc` socket-inode evidence.
  - Authentication source address shared with a network endpoint within a 300-second window.
- Evidence references for every correlation.
- Explicit confidence levels:
  - `high` for directly supported relationships.
  - `medium` for shared-address/time-window associations.
- Explicit `causal_claim=false` for every correlation record.
- Time-window analysis.
- Entity relationship extraction.
- Deterministic correlation keys and ordering.
- Duplicate-correlation prevention across SENTINEL restarts.
- Missing-evidence tracking for network observations with process associations that cannot be matched to a process lifecycle event.
- Persistent `correlation` events in the unified event store.
- Correlation engine subsystem health reporting.
- Terminal commands:
  - `tixsec correlations [count]`
  - `tixsec relations [count]`

## Truth rules

- A detection is linked to its explicit supporting event IDs.
- A process-to-network relation is high confidence only when socket-inode evidence exists.
- An authentication-address/network-address match is medium confidence and explicitly not causal.
- Weak temporal associations are not presented as proven relationships.
- Correlation records preserve the supporting basis and evidence event IDs.

## Validation

```text
cargo fmt --check
cargo test
cargo build --release
```

Results:

```text
49 unit tests passed
19 integration tests passed
3 environment-dependent tests ignored
0 failures
```

Unit coverage verifies detection-evidence correlation, direct process-network correlation, weak authentication-network correlation, non-causal labeling, and deterministic repeatability.

Runtime validation confirmed a protected-file detection generated a `detection_supported_by_evidence` correlation and the event store verified successfully.

## Limitations

- Correlation patterns are built-in and deterministic; a configurable correlation-rule language is not implemented yet.
- Missing-data tracking is retained in the correlation report but unresolved candidates are not yet surfaced in a dedicated terminal view.
- Weak correlations remain explicitly medium confidence and non-causal.
- Protection remains `DEGRADED`.

## Acceptance

**Phase 10 accepted for deterministic, evidence-referenced event correlation.**
