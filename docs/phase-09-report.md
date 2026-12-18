# Phase 9 Engineering Report

## Implemented

- Native deterministic rule engine with strict `tixsec-rules-v1` format.
- Versioned rule set and per-rule version numbers.
- Stable rule IDs.
- Rule validation rejects malformed fields, duplicate IDs, invalid severity, invalid thresholds, and invalid grouping.
- Exact matching on event category and operation.
- OR matching through comma-separated result sets.
- Exclusion matching through `exclude_results`.
- Numeric thresholds.
- Time-window grouping.
- Grouping by actor, process, resource, or source.
- Deterministic evaluation ordering.
- Explainable findings containing:
  - Rule ID and version
  - Severity
  - Group
  - Evidence event IDs
  - First/last sequence
  - Rule reason
  - Deterministic finding key
- Persistent `detection` events in the unified event store.
- Duplicate-finding prevention across restarts.
- Default rules:
  - `TIXSEC-AUTH-001`: repeated failed authentication
  - `TIXSEC-FILE-001`: protected file content changed
  - `TIXSEC-NET-001`: denied network policy connection
  - `TIXSEC-PROC-001`: PID reuse detected
- Terminal commands:
  - `tixsec rules`
  - `tixsec alerts [count]`
  - `tixsec detect rules`
  - `tixsec detect alerts [count]`

## Validation

```text
cargo fmt --check
cargo test
cargo build --release
```

Results:

```text
45 unit tests passed
19 integration tests passed
3 environment-dependent tests ignored
0 failures
```

Runtime validation changed a real protected file while SENTINEL was running. TIXSEC persisted:

```text
Category: detection
Resource: TIXSEC-FILE-001
Operation: rule_matched
Result: medium
```

The detection event referenced the supporting file-change event ID, and the event store verified successfully.

## Limitations

- Rule language supports exact field matching, result OR lists, exclusions, thresholds, and time windows; it is not a general-purpose expression language.
- Rules are configured by editing `config/rules.conf`; a rule-management UI is not implemented yet.
- Detection results do not enforce response actions until Phase 13.
- Detection correctness depends on the coverage limits of the underlying collectors.
- Protection remains `DEGRADED`.

## Acceptance

**Phase 9 accepted for deterministic, versioned, evidence-backed rule evaluation.**
