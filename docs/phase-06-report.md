# Phase 6 Engineering Report

## Implemented

- Stable process-instance identity using boot ID, PID, and kernel start-time ticks.
- PID-reuse detection when the same PID maps to a different start time.
- Historical process-instance tracking across SENTINEL health intervals.
- Process appearance events between snapshots.
- Process absence events with explicit non-proof-of-termination quality.
- Process attribute-change events.
- Parent-child relationship events.
- Missing-parent-instance reporting.
- Distinguishing directly observed parent PID from matching parent instance.
- Persistent process lifecycle events through the existing event store.
- Terminal process investigation:
  - `tixsec process history <count>`
  - `tixsec process ancestry <identity>`
- Native Linux process-connector feasibility probe.
- Explicit process-connector availability/permission gap.

## System-wide limitation investigation

The kernel exposes:

```text
CONFIG_CONNECTOR=y
CONFIG_PROC_EVENTS=y
```

This identifies the Linux process-connector netlink interface as the correct solution for exact fork/exec/exit events and short-lived processes.

The current non-root session cannot open the connector socket (`Operation not permitted`). TIXSEC reports this instead of pretending that `/proc` polling is complete. Connector event ingestion under the root service remains the next process-monitoring enhancement and must be independently validated before short-lived-process coverage is claimed resolved.

## Runtime validation

A real `/bin/sleep 0.15` process was spawned while SENTINEL polled at 50 ms. Persisted events included:

- `process_started_observed`
- `process_not_observed`
- Stable `boot:<id>/pid:<pid>/start:<ticks>` identity
- Parent-relationship evidence

The event store verified successfully.

## Tests

```text
cargo fmt --check
cargo test
cargo build --release
```

Result:

```text
35 unit tests passed
16 integration tests passed
2 environment-dependent tests ignored
0 failures
```

Integration coverage now includes a real short-lived process lifecycle observation.

## Acceptance

**Phase 6 accepted for snapshot-based process-instance tracking, PID-reuse protection, and evidence-based ancestry reconstruction.**

It is not accepted as complete event-driven process visibility because process-connector ingestion is not yet active. That limitation remains explicit.
