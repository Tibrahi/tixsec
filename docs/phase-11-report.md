# Phase 11 Engineering Report

## Implemented

- Persistent incident records under `incidents/` using `tixsec-incident-v1`.
- Deterministic incident IDs derived from detection sequence numbers.
- Automatic incident creation from detection events.
- Incident lifecycle states:
  - open
  - investigating
  - contained
  - resolved
  - closed
- Terminal lifecycle commands:
  - `tixsec incidents`
  - `tixsec incident show <id>`
  - `tixsec incident investigate <id>`
  - `tixsec incident contain <id>`
  - `tixsec incident resolve <id>`
  - `tixsec incident close <id>`
  - `tixsec incident reopen <id>`
- Deterministic timeline reconstruction ordered by event sequence.
- Evidence-reference preservation.
- Related account, process, and resource extraction.
- Network context extraction.
- Related correlation extraction.
- Explicit non-causal/unverified relationship section.
- Missing-evidence detection when referenced evidence is absent from the event store.
- Unknown-information reporting for missing actor/process attribution.
- Incident report sections for:
  - identification
  - detection reason
  - severity
  - timeline
  - accounts
  - processes
  - resources
  - network activity
  - evidence references
  - correlations
  - uncertainty
  - missing evidence
  - response history
  - final investigation status

## Validation

```text
cargo fmt --check
cargo test
cargo build --release
```

Results:

```text
51 unit tests passed
19 integration tests passed
3 environment-dependent tests ignored
0 failures
```

Runtime validation changed a real protected file. TIXSEC created:

```text
INC-00000064 | open | medium | TIXSEC-FILE-001
```

The reconstructed incident included the file-change evidence, detection event, correlation, ordered timeline, evidence references, and unknown-information notes. The lifecycle status transition to `resolved` was validated in integration tests.

## Limitations

- Contradictory-evidence analysis is not yet automated; the report explicitly says none were automatically identified.
- Response history is empty until Phase 13 enforcement.
- Incident reports are terminal/plain-text; export and forensic hash-chain packaging arrive in Phase 12.
- Incident correlation patterns remain deterministic and built-in.
- Protection remains `DEGRADED`.

## Acceptance

**Phase 11 accepted for persistent incident records and evidence-backed timeline reconstruction.**
