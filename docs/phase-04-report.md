# Phase 4 Engineering Report

## Implemented

- Unified normalized event record with stable sequence-based IDs.
- SHA-256 implementation in native Rust using the published algorithm and official test vectors.
- Per-record SHA-256 integrity checksum.
- Append-oriented event store at `events/events.log`, mode `0600`.
- Stable sequence enforcement and duplicate event-ID detection.
- Restart verification and recovery.
- Interrupted trailing-record preservation under `events/recovery/` followed by safe truncation to the last complete record.
- Corruption detection for checksum, sequence, duplicate ID, malformed record, and format failures.
- SENTINEL persistence of:
  - Real process snapshot observations.
  - Real network snapshot observations.
  - Snapshot-absence observations without claiming process termination.
  - Collector health snapshots.
  - Real OpenSSH authentication observations.
- Deduplication of unchanged process/network snapshots.
- Terminal commands:
  - `tixsec events status`
  - `tixsec events verify`
  - `tixsec events tail <count>`

## Validation

```text
cargo fmt --check
cargo test
cargo build --release
```

Tests include official SHA-256 vectors, append/reopen persistence, checksum corruption, sequence corruption, interrupted-tail recovery, event escaping, and SENTINEL restart persistence.

Manual runtime validation confirmed event records increased from 5 to 10 after a verified SENTINEL restart and `events verify` passed.

## Limitations

- Per-record checksums provide corruption detection, not a complete tamper-evident hash chain; Phase 12 will add chain-linking and export.
- Event retention/compaction is not implemented yet.
- Local event files remain alterable by unrestricted root.
- Event records are raw normalized observations; deterministic detection and correlation are later phases.

## Acceptance

**Phase 4 accepted** for unified persistent event storage and integrity validation.
