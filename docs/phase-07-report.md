# Phase 7 Engineering Report

## Implemented

- Configurable protected paths in `settings.conf`.
- Real metadata observation for configured files and directories:
  - existence, type, size, mtime, UID, GID, mode.
- Streaming SHA-256 hashing of protected files without loading whole files into memory.
- Persistent protected-file history events:
  - baseline discovery
  - content changed
  - metadata changed
  - created/appeared
  - absent/not observed
- Native Linux inotify integration through direct OS calls:
  - create/move-in
  - modify/attrib/close-write
  - delete/move-out
  - rename cookie pairing
  - queue-overflow reporting
- Scoped recursive directory observation with a 10,000-entry safety cap.
- Permission-denied and scan-error reporting as monitoring gaps.
- File history terminal command:
  - `tixsec file history <count>`
- SENTINEL lifecycle integration and collector health reporting.
- File-integrity subsystem status in the overall system status.

## Identity and attribution limits

File changes are attributed to the protected path and observed metadata. TIXSEC does **not** claim which process or person changed a file because the current implementation has no reliable process-to-file-write attribution evidence. The process field remains `unavailable` rather than being guessed.

## Validation

```text
cargo fmt --check
cargo test
cargo build --release
```

Results:

```text
38 unit tests passed
17 integration tests passed
2 environment-dependent tests ignored
0 failures
```

Runtime validation with a real protected file confirmed:

- baseline SHA-256 record
- native inotify modify/close-write events
- content-change SHA-256 record
- persisted file history
- valid event-store verification

## Limitations

- Monitoring is scoped to configured protected paths; unrelated files are not observed.
- Snapshot scans are capped at 10,000 entries per collection.
- inotify queue overflow is detected and reported, but earlier missed events cannot be reconstructed.
- Permission-denied files are explicitly reported, not hashed.
- There is no approved-baseline workflow yet; discovered baselines are not labeled approved.
- File-change attribution to a process or user is not claimed.
- Event records still use per-record checksums rather than a linked forensic hash chain.

## Acceptance

**Phase 7 accepted for configured protected-file observation, integrity history, and native change-event reporting**, with the stated attribution and baseline limitations.
