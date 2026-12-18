# Phase 16 Engineering Report

## Implemented

- Non-destructive native self-test command: `tixsec selftest`.
- Self-tests cover:
  - Official SHA-256 vectors
  - 1 MiB hashing throughput
  - Configuration round-trip and validation
  - Network policy, detection rules, and enforcement policy validation
  - Event-store append/reopen sequence integrity
  - Interrupted-write recovery
  - Evidence-chain verification and tamper rejection
  - Deterministic detection
  - Deterministic correlation
- Explicit security validation for enforcement approval:
  - `contain` and `release` without `--yes` are rejected before any OS signal.
- Integration coverage expanded for:
  - Real process lifecycle changes
  - Real protected-file change and detection
  - Real process containment and rollback
  - Incident creation and lifecycle
  - Evidence verification/export/tamper detection
  - Short user commands and diagnostics
  - Local uninstall safety

## Validation commands

```text
cargo fmt --check
cargo test
cargo build --release
./target/release/tixsec selftest
```

## Test results

```text
54 unit tests passed
20 integration tests passed
3 environment-dependent tests ignored
0 failures
```

Environment-dependent tests:

- Two local D-Bus/socket tests.
- One real loopback TCP observation test.

These are ignored only because the sandbox blocks local socket creation; the real network test was previously run successfully outside the sandbox.

## Self-test results

```text
PASS  sha256-vectors
PASS  sha256-throughput         7 ms  1 MiB hashed successfully
PASS  configuration
PASS  policy-validation
PASS  event-store-roundtrip
PASS  corruption-recovery
PASS  evidence-chain
PASS  deterministic-detection
PASS  deterministic-correlation
Self-tests: 9 passed, 0 failed
```

## Security and recovery validation

- SHA-256 matches official test vectors.
- Event store detects checksum, sequence, and format corruption.
- Interrupted trailing writes are preserved and recovered.
- Evidence chain rejects tampered records.
- Evidence export rejects modified exported files.
- Enforcement requires explicit `--yes` and stable process identity.
- Containment and rollback are verified through `/proc/<pid>/stat`.
- Invalid configuration, profile, rules, and policies are rejected.

## Remaining limitations

- Root system-service installation and reboot validation remain outstanding deployment checks.
- Process-connector event ingestion is not implemented; snapshot-based process and network visibility limits remain explicit.
- Network/config enforcement beyond reversible process containment is not implemented.
- The native GUI targets X11 and is read-only.
- Protection remains `DEGRADED`; the product must not be declared complete.

## Acceptance

**Phase 16 accepted for comprehensive non-root validation and regression testing**, with the documented environment-dependent and deployment limitations.
