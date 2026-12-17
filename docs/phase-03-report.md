# Phase 3 Engineering Report

Date: 2026-12-17  
Environment: Linux `7.1.5+kali-amd64`, x86_64  
Toolchain: Rust 1.100.1 / Cargo 1.100.1

## Implemented work

### Real Linux process observation

- Enumerates numeric `/proc/<pid>` entries.
- Reads real process records from:
  - `/proc/<pid>/stat`
  - `/proc/<pid>/status`
  - `/proc/<pid>/exe`
- Captures:
  - PID.
  - Parent PID.
  - Process state.
  - Kernel start-time ticks.
  - Effective UID where available.
  - Executable path where available.
- Deliberately does **not** collect command-line arguments in Phase 3, minimizing sensitive-data collection.
- Counts unreadable records and reports partial visibility rather than silently hiding them.

### Real Linux network observation

- Reads real connection sources:
  - `/proc/net/tcp`
  - `/proc/net/tcp6`
- Parses:
  - Local address and port.
  - Remote address and port.
  - Connection state.
  - Socket UID.
  - Socket inode.
- Decodes Linux proc IPv4 and IPv6 address encodings.
- Does not invent process attribution when the implementation has not yet mapped socket inodes to processes.

### Authentication source availability

- Probes real Linux authentication log locations:
  - `/var/log/auth.log`
  - `/var/log/secure`
- Reports whether a readable source exists.
- Does not parse authentication events yet; that is Phase 5.
- If no source is readable, login activity is explicitly reported as not visible.

### SENTINEL integration

SENTINEL now runs the collector set during each health interval and records:

- Collector state.
- Real observation count.
- Source path.
- Last successful collection time.
- Detailed source status.
- Explicit monitoring gaps.

The health snapshot and terminal status now show collector health. The `system-observation` subsystem reports `DEGRADED` when initial collectors are active because the implementation is intentionally incomplete.

## Truthful limitations

- Process observation is snapshot-based. Short-lived process creation and termination can be missed until Phase 6.
- Network observation is snapshot-based. Short-lived connections can be missed until Phase 8.
- Process-to-network attribution is not claimed because socket inode mapping is not implemented yet.
- Authentication source probing is not authentication monitoring. Authentication event parsing and investigation remain Phase 5.
- Observations are not persisted yet. Phase 4 must add the unified event model and durable append-oriented storage.
- Collector gaps are not treated as evidence of malicious activity or evidence that nothing happened.

## Validation performed

```text
cargo fmt --check
cargo test
cargo build --release
```

Result:

```text
21 unit tests: 19 passed, 2 environment-dependent ignored
13 integration tests passed
0 failures
```

The two ignored D-Bus tests are unrelated to Phase 3 and were previously validated separately outside the sandbox.

Phase 3-specific coverage includes:

- Real `/proc` process parsing.
- Real `/proc/net` network parsing.
- IPv4 and IPv6 proc address decoding.
- Missing process source reporting.
- Missing network source reporting.
- Partial source and malformed-record reporting.
- Collector health serialization and parsing.
- SENTINEL integration.
- Runtime status output.
- Explicit authentication monitoring gap.
- Zero third-party dependency check.

## Runtime validation

A local state directory was initialized and SENTINEL was started with the release binary. Actual runtime output reported:

```text
process: operational
network: operational
authentication: unavailable
```

On this machine, the real process collector observed four process records and the real network sources contained zero current records. Zero network records is a real observation, not a fabricated empty event history.

Explicit gaps were reported for:

- Snapshot-based process visibility.
- Snapshot-based network visibility.
- Unavailable authentication log source.

## Acceptance result

**Phase 3 is accepted as an initial real Linux collector layer** with documented snapshot-based limitations.

It is not a claim of complete monitoring. Phase 4 must persist observations in a unified, recoverable event store before later security analysis can be reliable.
