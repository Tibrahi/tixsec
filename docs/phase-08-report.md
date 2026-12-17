# Phase 8 Engineering Report

## Implemented

### Real network observation

- Existing `/proc/net/tcp` and `/proc/net/tcp6` parsing is retained.
- Captured connection data includes:
  - Protocol
  - Local address and port
  - Remote address and port
  - Connection state
  - Socket UID
  - Socket inode
  - Original `/proc/net` line
- IPv4 and IPv6 Linux proc encodings are decoded.
- Network observations are persisted as `network_snapshot` events.

### Process association

- Socket inodes are correlated with `/proc/<pid>/fd/*` symlink targets.
- Associated processes use stable identity evidence:
  - PID
  - Kernel start-time ticks
  - Executable path
- Association quality is explicitly recorded.
- If no matching socket inode is found, process association remains `unavailable` rather than being guessed.

### Network policy

- Strict local policy format: `tixsec-network-policy-v1`.
- Default policy is observation-only.
- Policy rules support:
  - Action: `observe`, `allow`, or `deny`
  - Protocol: `tcp` or `tcp6`
  - Exact IPv4/IPv6 address
  - IPv4/IPv6 CIDR selector
  - Remote port
  - Local port
  - Connection state
  - UID
  - Human-readable reason
- First matching rule wins.
- Evaluation is deterministic and reproducible.
- Policy decisions are persisted as `network_policy` events.
- A denied policy result is recorded as `policy_denied_observed`.
- No traffic is blocked or manipulated in Phase 8.

### Terminal interface

```text
tixsec network status
tixsec network policy show
tixsec network policy validate
tixsec network history <count>
```

## Validation

Normal run:

```text
cargo fmt --check
cargo test
cargo build --release
```

Results:

```text
41 unit tests passed
17 integration tests passed
3 environment-dependent tests ignored by default
0 failures
```

Ignored tests cover two local D-Bus/socket validations and one real loopback TCP test because the current sandbox denies socket creation.

The real network integration test was run successfully outside the sandbox:

```text
1 real-network test passed
0 failures
```

It created a real loopback TCP connection, observed it through `/proc/net`, associated it with a process through `/proc` socket-inode evidence, evaluated the default policy, persisted both network and policy events, and verified terminal network commands.

## Limitations

- Network observation is still snapshot-based and can miss very short-lived connections.
- Process association depends on simultaneous `/proc` visibility.
- Policy enforcement is intentionally not implemented; `deny` records a policy violation only.
- No netlink connection-event ingestion is implemented yet.
- Policy changes are loaded by SENTINEL, but policy-rule management tooling is not complete.
- Protection remains `DEGRADED`.

## Acceptance

**Phase 8 accepted for real network observation, evidence-based process association where available, and deterministic observation-only policy evaluation.**

It is not accepted as network enforcement; that remains Phase 13.
