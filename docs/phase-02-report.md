# Phase 2 Engineering Report

Date: 2026-12-17  
Environment: Linux `7.1.5+kali-amd64`, x86_64  
Toolchain: Rust 1.100.1 / Cargo 1.100.1

## Implemented work

### SENTINEL background engine

- Independent background process lifecycle.
- Session detachment through the native Linux `setsid` interface.
- Native `SIGTERM`/`SIGINT` handling for controlled shutdown.
- PID record containing:
  - Process ID.
  - Kernel process start-time ticks.
  - Executable identity.
- PID verification before stop operations to prevent terminating a reused process ID.
- Periodic configuration, profile, and process-identity health checks.
- Sequential health snapshots with:
  - Runtime state.
  - Snapshot time.
  - Health sequence.
  - Engine start time.
  - Engine PID.
  - Kernel start-time ticks.
  - Explicit reason.
- Failure record when a critical runtime check fails.
- Fail-closed behavior when configuration becomes invalid.
- Recovery on the next verified start after the configuration is corrected.
- Duplicate-start rejection.
- Controlled stop verification:
  - Process exit.
  - Final `STOPPED` health state.
  - PID-record removal.
  - Failure-record clearing.
- State-owner or root authorization for start/stop management.
- Private runtime records (`0600`) inside the private state root (`0700`).

The engine reports `DEGRADED`, not `ACTIVE`, because monitoring, detection, evidence, and enforcement are not implemented. This is intentional and truthful.

### Native Linux service integration

- Native systemd service-unit definition.
- Native systemd private D-Bus client implemented directly with Rust standard-library Unix sockets.
- D-Bus EXTERNAL authentication.
- D-Bus method-call encoding and reply parsing.
- Handling of asynchronous D-Bus signals before a method reply.
- Native manager `Reload`.
- Native `RestartUnit`.
- Native `StopUnit`.
- Service enablement for `multi-user.target`.
- Root-only service installation/removal authorization.
- Refusal to install a system service when `TIXSEC_STATE_DIR` points to a temporary state directory.
- Installed binary verification/replacement policy.
- Service unit verification/replacement policy.
- Service status inspection.
- Hardened service settings:
  - `UMask=0077`
  - `NoNewPrivileges=true`
  - `PrivateTmp=true`
  - `PrivateDevices=true`
  - `ProtectSystem=strict`
  - `ProtectHome=true`
  - `ProtectKernelTunables=true`
  - `ProtectKernelModules=true`
  - `ProtectControlGroups=true`
  - `RestrictSUIDSGID=true`
  - `LockPersonality=true`
  - `MemoryDenyWriteExecute=true`
  - `ReadWritePaths=/var/lib/tixsec`
- No `systemctl`, shell out, external tool, service helper, or third-party crate is used.

## Validation performed

Normal sandbox test run:

```text
cargo fmt --check
cargo test
cargo build --release
```

Result:

```text
13 unit tests passed
13 integration tests passed
2 environment-dependent tests ignored
0 failures
```

Validated integration scenarios:

- Foundation remains truthful after initialization.
- SENTINEL starts independently.
- SENTINEL remains running after the launching terminal command exits.
- SENTINEL process uses its own detached session.
- PID and runtime records are private.
- Overall state is `DEGRADED` while the engine is running.
- Health sequence advances.
- Duplicate start is rejected.
- Direct `sentinel run` also rejects a duplicate engine.
- Corrupt PID records produce truthful `FAILED` status.
- Invalid configuration causes fail-closed `FAILED` reporting.
- Corrected configuration permits a verified restart.
- Controlled stop is verified.
- Final state is `STOPPED` after shutdown.
- Native service preview is generated.
- System service installation refuses a temporary state directory.
- Non-root native service installation is rejected with a controlled permission error.
- Dependency manifest contains no third-party crates.

Additional local-socket validation outside the sandbox:

```text
cargo test -- --ignored
```

Result:

```text
2 ignored tests passed
0 failures
```

This validated:

- Native D-Bus authentication and method-call wire format against an isolated local D-Bus-compatible server.
- Real local D-Bus `Hello`.
- Read-only native systemd `ListUnits` query through the system bus.

## Privileged service-installation validation status

The service installation path is implemented and guarded, and the native D-Bus protocol is validated. However, the current session does not have root authority, so the following live privileged operations were **not executed**:

- Writing `/usr/local/sbin/tixsec`.
- Writing `/etc/systemd/system/tixsec-sentinel.service`.
- Creating the boot enablement link.
- Calling native systemd `Reload` as root.
- Calling native systemd `RestartUnit` as root.
- Verifying the service-managed SENTINEL process after privileged startup.
- Verifying automatic startup after a machine reboot.

These operations require root and intentionally modify the protected operating system. They must not be simulated.

## Acceptance decision

**Phase 2 is not accepted as fully complete yet.**

The background engine and native service integration are implemented and strongly tested at the process/protocol level. Full acceptance requires one privileged root execution of:

```text
tixsec service install
tixsec service status
tixsec status
tixsec service uninstall
```

followed by a reboot test proving automatic service startup.

Phase 3 must not begin until those privileged results are captured and pass.
