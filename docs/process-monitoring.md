# TIXSEC Process Monitoring Design

## Process-instance identity

TIXSEC never treats a PID as a stable identity. A process instance is identified by:

```text
boot_id + PID + kernel process start-time ticks
```

The boot identity comes from `/proc/sys/kernel/random/boot_id`. PID and start-time ticks come from `/proc/<pid>/stat`. This prevents historical events from being attached to a new process merely because Linux reused the PID.

## Snapshot lifecycle tracking

SENTINEL compares consecutive `/proc` snapshots and records:

- `process_discovered`
- `process_started_observed`
- `process_not_observed`
- `process_identity_changed`
- `process_parent_relationship`
- `process_observed_attribute_change`

### Truth rules

- First-snapshot presence is discovery, not proof of exact creation time.
- Appearance between snapshots is recorded as `process_started_observed`, with the kernel start time preserved.
- Disappearance between snapshots is `process_not_observed`, not a claim of verified termination.
- A same PID with a different start time records `process_identity_changed` and starts a new instance.
- Parent PID comes directly from `/proc`, but parent-instance matching is valid only when the parent is visible in the same snapshot.
- Missing parent instances are explicitly reported rather than invented.

## Event-driven solution

The system-wide inspection found:

```text
CONFIG_CONNECTOR=y
CONFIG_PROC_EVENTS=y
```

Therefore the correct long-term solution for short-lived process visibility is the Linux process-connector netlink interface, not faster polling.

TIXSEC now probes the native connector socket. On the current non-root session:

```text
kernel_connector_supported=true
socket_available=false
Operation not permitted
```

This is reported as an explicit monitoring gap. The root systemd service is the correct environment for connector activation, but live privileged connector ingestion remains to be implemented and validated. Until then, `/proc` snapshots remain the fallback and the short-lived-process limitation stays visible.

## Privacy

Process command-line arguments are not collected. TIXSEC stores executable path, PID, parent PID, start-time ticks, effective UID, process state, and raw proc-derived metadata needed for identity and relationship reconstruction.

## Performance

The current design performs one bounded `/proc` enumeration per configured health interval, stores only changed process instances and relationship evidence, and avoids duplicate unchanged process events. Event-driven connector ingestion will remove the need for high-frequency polling once implemented and verified.
