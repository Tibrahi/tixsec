# TIXSEC Architecture Specification

Version: 0.1.0  
Status: Phase 1 foundation established  
Target platform: Linux first, Windows and macOS later

## 1. Product boundary

TIXSEC is the product. SENTINEL is its independent background security engine. The desktop dashboard is a presentation surface only. The terminal is an administrative surface only. Neither interface is the authority for protection state.

The current repository implements the Core System Engine foundation and Terminal Administration Engine foundation. SENTINEL and all monitoring, detection, evidence, and response subsystems are not implemented yet.

## 2. Subsystem responsibilities

| Subsystem | Responsibility | Phase status |
|---|---|---|
| Core System Engine | Initialize state paths, load and validate configuration, load the local profile, coordinate command-scoped lifecycle transitions, produce health status, and perform controlled shutdown | Implemented for Phase 1 |
| SENTINEL Security Engine | Run independently from interfaces, coordinate security subsystems, and preserve continuous protection | Not implemented; Phase 2 |
| System Observation Engine | Collect real process, file, authentication, network, service, account, privilege, configuration, and startup observations | Not implemented; Phase 3+ |
| Event Normalization Engine | Convert original observations into a unified event model without inventing missing values | Not implemented; Phase 4 |
| Baseline and Integrity Engine | Record approved states and distinguish authorized, unknown, and policy-violating differences | Not implemented; later phases |
| Deterministic Detection Engine | Evaluate explainable rules with exact conditions, logic, thresholds, windows, sequences, and relationships | Not implemented; Phase 9 |
| Event Correlation Engine | Establish evidence-backed relationships and distinguish direct observations from temporal associations | Not implemented; Phase 10 |
| Footprint Reconstruction Engine | Reconstruct incident timelines and identify missing evidence | Not implemented; Phase 11 |
| Forensic Evidence Engine | Preserve sequential evidence, hash records, verify integrity, and support recovery/export | Not implemented; Phase 12 |
| Response and Enforcement Engine | Validate, authorize, apply, verify, and record real OS restrictions | Not implemented; Phase 13 |
| Incident Explanation Engine | Produce evidence-based reports and preserve uncertainty | Not implemented after reconstruction/evidence phases |
| Desktop Presentation Engine | Present actual SENTINEL state; never own security logic | Not implemented; Phase 14 |
| Terminal Administration Engine | Provide management and investigation without the dashboard | Initial foundation implemented; complete management arrives in Phase 15 |

## 3. Core foundation contracts

### 3.1 Application lifecycle

`Application::new()` resolves local state paths but does not create or mutate state.

`Application::initialize()`:

1. Creates the state root.
2. Creates or loads validated configuration.
3. Creates or refreshes the machine profile.
4. Records an `INITIALIZING` to `DEGRADED` command-scoped transition.
5. Ends the command-scoped lifecycle in `STOPPED`.

The `DEGRADED` transition is internal to initialization and is never reported as ongoing protection. Phase 1 has no monitoring subsystem, so it can never report `ACTIVE`. A completed foundation remains `STOPPED` until Phase 2 implements SENTINEL.

`Application::status()` is read-oriented. If state is missing, it reports not installed and `STOPPED`, not `FAILED`, because the absence of installation is not an engine crash. If state exists, it validates configuration and loads the stored profile.

`Application::controlled_shutdown()` records a real transition to `STOPPED`. In Phase 1, this is a command-scoped transition; it does not stop another process because no background engine exists.

### 3.2 Configuration

Configuration uses a strict line-based format, `tixsec-config-v1`, stored at `config/settings.conf`. The parser rejects unknown keys, invalid booleans, invalid non-negative integers, missing required keys, and invalid thresholds.

Writes use a uniquely named temporary file in the same directory, flush the temporary file, atomically rename it, and best-effort flush the parent directory. The file is created with mode `0600`.

Current settings:

- `format`
- `format_version`
- `protection_enabled`
- `health_check_interval_ms`
- `event_queue_capacity`
- `evidence_retention_days`

`protection_enabled = true` does not make protection operational. Future phases must verify actual subsystem readiness before allowing `ACTIVE`.

### 3.3 Local profile

The machine profile is stored at `profile/machine.profile` in `tixsec-profile-v1` format. It uses actual observations from:

- `/etc/os-release`
- `/proc/sys/kernel/osrelease`
- `/proc/sys/kernel/hostname`
- `/etc/machine-id`
- Rust's compile-time architecture and OS family
- Verified TIXSEC product metadata

Unavailable values are explicitly stored or displayed as `unavailable`.

The administrator profile is observed per invocation from `/proc/self/status` and `/etc/passwd`. It never stores credentials. It reports real/effective UID, account, home, shell, and local authority. An effective UID of 0 is treated as privileged local authority; this describes OS authority, not proof of trust.

### 3.4 State storage

The state root is created with mode `0700`. All current state files are created with mode `0600`.

Phase 1 state root layout:

```text
config/settings.conf
profile/machine.profile
health/latest.snapshot
```

This is a foundation, not the final forensic store. Future event and evidence stores must be append-oriented, sequence-managed, recoverable, and integrity-verified. They must not delete or silently rewrite retained chain history during retention cleanup.

## 4. Security boundaries

- Terminal read operations do not create security events or claim protection.
- No credential, password, token, or authentication material is collected in Phase 1.
- No fake event, incident, detection, enforcement, or protection score exists.
- The state directory can be redirected only through the explicit `TIXSEC_STATE_DIR` environment variable for controlled testing or deployment layout. No implicit cloud or network storage is permitted.
- The OS remains the authority for user identity and permissions.
- Missing capability is a first-class status, not a silent zero or success.

## 5. Future interfaces

The normalized event contract must retain original source identity, source timestamp, collection timestamp, sequence, host, actor, process, resource, operation, result, evidence reference, source metadata, collection quality, and related IDs. Unknown values must remain explicit.

Evidence records must be sequential, uniquely identified, source-tracked, SHA-256 hashed, and hash-linked. Integrity must be separated from authenticity: a local chain cannot prove resistance to unrestricted root compromise.

Response requests must pass validation, target verification, authorization, policy evaluation, feasible evidence preservation, native enforcement, result verification, evidence recording, and rollback management. No response can be reported verified without an OS-level confirmation.
