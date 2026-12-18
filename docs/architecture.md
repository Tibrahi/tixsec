# TIXSEC Architecture Specification

Version: 0.1.0  
Status: Phase 3 initial real Linux collectors implemented  
Target platform: Linux first, Windows and macOS later

## 1. Product boundary

TIXSEC is the product. SENTINEL is its independent background security engine. The desktop dashboard is a presentation surface only. The terminal is an administrative surface only. Neither interface is the authority for protection state.

The repository currently implements:

- Core System Engine foundation.
- Terminal Administration Engine foundation.
- SENTINEL background engine.
- Native systemd service integration.
- Initial real Linux process and network collectors.
- Authentication source availability probing.
- Explicit monitoring-gap reporting.

Monitoring event persistence, detection, evidence, response, and the desktop are not implemented yet.

## 2. Subsystem responsibilities

| Subsystem | Responsibility | Phase status |
|---|---|---|
| Core System Engine | Initialize state, load validated configuration/profile, report status, and coordinate command lifecycle | Implemented |
| SENTINEL Security Engine | Run independently, execute collector intervals, monitor subsystem health, fail closed, and recover | Implemented; privileged service validation pending |
| System Observation Engine | Collect real process/network snapshots and report authentication source availability and gaps | Initial Phase 3 implementation |
| Event Normalization Engine | Convert observations into a unified durable model | Not implemented; Phase 4 |
| Baseline and Integrity Engine | Record approved states and compare differences | Not implemented; later phases |
| Deterministic Detection Engine | Evaluate explainable rules | Not implemented; Phase 9 |
| Event Correlation Engine | Establish evidence-backed relationships | Not implemented; Phase 10 |
| Footprint Reconstruction Engine | Reconstruct incident timelines | Not implemented; Phase 11 |
| Forensic Evidence Engine | Preserve and verify sequential evidence | Not implemented; Phase 12 |
| Response and Enforcement Engine | Apply and verify real OS restrictions | Not implemented; Phase 13 |
| Incident Explanation Engine | Produce evidence-based reports | Not implemented after reconstruction/evidence phases |
| Desktop Presentation Engine | Present actual SENTINEL state | Not implemented; Phase 14 |
| Terminal Administration Engine | Provide management without the dashboard | Foundation and engine/service/collector status implemented; complete management arrives in Phase 15 |

## 3. Core foundation contracts

### 3.1 Application lifecycle

`Application::new()` resolves local state paths without creating or mutating state.

`Application::initialize()`:

1. Rejects reinitialization while SENTINEL is running.
2. Creates or secures the state root.
3. Creates or loads validated configuration.
4. Creates or refreshes the machine profile.
5. Records failure if initialization cannot complete.
6. Ends the command-scoped foundation lifecycle in `STOPPED`.

`Application::status()` observes SENTINEL and collector health. It reports `DEGRADED` when the engine is running because required protection capabilities remain incomplete.

### 3.2 Configuration

Configuration uses strict `tixsec-config-v1` format. Unknown, duplicate, missing, malformed, and invalid values are rejected. Writes are private, atomic, and parent-synced.

`protection_enabled` does not make protection operational.

### 3.3 Local profile

Machine profile data comes from `/etc/os-release`, `/proc/sys/kernel/*`, `/etc/machine-id`, and verified TIXSEC metadata. Administrator profile data comes from `/proc/self/status` and `/etc/passwd`. No credentials are stored.

### 3.4 State storage

The state root is `0700`; files are `0600`.

```text
config/settings.conf
profile/machine.profile
health/latest.snapshot
runtime/sentinel.pid
runtime/sentinel-failure.snapshot
```

Health snapshots include engine identity, runtime state, sequence, collector health, and monitoring gaps. Phase 4 will add the durable event store.

## 4. SENTINEL engine architecture

### 4.1 Process lifecycle

1. `sentinel start` verifies state authority.
2. It rejects a verified running engine.
3. It removes only a verified stale PID record.
4. It spawns the same native binary with `sentinel run`.
5. The child detaches using native `setsid`.
6. It records PID, kernel start-time ticks, and executable identity.
7. It loads validated configuration and profile.
8. It collects initial real Linux observations.
9. It reports `ACTIVE` when all mandatory protection gates pass; otherwise `DEGRADED` with explicit gate reasons.
10. The parent verifies the PID record and `DEGRADED` health before reporting success.

### 4.2 Collector execution

SENTINEL executes the collector set at the configured health interval.

Current collectors:

- Process snapshot collector:
  - `/proc`
- Network snapshot collector:
  - `/proc/net/tcp`
  - `/proc/net/tcp6`
- Authentication source probe:
  - `/var/log/auth.log`
  - `/var/log/secure`

Each collector reports state, observation count, source, last success, and explicit gaps. Source failures and partial records are reported as monitoring limitations, not as security findings.

### 4.3 Health monitoring

SENTINEL verifies its identity, configuration, profile, and collector health. A critical engine error records `FAILED` and exits. Collector unavailability is reported as a monitoring gap and keeps the product `DEGRADED` while the engine remains safe to run.

### 4.4 Controlled shutdown

`sentinel stop` verifies recorded identity, sends native `SIGTERM`, waits for exit, verifies final `STOPPED` health, verifies PID-record removal, and clears failure state after a verified shutdown.

## 5. Native service integration

Systemd integration uses a direct D-Bus client over a Rust standard-library Unix socket. It does not invoke `systemctl` or another helper. It supports manager reload, unit restart, and unit stop.

The service is generated with restrictive systemd sandboxing and is intended to run:

```text
/usr/local/sbin/tixsec sentinel run
```

with state under:

```text
/var/lib/tixsec
```

Live root installation and reboot validation remain pending.

## 6. Security boundaries

- No credential, password, token, or authentication material is stored.
- Command-line arguments are not collected in Phase 3.
- No simulated security event, incident, score, detection, or enforcement result exists.
- The OS remains the authority for identity and permissions.
- PID reuse is prevented by PID + kernel start time + executable verification.
- Snapshot limitations are first-class monitoring gaps.
- Protection cannot become `ACTIVE` until all mandatory capabilities are implemented, operational, healthy, and verified.


## 7. Event normalization and persistent storage

Phase 4 adds a normalized event record with:
- stable sequence and `tixsec-event-<sequence>` ID;
- category, source, observed/collected timestamps, quality, actor, process, resource, operation, result, original observation, and SHA-256 integrity.

Records are appended to `events/events.log` with mode `0600`. Every record is flushed. On reopen, the complete store is validated for format, sequence continuity, duplicate IDs, and SHA-256 integrity. An interrupted trailing fragment is preserved under `events/recovery/` and removed from the active tail without silently discarding its bytes.

## 8. Authentication monitoring

OpenSSH `sshd` lines from `/var/log/auth.log`, `/var/log/secure`, or paths configured through `authentication_logs` in `config/settings.conf` are tailed using persistent offsets in `runtime/authentication.offsets`. Both syslog-prefixed lines and direct `sshd -E` lines are parsed. Supported observations include failed password, invalid user, accepted password, and accepted publickey. Authentication events are persisted and can be investigated by threshold and a 300-second sliding window.

Syslog timestamps without a year are not fabricated: collected time is used and the record quality is explicitly `syslog_time_not_normalized`. Account names and source addresses are never presented as human identity.


## 9. Process lifecycle monitoring

Process instances are identified by boot ID, PID, and kernel start-time ticks. Snapshot comparison records discovery, appearance, absence, identity change, attribute change, and parent relationships. Absence is never mislabeled as termination proof.

The kernel supports Linux process-connector events, but the current non-root session cannot open the connector socket. TIXSEC reports this as a monitoring gap and continues using `/proc` snapshots until privileged connector ingestion is implemented and validated.


## 10. Network observation and policy evaluation

SENTINEL reads real TCP and IPv6 TCP connection records from `/proc/net/tcp` and `/proc/net/tcp6`. Socket inodes are correlated with `/proc/<pid>/fd/*` to associate a connection with stable process-instance evidence when both are simultaneously visible.

Network policy is stored in `config/network-policy.conf`. Rules are deterministic and first-match. A `deny` result is recorded as an observed policy violation but does not manipulate traffic. Every network policy event explicitly records `enforcement=false`.
