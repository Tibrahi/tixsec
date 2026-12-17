# Risk Register

| ID | Risk | Impact | Likelihood | Mitigation / decision |
|---|---|---|---|---|
| R-01 | Kernel event sources differ across Linux distributions | Monitoring gaps could be hidden | High | Every collector reports source availability; missing source is an explicit gap, never evidence of no activity |
| R-02 | `/proc` polling misses short-lived process/network events | Incomplete footprint | High | Do not claim continuous event coverage from polling. Evaluate native event interfaces before Phase 6/8 and document residual gaps |
| R-03 | Authentication logs may be absent, rotated, or access-controlled | Missed failed-login sequences | Medium-High | Probe read access and source format at startup; report `DEGRADED` if unavailable |
| R-04 | Root privileges are required for service installation and enforcement | Setup and response can fail | High | Request and validate exact privileges; report installation/enforcement failure; never silently install partial service |
| R-05 | Local evidence can be altered by an unrestricted privileged attacker | Integrity and authenticity limitations | High | Hash chain detects ordinary corruption, but does not prove resistance to root compromise. Document trust boundary |
| R-06 | Interrupted writes can corrupt local records | Evidence loss or false integrity failure | Medium | Append-oriented format, sequence checking, temporary-file/atomic replacement where appropriate, recovery scan |
| R-07 | Zero third-party crates increases native integration complexity | Schedule risk | High | Implement narrowly scoped OS bindings; validate with OS-specific integration tests |
| R-08 | Desktop implementation under zero-library constraints is technically difficult | Phase 14 delay | High | Defer dashboard until data/evidence phases are complete; choose native display protocol only after feasibility test |
| R-09 | Large event volume can exhaust storage or memory | Engine failure or dropped evidence | Medium | Bounded queues, backpressure, overflow accounting, retention policy, and explicit health degradation |
| R-10 | Enforcement could disrupt the protected system | Availability loss | Medium-High | Authorization, policy evaluation, target verification, result verification, rollback state, and auditable response records |
| R-11 | Temporal proximity could be mistaken for causation | False investigation conclusions | Medium | Relationship records must distinguish directly observed, inferred, and temporal-only associations |
| R-12 | Future platform work could reuse unverified Linux assumptions | False cross-platform claims | High | Windows and macOS receive separate capability probes and tests; no shared capability claim without proof |
