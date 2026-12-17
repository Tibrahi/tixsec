# Risk Register

| ID | Risk | Impact | Likelihood | Mitigation / decision |
|---|---|---|---|---|
| R-01 | Privileged service installation has not been live-tested | Automatic startup may fail | High | Root-only command exists; Phase 2 service validation remains mandatory before release |
| R-02 | Reboot behavior is unverified | SENTINEL may not start before login | High | Enablement implemented; reboot validation required |
| R-03 | Snapshot polling misses short-lived process and network changes | Incomplete footprint | High | Explicit monitoring gaps are reported; Phase 6/8 must improve event coverage |
| R-03A | Process-connector socket is unavailable to the current non-root session | Short-lived process misses remain possible | High | Kernel supports CONFIG_PROC_EVENTS; root service ingestion must be implemented and validated |
| R-04 | Authentication log sources vary by distribution | Login activity may be invisible | High | Source availability is probed and gaps are explicit; Phase 5 must parse supported sources |
| R-05 | Kernel event interfaces differ across Linux distributions | Monitoring gaps could be hidden | High | Future collectors must report source availability |
| R-06 | Root privileges are required for service installation and enforcement | Setup/response can fail | High | Root-only commands and exact verification |
| R-07 | Local evidence can be altered by unrestricted root | Integrity limitations | High | Future hash chain detects corruption but cannot resist unrestricted root |
| R-07A | File-change process attribution is unavailable | Investigation may not identify the actor | High | Never infer actor; process field remains unavailable until reliable native attribution exists |
| R-07B | inotify queue overflow or scoped-path gaps | Transient file changes may be missed | Medium | Report overflow and scope gaps explicitly; expand configured protected paths only under policy |
| R-08 | Interrupted event writes may corrupt future storage | Evidence loss | Medium | Phase 4 must implement append recovery and corruption detection |
| R-08A | Snapshot network polling can miss short-lived connections | Incomplete network footprint | High | Explicit gap remains; evaluate netlink event ingestion before claiming complete visibility |
| R-08B | Network policy denial is observation-only | Users may expect blocking | Medium-High | Status and event records explicitly state enforcement=false |
| R-09 | Zero third-party crates increases native integration complexity | Schedule/protocol risk | High | D-Bus and collectors are implemented directly and tested |
| R-10 | Desktop implementation under zero-library constraints is difficult | Phase 14 delay | High | Dashboard deferred until real security backend is implemented |
| R-11 | Event volume can exhaust storage or memory | Engine failure | Medium | Bounded queues, overflow accounting, and explicit degradation in later phases |
| R-12 | Enforcement could disrupt the system | Availability loss | Medium-High | Authorization, policy, verification, rollback, and response records |
| R-13 | Temporal proximity could be mistaken for causation | False conclusions | Medium | Future correlation must distinguish direct, inferred, and temporal-only relationships |
| R-14 | Future platforms could reuse unverified Linux assumptions | False cross-platform claims | High | Separate Windows/macOS probes and tests |
