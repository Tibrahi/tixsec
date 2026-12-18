# Phase 5 Engineering Report

## Implemented

- Real OpenSSH `sshd` authentication log tailing from:
  - `/var/log/auth.log`
  - `/var/log/secure`
  - Configurable paths through `authentication_logs` in `config/settings.conf`
- Direct `sshd -E` log lines without a syslog prefix (for example, `Failed password for invalid user ...`).
- Native binary Linux authentication-record parsing for:
  - `/var/log/wtmp` (successful login records)
  - `/var/log/btmp` (failed login records where readable)
- Persistent byte offsets in `runtime/authentication.offsets` so unchanged lines are not ingested repeatedly across SENTINEL restarts.
- Log-rotation/truncation detection and explicit gaps.
- 1 MiB initial tail-window limit with an explicit gap when earlier content is skipped.
- Partial trailing lines are held until completed.
- Parsed authentication observations:
  - Failed password.
  - Failed password for invalid user.
  - Invalid user.
  - Accepted password.
  - Accepted publickey.
  - Account, source address, source port, service, PID, result, method, raw line.
- Persistence into the unified event store as `authentication` events.
- Deterministic failed-authentication investigation:
  - Configurable threshold.
  - 300-second sliding window.
  - Evidence event IDs.
  - Observed source addresses.
  - No human-attribution claim.
- Terminal commands:
  - `tixsec auth history <count>`
  - `tixsec auth investigate [threshold]`

## Truthful limitations

- Only OpenSSH `sshd` password/publickey/invalid-user formats are parsed.
- Syslog timestamps do not include a year, so event timestamps use collection time with quality `syslog_time_not_normalized`; raw lines are preserved.
- Other authentication services and audit-framework records are not parsed yet.
- Binary `wtmp`/`btmp` ingestion starts with the latest 16 records and reports an explicit gap for earlier history.
- Binary record layout is validated for the Linux glibc x86_64 platform; other architectures need independent validation.
- Missing authentication logs remain visible as monitoring gaps.
- Account names and source IPs are observations, not proof of human identity.

## Validation

Unit coverage verifies real syslog-format parsing, incremental tailing, partial-line handling, native utmp record parsing, repeated-failure detection, window boundaries, and evidence references. Integration coverage verifies truthful empty-state behavior. Live validation on this machine read real `wtmp` records from `/var/log/wtmp`; `/var/log/btmp` was inaccessible and reported as a monitoring gap.

## Acceptance

**Phase 5 accepted as OpenSSH authentication monitoring and investigation support**, with the stated parser and timestamp limitations.
