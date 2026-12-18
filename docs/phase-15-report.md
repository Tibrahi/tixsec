# Phase 15 Engineering Report

## Implemented

- Complete terminal administration coverage for implemented subsystems.
- Short everyday commands:
  - `setup`, `start`, `stop`, `restart`, `status`, `dashboard`, `gui`, `activity`, `check`, `menu`
- Collector and gap commands:
  - `tixsec collectors`
  - `tixsec gaps`
- Event investigation:
  - `tixsec events`
  - `tixsec events status`
  - `tixsec events verify`
  - `tixsec events tail <count>`
- Authentication investigation:
  - `tixsec auth history <count>`
  - `tixsec auth investigate [threshold]`
- Process investigation:
  - `tixsec process history <count>`
  - `tixsec process ancestry <identity>`
- File integrity:
  - `tixsec file history <count>`
- Network observation and policy:
  - `tixsec network status`
  - `tixsec network history <count>`
  - `tixsec network policy show`
  - `tixsec network policy validate`
  - `tixsec policy`
  - `tixsec policy validate`
- Rule management and validation:
  - `tixsec rules`
  - `tixsec rules validate`
  - `tixsec alerts [count]`
- Correlation:
  - `tixsec correlations [count]`
  - `tixsec relations [count]`
- Incident management:
  - `tixsec incidents`
  - `tixsec incident show <id>`
  - `tixsec incident investigate <id>`
  - `tixsec incident contain <id>`
  - `tixsec incident resolve <id>`
  - `tixsec incident close <id>`
  - `tixsec incident reopen <id>`
- Evidence:
  - `tixsec evidence status`
  - `tixsec evidence verify`
  - `tixsec evidence export <directory>`
  - `tixsec evidence check-export <directory>`
- Enforcement and rollback:
  - `tixsec enforcement`
  - `tixsec enforcement policy`
  - `tixsec contain <identity> --yes`
  - `tixsec release <identity> --yes`
- Diagnostics:
  - `tixsec doctor`
- Maintenance:
  - `tixsec maintenance`
  - `tixsec uninstall`
- Interactive menu for common actions.
- Consistent validation and controlled errors.

## Diagnostics checks

`tixsec doctor` verifies:

- State directory existence and `0700` permissions
- Configuration
- Machine profile
- Detection rules
- Network policy
- Enforcement policy
- Event store integrity
- Evidence chain integrity
- Incident store readability
- SENTINEL running status
- Monitoring-gap count

It exits nonzero if any critical local check fails.

## Validation

```text
cargo fmt --check
cargo test
cargo build --release
```

Results:

```text
54 unit tests passed
20 integration tests passed
3 environment-dependent tests ignored
0 failures
```

Runtime validation:

```text
PASS  state-directory
PASS  configuration
PASS  machine-profile
PASS  detection-rules
PASS  network-policy
PASS  enforcement-policy
PASS  event-store
PASS  evidence-chain
PASS  incidents
PASS  sentinel
WARN  monitoring-gaps
Diagnostics: 0 failure(s), 1 warning(s)
```

## Remaining limitations

- Rule and policy management is validation/inspection-based; interactive rule editors are not implemented.
- Maintenance supports diagnostics, export, and uninstall rather than automated pruning.
- Protection remains `DEGRADED`.
- Root system-service installation and reboot validation remain outstanding.

## Acceptance

**Phase 15 accepted for complete terminal administration of all implemented TIXSEC subsystems.**
