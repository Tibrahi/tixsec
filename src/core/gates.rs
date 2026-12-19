use crate::core::config::Config;
use crate::core::detection::RuleSet;
use crate::core::enforcement::EnforcementPolicy;
use crate::core::events::EventStore;
use crate::core::evidence::verify_store_and_chain;
use crate::core::network_policy::NetworkPolicy;
use crate::core::observation::CollectorState;
use crate::core::operator_auth;
use crate::core::sentinel::SentinelStatus;
use crate::core::storage::StatePaths;

pub const MANDATORY_COLLECTORS: [&str; 4] = ["process", "network", "authentication", "file"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectionGate {
    pub id: &'static str,
    pub name: &'static str,
    pub mandatory: bool,
    pub passed: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GateReport {
    pub gates: Vec<ProtectionGate>,
    pub active: bool,
    pub failed_mandatory: Vec<String>,
}

impl GateReport {
    pub fn summary(&self) -> String {
        let mandatory = self
            .gates
            .iter()
            .filter(|gate| gate.mandatory)
            .collect::<Vec<_>>();
        let passed = mandatory.iter().filter(|gate| gate.passed).count();
        format!(
            "{passed} of {} mandatory protection gates passing",
            mandatory.len()
        )
    }

    pub fn render(&self) -> String {
        let mut output = String::new();
        output.push_str(&format!(
            "Protection gates: {}\n",
            if self.active {
                "ALL PASSING (ACTIVE)".to_owned()
            } else {
                self.summary()
            }
        ));
        for gate in &self.gates {
            output.push_str(&format!(
                "  [{}] {:<24} {}  {}\n",
                if gate.passed {
                    "PASS"
                } else if gate.mandatory {
                    "FAIL"
                } else {
                    "INFO"
                },
                gate.name,
                if gate.mandatory {
                    "mandatory"
                } else {
                    "optional"
                },
                gate.detail
            ));
        }
        output
    }
}

pub fn evaluate(
    paths: &StatePaths,
    sentinel: &SentinelStatus,
    installed: bool,
    config_ok: bool,
    profile_ok: bool,
    privileged: bool,
    privileged_detail: &str,
    require_operator_auth: bool,
) -> GateReport {
    let mut gates = Vec::new();

    let policies_ok = RuleSet::load(&paths.rules).is_ok()
        && NetworkPolicy::load(&paths.network_policy).is_ok()
        && EnforcementPolicy::load(&paths.root.join("config/enforcement.conf")).is_ok();
    let installation_ok = installed && config_ok && profile_ok && policies_ok;
    gates.push(ProtectionGate {
        id: "installation",
        name: "Installation and policies",
        mandatory: true,
        passed: installation_ok,
        detail: if installation_ok {
            "state, configuration, profile, and policies are valid".to_owned()
        } else {
            "state, configuration, profile, or policy files are missing or invalid".to_owned()
        },
    });

    let engine_ok = sentinel.running && sentinel.state != "FAILED";
    gates.push(ProtectionGate {
        id: "engine",
        name: "Background engine",
        mandatory: true,
        passed: engine_ok,
        detail: if engine_ok {
            format!(
                "SENTINEL is running{} (reported state {})",
                sentinel
                    .pid
                    .map(|pid| format!(" with PID {pid}"))
                    .unwrap_or_default(),
                sentinel.state
            )
        } else {
            format!("SENTINEL is not running (state {})", sentinel.state)
        },
    });

    gates.push(ProtectionGate {
        id: "privileged-deployment",
        name: "Deployment verification",
        mandatory: true,
        passed: privileged,
        detail: privileged_detail.to_owned(),
    });

    let protection_enabled = Config::load(&paths.config)
        .map(|config| config.protection_enabled)
        .unwrap_or(false);
    gates.push(ProtectionGate {
        id: "protection-enabled",
        name: "Protection setting",
        mandatory: true,
        passed: protection_enabled,
        detail: if protection_enabled {
            "protection is enabled in configuration".to_owned()
        } else {
            "protection is disabled; run 'sudo /usr/local/bin/tixsec protect enable' and restart SENTINEL"
                .to_owned()
        },
    });

    let mut failing_collectors = Vec::new();
    for collector_id in MANDATORY_COLLECTORS {
        match sentinel
            .collectors
            .iter()
            .find(|collector| collector.id == collector_id)
        {
            Some(collector) if collector.state == CollectorState::Operational => {}
            Some(collector) => {
                failing_collectors.push(format!("{}={}", collector.id, collector.state.label()))
            }
            None => failing_collectors.push(format!("{collector_id}=missing")),
        }
    }
    gates.push(ProtectionGate {
        id: "domain-collectors",
        name: "Protection domains",
        mandatory: true,
        passed: failing_collectors.is_empty(),
        detail: if failing_collectors.is_empty() {
            "process, network, authentication, and file collectors are operational".to_owned()
        } else {
            format!(
                "collectors not operational: {}",
                failing_collectors.join(", ")
            )
        },
    });

    let evidence_ok = EventStore::verify_read_only(&paths.events)
        .map(|status| status.valid)
        .unwrap_or(false)
        && verify_store_and_chain(&paths.events, &paths.evidence_chain)
            .map(|report| report.valid())
            .unwrap_or(false);
    gates.push(ProtectionGate {
        id: "evidence-integrity",
        name: "Evidence integrity",
        mandatory: true,
        passed: evidence_ok,
        detail: if evidence_ok {
            "event store and hash-linked evidence chain are valid".to_owned()
        } else {
            "event store or evidence chain is invalid or unreadable".to_owned()
        },
    });

    let operator_supported = operator_auth::pam_library_available();
    let operator_ok = !require_operator_auth || operator_supported;
    gates.push(ProtectionGate {
        id: "operator-authentication",
        name: "Operator authentication",
        mandatory: require_operator_auth,
        passed: operator_ok,
        detail: if require_operator_auth {
            if operator_supported {
                "required and native OS authentication support is available".to_owned()
            } else {
                "required but native OS authentication support is unavailable".to_owned()
            }
        } else {
            "not required by configuration".to_owned()
        },
    });

    let failed_mandatory = gates
        .iter()
        .filter(|gate| gate.mandatory && !gate.passed)
        .map(|gate| format!("{}: {}", gate.name, gate.detail))
        .collect::<Vec<_>>();
    let active = failed_mandatory.is_empty();
    GateReport {
        gates,
        active,
        failed_mandatory,
    }
}

pub fn render_gates(gates: &[ProtectionGate], active: bool) -> String {
    let failed_mandatory = gates
        .iter()
        .filter(|gate| gate.mandatory && !gate.passed)
        .map(|gate| format!("{}: {}", gate.name, gate.detail))
        .collect::<Vec<_>>();
    let report = GateReport {
        gates: gates.to_vec(),
        active,
        failed_mandatory,
    };
    report.render()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::observation::CollectorStatus;
    use crate::core::storage::from_explicit_root;
    use std::fs;

    fn collector(id: &str, state: CollectorState) -> CollectorStatus {
        CollectorStatus {
            id: id.to_owned(),
            state,
            source: "test".to_owned(),
            observations: 1,
            last_success_unix: Some(1),
            detail: "test".to_owned(),
            monitoring_gap: None,
        }
    }

    fn sentinel_with_collectors(states: [CollectorState; 4]) -> SentinelStatus {
        SentinelStatus {
            running: true,
            pid: Some(1),
            state: "DEGRADED".to_owned(),
            last_snapshot_unix: Some(1),
            last_sequence: Some(1),
            reason: "test".to_owned(),
            stale_pid_record: false,
            collectors: vec![
                collector("process", states[0]),
                collector("network", states[1]),
                collector("authentication", states[2]),
                collector("file", states[3]),
            ],
            monitoring_gaps: Vec::new(),
            event_record_count: Some(0),
            event_last_sequence: Some(0),
        }
    }

    fn prepared_paths(name: &str) -> StatePaths {
        let root =
            std::env::temp_dir().join(format!("tixsec-gates-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = from_explicit_root(root);
        let mut config = Config::initialize(&paths.config).unwrap_or_default();
        config.protection_enabled = true;
        let _ = crate::core::storage::write_private_atomic(&paths.config, &config.render());
        let _ = RuleSet::initialize(&paths.rules);
        let _ = NetworkPolicy::initialize(&paths.network_policy);
        let _ = EnforcementPolicy::initialize(&paths.root.join("config/enforcement.conf"));
        let _ = crate::core::profile::MachineProfile::initialize(&paths.profile);
        let _ = EventStore::open(&paths.events);
        paths
    }

    #[test]
    fn all_gates_passing_reports_active() {
        let paths = prepared_paths("active");
        let sentinel = sentinel_with_collectors([CollectorState::Operational; 4]);
        let report = evaluate(
            &paths,
            &sentinel,
            true,
            true,
            true,
            true,
            "running as administrator",
            false,
        );
        assert!(report.active, "report: {}", report.render());
        assert!(report.failed_mandatory.is_empty());
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn degraded_collector_or_non_privileged_blocks_active() {
        let paths = prepared_paths("degraded");
        let sentinel = sentinel_with_collectors([
            CollectorState::Operational,
            CollectorState::Operational,
            CollectorState::Degraded,
            CollectorState::Operational,
        ]);
        let report = evaluate(
            &paths,
            &sentinel,
            true,
            true,
            true,
            true,
            "running as administrator",
            false,
        );
        assert!(!report.active);
        assert!(report
            .failed_mandatory
            .iter()
            .any(|reason| reason.contains("Protection domains")));
        let sentinel = sentinel_with_collectors([CollectorState::Operational; 4]);
        let report = evaluate(
            &paths,
            &sentinel,
            true,
            true,
            true,
            false,
            "not privileged",
            false,
        );
        assert!(!report.active);
        assert!(report
            .failed_mandatory
            .iter()
            .any(|reason| reason.contains("Deployment verification")));
        let _ = fs::remove_dir_all(&paths.root);
    }
}
