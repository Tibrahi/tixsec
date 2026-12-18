use crate::core::attempts::{detect_changing_usernames, AttemptRecord};
use crate::core::detection::RuleSet;
use crate::core::error::{Error, Result};
use crate::core::events::{EventInput, EventStore};
use crate::core::storage::from_explicit_root;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScenarioResult {
    pub name: String,
    pub kind: String,
    pub expected: String,
    pub observed: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct EvaluationReport {
    pub results: Vec<ScenarioResult>,
    pub attack_total: usize,
    pub attack_detected: usize,
    pub benign_total: usize,
    pub benign_flagged: usize,
    pub response_correct: usize,
    pub cpu_ticks: u64,
    pub peak_rss_kb: u64,
    pub state_bytes: u64,
    pub generated_unix: u64,
}

impl EvaluationReport {
    pub fn detection_rate(&self) -> f32 {
        if self.attack_total == 0 {
            0.0
        } else {
            self.attack_detected as f32 / self.attack_total as f32 * 100.0
        }
    }

    pub fn false_positive_rate(&self) -> f32 {
        if self.benign_total == 0 {
            0.0
        } else {
            self.benign_flagged as f32 / self.benign_total as f32 * 100.0
        }
    }

    pub fn response_accuracy(&self) -> f32 {
        if self.attack_total == 0 {
            0.0
        } else {
            self.response_correct as f32 / self.attack_total as f32 * 100.0
        }
    }

    pub fn render(&self) -> String {
        let mut output = String::new();
        output.push_str("TIXSEC deterministic protection evaluation\n");
        output.push_str(&format!(
            "Generated (Unix seconds): {}\n",
            self.generated_unix
        ));
        output.push_str("Measurement basis: synthetic deterministic scenarios in an isolated temporary state directory; this is not a guarantee.\n\n");
        output.push_str(&format!(
            "Detection rate: {:.1}% ({}/{})\n",
            self.detection_rate(),
            self.attack_detected,
            self.attack_total
        ));
        output.push_str(&format!(
            "False-positive rate: {:.1}% ({}/{})\n",
            self.false_positive_rate(),
            self.benign_flagged,
            self.benign_total
        ));
        output.push_str(&format!(
            "Response accuracy: {:.1}% ({}/{})\n",
            self.response_accuracy(),
            self.response_correct,
            self.attack_total
        ));
        output.push_str(&format!(
            "Resource consumption: cpu_ticks={} peak_rss_kb={} state_bytes={}\n\n",
            self.cpu_ticks, self.peak_rss_kb, self.state_bytes
        ));
        output.push_str("Scenarios:\n");
        for result in &self.results {
            output.push_str(&format!(
                "  [{}] {:<28} expected={} observed={} {}\n",
                if result.passed { "PASS" } else { "FAIL" },
                result.name,
                result.expected,
                result.observed,
                result.detail
            ));
        }
        output
    }

    pub fn render_machine(&self) -> String {
        let mut output = String::new();
        output.push_str("format = tixsec-test-report-v1\n");
        output.push_str(&format!("generated_unix = {}\n", self.generated_unix));
        output.push_str(&format!("attack_total = {}\n", self.attack_total));
        output.push_str(&format!("attack_detected = {}\n", self.attack_detected));
        output.push_str(&format!("benign_total = {}\n", self.benign_total));
        output.push_str(&format!("benign_flagged = {}\n", self.benign_flagged));
        output.push_str(&format!("response_correct = {}\n", self.response_correct));
        output.push_str(&format!("cpu_ticks = {}\n", self.cpu_ticks));
        output.push_str(&format!("peak_rss_kb = {}\n", self.peak_rss_kb));
        output.push_str(&format!("state_bytes = {}\n", self.state_bytes));
        for result in &self.results {
            output.push_str(&format!(
                "scenario = {} | kind={} | expected={} | observed={} | passed={}\n",
                result.name, result.kind, result.expected, result.observed, result.passed
            ));
        }
        output
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn synthetic_event(
    operation: &str,
    category: &str,
    result: &str,
    actor: &str,
    resource: &str,
    original: &str,
) -> EventInput {
    let timestamp = now();
    EventInput {
        category: category.to_owned(),
        source: "evaluation-suite".to_owned(),
        observed_unix: timestamp,
        collected_unix: timestamp,
        quality: "simulated_evaluation_scenario".to_owned(),
        actor: actor.to_owned(),
        process: "unavailable".to_owned(),
        resource: resource.to_owned(),
        operation: operation.to_owned(),
        result: result.to_owned(),
        original: original.to_owned(),
    }
}

fn evaluate_events(name: &str, events: &[EventInput]) -> (Vec<String>, PathBuf) {
    let root =
        std::env::temp_dir().join(format!("tixsec-evaluation-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let paths = from_explicit_root(root.clone());
    let _ = fs::create_dir_all(&paths.root);
    let mut store = EventStore::open(&paths.events).expect("evaluation event store");
    for event in events {
        store
            .append(event.clone())
            .expect("evaluation event append");
    }
    let records = store.read_all().expect("evaluation read");
    let rules = RuleSet::default();
    let findings = rules.evaluate(&records);
    let mut rule_ids = findings
        .into_iter()
        .map(|finding| finding.rule_id)
        .collect::<Vec<_>>();
    rule_ids.sort();
    rule_ids.dedup();
    (rule_ids, root)
}

fn attack_scenario(
    results: &mut Vec<ScenarioResult>,
    name: &str,
    expected_rule: &str,
    events: &[EventInput],
) -> (bool, bool) {
    let (observed_rules, root) = evaluate_events(name, events);
    let _ = fs::remove_dir_all(&root);
    let detected = observed_rules.iter().any(|rule| rule == expected_rule);
    let correct = observed_rules.len() == 1 && observed_rules[0] == expected_rule;
    results.push(ScenarioResult {
        name: name.to_owned(),
        kind: "attack".to_owned(),
        expected: expected_rule.to_owned(),
        observed: if observed_rules.is_empty() {
            "none".to_owned()
        } else {
            observed_rules.join(",")
        },
        passed: detected,
        detail: if correct {
            "expected rule matched".to_owned()
        } else if detected {
            "expected rule matched with additional findings".to_owned()
        } else {
            "expected rule did not match".to_owned()
        },
    });
    (detected, correct)
}

fn benign_scenario(results: &mut Vec<ScenarioResult>, name: &str, events: &[EventInput]) -> bool {
    let (observed_rules, root) = evaluate_events(name, events);
    let _ = fs::remove_dir_all(&root);
    let clean = observed_rules.is_empty();
    results.push(ScenarioResult {
        name: name.to_owned(),
        kind: "benign".to_owned(),
        expected: "no detection".to_owned(),
        observed: if observed_rules.is_empty() {
            "none".to_owned()
        } else {
            observed_rules.join(",")
        },
        passed: clean,
        detail: if clean {
            "no false positive".to_owned()
        } else {
            "benign activity was flagged".to_owned()
        },
    });
    clean
}

fn process_resource_usage() -> (u64, u64) {
    let cpu_ticks = fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|text| {
            let end = text.rfind(')')?;
            let fields = text[end + 2..].split_whitespace().collect::<Vec<_>>();
            let utime = fields.get(11)?.parse::<u64>().ok()?;
            let stime = fields.get(12)?.parse::<u64>().ok()?;
            Some(utime + stime)
        })
        .unwrap_or(0);
    let peak_rss_kb = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                if key.trim() != "VmHWM" {
                    return None;
                }
                value.split_whitespace().next()?.parse::<u64>().ok()
            })
        })
        .unwrap_or(0);
    (cpu_ticks, peak_rss_kb)
}

fn record_attack_scenario(
    results: &mut Vec<ScenarioResult>,
    attack_total: &mut usize,
    attack_detected: &mut usize,
    response_correct: &mut usize,
    name: &str,
    expected: &str,
    events: &[EventInput],
) {
    let (detected, correct) = attack_scenario(results, name, expected, events);
    *attack_total += 1;
    if detected {
        *attack_detected += 1;
    }
    if correct {
        *response_correct += 1;
    }
}

fn record_benign_scenario(
    results: &mut Vec<ScenarioResult>,
    benign_total: &mut usize,
    benign_flagged: &mut usize,
    name: &str,
    events: &[EventInput],
) {
    *benign_total += 1;
    if !benign_scenario(results, name, events) {
        *benign_flagged += 1;
    }
}

pub fn run_evaluation() -> Result<EvaluationReport> {
    let mut results = Vec::new();
    let mut attack_total = 0usize;
    let mut attack_detected = 0usize;
    let mut response_correct = 0usize;
    let mut benign_total = 0usize;
    let mut benign_flagged = 0usize;

    let mut auth_events = Vec::new();
    for attempt in 0..3 {
        auth_events.push(synthetic_event(
            "ssh_login_attempt",
            "authentication",
            "failed",
            "account:kalisa",
            "from:192.0.2.10:52000",
            &format!("simulated=true; attempt={attempt}"),
        ));
    }
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "auth_repeated_failure",
        "TIXSEC-AUTH-001",
        &auth_events,
    );

    // Changing-username pattern is evaluated by the attempt analysis module.
    let attempts = vec![
        AttemptRecord {
            observed_unix: 100,
            source: "sshd".to_owned(),
            actor: "kalisa".to_owned(),
            source_address: "192.0.2.10".to_owned(),
            result: "failed".to_owned(),
            reason: "ssh_login_attempt".to_owned(),
            event_id: "e1".to_owned(),
        },
        AttemptRecord {
            observed_unix: 110,
            source: "sshd".to_owned(),
            actor: "john".to_owned(),
            source_address: "192.0.2.10".to_owned(),
            result: "failed".to_owned(),
            reason: "ssh_login_attempt".to_owned(),
            event_id: "e2".to_owned(),
        },
        AttemptRecord {
            observed_unix: 120,
            source: "sshd".to_owned(),
            actor: "willy".to_owned(),
            source_address: "192.0.2.10".to_owned(),
            result: "invalid_user".to_owned(),
            reason: "ssh_login_attempt".to_owned(),
            event_id: "e3".to_owned(),
        },
    ];
    let changing = detect_changing_usernames(&attempts, 3, 300);
    attack_total += 1;
    if !changing.is_empty() {
        attack_detected += 1;
        response_correct += 1;
    }
    results.push(ScenarioResult {
        name: "auth_changing_usernames".to_owned(),
        kind: "attack".to_owned(),
        expected: "TIXSEC-AUTH-002".to_owned(),
        observed: if changing.is_empty() {
            "none".to_owned()
        } else {
            "TIXSEC-AUTH-002".to_owned()
        },
        passed: !changing.is_empty(),
        detail: "changing-username pattern analysis".to_owned(),
    });

    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "file_content_change",
        "TIXSEC-FILE-001",
        &[synthetic_event(
            "file_content_changed",
            "file_integrity",
            "observed",
            "file",
            "/tmp/evaluation/protected.txt",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "file_permission_change",
        "TIXSEC-FILE-002",
        &[synthetic_event(
            "file_permission_changed",
            "file_integrity",
            "observed",
            "file",
            "/tmp/evaluation/protected.txt",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "file_new_executable",
        "TIXSEC-FILE-003",
        &[synthetic_event(
            "new_executable_observed",
            "file_integrity",
            "observed",
            "file",
            "/tmp/evaluation/new-tool",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "file_deletion",
        "TIXSEC-FILE-004",
        &[synthetic_event(
            "file_delete_event_observed",
            "file_integrity",
            "observed",
            "file",
            "/tmp/evaluation/protected.txt",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "file_malicious_indicator",
        "TIXSEC-FILE-005",
        &[synthetic_event(
            "malicious_file_indicator",
            "file_integrity",
            "observed",
            "file",
            "/tmp/evaluation/suspicious.bin",
            "indicators=extension_magic_mismatch",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "backup_integrity_failure",
        "TIXSEC-FILE-006",
        &[synthetic_event(
            "backup_integrity_failed",
            "file_integrity",
            "observed",
            "operator",
            "manifest=daily",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "privilege_configuration_change",
        "TIXSEC-PRIV-001",
        &[synthetic_event(
            "privilege_configuration_changed",
            "device",
            "observed",
            "operator",
            "privilege-config",
            "changes=modified:/etc/passwd",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "privilege_transition",
        "TIXSEC-PRIV-002",
        &[synthetic_event(
            "privilege_transition_observed",
            "device",
            "observed",
            "process",
            "privilege-transition",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "memory_pressure",
        "TIXSEC-SYS-001",
        &[synthetic_event(
            "memory_pressure_threshold",
            "device",
            "observed",
            "system",
            "system-activity",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "startup_integrity",
        "TIXSEC-START-001",
        &[synthetic_event(
            "startup_integrity_changed",
            "device",
            "observed",
            "system",
            "startup",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "removable_media",
        "TIXSEC-DEV-001",
        &[synthetic_event(
            "removable_media_detected",
            "device",
            "observed",
            "device",
            "sdb",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "network_policy_deny",
        "TIXSEC-NET-001",
        &[synthetic_event(
            "network_connection_evaluated",
            "network_policy",
            "policy_denied_observed",
            "network",
            "10.0.0.9:4444",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "network_port_scan",
        "TIXSEC-NET-002",
        &[synthetic_event(
            "port_scan_pattern",
            "network_policy",
            "observed",
            "network",
            "network-anomaly",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "network_beaconing",
        "TIXSEC-NET-003",
        &[synthetic_event(
            "beaconing_pattern",
            "network_policy",
            "observed",
            "network",
            "network-anomaly",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "network_traffic_volume",
        "TIXSEC-NET-004",
        &[synthetic_event(
            "traffic_volume_anomaly",
            "network_policy",
            "observed",
            "network",
            "network-traffic",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "network_new_device",
        "TIXSEC-NET-005",
        &[synthetic_event(
            "new_network_device",
            "network_policy",
            "observed",
            "network",
            "network-device",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "network_configuration_change",
        "TIXSEC-NET-007",
        &[synthetic_event(
            "network_configuration_changed",
            "network_policy",
            "observed",
            "system",
            "network-config",
            "simulated=true",
        )],
    );
    record_attack_scenario(
        &mut results,
        &mut attack_total,
        &mut attack_detected,
        &mut response_correct,
        "process_pid_reuse",
        "TIXSEC-PROC-001",
        &[synthetic_event(
            "process_identity_changed",
            "process_lifecycle",
            "pid_reuse_detected",
            "process",
            "pid:1234",
            "simulated=true",
        )],
    );

    record_benign_scenario(
        &mut results,
        &mut benign_total,
        &mut benign_flagged,
        "benign_single_failed_login",
        &[synthetic_event(
            "ssh_login_attempt",
            "authentication",
            "failed",
            "account:alice",
            "from:192.0.2.10:52000",
            "simulated=true",
        )],
    );
    record_benign_scenario(
        &mut results,
        &mut benign_total,
        &mut benign_flagged,
        "benign_normal_file_write",
        &[synthetic_event(
            "file_change_event_observed",
            "file_integrity",
            "observed",
            "file",
            "/tmp/evaluation/notes.txt",
            "simulated=true",
        )],
    );
    record_benign_scenario(
        &mut results,
        &mut benign_total,
        &mut benign_flagged,
        "benign_routine_connection",
        &[synthetic_event(
            "connection_observed",
            "network_snapshot",
            "ESTABLISHED",
            "network",
            "10.0.0.1:443",
            "simulated=true",
        )],
    );
    record_benign_scenario(
        &mut results,
        &mut benign_total,
        &mut benign_flagged,
        "benign_process_start",
        &[synthetic_event(
            "process_started_observed",
            "process_lifecycle",
            "appeared_between_snapshots",
            "process",
            "pid:4321",
            "simulated=true",
        )],
    );
    record_benign_scenario(
        &mut results,
        &mut benign_total,
        &mut benign_flagged,
        "benign_network_device_refresh",
        &[synthetic_event(
            "collector_health_observed",
            "collector_health",
            "recorded",
            "tixsec:sentinel",
            "collector",
            "simulated=true",
        )],
    );

    let (cpu_ticks, peak_rss_kb) = process_resource_usage();
    Ok(EvaluationReport {
        results,
        attack_total,
        attack_detected,
        benign_total,
        benign_flagged,
        response_correct,
        cpu_ticks,
        peak_rss_kb,
        state_bytes: 0,
        generated_unix: now(),
    })
}

pub fn write_report(report: &EvaluationReport) -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("tixsec-evaluation-report-{}", std::process::id()));
    fs::create_dir_all(&dir)
        .map_err(|error| Error::io("failed to create evaluation report directory", error))?;
    let human_path = dir.join("evaluation-report.txt");
    let machine_path = dir.join("evaluation-report.machine.txt");
    fs::write(&human_path, report.render())
        .map_err(|error| Error::io("failed to write evaluation report", error))?;
    fs::write(&machine_path, report.render_machine())
        .map_err(|error| Error::io("failed to write machine evaluation report", error))?;
    Ok(human_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_evaluation_meets_expected_rules() {
        let report = run_evaluation().unwrap();
        assert!(report.attack_total >= 18);
        assert_eq!(report.attack_detected, report.attack_total);
        assert_eq!(report.benign_flagged, 0);
        assert!(report.response_correct >= report.attack_total - 1);
    }
}
