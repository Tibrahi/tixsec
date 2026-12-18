use crate::core::events::EventRecord;
use std::collections::HashSet;

pub const CORRELATION_VERSION: u32 = 1;
const NETWORK_PROCESS_WINDOW_SECONDS: u64 = 600;
const AUTH_NETWORK_WINDOW_SECONDS: u64 = 300;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorrelationFinding {
    pub correlation_key: String,
    pub relation: String,
    pub confidence: String,
    pub subject: String,
    pub object: String,
    pub evidence_event_ids: Vec<String>,
    pub basis: String,
    pub causal_claim: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnresolvedCorrelation {
    pub event_id: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CorrelationReport {
    pub findings: Vec<CorrelationFinding>,
    pub unresolved: Vec<UnresolvedCorrelation>,
}

pub struct CorrelationEngine;

impl CorrelationEngine {
    pub fn correlate(records: &[EventRecord]) -> CorrelationReport {
        let mut findings = Vec::new();
        let mut unresolved = Vec::new();
        correlate_detection_evidence(records, &mut findings);
        correlate_parent_child(records, &mut findings);
        correlate_network_process(records, &mut findings, &mut unresolved);
        correlate_auth_network(records, &mut findings);
        findings.sort_by(|left, right| left.correlation_key.cmp(&right.correlation_key));
        findings.dedup_by(|left, right| left.correlation_key == right.correlation_key);
        unresolved.sort_by(|left, right| left.event_id.cmp(&right.event_id));
        CorrelationReport {
            findings,
            unresolved,
        }
    }
}

fn correlate_detection_evidence(records: &[EventRecord], findings: &mut Vec<CorrelationFinding>) {
    for record in records {
        if record.category != "detection" || record.operation != "rule_matched" {
            continue;
        }
        let evidence = record
            .original
            .split_once("evidence=")
            .and_then(|(_, rest)| rest.split(';').next())
            .map(|text| {
                text.split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if evidence.is_empty() {
            continue;
        }
        let mut all_evidence = evidence.clone();
        all_evidence.push(record.event_id.clone());
        all_evidence.sort();
        all_evidence.dedup();
        findings.push(CorrelationFinding {
            correlation_key: format!("detection-evidence:{}", record.event_id),
            relation: "detection_supported_by_evidence".to_owned(),
            confidence: "high".to_owned(),
            subject: record.resource.clone(),
            object: evidence.join(","),
            evidence_event_ids: all_evidence,
            basis: "Detection event explicitly references its supporting source event IDs"
                .to_owned(),
            causal_claim: false,
        });
    }
}

fn correlate_parent_child(records: &[EventRecord], findings: &mut Vec<CorrelationFinding>) {
    for record in records {
        if record.category != "process_lifecycle"
            || record.operation != "process_parent_relationship"
            || record.result != "observed"
            || !record.quality.contains("matching_parent_instance")
        {
            continue;
        }
        let parent = record
            .original
            .split_once("parent_instance=")
            .and_then(|(_, rest)| rest.split(';').next())
            .map(str::trim)
            .unwrap_or("unavailable");
        if parent == "unavailable" {
            continue;
        }
        findings.push(CorrelationFinding {
            correlation_key: format!("parent-child:{}", record.event_id),
            relation: "process_parent_child".to_owned(),
            confidence: "high".to_owned(),
            subject: record.process.clone(),
            object: parent.to_owned(),
            evidence_event_ids: vec![record.event_id.clone()],
            basis: "Child parent PID was observed and matched to a parent process instance in the same snapshot".to_owned(),
            causal_claim: false,
        });
    }
}

fn correlate_network_process(
    records: &[EventRecord],
    findings: &mut Vec<CorrelationFinding>,
    unresolved: &mut Vec<UnresolvedCorrelation>,
) {
    let process_events = records
        .iter()
        .filter(|record| record.category == "process_lifecycle")
        .collect::<Vec<_>>();
    for network in records {
        if network.category != "network_snapshot" {
            continue;
        }
        let mut associations = Vec::new();
        for association in network.process.split(',') {
            if let Some(parsed) = parse_process_association(association) {
                associations.push(parsed);
            }
        }
        if associations.is_empty() {
            continue;
        }
        let mut matched_any = false;
        for (pid, start) in associations {
            let identity_fragment = format!("/pid:{pid}/start:{start}");
            if let Some(process) = process_events.iter().find(|process| {
                process.process.contains(&identity_fragment)
                    && process.collected_unix.abs_diff(network.collected_unix)
                        <= NETWORK_PROCESS_WINDOW_SECONDS
            }) {
                matched_any = true;
                let mut evidence = vec![network.event_id.clone(), process.event_id.clone()];
                evidence.sort();
                evidence.dedup();
                findings.push(CorrelationFinding {
                    correlation_key: format!(
                        "process-network:{}:{}",
                        network.event_id, process.event_id
                    ),
                    relation: "network_connection_to_process".to_owned(),
                    confidence: "high".to_owned(),
                    subject: network.resource.clone(),
                    object: process.process.clone(),
                    evidence_event_ids: evidence,
                    basis: "Network socket inode was directly associated with a process instance through /proc fd evidence".to_owned(),
                    causal_claim: false,
                });
            }
        }
        if !matched_any {
            unresolved.push(UnresolvedCorrelation {
                event_id: network.event_id.clone(),
                reason: "network observation has a process association but no matching process lifecycle event in the time window".to_owned(),
            });
        }
    }
}

fn correlate_auth_network(records: &[EventRecord], findings: &mut Vec<CorrelationFinding>) {
    let network_events = records
        .iter()
        .filter(|record| record.category == "network_snapshot")
        .collect::<Vec<_>>();
    for authentication in records {
        if authentication.category != "authentication" {
            continue;
        }
        let Some(source_ip) = authentication
            .resource
            .strip_prefix("from:")
            .and_then(|rest| rest.rsplit_once(':').map(|(address, _)| address))
        else {
            continue;
        };
        if source_ip.is_empty() {
            continue;
        }
        for network in &network_events {
            if authentication
                .collected_unix
                .abs_diff(network.collected_unix)
                > AUTH_NETWORK_WINDOW_SECONDS
            {
                continue;
            }
            if !network.resource.contains(source_ip) {
                continue;
            }
            let mut evidence = vec![authentication.event_id.clone(), network.event_id.clone()];
            evidence.sort();
            evidence.dedup();
            findings.push(CorrelationFinding {
                correlation_key: format!(
                    "auth-network:{}:{}",
                    authentication.event_id, network.event_id
                ),
                relation: "authentication_source_address_shared_with_network_observation".to_owned(),
                confidence: "medium".to_owned(),
                subject: authentication.actor.clone(),
                object: network.resource.clone(),
                evidence_event_ids: evidence,
                basis: "Authentication source address and network endpoint share the same observed address within 300 seconds; this is a temporal/shared-entity association, not proof of causation".to_owned(),
                causal_claim: false,
            });
        }
    }
}

fn parse_process_association(value: &str) -> Option<(String, String)> {
    let pid = value
        .split_once("pid:")
        .and_then(|(_, rest)| rest.split('/').next())?
        .trim();
    let start = value
        .split_once("/start:")
        .and_then(|(_, rest)| rest.split('/').next())?
        .trim();
    if pid.is_empty() || start.is_empty() {
        return None;
    }
    Some((pid.to_owned(), start.to_owned()))
}

#[allow(dead_code)]
fn unique_evidence(records: &[EventRecord]) -> HashSet<String> {
    records
        .iter()
        .map(|record| record.event_id.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        sequence: u64,
        category: &str,
        operation: &str,
        result: &str,
        process: &str,
        resource: &str,
        original: &str,
        time: u64,
    ) -> EventRecord {
        EventRecord {
            sequence,
            event_id: format!("tixsec-event-{sequence:020}"),
            category: category.to_owned(),
            source: "test".to_owned(),
            observed_unix: time,
            collected_unix: time,
            quality: "test".to_owned(),
            actor: "account:alice".to_owned(),
            process: process.to_owned(),
            resource: resource.to_owned(),
            operation: operation.to_owned(),
            result: result.to_owned(),
            original: original.to_owned(),
            integrity: "test".to_owned(),
        }
    }

    #[test]
    fn detection_correlates_to_referenced_evidence() {
        let records = vec![
            record(1, "file_integrity", "file_content_changed", "observed", "unavailable", "/etc/passwd", "x", 100),
            record(2, "detection", "rule_matched", "medium", "global", "TIXSEC-FILE-001", "rule_id=TIXSEC-FILE-001; evidence=tixsec-event-00000000000000000001; finding_key=x", 101),
        ];
        let report = CorrelationEngine::correlate(&records);
        let finding = report
            .findings
            .iter()
            .find(|f| f.relation == "detection_supported_by_evidence")
            .unwrap();
        assert_eq!(finding.confidence, "high");
        assert!(finding
            .evidence_event_ids
            .contains(&"tixsec-event-00000000000000000001".to_owned()));
        assert!(!finding.causal_claim);
    }

    #[test]
    fn network_process_correlation_requires_direct_process_evidence() {
        let records = vec![
            record(
                1,
                "process_lifecycle",
                "process_discovered",
                "observed",
                "boot:b/pid:10/start:20",
                "/usr/bin/test",
                "x",
                100,
            ),
            record(
                2,
                "network_snapshot",
                "connection_observed",
                "ESTABLISHED",
                "pid:10/start:20/exe:/usr/bin/test",
                "127.0.0.1:5000->127.0.0.1:443",
                "x",
                101,
            ),
        ];
        let report = CorrelationEngine::correlate(&records);
        let finding = report
            .findings
            .iter()
            .find(|f| f.relation == "network_connection_to_process")
            .unwrap();
        assert_eq!(finding.confidence, "high");
        assert_eq!(finding.evidence_event_ids.len(), 2);
        assert!(report.unresolved.is_empty());
    }

    #[test]
    fn weak_auth_network_association_is_medium_and_not_causal() {
        let records = vec![
            record(
                1,
                "authentication",
                "ssh_login_attempt",
                "failed",
                "service:sshd",
                "from:192.0.2.10:2222",
                "x",
                100,
            ),
            record(
                2,
                "network_snapshot",
                "connection_observed",
                "ESTABLISHED",
                "unavailable",
                "127.0.0.1:5000->192.0.2.10:443",
                "x",
                120,
            ),
        ];
        let report = CorrelationEngine::correlate(&records);
        let finding = report
            .findings
            .iter()
            .find(|f| f.relation == "authentication_source_address_shared_with_network_observation")
            .unwrap();
        assert_eq!(finding.confidence, "medium");
        assert!(!finding.causal_claim);
        assert!(finding.basis.contains("not proof of causation"));
    }

    #[test]
    fn identical_inputs_produce_identical_correlations() {
        let records = vec![
            record(
                1,
                "process_lifecycle",
                "process_discovered",
                "observed",
                "boot:b/pid:10/start:20",
                "/usr/bin/test",
                "x",
                100,
            ),
            record(
                2,
                "network_snapshot",
                "connection_observed",
                "ESTABLISHED",
                "pid:10/start:20/exe:/usr/bin/test",
                "127.0.0.1:5000->127.0.0.1:443",
                "x",
                101,
            ),
        ];
        assert_eq!(
            CorrelationEngine::correlate(&records),
            CorrelationEngine::correlate(&records)
        );
    }
}
