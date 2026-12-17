use crate::core::events::EventRecord;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticationFinding {
    pub account: String,
    pub failures: usize,
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub first_collected_unix: u64,
    pub last_collected_unix: u64,
    pub source_addresses: Vec<String>,
    pub evidence_event_ids: Vec<String>,
}

pub fn investigate_failed_authentication(
    records: &[EventRecord],
    threshold: usize,
    window_seconds: u64,
) -> Vec<AuthenticationFinding> {
    let mut grouped: BTreeMap<String, Vec<&EventRecord>> = BTreeMap::new();
    for record in records {
        if record.category != "authentication" {
            continue;
        }
        if record.result != "failed" && record.result != "invalid_user" {
            continue;
        }
        let account = record
            .actor
            .strip_prefix("account:")
            .unwrap_or("unavailable")
            .to_owned();
        if account == "unavailable" {
            continue;
        }
        grouped.entry(account).or_default().push(record);
    }

    let mut findings = Vec::new();
    for (account, mut events) in grouped {
        events.sort_by_key(|record| record.sequence);
        let mut window_start = 0usize;
        for end in 0..events.len() {
            while events[end]
                .collected_unix
                .saturating_sub(events[window_start].collected_unix)
                > window_seconds
            {
                window_start += 1;
            }
            let count = end - window_start + 1;
            if count >= threshold {
                let slice = &events[window_start..=end];
                let mut sources = slice
                    .iter()
                    .filter_map(|record| record.resource.strip_prefix("from:").map(str::to_owned))
                    .collect::<Vec<_>>();
                sources.sort();
                sources.dedup();
                findings.push(AuthenticationFinding {
                    account: account.clone(),
                    failures: count,
                    first_sequence: slice[0].sequence,
                    last_sequence: slice[slice.len() - 1].sequence,
                    first_collected_unix: slice[0].collected_unix,
                    last_collected_unix: slice[slice.len() - 1].collected_unix,
                    source_addresses: sources,
                    evidence_event_ids: slice
                        .iter()
                        .map(|record| record.event_id.clone())
                        .collect(),
                });
                break;
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth_record(
        sequence: u64,
        account: &str,
        source: &str,
        time: u64,
        result: &str,
    ) -> EventRecord {
        EventRecord {
            sequence,
            event_id: format!("tixsec-event-{sequence:020}"),
            category: "authentication".to_owned(),
            source: "/var/log/auth.log".to_owned(),
            observed_unix: time,
            collected_unix: time,
            quality: "syslog_time_not_normalized".to_owned(),
            actor: format!("account:{account}"),
            process: "service:sshd".to_owned(),
            resource: format!("from:{source}"),
            operation: "ssh_login_attempt".to_owned(),
            result: result.to_owned(),
            original: "test fixture".to_owned(),
            integrity: "test".to_owned(),
        }
    }

    #[test]
    fn repeated_failures_within_window_produce_evidence_backed_finding() {
        let records = vec![
            auth_record(1, "alice", "192.0.2.10", 100, "failed"),
            auth_record(2, "alice", "192.0.2.10", 110, "failed"),
            auth_record(3, "alice", "192.0.2.11", 120, "invalid_user"),
            auth_record(4, "alice", "192.0.2.12", 1000, "failed"),
        ];
        let findings = investigate_failed_authentication(&records, 3, 300);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].account, "alice");
        assert_eq!(findings[0].failures, 3);
        assert_eq!(findings[0].evidence_event_ids.len(), 3);
        assert_eq!(findings[0].source_addresses.len(), 2);
    }

    #[test]
    fn failures_outside_time_window_do_not_trigger() {
        let records = vec![
            auth_record(1, "alice", "192.0.2.10", 100, "failed"),
            auth_record(2, "alice", "192.0.2.10", 500, "failed"),
            auth_record(3, "alice", "192.0.2.10", 900, "failed"),
        ];
        assert!(investigate_failed_authentication(&records, 3, 300).is_empty());
    }
}
