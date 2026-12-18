use crate::core::error::{Error, Result};
use crate::core::events::EventStore;
use crate::core::storage::StatePaths;
use crate::core::store::{read_integrity_store, write_integrity_store};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const ATTEMPTS_FORMAT: &str = "tixsec-attempts-v1";
const MAX_ATTEMPTS: usize = 2_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptRecord {
    pub observed_unix: u64,
    pub source: String,
    pub actor: String,
    pub source_address: String,
    pub result: String,
    pub reason: String,
    pub event_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangingUsernamePattern {
    pub source_address: String,
    pub source: String,
    pub usernames: Vec<String>,
    pub count: usize,
    pub first_unix: u64,
    pub last_unix: u64,
    pub window_seconds: u64,
}

pub fn attempts_path(paths: &StatePaths) -> PathBuf {
    paths.root.join("attempts/attempts.log")
}

fn fields(record: &AttemptRecord) -> Vec<String> {
    vec![
        record.observed_unix.to_string(),
        record.source.clone(),
        record.actor.clone(),
        record.source_address.clone(),
        record.result.clone(),
        record.reason.clone(),
        record.event_id.clone(),
    ]
}

fn from_fields(fields: &[String]) -> Result<AttemptRecord> {
    if fields.len() != 7 {
        return Err(Error::storage("attempt record has an invalid field count"));
    }
    Ok(AttemptRecord {
        observed_unix: fields[0]
            .parse::<u64>()
            .map_err(|_| Error::storage("attempt timestamp is invalid"))?,
        source: fields[1].clone(),
        actor: fields[2].clone(),
        source_address: fields[3].clone(),
        result: fields[4].clone(),
        reason: fields[5].clone(),
        event_id: fields[6].clone(),
    })
}

pub fn load_attempts(paths: &StatePaths) -> Result<Vec<AttemptRecord>> {
    read_integrity_store(&attempts_path(paths), ATTEMPTS_FORMAT)?
        .iter()
        .map(|fields| from_fields(fields))
        .collect()
}

pub fn record_attempt(paths: &StatePaths, record: AttemptRecord) -> Result<()> {
    let mut attempts = load_attempts(paths)?;
    if attempts
        .iter()
        .any(|existing| !record.event_id.is_empty() && existing.event_id == record.event_id)
    {
        return Ok(());
    }
    attempts.push(record);
    if attempts.len() > MAX_ATTEMPTS {
        let excess = attempts.len() - MAX_ATTEMPTS;
        attempts.drain(0..excess);
    }
    let records = attempts.iter().map(fields).collect::<Vec<_>>();
    write_integrity_store(&attempts_path(paths), ATTEMPTS_FORMAT, &records)
}

fn extract_source_address(resource: &str) -> String {
    let Some(rest) = resource.strip_prefix("from:") else {
        return "unavailable".to_owned();
    };
    match rest.rsplit_once(':') {
        Some((address, _port)) if !address.is_empty() => address.to_owned(),
        _ => rest.to_owned(),
    }
}

fn extract_source(process: &str) -> String {
    process
        .split_once("service:")
        .and_then(|(_, rest)| rest.split('/').next())
        .filter(|value| !value.is_empty())
        .unwrap_or("authentication")
        .to_owned()
}

fn clean_actor(actor: &str) -> String {
    let value = actor.strip_prefix("account:").unwrap_or(actor);
    if value.is_empty() || value == "unavailable" || value == "unknown" {
        "unavailable".to_owned()
    } else {
        value.to_owned()
    }
}

pub fn ingest_from_events(paths: &StatePaths) -> Result<usize> {
    let store = EventStore::open_query(&paths.events);
    let records = store.read_recent(4_000_000).unwrap_or_default();
    let mut attempts = load_attempts(paths)?;
    let known = attempts
        .iter()
        .map(|record| record.event_id.clone())
        .collect::<Vec<_>>();
    let mut added = 0usize;
    for record in records {
        if record.category != "authentication" {
            continue;
        }
        if known.iter().any(|existing| existing == &record.event_id) {
            continue;
        }
        let attempt = AttemptRecord {
            observed_unix: record.observed_unix,
            source: extract_source(&record.process),
            actor: clean_actor(&record.actor),
            source_address: extract_source_address(&record.resource),
            result: record.result.clone(),
            reason: record.operation.clone(),
            event_id: record.event_id.clone(),
        };
        attempts.push(attempt);
        added += 1;
    }
    if added == 0 {
        return Ok(0);
    }
    attempts.sort_chronologically();
    if attempts.len() > MAX_ATTEMPTS {
        let excess = attempts.len() - MAX_ATTEMPTS;
        attempts.drain(0..excess);
    }
    let records = attempts.iter().map(fields).collect::<Vec<_>>();
    write_integrity_store(&attempts_path(paths), ATTEMPTS_FORMAT, &records)?;
    Ok(added)
}

trait SortAttempts {
    fn sort_chronologically(&mut self);
}

impl SortAttempts for Vec<AttemptRecord> {
    fn sort_chronologically(&mut self) {
        self.sort_by(|left, right| {
            left.observed_unix
                .cmp(&right.observed_unix)
                .then_with(|| left.event_id.cmp(&right.event_id))
        });
    }
}

pub fn detect_changing_usernames(
    attempts: &[AttemptRecord],
    threshold: usize,
    window_seconds: u64,
) -> Vec<ChangingUsernamePattern> {
    let threshold = threshold.max(2);
    let mut grouped: BTreeMap<(String, String), Vec<&AttemptRecord>> = BTreeMap::new();
    for attempt in attempts {
        if attempt.result != "failed" && attempt.result != "invalid_user" {
            continue;
        }
        let username = clean_actor(&attempt.actor);
        if username == "unavailable" {
            continue;
        }
        grouped
            .entry((attempt.source_address.clone(), attempt.source.clone()))
            .or_default()
            .push(attempt);
    }
    let mut patterns = Vec::new();
    for ((source_address, source), mut group) in grouped {
        group.sort_by_key(|attempt| attempt.observed_unix);
        let mut start = 0usize;
        for end in 0..group.len() {
            while group[end]
                .observed_unix
                .saturating_sub(group[start].observed_unix)
                > window_seconds
            {
                start += 1;
            }
            let window = &group[start..=end];
            let mut usernames = window
                .iter()
                .map(|attempt| clean_actor(&attempt.actor))
                .filter(|name| name != "unavailable")
                .collect::<Vec<_>>();
            usernames.sort();
            usernames.dedup();
            if usernames.len() >= threshold {
                patterns.push(ChangingUsernamePattern {
                    source_address: source_address.clone(),
                    source: source.clone(),
                    usernames,
                    count: window.len(),
                    first_unix: window
                        .first()
                        .map(|attempt| attempt.observed_unix)
                        .unwrap_or(0),
                    last_unix: window
                        .last()
                        .map(|attempt| attempt.observed_unix)
                        .unwrap_or(0),
                    window_seconds,
                });
                break;
            }
        }
    }
    patterns
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::from_explicit_root;
    use std::fs;

    fn temp_paths(name: &str) -> StatePaths {
        let root =
            std::env::temp_dir().join(format!("tixsec-attempts-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        from_explicit_root(root)
    }

    #[test]
    fn changing_usernames_are_detected_per_source() {
        let now = 1_000_000u64;
        let attempts = vec![
            AttemptRecord {
                observed_unix: now,
                source: "sshd".to_owned(),
                actor: "kalisa".to_owned(),
                source_address: "10.0.0.5".to_owned(),
                result: "failed".to_owned(),
                reason: "ssh_login_attempt".to_owned(),
                event_id: "e1".to_owned(),
            },
            AttemptRecord {
                observed_unix: now + 10,
                source: "sshd".to_owned(),
                actor: "john".to_owned(),
                source_address: "10.0.0.5".to_owned(),
                result: "failed".to_owned(),
                reason: "ssh_login_attempt".to_owned(),
                event_id: "e2".to_owned(),
            },
            AttemptRecord {
                observed_unix: now + 20,
                source: "sshd".to_owned(),
                actor: "willy".to_owned(),
                source_address: "10.0.0.5".to_owned(),
                result: "invalid_user".to_owned(),
                reason: "ssh_login_attempt".to_owned(),
                event_id: "e3".to_owned(),
            },
        ];
        let patterns = detect_changing_usernames(&attempts, 3, 300);
        assert_eq!(patterns.len(), 1);
        assert_eq!(patterns[0].usernames.len(), 3);
        assert!(detect_changing_usernames(&attempts, 4, 300).is_empty());
    }

    #[test]
    fn attempt_store_round_trips() {
        let paths = temp_paths("store");
        fs::create_dir_all(&paths.root).unwrap();
        record_attempt(
            &paths,
            AttemptRecord {
                observed_unix: 1,
                source: "sshd".to_owned(),
                actor: "alice".to_owned(),
                source_address: "127.0.0.1".to_owned(),
                result: "failed".to_owned(),
                reason: "ssh_login_attempt".to_owned(),
                event_id: "e1".to_owned(),
            },
        )
        .unwrap();
        let loaded = load_attempts(&paths).unwrap();
        assert_eq!(loaded.len(), 1);
        let _ = fs::remove_dir_all(&paths.root);
    }
}
