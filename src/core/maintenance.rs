use crate::core::attempts::load_attempts;
use crate::core::baselines::{load_file_baselines, load_network_baselines, load_startup_baselines};
use crate::core::error::{Error, Result};
use crate::core::events::{compact_store, EventStore, RetentionReport};
use crate::core::evidence::verify_store_and_chain;
use crate::core::incident::IncidentStore;
use crate::core::recovery::{load_checkpoints, write_checkpoint};
use crate::core::sentinel::SentinelSupervisor;
use crate::core::storage::StatePaths;
use crate::core::test_session;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreStatus {
    pub name: &'static str,
    pub path: PathBuf,
    pub exists: bool,
    pub records: u64,
    pub bytes: u64,
    pub valid: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionSummary {
    pub retention_days: u64,
    pub cutoff_unix: u64,
    pub applied: bool,
    pub pruned: u64,
    pub kept: u64,
    pub archive_path: Option<PathBuf>,
    pub start_sequence: u64,
}

fn file_bytes(path: &Path) -> u64 {
    fs::metadata(path)
        .map(|metadata| metadata.len())
        .unwrap_or(0)
}

pub fn store_statuses(paths: &StatePaths) -> Vec<StoreStatus> {
    let mut statuses = Vec::new();
    let event_status = EventStore::verify_read_only(&paths.events);
    let (events_valid, events_records, events_detail) = match &event_status {
        Ok(status) => (
            status.valid,
            status.record_count,
            if status.valid {
                format!(
                    "last sequence {:?}{}",
                    status.last_sequence,
                    status
                        .retention_start_sequence
                        .map(|start| format!(", retention starts at {start}"))
                        .unwrap_or_default()
                )
            } else {
                status.issues.join("; ")
            },
        ),
        Err(error) => (false, 0, error.to_string()),
    };
    statuses.push(StoreStatus {
        name: "events",
        path: paths.events.clone(),
        exists: paths.events.exists(),
        records: events_records,
        bytes: file_bytes(&paths.events),
        valid: events_valid,
        detail: events_detail,
    });
    let evidence = verify_store_and_chain(&paths.events, &paths.evidence_chain);
    let (evidence_valid, evidence_records, evidence_detail) = match evidence {
        Ok(report) => (
            report.valid(),
            report.chain_records,
            if report.valid() {
                format!("{} chain record(s) verified", report.chain_records)
            } else {
                report.issues.join("; ")
            },
        ),
        Err(error) => (false, 0, error.to_string()),
    };
    statuses.push(StoreStatus {
        name: "evidence",
        path: paths.evidence_chain.clone(),
        exists: paths.evidence_chain.exists(),
        records: evidence_records,
        bytes: file_bytes(&paths.evidence_chain),
        valid: evidence_valid,
        detail: evidence_detail,
    });
    let incidents = IncidentStore::new(&paths.root).list();
    let (incident_valid, incident_count, incident_detail) = match incidents {
        Ok(list) => (
            true,
            list.len() as u64,
            format!("{} incident record(s)", list.len()),
        ),
        Err(error) => (false, 0, error.to_string()),
    };
    statuses.push(StoreStatus {
        name: "incidents",
        path: paths.root.join("incidents"),
        exists: paths.root.join("incidents").exists(),
        records: incident_count,
        bytes: 0,
        valid: incident_valid,
        detail: incident_detail,
    });
    let file_baselines = load_file_baselines(paths);
    statuses.push(StoreStatus {
        name: "file-baselines",
        path: crate::core::baselines::file_baseline_path(paths),
        exists: crate::core::baselines::file_baseline_path(paths).exists(),
        records: file_baselines
            .as_ref()
            .map(|items| items.len() as u64)
            .unwrap_or(0),
        bytes: file_bytes(&crate::core::baselines::file_baseline_path(paths)),
        valid: file_baselines.is_ok(),
        detail: file_baselines
            .as_ref()
            .map(|items| format!("{} approved baseline entr(ies)", items.len()))
            .unwrap_or_else(|error| error.to_string()),
    });
    let startup_baselines = load_startup_baselines(paths);
    statuses.push(StoreStatus {
        name: "startup-baselines",
        path: crate::core::baselines::startup_baseline_path(paths),
        exists: crate::core::baselines::startup_baseline_path(paths).exists(),
        records: startup_baselines
            .as_ref()
            .map(|items| items.len() as u64)
            .unwrap_or(0),
        bytes: file_bytes(&crate::core::baselines::startup_baseline_path(paths)),
        valid: startup_baselines.is_ok(),
        detail: startup_baselines
            .as_ref()
            .map(|items| format!("{} startup baseline entr(ies)", items.len()))
            .unwrap_or_else(|error| error.to_string()),
    });
    let network_baselines = load_network_baselines(paths);
    statuses.push(StoreStatus {
        name: "network-baselines",
        path: crate::core::baselines::network_baseline_path(paths),
        exists: crate::core::baselines::network_baseline_path(paths).exists(),
        records: network_baselines
            .as_ref()
            .map(|items| items.len() as u64)
            .unwrap_or(0),
        bytes: file_bytes(&crate::core::baselines::network_baseline_path(paths)),
        valid: network_baselines.is_ok(),
        detail: network_baselines
            .as_ref()
            .map(|items| format!("{} network baseline snapshot(s)", items.len()))
            .unwrap_or_else(|error| error.to_string()),
    });
    let attempts = load_attempts(paths);
    statuses.push(StoreStatus {
        name: "attempts",
        path: crate::core::attempts::attempts_path(paths),
        exists: crate::core::attempts::attempts_path(paths).exists(),
        records: attempts
            .as_ref()
            .map(|items| items.len() as u64)
            .unwrap_or(0),
        bytes: file_bytes(&crate::core::attempts::attempts_path(paths)),
        valid: attempts.is_ok(),
        detail: attempts
            .as_ref()
            .map(|items| format!("{} attempt record(s)", items.len()))
            .unwrap_or_else(|error| error.to_string()),
    });
    let checkpoints = load_checkpoints(paths);
    statuses.push(StoreStatus {
        name: "recovery",
        path: crate::core::recovery::checkpoints_path(paths),
        exists: crate::core::recovery::checkpoints_path(paths).exists(),
        records: checkpoints
            .as_ref()
            .map(|items| items.len() as u64)
            .unwrap_or(0),
        bytes: file_bytes(&crate::core::recovery::checkpoints_path(paths)),
        valid: checkpoints.is_ok(),
        detail: checkpoints
            .as_ref()
            .map(|items| format!("{} recovery checkpoint(s)", items.len()))
            .unwrap_or_else(|error| error.to_string()),
    });
    let test_dir = test_session::session_dir(paths);
    statuses.push(StoreStatus {
        name: "test-session",
        path: test_dir.clone(),
        exists: test_dir.exists(),
        records: 0,
        bytes: 0,
        valid: true,
        detail: if test_session::is_active(paths) {
            "test session active (simulated data only)".to_owned()
        } else {
            "no test session".to_owned()
        },
    });
    statuses
}

fn protected_event_ids(paths: &StatePaths) -> HashSet<String> {
    let mut ids = HashSet::new();
    if let Ok(incidents) = IncidentStore::new(&paths.root).list() {
        for incident in incidents {
            ids.insert(incident.detection_event_id.clone());
        }
    }
    ids
}

pub fn compact_retention(
    paths: &StatePaths,
    retention_days: u64,
    apply: bool,
) -> Result<RetentionSummary> {
    if retention_days == 0 {
        return Err(Error::invalid_argument(
            "retention days must be greater than zero",
        ));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::lifecycle("system clock is before the Unix epoch"))?;
    let cutoff_unix = now.saturating_sub(retention_days.saturating_mul(86_400));
    if !paths.events.exists() {
        return Ok(RetentionSummary {
            retention_days,
            cutoff_unix,
            applied: apply,
            pruned: 0,
            kept: 0,
            archive_path: None,
            start_sequence: 1,
        });
    }
    let keep_ids = protected_event_ids(paths);
    let keep_sequences: HashSet<u64> = HashSet::new();
    let report: RetentionReport = if apply {
        compact_store(&paths.events, cutoff_unix, &keep_sequences, &keep_ids, now)?
    } else {
        let records = EventStore::open_query(&paths.events).read_all()?;
        let pruned = records
            .iter()
            .filter(|record| {
                record.collected_unix < cutoff_unix
                    && !keep_ids.contains(&record.event_id)
                    && !matches!(
                        record.category.as_str(),
                        "detection" | "correlation" | "enforcement" | "incident"
                    )
            })
            .count() as u64;
        RetentionReport {
            pruned,
            kept: records.len() as u64 - pruned,
            archive_path: None,
            start_sequence: crate::core::events::retention_start(&paths.events)?,
            cutoff_unix,
        }
    };
    if apply && report.pruned > 0 {
        let note = format!(
            "retention_compacted:pruned={}:cutoff_unix={}",
            report.pruned, cutoff_unix
        );
        let _ = write_checkpoint(paths, &note);
    }
    Ok(RetentionSummary {
        retention_days,
        cutoff_unix,
        applied: apply,
        pruned: report.pruned,
        kept: report.kept,
        archive_path: report.archive_path,
        start_sequence: report.start_sequence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::events::{EventInput, EventStore};
    use crate::core::storage::from_explicit_root;
    use std::fs;

    #[test]
    fn retention_keeps_detections_and_compacts_old_events() {
        let root =
            std::env::temp_dir().join(format!("tixsec-maintenance-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = from_explicit_root(root);
        fs::create_dir_all(&paths.root).unwrap();
        let mut store = EventStore::open(&paths.events).unwrap();
        let old = 1_000_000u64;
        for index in 0..3 {
            store
                .append(EventInput {
                    category: if index == 2 {
                        "detection"
                    } else {
                        "process_lifecycle"
                    }
                    .to_owned(),
                    source: "test".to_owned(),
                    observed_unix: old + index,
                    collected_unix: old + index,
                    quality: "test".to_owned(),
                    actor: "test".to_owned(),
                    process: "test".to_owned(),
                    resource: "test".to_owned(),
                    operation: "test_op".to_owned(),
                    result: "recorded".to_owned(),
                    original: "test".to_owned(),
                })
                .unwrap();
        }
        drop(store);
        let summary = compact_retention(&paths, 365, true).unwrap();
        assert_eq!(summary.pruned, 2);
        let status = EventStore::verify_read_only(&paths.events).unwrap();
        assert!(status.valid);
        assert_eq!(status.record_count, 1);
        let _ = fs::remove_dir_all(&paths.root);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResetReport {
    pub stopped_engine: bool,
    pub restarted_engine: bool,
    pub cleared_events: bool,
    pub cleared_evidence: bool,
    pub cleared_incidents: u64,
    pub cleared_attempts: bool,
    pub cleared_recovery: bool,
    pub cleared_test_session: bool,
}

pub fn reset_records(paths: &StatePaths) -> Result<ResetReport> {
    let was_running = SentinelSupervisor::observe(paths)?.running;
    if was_running {
        SentinelSupervisor::stop(paths)?;
    }
    let cleared_events = remove_if_exists(&paths.events)?;
    let cleared_evidence = remove_if_exists(&paths.evidence_chain)?;
    let cleared_attempts = remove_if_exists(&crate::core::attempts::attempts_path(paths))?;
    let cleared_recovery = remove_if_exists(&crate::core::recovery::checkpoints_path(paths))?;
    let mut cleared_incidents = 0u64;
    let incident_dir = paths.root.join("incidents");
    if let Ok(entries) = fs::read_dir(&incident_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) == Some("incident") {
                if fs::remove_file(&path).is_ok() {
                    cleared_incidents += 1;
                }
            }
        }
    }
    let _ = fs::remove_file(&paths.health);
    let _ = fs::remove_file(&paths.sentinel_failure);
    let cleared_test_session = crate::core::test_session::stop(paths).unwrap_or(false);
    let restarted_engine = if was_running {
        SentinelSupervisor::start(paths).is_ok()
    } else {
        false
    };
    Ok(ResetReport {
        stopped_engine: was_running,
        restarted_engine,
        cleared_events,
        cleared_evidence,
        cleared_incidents,
        cleared_attempts,
        cleared_recovery,
        cleared_test_session,
    })
}

fn remove_if_exists(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::io("failed to clear local record file", error)),
    }
}
