use crate::core::baselines::{load_file_baselines, load_startup_baselines};
use crate::core::error::{Error, Result};
use crate::core::events::EventStore;
use crate::core::incident::{IncidentStatus, IncidentStore};
use crate::core::storage::StatePaths;
use crate::core::store::{read_integrity_store, write_integrity_store};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const RECOVERY_FORMAT: &str = "tixsec-recovery-v1";
const MAX_CHECKPOINTS: usize = 100;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryCheckpoint {
    pub recorded_unix: u64,
    pub last_event_sequence: u64,
    pub last_event_integrity: String,
    pub file_baselines: u64,
    pub startup_baselines: u64,
    pub open_incidents: u64,
    pub note: String,
}

pub fn checkpoints_path(paths: &StatePaths) -> PathBuf {
    paths.root.join("recovery/checkpoints.log")
}

fn fields(checkpoint: &RecoveryCheckpoint) -> Vec<String> {
    vec![
        checkpoint.recorded_unix.to_string(),
        checkpoint.last_event_sequence.to_string(),
        checkpoint.last_event_integrity.clone(),
        checkpoint.file_baselines.to_string(),
        checkpoint.startup_baselines.to_string(),
        checkpoint.open_incidents.to_string(),
        checkpoint.note.clone(),
    ]
}

fn from_fields(fields: &[String]) -> Result<RecoveryCheckpoint> {
    if fields.len() != 7 {
        return Err(Error::storage(
            "recovery checkpoint has an invalid field count",
        ));
    }
    Ok(RecoveryCheckpoint {
        recorded_unix: fields[0]
            .parse::<u64>()
            .map_err(|_| Error::storage("recovery checkpoint timestamp is invalid"))?,
        last_event_sequence: fields[1]
            .parse::<u64>()
            .map_err(|_| Error::storage("recovery checkpoint sequence is invalid"))?,
        last_event_integrity: fields[2].clone(),
        file_baselines: fields[3]
            .parse::<u64>()
            .map_err(|_| Error::storage("recovery checkpoint baseline count is invalid"))?,
        startup_baselines: fields[4]
            .parse::<u64>()
            .map_err(|_| Error::storage("recovery checkpoint startup count is invalid"))?,
        open_incidents: fields[5]
            .parse::<u64>()
            .map_err(|_| Error::storage("recovery checkpoint incident count is invalid"))?,
        note: fields[6].clone(),
    })
}

pub fn load_checkpoints(paths: &StatePaths) -> Result<Vec<RecoveryCheckpoint>> {
    read_integrity_store(&checkpoints_path(paths), RECOVERY_FORMAT)?
        .iter()
        .map(|fields| from_fields(fields))
        .collect()
}

pub fn write_checkpoint(paths: &StatePaths, note: &str) -> Result<RecoveryCheckpoint> {
    let records = EventStore::open_query(&paths.events)
        .read_recent(262_144)
        .unwrap_or_default();
    let last = records.last();
    let file_baselines = load_file_baselines(paths)
        .map(|items| items.len() as u64)
        .unwrap_or(0);
    let startup_baselines = load_startup_baselines(paths)
        .map(|items| items.len() as u64)
        .unwrap_or(0);
    let open_incidents = IncidentStore::new(&paths.root)
        .list()
        .unwrap_or_default()
        .iter()
        .filter(|incident| {
            matches!(
                incident.status,
                IncidentStatus::Open | IncidentStatus::Investigating
            )
        })
        .count() as u64;
    let checkpoint = RecoveryCheckpoint {
        recorded_unix: unix_now()?,
        last_event_sequence: last.map(|record| record.sequence).unwrap_or(0),
        last_event_integrity: last
            .map(|record| record.integrity.clone())
            .unwrap_or_else(|| "genesis".to_owned()),
        file_baselines,
        startup_baselines,
        open_incidents,
        note: note.to_owned(),
    };
    let mut checkpoints = load_checkpoints(paths)?;
    checkpoints.push(checkpoint.clone());
    if checkpoints.len() > MAX_CHECKPOINTS {
        let excess = checkpoints.len() - MAX_CHECKPOINTS;
        checkpoints.drain(0..excess);
    }
    let rows = checkpoints.iter().map(fields).collect::<Vec<_>>();
    write_integrity_store(&checkpoints_path(paths), RECOVERY_FORMAT, &rows)?;
    Ok(checkpoint)
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::lifecycle("system clock is before the Unix epoch"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::from_explicit_root;
    use std::fs;

    #[test]
    fn checkpoints_round_trip() {
        let root =
            std::env::temp_dir().join(format!("tixsec-recovery-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = from_explicit_root(root);
        fs::create_dir_all(&paths.root).unwrap();
        let checkpoint = write_checkpoint(&paths, "unit-test").unwrap();
        assert_eq!(checkpoint.note, "unit-test");
        let loaded = load_checkpoints(&paths).unwrap();
        assert_eq!(loaded.len(), 1);
        let _ = fs::remove_dir_all(&paths.root);
    }
}
