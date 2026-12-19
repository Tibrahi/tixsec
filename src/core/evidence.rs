use crate::core::error::{Error, Result};
use crate::core::events::{EventRecord, EventStore};
use crate::core::profile::PRODUCT_VERSION;
use crate::core::sha256::sha256_hex;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CHAIN_FORMAT: &str = "tixsec-evidence-chain-v1";
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MANIFEST_FORMAT: &str = "tixsec-evidence-export-v1";
const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;

#[cfg(unix)]
extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

#[cfg(unix)]
fn lock_chain_file(file: &fs::File, operation: i32) -> Result<()> {
    if unsafe { flock(file.as_raw_fd(), operation) } != 0 {
        return Err(Error::storage("failed to lock evidence chain"));
    }
    Ok(())
}

#[cfg(not(unix))]
fn lock_chain_file(_file: &fs::File, _operation: i32) -> Result<()> {
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainEntry {
    pub chain_sequence: u64,
    pub event_sequence: u64,
    pub event_id: String,
    pub event_line_sha256: String,
    pub previous_hash: String,
    pub record_hash: String,
    pub category: String,
    pub collected_unix: u64,
}

impl ChainEntry {
    fn payload(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            CHAIN_FORMAT,
            self.chain_sequence,
            self.event_sequence,
            self.event_id,
            self.event_line_sha256,
            self.previous_hash,
            self.category,
            self.collected_unix
        )
    }

    fn render_line(&self) -> String {
        [
            CHAIN_FORMAT.to_owned(),
            self.chain_sequence.to_string(),
            self.event_sequence.to_string(),
            self.event_id.clone(),
            self.event_line_sha256.clone(),
            self.previous_hash.clone(),
            self.record_hash.clone(),
            self.category.clone(),
            self.collected_unix.to_string(),
        ]
        .join("\t")
    }

    fn parse_line(line: &str) -> Result<Self> {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 9 || fields[0] != CHAIN_FORMAT {
            return Err(Error::storage("unsupported evidence chain record format"));
        }
        let entry = ChainEntry {
            chain_sequence: fields[1]
                .parse::<u64>()
                .map_err(|_| Error::storage("evidence chain sequence is invalid"))?,
            event_sequence: fields[2]
                .parse::<u64>()
                .map_err(|_| Error::storage("evidence chain event sequence is invalid"))?,
            event_id: fields[3].to_owned(),
            event_line_sha256: fields[4].to_owned(),
            previous_hash: fields[5].to_owned(),
            record_hash: fields[6].to_owned(),
            category: fields[7].to_owned(),
            collected_unix: fields[8]
                .parse::<u64>()
                .map_err(|_| Error::storage("evidence chain timestamp is invalid"))?,
        };
        let expected = format!("sha256:{}", sha256_hex(entry.payload().as_bytes()));
        if entry.record_hash != expected {
            return Err(Error::storage("evidence chain record hash mismatch"));
        }
        Ok(entry)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceVerificationReport {
    pub chain_path: PathBuf,
    pub chain_records: u64,
    pub event_records: u64,
    pub chain_continuity_valid: bool,
    pub event_match_valid: bool,
    pub issues: Vec<String>,
}

impl EvidenceVerificationReport {
    pub fn valid(&self) -> bool {
        self.chain_continuity_valid && self.event_match_valid && self.issues.is_empty()
    }
}

pub struct EvidenceChain {
    path: PathBuf,
}

impl EvidenceChain {
    pub fn new(path: PathBuf) -> Self {
        EvidenceChain { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn sync(&self, records: &[EventRecord]) -> Result<u64> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| Error::io("failed to create evidence chain directory", error))?;
        }
        let mut file = open_chain_for_update(&self.path)?;
        lock_chain_file(&file, LOCK_EX)?;
        let mut entries = read_chain_entries(&self.path)?;
        let mut issues = Vec::new();
        validate_chain(&entries, &mut issues);
        if !issues.is_empty() {
            return Err(Error::storage(format!(
                "existing evidence chain is invalid: {}",
                issues.join("; ")
            )));
        }
        for (index, entry) in entries.iter().take(records.len()).enumerate() {
            verify_entry_matches_record(entry, &records[index], &mut issues);
        }
        if !issues.is_empty() {
            return Err(Error::storage(format!(
                "evidence chain does not match the event store: {}",
                issues.join("; ")
            )));
        }
        if entries.len() > records.len() {
            return Ok(0);
        }
        let mut appended = 0u64;
        let mut buffer = String::new();
        let mut pending = 0usize;
        for record in &records[entries.len()..] {
            let chain_sequence = entries.len() as u64 + 1;
            let previous_hash = entries
                .last()
                .map(|entry| entry.record_hash.clone())
                .unwrap_or_else(|| GENESIS_HASH.to_owned());
            let event_line_sha256 = sha256_hex(record.render_line().as_bytes());
            let mut entry = ChainEntry {
                chain_sequence,
                event_sequence: record.sequence,
                event_id: record.event_id.clone(),
                event_line_sha256,
                previous_hash,
                record_hash: String::new(),
                category: record.category.clone(),
                collected_unix: record.collected_unix,
            };
            entry.record_hash = format!("sha256:{}", sha256_hex(entry.payload().as_bytes()));
            buffer.push_str(&entry.render_line());
            buffer.push('\n');
            entries.push(entry);
            appended += 1;
            pending += 1;
            if pending >= 1024 {
                file.write_all(buffer.as_bytes())
                    .map_err(|error| Error::io("failed to append evidence chain records", error))?;
                file.sync_all()
                    .map_err(|error| Error::io("failed to flush evidence chain records", error))?;
                buffer.clear();
                pending = 0;
            }
        }
        if !buffer.is_empty() {
            file.write_all(buffer.as_bytes())
                .map_err(|error| Error::io("failed to append evidence chain records", error))?;
            file.sync_all()
                .map_err(|error| Error::io("failed to flush evidence chain records", error))?;
        }
        Ok(appended)
    }

    pub fn tail_state(&self) -> Result<(u64, String)> {
        if !self.path.exists() {
            return Ok((0, GENESIS_HASH.to_owned()));
        }
        let mut file = fs::File::open(&self.path)
            .map_err(|error| Error::io("failed to open evidence chain", error))?;
        lock_chain_file(&file, LOCK_SH)?;
        let length = file
            .metadata()
            .map(|metadata| metadata.len())
            .map_err(|error| Error::io("failed to inspect evidence chain", error))?;
        if length == 0 {
            return Ok((0, GENESIS_HASH.to_owned()));
        }
        let start = length.saturating_sub(4096);
        file.seek(SeekFrom::Start(start))
            .map_err(|error| Error::io("failed to seek evidence chain tail", error))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|error| Error::io("failed to read evidence chain tail", error))?;
        let text = String::from_utf8_lossy(&bytes);
        let line = text
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| Error::storage("evidence chain tail contains no records"))?;
        let entry = ChainEntry::parse_line(line)?;
        Ok((entry.chain_sequence, entry.record_hash))
    }

    pub fn append_records(
        &self,
        records: &[EventRecord],
        first_chain_sequence: u64,
        previous_hash: String,
    ) -> Result<(u64, String)> {
        if records.is_empty() {
            return Ok((0, previous_hash));
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| Error::io("failed to create evidence chain directory", error))?;
        }
        let mut file = open_chain_for_update(&self.path)?;
        lock_chain_file(&file, LOCK_EX)?;
        let mut entries = read_chain_entries(&self.path)?;
        let mut issues = Vec::new();
        validate_chain(&entries, &mut issues);
        if !issues.is_empty() {
            return Err(Error::storage(format!(
                "existing evidence chain is invalid: {}",
                issues.join("; ")
            )));
        }
        if entries.len() as u64 + 1 < first_chain_sequence {
            return Err(Error::storage(
                "evidence chain changed unexpectedly before incremental append",
            ));
        }
        let current_count = entries.len() as u64;
        let current_hash = entries
            .last()
            .map(|entry| entry.record_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_owned());
        if current_count + 1 == first_chain_sequence && current_hash != previous_hash {
            return Err(Error::storage(
                "evidence chain tail changed before incremental append",
            ));
        }
        let last_event_sequence = entries
            .last()
            .map(|entry| entry.event_sequence)
            .unwrap_or(0);
        let new_records = records
            .iter()
            .filter(|record| record.sequence > last_event_sequence)
            .collect::<Vec<_>>();
        if new_records.is_empty() {
            return Ok((current_count, current_hash));
        }
        if last_event_sequence > 0
            && new_records
                .first()
                .map(|record| record.sequence != last_event_sequence + 1)
                .unwrap_or(false)
        {
            return Err(Error::storage(
                "incremental evidence records do not continue the current chain tail",
            ));
        }
        let mut previous_hash = current_hash;
        let mut buffer = String::new();
        for record in new_records {
            let chain_sequence = entries.len() as u64 + 1;
            let event_line_sha256 = sha256_hex(record.render_line().as_bytes());
            let mut entry = ChainEntry {
                chain_sequence,
                event_sequence: record.sequence,
                event_id: record.event_id.clone(),
                event_line_sha256,
                previous_hash: previous_hash.clone(),
                record_hash: String::new(),
                category: record.category.clone(),
                collected_unix: record.collected_unix,
            };
            entry.record_hash = format!("sha256:{}", sha256_hex(entry.payload().as_bytes()));
            previous_hash = entry.record_hash.clone();
            buffer.push_str(&entry.render_line());
            buffer.push('\n');
            entries.push(entry);
        }
        file.write_all(buffer.as_bytes())
            .map_err(|error| Error::io("failed to append evidence chain records", error))?;
        file.sync_all()
            .map_err(|error| Error::io("failed to flush evidence chain records", error))?;
        Ok((entries.len() as u64, previous_hash))
    }

    pub fn verify(&self, records: &[EventRecord]) -> Result<EvidenceVerificationReport> {
        self.verify_with_retention(records, 1)
    }

    pub fn verify_with_retention(
        &self,
        records: &[EventRecord],
        retention_start_sequence: u64,
    ) -> Result<EvidenceVerificationReport> {
        let entries = read_chain_entries_locked(&self.path)?;
        let mut issues = Vec::new();
        let mut chain_continuity_valid = true;
        for issue in chain_validation_issues(&entries) {
            chain_continuity_valid = false;
            issues.push(issue);
        }
        let start = retention_start_sequence.max(1);
        let retained_entries = entries
            .iter()
            .filter(|entry| entry.event_sequence >= start)
            .collect::<Vec<_>>();
        let mut event_match_valid = true;
        if retained_entries.len() != records.len() {
            event_match_valid = false;
            issues.push(format!(
                "chain has {} retained records but event store has {}",
                retained_entries.len(),
                records.len()
            ));
        }
        for (index, entry) in retained_entries.iter().enumerate() {
            if let Some(record) = records.get(index) {
                let mut match_issues = Vec::new();
                verify_entry_matches_record(entry, record, &mut match_issues);
                if !match_issues.is_empty() {
                    event_match_valid = false;
                    issues.extend(match_issues);
                }
            }
        }
        Ok(EvidenceVerificationReport {
            chain_path: self.path.clone(),
            chain_records: entries.len() as u64,
            event_records: records.len() as u64,
            chain_continuity_valid,
            event_match_valid,
            issues,
        })
    }
}

/// Verify the live event store against the evidence chain while tolerating a
/// short SENTINEL update window. Both files are re-read on each retry so the
/// check does not compare a stale event snapshot with a newer chain.
pub fn verify_store_and_chain(
    events_path: &Path,
    chain_path: &Path,
) -> Result<EvidenceVerificationReport> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let store = EventStore::open_read_only(events_path)?;
        let records = store.read_all()?;
        let retention_start = crate::core::events::retention_start(events_path)?;
        let chain = EvidenceChain::new(chain_path.to_path_buf());
        let report = chain.verify_with_retention(&records, retention_start)?;
        if report.valid()
            || !report.chain_continuity_valid
            || report.chain_records == report.event_records
            || Instant::now() >= deadline
        {
            return Ok(report);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn read_chain_entries(path: &Path) -> Result<Vec<ChainEntry>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path)
        .map_err(|error| Error::io("failed to read evidence chain", error))?;
    let mut entries = Vec::new();
    for (line_number, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry = ChainEntry::parse_line(line).map_err(|error| {
            Error::storage(format!("evidence chain line {}: {error}", line_number + 1))
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

fn open_chain_for_update(path: &Path) -> Result<fs::File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).append(true);
    crate::platform::apply_file_mode(
        &mut options,
        crate::core::storage::file_mode_for(path, 0o600),
    );
    options
        .open(path)
        .map_err(|error| Error::io("failed to open evidence chain for update", error))
}

fn read_chain_entries_locked(path: &Path) -> Result<Vec<ChainEntry>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = fs::File::open(path)
        .map_err(|error| Error::io("failed to open evidence chain for verification", error))?;
    lock_chain_file(&file, LOCK_SH)?;
    read_chain_entries(path)
}

fn validate_chain(entries: &[ChainEntry], issues: &mut Vec<String>) {
    issues.extend(chain_validation_issues(entries));
}

fn chain_validation_issues(entries: &[ChainEntry]) -> Vec<String> {
    let mut issues = Vec::new();
    let mut previous_hash = GENESIS_HASH.to_owned();
    let mut seen_event_ids = HashSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let expected_sequence = index as u64 + 1;
        if entry.chain_sequence != expected_sequence {
            issues.push(format!(
                "chain position {} has sequence {}, expected {}",
                index + 1,
                entry.chain_sequence,
                expected_sequence
            ));
        }
        if entry.previous_hash != previous_hash {
            issues.push(format!(
                "chain record {} previous hash does not match the prior record hash",
                entry.chain_sequence
            ));
        }
        let expected_hash = format!("sha256:{}", sha256_hex(entry.payload().as_bytes()));
        if entry.record_hash != expected_hash {
            issues.push(format!(
                "chain record {} hash does not match its payload",
                entry.chain_sequence
            ));
        }
        if !seen_event_ids.insert(entry.event_id.clone()) {
            issues.push(format!(
                "duplicate event ID {} in evidence chain",
                entry.event_id
            ));
        }
        previous_hash = entry.record_hash.clone();
    }
    issues
}

fn verify_entry_matches_record(entry: &ChainEntry, record: &EventRecord, issues: &mut Vec<String>) {
    let line_hash = sha256_hex(record.render_line().as_bytes());
    if entry.event_sequence != record.sequence {
        issues.push(format!(
            "chain record {} event sequence does not match event store",
            entry.chain_sequence
        ));
    }
    if entry.event_id != record.event_id {
        issues.push(format!(
            "chain record {} event ID does not match event store",
            entry.chain_sequence
        ));
    }
    if entry.event_line_sha256 != line_hash {
        issues.push(format!(
            "event {} content hash does not match evidence chain",
            record.event_id
        ));
    }
}

pub struct EvidenceExporter;

impl EvidenceExporter {
    pub fn export(
        destination: &Path,
        events_path: &Path,
        chain_path: &Path,
    ) -> Result<EvidenceExportReport> {
        if destination.exists() {
            return Err(Error::storage(
                "export destination already exists; choose a new directory",
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let verification = verify_store_and_chain(events_path, chain_path)?;
            if !verification.valid() {
                return Err(Error::storage(format!(
                    "evidence chain verification failed: {}",
                    verification.issues.join("; ")
                )));
            }
            let mut_store = EventStore::open_read_only(events_path)?;
            let records = mut_store.read_all()?;
            let events_bytes = fs::read(events_path)
                .map_err(|error| Error::io("failed to read event store for export", error))?;
            let chain_bytes = fs::read(chain_path)
                .map_err(|error| Error::io("failed to read evidence chain for export", error))?;
            fs::create_dir_all(destination)
                .map_err(|error| Error::io("failed to create evidence export directory", error))?;
            let export_events = destination.join("events.log");
            let export_chain = destination.join("chain.log");
            fs::write(&export_events, &events_bytes)
                .map_err(|error| Error::io("failed to write exported event store", error))?;
            fs::write(&export_chain, &chain_bytes)
                .map_err(|error| Error::io("failed to write exported evidence chain", error))?;
            let exported_unix = unix_now();
            let last_record_hash = records
                .last()
                .map(|record| format!("sha256:{}", sha256_hex(record.render_line().as_bytes())))
                .unwrap_or_else(|| GENESIS_HASH.to_owned());
            let manifest = format!(
                "format = {MANIFEST_FORMAT}\nproduct = TIXSEC\nproduct_version = {PRODUCT_VERSION}\nexported_unix = {exported_unix}\nevent_count = {}\nchain_count = {}\nlast_event_id = {}\nlast_event_hash = {}\nevents_sha256 = {}\nchain_sha256 = {}\nverification = verified\n",
                records.len(),
                verification.chain_records,
                records.last().map(|record| record.event_id.as_str()).unwrap_or("unavailable"),
                last_record_hash,
                sha256_hex(&events_bytes),
                sha256_hex(&chain_bytes)
            );
            let manifest_path = destination.join("manifest.txt");
            fs::write(&manifest_path, manifest.as_bytes())
                .map_err(|error| Error::io("failed to write evidence export manifest", error))?;
            let export_verification = Self::verify_export(destination);
            match export_verification {
                Ok(report) if report.valid() => {
                    return Ok(EvidenceExportReport {
                        destination: destination.to_path_buf(),
                        event_count: report.event_records,
                        chain_count: report.chain_records,
                        events_sha256: sha256_hex(&events_bytes),
                        chain_sha256: sha256_hex(&chain_bytes),
                    });
                }
                Ok(_) | Err(_) if Instant::now() < deadline => {
                    let _ = fs::remove_dir_all(destination);
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(_) => {
                    let _ = fs::remove_dir_all(destination);
                    return Err(Error::storage("exported evidence verification failed"));
                }
                Err(error) => {
                    let _ = fs::remove_dir_all(destination);
                    return Err(error);
                }
            }
        }
    }

    pub fn verify_export(destination: &Path) -> Result<EvidenceVerificationReport> {
        let events_path = destination.join("events.log");
        let chain_path = destination.join("chain.log");
        let manifest_path = destination.join("manifest.txt");
        let manifest = fs::read_to_string(&manifest_path)
            .map_err(|error| Error::io("failed to read export manifest", error))?;
        if !manifest.contains(&format!("format = {MANIFEST_FORMAT}")) {
            return Err(Error::storage("unsupported evidence export manifest"));
        }
        let status = EventStore::verify_read_only(&events_path)?;
        if !status.valid {
            return Err(Error::storage(format!(
                "exported event store is invalid: {}",
                status.issues.join("; ")
            )));
        }
        let store = EventStore::open_read_only(&events_path)?;
        let records = store.read_all()?;
        let retention_start = crate::core::events::retention_start(&events_path)?;
        let chain = EvidenceChain::new(chain_path);
        let report = chain.verify_with_retention(&records, retention_start)?;
        let events_bytes = fs::read(&events_path)
            .map_err(|error| Error::io("failed to read exported event store", error))?;
        let chain_bytes = fs::read(chain.path())
            .map_err(|error| Error::io("failed to read exported evidence chain", error))?;
        let expected_events_hash = manifest_value(&manifest, "events_sha256");
        let expected_chain_hash = manifest_value(&manifest, "chain_sha256");
        if expected_events_hash.as_deref() != Some(sha256_hex(&events_bytes).as_str())
            || expected_chain_hash.as_deref() != Some(sha256_hex(&chain_bytes).as_str())
        {
            let mut report = report;
            report
                .issues
                .push("export manifest file hashes do not match".to_owned());
            report.event_match_valid = false;
            return Ok(report);
        }
        Ok(report)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceExportReport {
    pub destination: PathBuf,
    pub event_count: u64,
    pub chain_count: u64,
    pub events_sha256: String,
    pub chain_sha256: String,
}

fn manifest_value(manifest: &str, key: &str) -> Option<String> {
    manifest.lines().find_map(|line| {
        let (name, value) = line.split_once(" = ")?;
        (name == key).then_some(value.to_owned())
    })
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::events::EventInput;

    fn input(index: u64) -> EventInput {
        EventInput {
            category: "authentication".to_owned(),
            source: "test".to_owned(),
            observed_unix: index,
            collected_unix: index,
            quality: "test".to_owned(),
            actor: format!("account:test{index}"),
            process: "unavailable".to_owned(),
            resource: "resource".to_owned(),
            operation: "ssh_login_attempt".to_owned(),
            result: "failed".to_owned(),
            original: format!("line {index}"),
        }
    }

    #[test]
    fn incremental_chain_append_matches_full_verification() {
        let root = std::env::temp_dir().join(format!(
            "tixsec-evidence-incremental-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let events_path = root.join("events.log");
        let chain_path = root.join("chain.log");
        let mut store = EventStore::open(&events_path).unwrap();
        for index in 1..=3 {
            store.append(input(index)).unwrap();
        }
        let records = store.read_all().unwrap();
        let chain = EvidenceChain::new(chain_path.clone());
        chain.sync(&records).unwrap();
        let (count, hash) = chain.tail_state().unwrap();
        assert_eq!(count, 3);

        store.append(input(4)).unwrap();
        let all = store.read_all().unwrap();
        let (synced_count, new_hash) = chain
            .append_records(&all[3..], count + 1, hash.clone())
            .unwrap();
        assert_eq!(synced_count, 4);
        let (new_count, tail_hash) = chain.tail_state().unwrap();
        assert_eq!(new_count, 4);
        assert_eq!(tail_hash, new_hash);
        assert!(chain.verify(&all).unwrap().valid());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn concurrent_full_and_incremental_syncs_do_not_duplicate_chain_entries() {
        let root = std::env::temp_dir().join(format!(
            "tixsec-evidence-concurrent-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&root).unwrap();
        let events_path = root.join("events.log");
        let chain_path = root.join("chain.log");
        let mut store = EventStore::open(&events_path).unwrap();
        for index in 1..=3 {
            store.append(input(index)).unwrap();
        }
        let chain = std::sync::Arc::new(EvidenceChain::new(chain_path.clone()));
        let initial = store.read_all().unwrap();
        chain.sync(&initial).unwrap();
        let (initial_count, initial_hash) = chain.tail_state().unwrap();
        for index in 4..=8 {
            store.append(input(index)).unwrap();
        }
        let all = store.read_all().unwrap();
        let incremental_records = all[3..].to_vec();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let full_chain = std::sync::Arc::clone(&chain);
        let full_barrier = std::sync::Arc::clone(&barrier);
        let full_records = all.clone();
        let full_sync = std::thread::spawn(move || {
            full_barrier.wait();
            full_chain.sync(&full_records).unwrap();
        });
        let incremental_chain = std::sync::Arc::clone(&chain);
        let incremental_barrier = std::sync::Arc::clone(&barrier);
        let incremental_sync = std::thread::spawn(move || {
            incremental_barrier.wait();
            incremental_chain
                .append_records(&incremental_records, initial_count + 1, initial_hash)
                .unwrap();
        });
        barrier.wait();
        full_sync.join().unwrap();
        incremental_sync.join().unwrap();

        let current_records = store.read_all().unwrap();
        let report = chain.verify(&current_records).unwrap();
        assert!(report.valid(), "{}", report.issues.join("; "));
        assert_eq!(report.chain_records, current_records.len() as u64);
        let _ = fs::remove_dir_all(root);
    }
}
