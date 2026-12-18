use crate::core::error::{Error, Result};
use crate::core::sha256::sha256_hex;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

const EVENT_FORMAT: &str = "tixsec-event-v1";
const FIELD_COUNT: usize = 15;
const RETENTION_FORMAT: &str = "tixsec-retention-v1";
const RETENTION_FIELD_COUNT: usize = 6;
const LOCK_EX: i32 = 2;
const LOCK_UN: i32 = 8;

#[cfg(unix)]
extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

fn last_sequence_in_file(file: &mut File) -> u64 {
    let Ok(length) = file.metadata().map(|metadata| metadata.len()) else {
        return 0;
    };
    if length == 0 {
        return 0;
    }
    let start = length.saturating_sub(65_536);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return 0;
    }
    let mut buffer = Vec::new();
    if file.read_to_end(&mut buffer).is_err() {
        return 0;
    }
    let text = String::from_utf8_lossy(&buffer);
    for line in text.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(RETENTION_FORMAT) {
            continue;
        }
        if let Ok(record) = parse_event_line(trimmed) {
            return record.sequence;
        }
    }
    0
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventInput {
    pub category: String,
    pub source: String,
    pub observed_unix: u64,
    pub collected_unix: u64,
    pub quality: String,
    pub actor: String,
    pub process: String,
    pub resource: String,
    pub operation: String,
    pub result: String,
    pub original: String,
}

impl EventInput {
    fn payload(&self, sequence: u64, event_id: &str) -> String {
        let fields = [
            EVENT_FORMAT,
            &sequence.to_string(),
            event_id,
            &self.category,
            &self.source,
            &self.observed_unix.to_string(),
            &self.collected_unix.to_string(),
            &self.quality,
            &self.actor,
            &self.process,
            &self.resource,
            &self.operation,
            &self.result,
            &self.original,
        ];
        fields.join("\t")
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventRecord {
    pub sequence: u64,
    pub event_id: String,
    pub category: String,
    pub source: String,
    pub observed_unix: u64,
    pub collected_unix: u64,
    pub quality: String,
    pub actor: String,
    pub process: String,
    pub resource: String,
    pub operation: String,
    pub result: String,
    pub original: String,
    pub integrity: String,
}

impl EventRecord {
    pub fn render_line(&self) -> String {
        let fields = [
            EVENT_FORMAT.to_owned(),
            self.sequence.to_string(),
            self.event_id.clone(),
            self.category.clone(),
            self.source.clone(),
            self.observed_unix.to_string(),
            self.collected_unix.to_string(),
            self.quality.clone(),
            self.actor.clone(),
            self.process.clone(),
            self.resource.clone(),
            self.operation.clone(),
            self.result.clone(),
            self.original.clone(),
            self.integrity.clone(),
        ];
        fields
            .iter()
            .map(|field| escape_field(field))
            .collect::<Vec<_>>()
            .join("\t")
    }

    fn payload(&self) -> String {
        let fields = [
            EVENT_FORMAT,
            &self.sequence.to_string(),
            &self.event_id,
            &self.category,
            &self.source,
            &self.observed_unix.to_string(),
            &self.collected_unix.to_string(),
            &self.quality,
            &self.actor,
            &self.process,
            &self.resource,
            &self.operation,
            &self.result,
            &self.original,
        ];
        fields.join("\t")
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventStoreStatus {
    pub path: PathBuf,
    pub record_count: u64,
    pub last_sequence: Option<u64>,
    pub retention_start_sequence: Option<u64>,
    pub valid: bool,
    pub issues: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionHeader {
    pub start_sequence: u64,
    pub pruned_count: u64,
    pub last_pruned_sequence: u64,
    pub last_pruned_integrity: String,
}

impl RetentionHeader {
    fn payload(&self) -> String {
        format!(
            "{RETENTION_FORMAT}\t{}\t{}\t{}\t{}",
            self.start_sequence,
            self.pruned_count,
            self.last_pruned_sequence,
            self.last_pruned_integrity
        )
    }

    pub fn render_line(&self) -> String {
        format!(
            "{}\tsha256:{}",
            self.payload(),
            sha256_hex(self.payload().as_bytes())
        )
    }

    pub fn parse_line(line: &str) -> Result<Option<Self>> {
        if !line.starts_with(RETENTION_FORMAT) {
            return Ok(None);
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != RETENTION_FIELD_COUNT {
            return Err(Error::storage(
                "retention header has an invalid field count",
            ));
        }
        let payload = fields[..RETENTION_FIELD_COUNT - 1].join("\t");
        let expected = format!("sha256:{}", sha256_hex(payload.as_bytes()));
        if fields[RETENTION_FIELD_COUNT - 1] != expected {
            return Err(Error::storage(
                "retention header integrity checksum mismatch",
            ));
        }
        Ok(Some(RetentionHeader {
            start_sequence: fields[1]
                .parse::<u64>()
                .map_err(|_| Error::storage("retention start sequence is invalid"))?,
            pruned_count: fields[2]
                .parse::<u64>()
                .map_err(|_| Error::storage("retention pruned count is invalid"))?,
            last_pruned_sequence: fields[3]
                .parse::<u64>()
                .map_err(|_| Error::storage("retention last pruned sequence is invalid"))?,
            last_pruned_integrity: fields[4].to_owned(),
        }))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionReport {
    pub pruned: u64,
    pub kept: u64,
    pub archive_path: Option<PathBuf>,
    pub start_sequence: u64,
    pub cutoff_unix: u64,
}

#[derive(Debug)]
pub struct EventStore {
    path: PathBuf,
    last_sequence: u64,
    record_count: u64,
    seen_event_ids: HashSet<String>,
}

impl EventStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| Error::io("failed to create event store directory", error))?;
        }
        recover_partial_tail(path)?;
        let mut store = EventStore {
            path: path.to_path_buf(),
            last_sequence: 0,
            record_count: 0,
            seen_event_ids: HashSet::new(),
        };
        let status = store.verify()?;
        if !status.valid {
            return Err(Error::storage(format!(
                "event store validation failed: {}",
                status.issues.join("; ")
            )));
        }
        Ok(store)
    }

    pub fn append(&mut self, input: EventInput) -> Result<EventRecord> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| Error::io("failed to create event store directory", error))?;
        }
        let mut options = OpenOptions::new();
        options.read(true).create(true).append(true);
        crate::platform::apply_file_mode(
            &mut options,
            crate::core::storage::file_mode_for(&self.path, 0o600),
        );
        let mut file = options
            .open(&self.path)
            .map_err(|error| Error::io("failed to open event store for append", error))?;
        #[cfg(unix)]
        let locked = {
            let fd = file.as_raw_fd();
            unsafe { flock(fd, LOCK_EX) }
        };
        #[cfg(not(unix))]
        let locked = 0;
        if locked != 0 {
            return Err(Error::storage("failed to lock event store for append"));
        }
        let result = (|| -> Result<EventRecord> {
            let file_last = last_sequence_in_file(&mut file);
            let sequence = file_last
                .max(self.last_sequence)
                .checked_add(1)
                .ok_or_else(|| Error::storage("event sequence exhausted"))?;
            let event_id = stable_event_id(sequence);
            let payload = input.payload(sequence, &event_id);
            let integrity = format!("sha256:{}", sha256_hex(payload.as_bytes()));
            let record = EventRecord {
                sequence,
                event_id,
                category: input.category,
                source: input.source,
                observed_unix: input.observed_unix,
                collected_unix: input.collected_unix,
                quality: input.quality,
                actor: input.actor,
                process: input.process,
                resource: input.resource,
                operation: input.operation,
                result: input.result,
                original: input.original,
                integrity,
            };
            let mut line = record.render_line();
            line.push('\n');
            file.write_all(line.as_bytes())
                .map_err(|error| Error::io("failed to append event record", error))?;
            file.sync_all()
                .map_err(|error| Error::io("failed to flush event record", error))?;
            Ok(record)
        })();
        #[cfg(unix)]
        unsafe {
            let fd = file.as_raw_fd();
            let _ = flock(fd, LOCK_UN);
        }
        let record = result?;
        self.last_sequence = record.sequence;
        self.record_count += 1;
        self.seen_event_ids.insert(record.event_id.clone());
        Ok(record)
    }

    /// Opens a lightweight query handle without re-verifying the whole log.
    /// Use only for display and polling; evidence verification uses
    /// `open_read_only` or `verify_read_only`.
    pub fn open_query(path: &Path) -> Self {
        EventStore {
            path: path.to_path_buf(),
            last_sequence: 0,
            record_count: 0,
            seen_event_ids: HashSet::new(),
        }
    }

    pub fn open_read_only(path: &Path) -> Result<Self> {
        let status = Self::verify_read_only(path)?;
        if !status.valid {
            return Err(Error::storage(format!(
                "event store validation failed: {}",
                status.issues.join("; ")
            )));
        }
        let mut store = EventStore {
            path: path.to_path_buf(),
            last_sequence: 0,
            record_count: 0,
            seen_event_ids: HashSet::new(),
        };
        store.verify()?;
        Ok(store)
    }

    pub fn verify_read_only(path: &Path) -> Result<EventStoreStatus> {
        let mut store = EventStore {
            path: path.to_path_buf(),
            last_sequence: 0,
            record_count: 0,
            seen_event_ids: HashSet::new(),
        };
        store.verify()
    }

    pub fn status(&self) -> EventStoreStatus {
        EventStoreStatus {
            path: self.path.clone(),
            record_count: self.record_count,
            last_sequence: (self.record_count > 0).then_some(self.last_sequence),
            retention_start_sequence: retention_start(&self.path).ok().filter(|start| *start > 1),
            valid: true,
            issues: Vec::new(),
        }
    }

    pub fn verify(&mut self) -> Result<EventStoreStatus> {
        let mut issues = Vec::new();
        let mut record_count = 0u64;
        let mut expected_sequence = 1u64;
        let mut retention_start_sequence = None;
        let mut last_sequence = None;
        let mut seen_ids = HashSet::new();
        let file_exists = self.path.exists();
        if file_exists {
            let file = File::open(&self.path)
                .map_err(|error| Error::io("failed to open event store for verification", error))?;
            let reader = BufReader::new(file);
            for (line_number, line) in reader.lines().enumerate() {
                let line = line.map_err(|error| {
                    Error::io("failed to read event store during verification", error)
                })?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.starts_with(RETENTION_FORMAT) {
                    if record_count > 0 || retention_start_sequence.is_some() {
                        issues.push(format!(
                            "line {}: retention header must be the first record",
                            line_number + 1
                        ));
                        continue;
                    }
                    match RetentionHeader::parse_line(trimmed) {
                        Ok(Some(header)) => {
                            if header.start_sequence == 0 {
                                issues.push(format!(
                                    "line {}: retention start sequence must be positive",
                                    line_number + 1
                                ));
                            }
                            expected_sequence = header.start_sequence.max(1);
                            retention_start_sequence = Some(expected_sequence);
                        }
                        Ok(None) => {}
                        Err(error) => {
                            issues.push(format!("line {}: {error}", line_number + 1));
                        }
                    }
                    continue;
                }
                match parse_event_line(&line) {
                    Ok(record) => {
                        if record.sequence != expected_sequence {
                            issues.push(format!(
                                "line {}: expected sequence {expected_sequence}, found {}",
                                line_number + 1,
                                record.sequence
                            ));
                        }
                        if !seen_ids.insert(record.event_id.clone()) {
                            issues.push(format!(
                                "line {}: duplicate event ID {}",
                                line_number + 1,
                                record.event_id
                            ));
                        }
                        let expected_id = stable_event_id(record.sequence);
                        if record.event_id != expected_id {
                            issues.push(format!(
                                "line {}: event ID does not match sequence",
                                line_number + 1
                            ));
                        }
                        let expected_integrity =
                            format!("sha256:{}", sha256_hex(record.payload().as_bytes()));
                        if record.integrity != expected_integrity {
                            issues.push(format!(
                                "line {}: integrity checksum mismatch",
                                line_number + 1
                            ));
                        }
                        record_count += 1;
                        last_sequence = Some(record.sequence);
                        expected_sequence = record.sequence.saturating_add(1);
                    }
                    Err(error) => {
                        issues.push(format!("line {}: {error}", line_number + 1));
                    }
                }
            }
        }
        self.record_count = record_count;
        self.last_sequence = last_sequence.unwrap_or(0);
        self.seen_event_ids = seen_ids;
        Ok(EventStoreStatus {
            path: self.path.clone(),
            record_count,
            last_sequence,
            retention_start_sequence,
            valid: issues.is_empty(),
            issues,
        })
    }

    pub fn read_all(&self) -> Result<Vec<EventRecord>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.path)
            .map_err(|error| Error::io("failed to open event store", error))?;
        let reader = BufReader::new(file);
        let mut records = Vec::new();
        for line in reader.lines() {
            let line = line.map_err(|error| Error::io("failed to read event store", error))?;
            if line.trim().is_empty() || line.starts_with(RETENTION_FORMAT) {
                continue;
            }
            records.push(parse_event_line(&line)?);
        }
        Ok(records)
    }

    pub fn tail(&self, limit: usize) -> Result<Vec<EventRecord>> {
        self.tail_matching(limit, u64::MAX, |_| true)
    }

    pub fn tail_matching<F>(
        &self,
        limit: usize,
        max_bytes: u64,
        predicate: F,
    ) -> Result<Vec<EventRecord>>
    where
        F: Fn(&EventRecord) -> bool,
    {
        if !self.path.exists() || limit == 0 || max_bytes == 0 {
            return Ok(Vec::new());
        }
        let mut file = File::open(&self.path)
            .map_err(|error| Error::io("failed to open event store", error))?;
        let length = file
            .metadata()
            .map(|metadata| metadata.len())
            .map_err(|error| Error::io("failed to inspect event store", error))?;
        if length == 0 {
            return Ok(Vec::new());
        }
        let ceiling = max_bytes.min(length);
        let mut position = length;
        let mut scanned = 0u64;
        let mut carry: Vec<u8> = Vec::new();
        let mut matching: Vec<EventRecord> = Vec::new();
        const CHUNK: u64 = 65_536;
        while position > 0 && scanned < ceiling && matching.len() < limit {
            let remaining = ceiling - scanned;
            let size = CHUNK.min(position).min(remaining);
            let start = position - size;
            file.seek(SeekFrom::Start(start))
                .map_err(|error| Error::io("failed to seek event store tail", error))?;
            let mut chunk = vec![0u8; size as usize];
            file.read_exact(&mut chunk)
                .map_err(|error| Error::io("failed to read event store tail", error))?;
            scanned += size;
            chunk.extend_from_slice(&carry);
            carry.clear();
            let mut lines = chunk.split(|byte| *byte == b'\n').collect::<Vec<_>>();
            let first = lines.first().copied().unwrap_or(&[]);
            if start > 0 {
                carry = first.to_vec();
                lines.remove(0);
            }
            let mut stopped = false;
            for line in lines.into_iter().rev() {
                if line.is_empty() {
                    continue;
                }
                let text = String::from_utf8_lossy(line);
                if text.trim().is_empty() || text.starts_with(RETENTION_FORMAT) {
                    continue;
                }
                let record = parse_event_line(&text)?;
                if predicate(&record) {
                    matching.push(record);
                    if matching.len() >= limit {
                        stopped = true;
                        break;
                    }
                }
            }
            if stopped {
                break;
            }
            position = start;
        }
        matching.reverse();
        Ok(matching)
    }

    pub fn read_recent(&self, max_bytes: u64) -> Result<Vec<EventRecord>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let mut file = File::open(&self.path)
            .map_err(|error| Error::io("failed to open event store", error))?;
        let length = file
            .metadata()
            .map(|metadata| metadata.len())
            .map_err(|error| Error::io("failed to inspect event store", error))?;
        let start = length.saturating_sub(max_bytes);
        file.seek(SeekFrom::Start(start))
            .map_err(|error| Error::io("failed to seek event store tail", error))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|error| Error::io("failed to read event store tail", error))?;
        let text = String::from_utf8_lossy(&bytes);
        let mut lines = text.lines();
        if start > 0 {
            lines.next();
        }
        let mut records = Vec::new();
        for line in lines {
            if line.trim().is_empty() || line.starts_with(RETENTION_FORMAT) {
                continue;
            }
            records.push(parse_event_line(line)?);
        }
        Ok(records)
    }
}

fn recover_partial_tail(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let bytes =
        fs::read(path).map_err(|error| Error::io("failed to inspect event store tail", error))?;
    if bytes.is_empty() || bytes.last() == Some(&b'\n') {
        return Ok(());
    }
    let valid_length = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map(|position| position + 1)
        .unwrap_or(0);
    let partial = &bytes[valid_length..];
    let recovery_dir = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("recovery");
    fs::create_dir_all(&recovery_dir)
        .map_err(|error| Error::io("failed to create event recovery directory", error))?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let recovery_path = recovery_dir.join(format!("partial-{timestamp}.bin"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    crate::platform::apply_file_mode(
        &mut options,
        crate::core::storage::file_mode_for(&recovery_path, 0o600),
    );
    let mut recovery_file = options
        .open(&recovery_path)
        .map_err(|error| Error::io("failed to preserve partial event record", error))?;
    recovery_file
        .write_all(partial)
        .map_err(|error| Error::io("failed to write partial event recovery file", error))?;
    recovery_file
        .sync_all()
        .map_err(|error| Error::io("failed to flush partial event recovery file", error))?;
    drop(recovery_file);
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| Error::io("failed to open event store for tail recovery", error))?;
    file.set_len(valid_length as u64)
        .map_err(|error| Error::io("failed to remove interrupted event tail", error))?;
    file.sync_all()
        .map_err(|error| Error::io("failed to flush recovered event store", error))?;
    Ok(())
}

pub fn stable_event_id(sequence: u64) -> String {
    format!("tixsec-event-{sequence:020}")
}

pub fn retention_start(path: &Path) -> Result<u64> {
    if !path.exists() {
        return Ok(1);
    }
    let file = File::open(path)
        .map_err(|error| Error::io("failed to open event store for retention inspection", error))?;
    let reader = BufReader::new(file);
    for line in reader.lines() {
        let line = line.map_err(|error| Error::io("failed to read event store header", error))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(header) = RetentionHeader::parse_line(trimmed)? {
            return Ok(header.start_sequence.max(1));
        }
        return Ok(1);
    }
    Ok(1)
}

pub fn compact_store(
    path: &Path,
    cutoff_unix: u64,
    keep_sequences: &HashSet<u64>,
    keep_ids: &HashSet<String>,
    now: u64,
) -> Result<RetentionReport> {
    let text = fs::read_to_string(path)
        .map_err(|error| Error::io("failed to read event store for retention", error))?;
    let mut kept_lines: Vec<String> = Vec::new();
    let mut pruned_lines: Vec<String> = Vec::new();
    let mut kept_sequences: Vec<u64> = Vec::new();
    let mut last_pruned_sequence = 0u64;
    let mut last_pruned_integrity = String::new();
    let mut existing_header = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(header) = RetentionHeader::parse_line(trimmed)? {
            existing_header = Some(header);
            continue;
        }
        let record = parse_event_line(trimmed)?;
        let protected = record.collected_unix >= cutoff_unix
            || keep_sequences.contains(&record.sequence)
            || keep_ids.contains(&record.event_id)
            || matches!(
                record.category.as_str(),
                "detection" | "correlation" | "enforcement" | "incident"
            );
        if protected {
            kept_sequences.push(record.sequence);
            kept_lines.push(trimmed.to_owned());
        } else {
            last_pruned_sequence = record.sequence;
            last_pruned_integrity = record.integrity.clone();
            pruned_lines.push(trimmed.to_owned());
        }
    }
    let current_start = existing_header
        .as_ref()
        .map(|header| header.start_sequence)
        .unwrap_or(1);
    if pruned_lines.is_empty() {
        return Ok(RetentionReport {
            pruned: 0,
            kept: kept_lines.len() as u64,
            archive_path: None,
            start_sequence: current_start,
            cutoff_unix,
        });
    }
    let start_sequence = kept_sequences
        .iter()
        .copied()
        .min()
        .unwrap_or_else(|| last_pruned_sequence.saturating_add(1));
    let archive_dir = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("archive");
    std::fs::create_dir_all(&archive_dir)
        .map_err(|error| Error::io("failed to create event archive directory", error))?;
    let archive_path = archive_dir.join(format!("events-{now}.log"));
    let mut archive_contents = String::new();
    for line in &pruned_lines {
        archive_contents.push_str(line);
        archive_contents.push('\n');
    }
    crate::core::storage::write_atomic_with_mode(&archive_path, &archive_contents, 0o600)?;
    let header = RetentionHeader {
        start_sequence,
        pruned_count: pruned_lines.len() as u64,
        last_pruned_sequence,
        last_pruned_integrity,
    };
    let mut output = String::new();
    output.push_str(&header.render_line());
    output.push('\n');
    for line in &kept_lines {
        output.push_str(line);
        output.push('\n');
    }
    crate::core::storage::write_atomic_with_mode(path, &output, 0o600)?;
    Ok(RetentionReport {
        pruned: pruned_lines.len() as u64,
        kept: kept_lines.len() as u64,
        archive_path: Some(archive_path),
        start_sequence,
        cutoff_unix,
    })
}

fn parse_event_line(line: &str) -> Result<EventRecord> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != FIELD_COUNT {
        return Err(Error::storage(format!(
            "event record has {} fields; expected {FIELD_COUNT}",
            fields.len()
        )));
    }
    let unescaped: Vec<String> = fields.iter().map(|field| unescape_field(field)).collect();
    if unescaped[0] != EVENT_FORMAT {
        return Err(Error::storage("unsupported event record format"));
    }
    let sequence = unescaped[1]
        .parse::<u64>()
        .map_err(|_| Error::storage("event sequence is invalid"))?;
    Ok(EventRecord {
        sequence,
        event_id: unescaped[2].clone(),
        category: unescaped[3].clone(),
        source: unescaped[4].clone(),
        observed_unix: unescaped[5]
            .parse::<u64>()
            .map_err(|_| Error::storage("event observed timestamp is invalid"))?,
        collected_unix: unescaped[6]
            .parse::<u64>()
            .map_err(|_| Error::storage("event collected timestamp is invalid"))?,
        quality: unescaped[7].clone(),
        actor: unescaped[8].clone(),
        process: unescaped[9].clone(),
        resource: unescaped[10].clone(),
        operation: unescaped[11].clone(),
        result: unescaped[12].clone(),
        original: unescaped[13].clone(),
        integrity: unescaped[14].clone(),
    })
}

fn escape_field(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '\t' => output.push_str("\\t"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            other => output.push(other),
        }
    }
    output
}

fn unescape_field(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            output.push(character);
            continue;
        }
        match characters.next() {
            Some('t') => output.push('\t'),
            Some('n') => output.push('\n'),
            Some('r') => output.push('\r'),
            Some('\\') => output.push('\\'),
            Some(other) => {
                output.push('\\');
                output.push(other);
            }
            None => output.push('\\'),
        }
    }
    output
}

pub fn render_event_summary(record: &EventRecord) -> String {
    let mut output = String::new();
    let _ = writeln!(output, "Event: {}", record.event_id);
    let _ = writeln!(output, "  Sequence: {}", record.sequence);
    let _ = writeln!(output, "  Category: {}", record.category);
    let _ = writeln!(output, "  Source: {}", record.source);
    let _ = writeln!(output, "  Observed (Unix): {}", record.observed_unix);
    let _ = writeln!(output, "  Collected (Unix): {}", record.collected_unix);
    let _ = writeln!(output, "  Quality: {}", record.quality);
    let _ = writeln!(output, "  Actor: {}", record.actor);
    let _ = writeln!(output, "  Process: {}", record.process);
    let _ = writeln!(output, "  Resource: {}", record.resource);
    let _ = writeln!(output, "  Operation: {}", record.operation);
    let _ = writeln!(output, "  Result: {}", record.result);
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "tixsec-events-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ))
    }

    fn input(category: &str, original: &str) -> EventInput {
        EventInput {
            category: category.to_owned(),
            source: "/test/source".to_owned(),
            observed_unix: 100,
            collected_unix: 101,
            quality: "test-quality".to_owned(),
            actor: "uid:1000".to_owned(),
            process: "pid:1/start:2".to_owned(),
            resource: "test-resource".to_owned(),
            operation: "test-operation".to_owned(),
            result: "observed".to_owned(),
            original: original.to_owned(),
        }
    }

    #[test]
    fn event_store_appends_verifies_and_survives_reopen() {
        let path = test_path("append-reopen");
        let _ = fs::remove_file(&path);
        let mut store = EventStore::open(&path).expect("event store must open");
        let first = store
            .append(input("process", "raw\nprocess\tdata"))
            .unwrap();
        let second = store.append(input("network", "raw network")).unwrap();
        assert_eq!(first.sequence, 1);
        assert_eq!(second.sequence, 2);
        let status = store.status();
        assert!(status.valid);
        assert_eq!(status.record_count, 2);
        drop(store);
        let reopened = EventStore::open(&path).expect("event store must reopen");
        let status = reopened.status();
        assert_eq!(status.record_count, 2);
        assert_eq!(status.last_sequence, Some(2));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn tail_matching_scans_backwards_across_chunks() {
        let path = test_path("tail-matching");
        let _ = fs::remove_file(&path);
        let mut store = EventStore::open(&path).expect("event store must open");
        for index in 0..400u64 {
            let category = if index % 40 == 0 {
                "special"
            } else {
                "routine"
            };
            store
                .append(input(category, &format!("record {index} padding padding padding padding padding padding padding padding padding padding padding padding")))
                .unwrap();
        }
        let matched = store
            .tail_matching(3, 10_000_000, |record| record.category == "special")
            .expect("tail matching must scan backwards");
        let sequences = matched
            .iter()
            .map(|record| record.sequence)
            .collect::<Vec<_>>();
        assert_eq!(sequences, vec![281, 321, 361]);
        let recent = store
            .tail_matching(10, 2_048, |record| record.category == "special")
            .expect("bounded tail matching must work");
        assert!(recent.is_empty());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn event_store_detects_checksum_corruption() {
        let path = test_path("checksum-corruption");
        let _ = fs::remove_file(&path);
        let mut store = EventStore::open(&path).expect("event store must open");
        let record = store.append(input("process", "raw")).unwrap();
        drop(store);
        let original = fs::read_to_string(&path).unwrap();
        let corrupted = original.replace(
            &record.integrity,
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert_ne!(original, corrupted);
        fs::write(&path, corrupted).unwrap();
        let error =
            EventStore::open(&path).expect_err("corrupted event store must not open silently");
        assert!(error.to_string().contains("integrity checksum mismatch"));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn event_store_detects_sequence_corruption() {
        let path = test_path("sequence-corruption");
        let _ = fs::remove_file(&path);
        let mut store = EventStore::open(&path).expect("event store must open");
        store.append(input("process", "first")).unwrap();
        let second = store.append(input("network", "second")).unwrap();
        drop(store);
        let original = fs::read_to_string(&path).unwrap();
        let mut tampered_record = second.clone();
        tampered_record.sequence = 4;
        tampered_record.event_id = stable_event_id(4);
        tampered_record.integrity = format!(
            "sha256:{}",
            sha256_hex(tampered_record.payload().as_bytes())
        );
        let tampered = format!("{original}{}\n", tampered_record.render_line());
        fs::write(&path, tampered).unwrap();
        let error = EventStore::open(&path)
            .expect_err("out-of-sequence event store must not open silently");
        assert!(error.to_string().contains("expected sequence"));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn interrupted_tail_is_preserved_and_recovered_without_hiding_it() {
        let path = test_path("partial-tail-recovery");
        let _ = fs::remove_file(&path);
        let mut store = EventStore::open(&path).expect("event store must open");
        store.append(input("process", "valid")).unwrap();
        drop(store);
        let original = fs::read_to_string(&path).unwrap();
        let interrupted = format!("{original}partial record without newline");
        fs::write(&path, interrupted).unwrap();
        let reopened = EventStore::open(&path).expect("interrupted tail must be recovered safely");
        assert_eq!(reopened.status().record_count, 1);
        let recovered_file = fs::read_to_string(&path).unwrap();
        assert_eq!(recovered_file, original);
        let recovery_dir = path.parent().unwrap().join("recovery");
        let recovered_count = fs::read_dir(&recovery_dir)
            .expect("recovery directory must exist")
            .count();
        assert_eq!(recovered_count, 1, "partial bytes must be preserved");
        let _ = fs::remove_dir_all(recovery_dir);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn field_escapes_round_trip() {
        let value = "line\\one\ttwo\nthree\r";
        assert_eq!(unescape_field(&escape_field(value)), value);
    }
}
