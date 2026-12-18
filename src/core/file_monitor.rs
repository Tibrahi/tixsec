use crate::core::events::EventInput;
use crate::core::observation::{CollectorState, CollectorStatus};
use crate::core::sha256::Sha256;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const MAX_FILE_ENTRIES: usize = 10_000;
const IN_Q_OVERFLOW: u32 = 0x4000;
const IN_ACCESS: u32 = 0x0000_0001;
const IN_MODIFY: u32 = 0x0000_0002;
const IN_ATTRIB: u32 = 0x0000_0004;
const IN_CLOSE_WRITE: u32 = 0x0000_0008;
const IN_MOVED_FROM: u32 = 0x0000_0040;
const IN_MOVED_TO: u32 = 0x0000_0080;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_DELETE_SELF: u32 = 0x0000_0400;
const WATCH_MASK: u32 = IN_MODIFY
    | IN_ATTRIB
    | IN_CLOSE_WRITE
    | IN_MOVED_FROM
    | IN_MOVED_TO
    | IN_CREATE
    | IN_DELETE
    | IN_DELETE_SELF;

#[cfg(target_os = "linux")]
extern "C" {
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(file_descriptor: i32, path: *const i8, mask: u32) -> i32;
    fn fcntl(file_descriptor: i32, command: i32, argument: i64) -> i32;
    fn read(file_descriptor: i32, buffer: *mut std::ffi::c_void, count: usize) -> isize;
    fn close(file_descriptor: i32) -> i32;
}

#[cfg(not(target_os = "linux"))]
unsafe fn inotify_add_watch(_file_descriptor: i32, _path: *const i8, _mask: u32) -> i32 {
    -1
}

#[cfg(not(target_os = "linux"))]
unsafe fn read(_file_descriptor: i32, _buffer: *mut std::ffi::c_void, _count: usize) -> isize {
    -1
}

#[cfg(not(target_os = "linux"))]
unsafe fn close(_file_descriptor: i32) -> i32 {
    0
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileState {
    exists: bool,
    kind: String,
    size: u64,
    mtime_seconds: i64,
    mtime_nanoseconds: i64,
    uid: u32,
    gid: u32,
    mode: u32,
    hash: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InotifyRecord {
    watch_descriptor: i32,
    mask: u32,
    cookie: u32,
    name: String,
}

pub struct FileCollector {
    targets: Vec<PathBuf>,
    states: BTreeMap<PathBuf, FileState>,
    observation_sequence: u64,
    inotify_fd: i32,
    watch_paths: BTreeMap<i32, PathBuf>,
    monitor_access: bool,
}

impl FileCollector {
    pub fn new(targets: Vec<PathBuf>) -> Self {
        let inotify_fd = initialize_inotify();
        FileCollector {
            targets,
            states: BTreeMap::new(),
            observation_sequence: 0,
            inotify_fd,
            watch_paths: BTreeMap::new(),
            monitor_access: false,
        }
    }

    pub fn set_monitor_access(&mut self, enabled: bool) {
        self.monitor_access = enabled;
    }

    pub fn update_targets(&mut self, targets: &[PathBuf]) {
        self.targets = targets.to_vec();
        let removed: Vec<PathBuf> = self
            .states
            .keys()
            .filter(|path| !self.targets.iter().any(|target| path.starts_with(target)))
            .cloned()
            .collect();
        for path in removed {
            self.states.remove(&path);
        }
    }

    pub fn collect(&mut self, now: u64) -> (Vec<EventInput>, CollectorStatus) {
        self.observation_sequence = self.observation_sequence.wrapping_add(1);
        let sequence = self.observation_sequence;
        let mut events = self.drain_inotify(now, sequence);
        let mut observed = 0usize;
        let mut unreadable_hashes = 0usize;
        let mut scan_errors = 0usize;
        let mut cap_exceeded = false;

        for target in self.targets.clone() {
            let metadata = match fs::symlink_metadata(&target) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    self.observe_absence(&target, now, sequence, &mut events);
                    continue;
                }
                Err(_) => {
                    scan_errors += 1;
                    continue;
                }
            };
            if metadata.is_dir() {
                self.walk_directory(
                    &target,
                    now,
                    sequence,
                    &mut events,
                    &mut observed,
                    &mut unreadable_hashes,
                    &mut scan_errors,
                    &mut cap_exceeded,
                );
            } else {
                if observed >= MAX_FILE_ENTRIES {
                    cap_exceeded = true;
                    break;
                }
                self.observe_path(&target, now, sequence, &mut events, &mut unreadable_hashes);
                observed += 1;
                self.add_watch(&target);
            }
        }

        let state = if observed == 0 && scan_errors > 0 {
            CollectorState::Unavailable
        } else if self.inotify_fd < 0 || cap_exceeded || unreadable_hashes > 0 || scan_errors > 0 {
            CollectorState::Degraded
        } else {
            CollectorState::Operational
        };
        let mut gaps = vec![
            "file history is scoped to configured protected paths; unrelated files are not monitored".to_owned(),
        ];
        if self.inotify_fd < 0 {
            gaps.push("native inotify is unavailable; snapshot comparison can miss transient file changes".to_owned());
        }
        if cap_exceeded {
            gaps.push(format!(
                "protected-path scan exceeded the {MAX_FILE_ENTRIES} entry limit"
            ));
        }
        if unreadable_hashes > 0 {
            gaps.push(format!(
                "{unreadable_hashes} protected files could not be read for SHA-256 integrity"
            ));
        }
        if scan_errors > 0 {
            gaps.push(format!(
                "{scan_errors} protected paths could not be inspected"
            ));
        }
        let detail = format!(
            "{observed} protected entries observed; {} lifecycle events recorded; inotify={}",
            events.len(),
            if self.inotify_fd >= 0 {
                "active"
            } else {
                "unavailable"
            }
        );
        (
            events,
            CollectorStatus {
                id: "file".to_owned(),
                state,
                source: self
                    .targets
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                observations: observed as u64,
                last_success_unix: (observed > 0).then_some(now),
                detail,
                monitoring_gap: Some(gaps.join("; ")),
            },
        )
    }

    fn walk_directory(
        &mut self,
        directory: &Path,
        now: u64,
        sequence: u64,
        events: &mut Vec<EventInput>,
        observed: &mut usize,
        unreadable_hashes: &mut usize,
        scan_errors: &mut usize,
        cap_exceeded: &mut bool,
    ) {
        self.add_watch(directory);
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(_) => {
                *scan_errors += 1;
                return;
            }
        };
        for entry in entries.flatten() {
            if *observed >= MAX_FILE_ENTRIES {
                *cap_exceeded = true;
                return;
            }
            let path = entry.path();
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(_) => {
                    *scan_errors += 1;
                    continue;
                }
            };
            if metadata.is_dir() {
                self.walk_directory(
                    &path,
                    now,
                    sequence,
                    events,
                    observed,
                    unreadable_hashes,
                    scan_errors,
                    cap_exceeded,
                );
            } else {
                self.observe_path(&path, now, sequence, events, unreadable_hashes);
                *observed += 1;
            }
        }
    }

    fn observe_path(
        &mut self,
        path: &Path,
        now: u64,
        sequence: u64,
        events: &mut Vec<EventInput>,
        unreadable_hashes: &mut usize,
    ) {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(_) => return,
        };
        let hash = if metadata.is_file() {
            match hash_file(path) {
                Ok(hash) => Some(hash),
                Err(_) => {
                    *unreadable_hashes += 1;
                    None
                }
            }
        } else {
            None
        };
        let state = file_state(&metadata, hash);
        let previous = self.states.insert(path.to_path_buf(), state.clone());
        let operation = match previous {
            None => "file_baseline_discovered",
            Some(previous) if !previous.exists => "file_created_observed",
            Some(previous)
                if previous.hash.is_some()
                    && state.hash.is_some()
                    && previous.hash != state.hash =>
            {
                "file_content_changed"
            }
            Some(previous) if previous != state => "file_metadata_changed",
            Some(_) => return,
        };
        events.push(file_event(
            path,
            operation,
            now,
            sequence,
            &state,
            "metadata_and_sha256_observation",
        ));
    }

    fn observe_absence(
        &mut self,
        path: &Path,
        now: u64,
        sequence: u64,
        events: &mut Vec<EventInput>,
    ) {
        let previous = self.states.insert(path.to_path_buf(), FileState::absent());
        if previous.as_ref().is_some_and(|state| state.exists) {
            events.push(file_event(
                path,
                "file_absent_observed",
                now,
                sequence,
                &FileState::absent(),
                "snapshot_absence_not_deletion_proof",
            ));
        }
    }

    fn add_watch(&mut self, path: &Path) {
        if self.inotify_fd < 0 {
            return;
        }
        if let Some(path_text) = path.to_str() {
            let descriptor = unsafe {
                inotify_add_watch(
                    self.inotify_fd,
                    format!("{path_text}\0").as_ptr() as *const i8,
                    WATCH_MASK,
                )
            };
            if descriptor >= 0 {
                self.watch_paths.insert(descriptor, path.to_path_buf());
            }
        }
    }

    fn drain_inotify(&mut self, now: u64, sequence: u64) -> Vec<EventInput> {
        if self.inotify_fd < 0 {
            return Vec::new();
        }
        let mut buffer = [0u8; 64 * 1024];
        let count = unsafe {
            read(
                self.inotify_fd,
                buffer.as_mut_ptr() as *mut std::ffi::c_void,
                buffer.len(),
            )
        };
        if count <= 0 {
            return Vec::new();
        }
        let bytes = &buffer[..count as usize];
        let mut records = Vec::new();
        let mut offset = 0usize;
        while offset + 16 <= bytes.len() {
            let watch_descriptor =
                i32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap());
            let mask = u32::from_ne_bytes(bytes[offset + 4..offset + 8].try_into().unwrap());
            let cookie = u32::from_ne_bytes(bytes[offset + 8..offset + 12].try_into().unwrap());
            let name_length =
                u32::from_ne_bytes(bytes[offset + 12..offset + 16].try_into().unwrap()) as usize;
            let name_end = (offset + 16 + name_length).min(bytes.len());
            let name_bytes = &bytes[offset + 16..name_end];
            let name =
                String::from_utf8_lossy(name_bytes.split(|byte| *byte == 0).next().unwrap_or(&[]))
                    .into_owned();
            records.push(InotifyRecord {
                watch_descriptor,
                mask,
                cookie,
                name,
            });
            offset = name_end;
        }
        if records
            .iter()
            .any(|record| record.mask & IN_Q_OVERFLOW != 0)
        {
            let overflow = inotify_event(
                &self
                    .watch_paths
                    .get(&records[0].watch_descriptor)
                    .cloned()
                    .unwrap_or_else(|| PathBuf::from("unavailable")),
                "file_event_queue_overflow",
                now,
                sequence,
                "kernel inotify queue overflow; file events may be missing",
                "overflow".to_owned(),
                "inotify_queue_overflow",
            );
            return vec![overflow];
        }

        let mut events = Vec::new();
        let records_snapshot = records.clone();
        for record in records {
            let Some(watch_path) = self.watch_paths.get(&record.watch_descriptor).cloned() else {
                continue;
            };
            let path = if record.name.is_empty() {
                watch_path.clone()
            } else {
                watch_path.join(&record.name)
            };
            let operation = if record.mask & (IN_CREATE | IN_MOVED_TO) != 0 {
                "file_created_event_observed"
            } else if record.mask & (IN_DELETE | IN_DELETE_SELF | IN_MOVED_FROM) != 0 {
                "file_delete_event_observed"
            } else if record.mask & (IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE) != 0 {
                "file_change_event_observed"
            } else if record.mask & IN_ACCESS != 0 {
                if self.monitor_access {
                    "file_access_observed"
                } else {
                    continue;
                }
            } else {
                continue;
            };
            let quality = "native_inotify_kernel_event";
            events.push(inotify_event(
                &path,
                operation,
                now,
                sequence,
                quality,
                format!("mask={:#x}", record.mask),
                "inotify",
            ));
            if record.mask & IN_MOVED_FROM != 0 {
                if let Some(to) = records_snapshot.iter().find(|candidate| {
                    candidate.cookie == record.cookie
                        && candidate.mask & IN_MOVED_TO != 0
                        && candidate.cookie != 0
                }) {
                    if let Some(to_path) = self.watch_paths.get(&to.watch_descriptor).cloned() {
                        let destination = if to.name.is_empty() {
                            to_path
                        } else {
                            to_path.join(&to.name)
                        };
                        events.push(inotify_event(
                            &path,
                            "file_renamed_observed",
                            now,
                            sequence,
                            "native_inotify_rename_cookie",
                            format!("from={} to={}", path.display(), destination.display()),
                            "inotify",
                        ));
                    }
                }
            }
        }
        events
    }
}

impl Drop for FileCollector {
    fn drop(&mut self) {
        if self.inotify_fd >= 0 {
            unsafe {
                close(self.inotify_fd);
            }
        }
    }
}

fn initialize_inotify() -> i32 {
    #[cfg(target_os = "linux")]
    {
        let fd = unsafe { inotify_init1(0) };
        if fd < 0 {
            return -1;
        }
        let flags = unsafe { fcntl(fd, 3, 0) };
        if flags < 0 || unsafe { fcntl(fd, 4, (flags as i64) | 0x800) } < 0 {
            unsafe {
                close(fd);
            }
            return -1;
        }
        fd
    }
    #[cfg(not(target_os = "linux"))]
    {
        -1
    }
}

fn file_state(metadata: &fs::Metadata, hash: Option<String>) -> FileState {
    let modified = metadata
        .modified()
        .ok()
        .and_then(|value| value.duration_since(UNIX_EPOCH).ok());
    FileState {
        exists: true,
        kind: if metadata.is_dir() {
            "directory"
        } else if metadata.is_file() {
            "file"
        } else {
            "special"
        }
        .to_owned(),
        size: metadata.len(),
        mtime_seconds: modified
            .map(|value| value.as_secs() as i64)
            .unwrap_or_default(),
        mtime_nanoseconds: modified
            .map(|value| value.subsec_nanos() as i64)
            .unwrap_or_default(),
        uid: crate::platform::metadata_uid(&metadata),
        gid: crate::platform::metadata_gid(&metadata),
        mode: crate::platform::metadata_mode(&metadata) & 0o7777,
        hash,
    }
}

impl FileState {
    fn absent() -> Self {
        FileState {
            exists: false,
            kind: "absent".to_owned(),
            size: 0,
            mtime_seconds: 0,
            mtime_nanoseconds: 0,
            uid: 0,
            gid: 0,
            mode: 0,
            hash: None,
        }
    }
}

fn hash_file(path: &Path) -> Result<String, std::io::Error> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize_hex())
}

fn file_event(
    path: &Path,
    operation: &str,
    now: u64,
    sequence: u64,
    state: &FileState,
    quality: &str,
) -> EventInput {
    EventInput {
        category: "file_integrity".to_owned(),
        source: "protected-file-monitor".to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: format!("{quality};file_observation_sequence={sequence}"),
        actor: format!("uid:{}:gid:{}", state.uid, state.gid),
        process: "unavailable".to_owned(),
        resource: path.display().to_string(),
        operation: operation.to_owned(),
        result: if state.exists { "observed" } else { "absent" }.to_owned(),
        original: format!(
            "exists={} kind={} size={} mtime={} hash={} mode={:o}",
            state.exists,
            state.kind,
            state.size,
            state.mtime_seconds,
            state.hash.as_deref().unwrap_or("unavailable"),
            state.mode
        ),
    }
}

fn inotify_event(
    path: &Path,
    operation: &str,
    now: u64,
    sequence: u64,
    quality: &str,
    detail: String,
    source: &str,
) -> EventInput {
    EventInput {
        category: "file_integrity".to_owned(),
        source: source.to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: format!("{quality};file_observation_sequence={sequence}"),
        actor: "unavailable".to_owned(),
        process: "unavailable".to_owned(),
        resource: path.display().to_string(),
        operation: operation.to_owned(),
        result: "kernel_event_observed".to_owned(),
        original: detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_directory(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("tixsec-file-monitor-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn file_content_metadata_and_absence_changes_are_recorded() {
        let root = temporary_directory("changes");
        let path = root.join("protected.conf");
        fs::write(&path, b"initial").unwrap();
        let mut collector = FileCollector::new(vec![path.clone()]);
        let (first, status) = collector.collect(100);
        assert_eq!(status.observations, 1);
        assert!(first
            .iter()
            .any(|event| event.operation == "file_baseline_discovered"));

        fs::write(&path, b"changed").unwrap();
        let (second, _) = collector.collect(200);
        assert!(second
            .iter()
            .any(|event| event.operation == "file_content_changed"));

        fs::remove_file(&path).unwrap();
        let (third, _) = collector.collect(300);
        assert!(third
            .iter()
            .any(|event| event.operation == "file_absent_observed"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn directory_targets_are_scoped_and_file_events_are_persistable() {
        let root = temporary_directory("directory");
        fs::write(root.join("one.conf"), b"one").unwrap();
        fs::write(root.join("two.conf"), b"two").unwrap();
        let mut collector = FileCollector::new(vec![root.clone()]);
        let (events, status) = collector.collect(100);
        assert_eq!(status.observations, 2);
        assert_eq!(events.len(), 2);
        assert!(events
            .iter()
            .all(|event| event.category == "file_integrity"));
        let _ = fs::remove_dir_all(root);
    }
}
