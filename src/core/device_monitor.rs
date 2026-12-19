use crate::core::sha256::Sha256;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceActivity {
    pub removable_media: Vec<String>,
    pub mounts: Vec<String>,
    pub usb_devices: Vec<String>,
}

pub fn capture_device_activity() -> DeviceActivity {
    let mut removable_media = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/block") {
        for entry in entries.flatten() {
            let path = entry.path().join("removable");
            if fs::read_to_string(path)
                .map(|value| value.trim() == "1")
                .unwrap_or(false)
            {
                removable_media.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    removable_media.sort();
    let mut mounts = Vec::new();
    if let Ok(text) = fs::read_to_string("/proc/mounts") {
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let Some(device) = fields.next() else {
                continue;
            };
            if device.starts_with("/dev/") {
                let mount_point = fields.next().unwrap_or("unavailable");
                mounts.push(format!("{device}:{mount_point}"));
            }
        }
    }
    mounts.sort();
    let mut usb_devices = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/bus/usb/devices") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.contains(':') {
                usb_devices.push(name);
            }
        }
    }
    usb_devices.sort();
    DeviceActivity {
        removable_media,
        mounts,
        usb_devices,
    }
}

fn hash_file(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 32_768];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(hasher.finalize_hex())
}

pub fn privilege_config_snapshot() -> BTreeMap<String, String> {
    let mut snapshot = BTreeMap::new();
    let mut candidates: Vec<PathBuf> = vec![
        PathBuf::from("/etc/passwd"),
        PathBuf::from("/etc/group"),
        PathBuf::from("/etc/sudoers"),
        PathBuf::from("/etc/sudoers.d"),
    ];
    if let Ok(entries) = fs::read_dir("/etc/sudoers.d") {
        for entry in entries.flatten().take(64) {
            let path = entry.path();
            if path.is_file() {
                candidates.push(path);
            }
        }
    }
    for path in candidates {
        if !path.is_file() {
            continue;
        }
        if let Some(hash) = hash_file(&path) {
            snapshot.insert(path.to_string_lossy().into_owned(), hash);
        }
    }
    snapshot
}

pub fn privilege_config_changes(
    previous: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut changes = Vec::new();
    for (path, hash) in current {
        match previous.get(path) {
            None => changes.push(format!("added:{path}")),
            Some(old) if old != hash => changes.push(format!("modified:{path}")),
            _ => {}
        }
    }
    for path in previous.keys() {
        if !current.contains_key(path) {
            changes.push(format!("removed:{path}"));
        }
    }
    changes
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivilegeObservation {
    pub pid: u32,
    pub start_time_ticks: u64,
    pub process_name: String,
    pub real_uid: u32,
    pub effective_uid: u32,
}

impl PrivilegeObservation {
    pub fn key(&self) -> String {
        format!("pid:{}:start:{}", self.pid, self.start_time_ticks)
    }

    pub fn label(&self) -> String {
        format!(
            "pid:{}:name={}:ruid={}:euid={}",
            self.pid, self.process_name, self.real_uid, self.effective_uid
        )
    }
}

fn process_start_time_ticks(process_dir: &Path) -> Option<u64> {
    let stat = fs::read_to_string(process_dir.join("stat")).ok()?;
    let (_, after_name) = stat.rsplit_once(')')?;
    after_name.split_whitespace().nth(19)?.parse::<u64>().ok()
}

pub fn scan_privilege_observations() -> Vec<PrivilegeObservation> {
    let mut observations = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return observations;
    };
    for entry in entries.flatten() {
        if observations.len() >= 4096 {
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.chars().all(|character| character.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let status = match fs::read_to_string(entry.path().join("status")) {
            Ok(status) => status,
            Err(_) => continue,
        };
        let mut process_name = String::new();
        let mut uids = Vec::new();
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Name:") {
                process_name = rest.trim().to_owned();
            } else if let Some(rest) = line.strip_prefix("Uid:") {
                uids = rest
                    .split_whitespace()
                    .filter_map(|value| value.parse::<u32>().ok())
                    .collect();
            }
        }
        if uids.len() < 2 {
            continue;
        }
        let Some(start_time_ticks) = process_start_time_ticks(&entry.path()) else {
            continue;
        };
        observations.push(PrivilegeObservation {
            pid,
            start_time_ticks,
            process_name,
            real_uid: uids[0],
            effective_uid: uids[1],
        });
    }
    observations.sort_by(|left, right| {
        left.pid
            .cmp(&right.pid)
            .then(left.start_time_ticks.cmp(&right.start_time_ticks))
    });
    observations
}

pub fn privilege_state_map(observations: &[PrivilegeObservation]) -> BTreeMap<String, (u32, u32)> {
    observations
        .iter()
        .map(|observation| {
            (
                observation.key(),
                (observation.real_uid, observation.effective_uid),
            )
        })
        .collect()
}

pub fn privilege_transition_detected(
    previous: &BTreeMap<String, (u32, u32)>,
    observation: &PrivilegeObservation,
) -> bool {
    previous
        .get(&observation.key())
        .map(|(real_uid, effective_uid)| {
            *real_uid != observation.real_uid || *effective_uid != observation.effective_uid
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privilege_config_change_is_detected() {
        let mut previous = BTreeMap::new();
        previous.insert("/etc/passwd".to_owned(), "hash-a".to_owned());
        let mut current = previous.clone();
        current.insert("/etc/passwd".to_owned(), "hash-b".to_owned());
        current.insert("/etc/sudoers".to_owned(), "hash-c".to_owned());
        let changes = privilege_config_changes(&previous, &current);
        assert!(changes
            .iter()
            .any(|change| change == "modified:/etc/passwd"));
        assert!(changes.iter().any(|change| change == "added:/etc/sudoers"));
    }

    #[test]
    fn device_activity_capture_does_not_fail() {
        let activity = capture_device_activity();
        let _ = activity.removable_media.len();
        let _ = activity.mounts.len();
        let _ = activity.usb_devices.len();
    }

    #[test]
    fn setuid_process_creation_is_not_reported_as_a_transition() {
        let sudo = PrivilegeObservation {
            pid: 100,
            start_time_ticks: 500,
            process_name: "sudo".to_owned(),
            real_uid: 1000,
            effective_uid: 0,
        };
        assert!(!privilege_transition_detected(&BTreeMap::new(), &sudo));
        let previous = privilege_state_map(&[sudo.clone()]);
        assert!(!privilege_transition_detected(&previous, &sudo));

        let next_sudo = PrivilegeObservation {
            pid: 101,
            start_time_ticks: 501,
            ..sudo.clone()
        };
        assert!(!privilege_transition_detected(&previous, &next_sudo));

        let changed = PrivilegeObservation {
            effective_uid: 1000,
            ..sudo
        };
        assert!(privilege_transition_detected(&previous, &changed));
    }
}
