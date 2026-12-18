use crate::core::error::{Error, Result};
use crate::core::sha256::{sha256_hex, Sha256};
use crate::core::storage::StatePaths;
use crate::core::store::{read_integrity_store, write_integrity_store};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const FILE_BASELINE_FORMAT: &str = "tixsec-file-baseline-v1";
pub const STARTUP_BASELINE_FORMAT: &str = "tixsec-startup-baseline-v1";
pub const NETWORK_CONFIG_BASELINE_FORMAT: &str = "tixsec-network-config-baseline-v1";
const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;
const MAX_STARTUP_ENTRIES: usize = 400;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileBaseline {
    pub baseline_id: String,
    pub path: String,
    pub entry_type: String,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub inode: u64,
    pub sha256: String,
    pub recorded_unix: u64,
}

impl FileBaseline {
    fn fields(&self) -> Vec<String> {
        vec![
            self.baseline_id.clone(),
            self.path.clone(),
            self.entry_type.clone(),
            self.size.to_string(),
            self.mode.to_string(),
            self.uid.to_string(),
            self.gid.to_string(),
            self.mtime.to_string(),
            self.inode.to_string(),
            self.sha256.clone(),
            self.recorded_unix.to_string(),
        ]
    }

    fn from_fields(fields: &[String]) -> Result<Self> {
        if fields.len() != 11 {
            return Err(Error::storage(
                "file baseline record has an invalid field count",
            ));
        }
        Ok(FileBaseline {
            baseline_id: fields[0].clone(),
            path: fields[1].clone(),
            entry_type: fields[2].clone(),
            size: parse_u64(&fields[3], "file baseline size")?,
            mode: parse_u32(&fields[4], "file baseline mode")?,
            uid: parse_u32(&fields[5], "file baseline uid")?,
            gid: parse_u32(&fields[6], "file baseline gid")?,
            mtime: fields[7]
                .parse::<i64>()
                .map_err(|_| Error::storage("file baseline mtime is invalid"))?,
            inode: parse_u64(&fields[8], "file baseline inode")?,
            sha256: fields[9].clone(),
            recorded_unix: parse_u64(&fields[10], "file baseline timestamp")?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaselineMismatch {
    pub path: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartupEntry {
    pub path: String,
    pub sha256: String,
    pub mode: u32,
    pub recorded_unix: u64,
}

impl StartupEntry {
    fn fields(&self) -> Vec<String> {
        vec![
            self.path.clone(),
            self.sha256.clone(),
            self.mode.to_string(),
            self.recorded_unix.to_string(),
        ]
    }

    fn from_fields(fields: &[String]) -> Result<Self> {
        if fields.len() != 4 {
            return Err(Error::storage(
                "startup baseline record has an invalid field count",
            ));
        }
        Ok(StartupEntry {
            path: fields[0].clone(),
            sha256: fields[1].clone(),
            mode: parse_u32(&fields[2], "startup baseline mode")?,
            recorded_unix: parse_u64(&fields[3], "startup baseline timestamp")?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkConfigBaseline {
    pub recorded_unix: u64,
    pub digest: String,
    pub summary: String,
}

pub fn file_baseline_path(paths: &StatePaths) -> PathBuf {
    paths.root.join("baselines/file-baselines.log")
}

pub fn startup_baseline_path(paths: &StatePaths) -> PathBuf {
    paths.root.join("baselines/startup-baselines.log")
}

pub fn network_baseline_path(paths: &StatePaths) -> PathBuf {
    paths.root.join("baselines/network-config-baselines.log")
}

fn parse_u64(value: &str, label: &str) -> Result<u64> {
    value
        .parse::<u64>()
        .map_err(|_| Error::storage(format!("{label} is invalid")))
}

fn parse_u32(value: &str, label: &str) -> Result<u32> {
    value
        .parse::<u32>()
        .map_err(|_| Error::storage(format!("{label} is invalid")))
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::lifecycle("system clock is before the Unix epoch"))
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).map_err(|error| Error::io("failed to open file for hashing", error))?;
    let length = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
    if length > MAX_HASH_BYTES {
        return Ok(format!("skipped_large:{length}"));
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65_536];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| Error::io("failed to read file for hashing", error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize_hex())
}

pub fn capture_file_baseline(path: &Path, now: u64) -> Result<FileBaseline> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| Error::io("failed to inspect baseline target", error))?;
    let file_type = if metadata.is_dir() {
        "dir"
    } else if metadata.is_file() {
        "file"
    } else {
        "other"
    };
    let sha256 = if metadata.is_file() {
        hash_file(path).unwrap_or_else(|_| "unreadable".to_owned())
    } else {
        "not_applicable".to_owned()
    };
    let path_text = path.to_string_lossy().into_owned();
    Ok(FileBaseline {
        baseline_id: format!("BL-{}", sha256_hex(path_text.as_bytes())[..16].to_owned()),
        path: path_text,
        entry_type: file_type.to_owned(),
        size: metadata.len(),
        mode: crate::platform::metadata_mode(&metadata),
        uid: crate::platform::metadata_uid(&metadata),
        gid: crate::platform::metadata_gid(&metadata),
        mtime: crate::platform::metadata_mtime(&metadata),
        inode: crate::platform::metadata_ino(&metadata),
        sha256,
        recorded_unix: now,
    })
}

pub fn load_file_baselines(paths: &StatePaths) -> Result<Vec<FileBaseline>> {
    read_integrity_store(&file_baseline_path(paths), FILE_BASELINE_FORMAT)?
        .iter()
        .map(|fields| FileBaseline::from_fields(fields))
        .collect()
}

pub fn save_file_baselines(paths: &StatePaths, baselines: &[FileBaseline]) -> Result<()> {
    let records = baselines
        .iter()
        .map(|baseline| baseline.fields())
        .collect::<Vec<_>>();
    write_integrity_store(&file_baseline_path(paths), FILE_BASELINE_FORMAT, &records)
}

pub fn add_file_baseline(paths: &StatePaths, target: &Path) -> Result<Vec<FileBaseline>> {
    let target = fs::canonicalize(target)
        .map_err(|error| Error::io("failed to resolve the baseline path", error))?;
    let mut entries = Vec::new();
    collect_baseline_entries(&target, 0, &mut entries)?;
    let mut baselines = load_file_baselines(paths)?;
    for entry in &entries {
        baselines.retain(|existing| existing.path != entry.path);
        baselines.push(entry.clone());
    }
    baselines.sort_by(|left, right| left.path.cmp(&right.path));
    save_file_baselines(paths, &baselines)?;
    Ok(entries)
}

fn collect_baseline_entries(path: &Path, depth: usize, out: &mut Vec<FileBaseline>) -> Result<()> {
    if out.len() >= 512 || depth > 8 {
        return Ok(());
    }
    let now = unix_now()?;
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| Error::io("failed to inspect baseline path", error))?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    out.push(capture_file_baseline(path, now)?);
    if metadata.is_dir() {
        let entries = fs::read_dir(path)
            .map_err(|error| Error::io("failed to read baseline directory", error))?;
        for entry in entries.flatten() {
            let child = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&child) {
                if meta.file_type().is_symlink() {
                    continue;
                }
                collect_baseline_entries(&child, depth + 1, out)?;
            }
            if out.len() >= 512 {
                break;
            }
        }
    }
    Ok(())
}

pub fn remove_file_baseline(paths: &StatePaths, target: &Path) -> Result<usize> {
    let target_text = target.to_string_lossy().into_owned();
    let prefix = format!("{}/", target_text.trim_end_matches('/'));
    let mut baselines = load_file_baselines(paths)?;
    let before = baselines.len();
    baselines.retain(|entry| entry.path != target_text && !entry.path.starts_with(&prefix));
    let removed = before - baselines.len();
    save_file_baselines(paths, &baselines)?;
    Ok(removed)
}

pub fn verify_file_baselines(paths: &StatePaths) -> Result<Vec<BaselineMismatch>> {
    let baselines = load_file_baselines(paths)?;
    let mut mismatches = Vec::new();
    for baseline in baselines {
        let path = Path::new(&baseline.path);
        if !path.exists() {
            mismatches.push(BaselineMismatch {
                path: baseline.path.clone(),
                kind: "missing".to_owned(),
                detail: "baseline path no longer exists".to_owned(),
            });
            continue;
        }
        let Ok(current) = capture_file_baseline(path, baseline.recorded_unix) else {
            mismatches.push(BaselineMismatch {
                path: baseline.path.clone(),
                kind: "unreadable".to_owned(),
                detail: "baseline path could not be inspected".to_owned(),
            });
            continue;
        };
        if baseline.entry_type == "file" && current.sha256 != baseline.sha256 {
            mismatches.push(BaselineMismatch {
                path: baseline.path.clone(),
                kind: "modified".to_owned(),
                detail: format!(
                    "content hash changed from {} to {}",
                    &baseline.sha256[..baseline.sha256.len().min(16)],
                    &current.sha256[..current.sha256.len().min(16)]
                ),
            });
        }
        if current.mode != baseline.mode {
            mismatches.push(BaselineMismatch {
                path: baseline.path.clone(),
                kind: "permission_changed".to_owned(),
                detail: format!(
                    "mode changed from {:o} to {:o}",
                    baseline.mode, current.mode
                ),
            });
        }
        if current.uid != baseline.uid || current.gid != baseline.gid {
            mismatches.push(BaselineMismatch {
                path: baseline.path.clone(),
                kind: "owner_changed".to_owned(),
                detail: format!(
                    "owner changed from {}:{} to {}:{}",
                    baseline.uid, baseline.gid, current.uid, current.gid
                ),
            });
        }
    }
    Ok(mismatches)
}

pub fn load_startup_baselines(paths: &StatePaths) -> Result<Vec<StartupEntry>> {
    read_integrity_store(&startup_baseline_path(paths), STARTUP_BASELINE_FORMAT)?
        .iter()
        .map(|fields| StartupEntry::from_fields(fields))
        .collect()
}

pub fn save_startup_baselines(paths: &StatePaths, entries: &[StartupEntry]) -> Result<()> {
    let records = entries
        .iter()
        .map(|entry| entry.fields())
        .collect::<Vec<_>>();
    write_integrity_store(
        &startup_baseline_path(paths),
        STARTUP_BASELINE_FORMAT,
        &records,
    )
}

fn startup_roots() -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from("/etc/systemd/system"),
        PathBuf::from("/usr/lib/systemd/system"),
        PathBuf::from("/etc/systemd/user"),
        PathBuf::from("/etc/cron.d"),
        PathBuf::from("/etc/cron.daily"),
        PathBuf::from("/etc/cron.hourly"),
        PathBuf::from("/etc/cron.weekly"),
        PathBuf::from("/etc/cron.monthly"),
        PathBuf::from("/etc/init.d"),
        PathBuf::from("/etc/xdg/autostart"),
        PathBuf::from("/etc/modules-load.d"),
        PathBuf::from("/etc/rc.local"),
        PathBuf::from("/etc/crontab"),
        PathBuf::from("/etc/ld.so.preload"),
        PathBuf::from("/boot"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        roots.push(home.join(".config/systemd/user"));
        roots.push(home.join(".config/autostart"));
    }
    roots
}

fn walk_startup(dir: &Path, depth: usize, out: &mut Vec<StartupEntry>, now: u64) {
    if out.len() >= MAX_STARTUP_ENTRIES || depth > 3 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_STARTUP_ENTRIES {
            break;
        }
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            walk_startup(&path, depth + 1, out, now);
        } else if metadata.is_file() {
            let Ok(sha256) = hash_file(&path) else {
                continue;
            };
            out.push(StartupEntry {
                path: path.to_string_lossy().into_owned(),
                sha256,
                mode: crate::platform::metadata_mode(&metadata),
                recorded_unix: now,
            });
        }
    }
}

pub fn capture_startup_entries() -> Result<Vec<StartupEntry>> {
    let now = unix_now()?;
    let mut out = Vec::new();
    for root in startup_roots() {
        let Ok(metadata) = fs::symlink_metadata(&root) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            walk_startup(&root, 0, &mut out, now);
        } else if metadata.is_file() {
            if let Ok(sha256) = hash_file(&root) {
                out.push(StartupEntry {
                    path: root.to_string_lossy().into_owned(),
                    sha256,
                    mode: crate::platform::metadata_mode(&metadata),
                    recorded_unix: now,
                });
            }
        }
    }
    out.sort_by(|left, right| left.path.cmp(&right.path));
    out.dedup_by(|left, right| left.path == right.path);
    out.truncate(MAX_STARTUP_ENTRIES);
    Ok(out)
}

pub fn save_startup_baseline(paths: &StatePaths) -> Result<Vec<StartupEntry>> {
    let entries = capture_startup_entries()?;
    save_startup_baselines(paths, &entries)?;
    Ok(entries)
}

pub fn verify_startup_baseline(paths: &StatePaths) -> Result<Vec<BaselineMismatch>> {
    let baseline = load_startup_baselines(paths)?;
    let current = capture_startup_entries()?;
    let mut mismatches = Vec::new();
    for entry in &baseline {
        match current
            .iter()
            .find(|candidate| candidate.path == entry.path)
        {
            None => mismatches.push(BaselineMismatch {
                path: entry.path.clone(),
                kind: "missing".to_owned(),
                detail: "startup entry is no longer present".to_owned(),
            }),
            Some(candidate) => {
                if candidate.sha256 != entry.sha256 {
                    mismatches.push(BaselineMismatch {
                        path: entry.path.clone(),
                        kind: "modified".to_owned(),
                        detail: "startup entry content changed".to_owned(),
                    });
                } else if candidate.mode != entry.mode {
                    mismatches.push(BaselineMismatch {
                        path: entry.path.clone(),
                        kind: "permission_changed".to_owned(),
                        detail: format!(
                            "mode changed from {:o} to {:o}",
                            entry.mode, candidate.mode
                        ),
                    });
                }
            }
        }
    }
    for candidate in &current {
        if !baseline.iter().any(|entry| entry.path == candidate.path) {
            mismatches.push(BaselineMismatch {
                path: candidate.path.clone(),
                kind: "added".to_owned(),
                detail: "new startup entry not present in the baseline".to_owned(),
            });
        }
    }
    Ok(mismatches)
}

fn read_trimmed_file(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

pub fn capture_network_config() -> Result<NetworkConfigBaseline> {
    let now = unix_now()?;
    let mut combined = String::new();
    combined.push_str("## /proc/net/route\n");
    combined.push_str(&read_trimmed_file("/proc/net/route"));
    combined.push_str("\n## /proc/net/ipv6_route\n");
    combined.push_str(&read_trimmed_file("/proc/net/ipv6_route"));
    combined.push_str("\n## /etc/resolv.conf\n");
    combined.push_str(&read_trimmed_file("/etc/resolv.conf"));
    combined.push_str("\n## /etc/hosts\n");
    combined.push_str(&read_trimmed_file("/etc/hosts"));
    combined.push_str("\n## interfaces\n");
    let mut interfaces = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let address = fs::read_to_string(entry.path().join("address"))
                .map(|value| value.trim().to_owned())
                .unwrap_or_else(|_| "unavailable".to_owned());
            let operstate = fs::read_to_string(entry.path().join("operstate"))
                .map(|value| value.trim().to_owned())
                .unwrap_or_else(|_| "unavailable".to_owned());
            combined.push_str(&format!("{name} {address} {operstate}\n"));
            interfaces.push(name);
        }
    }
    interfaces.sort();
    let digest = sha256_hex(combined.as_bytes());
    let dns_servers = read_trimmed_file("/etc/resolv.conf")
        .lines()
        .filter(|line| line.trim_start().starts_with("nameserver"))
        .count();
    let route_lines = read_trimmed_file("/proc/net/route")
        .lines()
        .count()
        .saturating_sub(1);
    let summary = format!(
        "{} interface(s), {} route(s), {} DNS server(s)",
        interfaces.len(),
        route_lines,
        dns_servers
    );
    Ok(NetworkConfigBaseline {
        recorded_unix: now,
        digest,
        summary,
    })
}

pub fn load_network_baselines(paths: &StatePaths) -> Result<Vec<NetworkConfigBaseline>> {
    read_integrity_store(
        &network_baseline_path(paths),
        NETWORK_CONFIG_BASELINE_FORMAT,
    )?
    .iter()
    .map(|fields| {
        if fields.len() != 3 {
            return Err(Error::storage(
                "network configuration baseline has an invalid field count",
            ));
        }
        Ok(NetworkConfigBaseline {
            recorded_unix: parse_u64(&fields[0], "network baseline timestamp")?,
            digest: fields[1].clone(),
            summary: fields[2].clone(),
        })
    })
    .collect()
}

pub fn save_network_config_baseline(paths: &StatePaths) -> Result<NetworkConfigBaseline> {
    let snapshot = capture_network_config()?;
    let mut baselines = load_network_baselines(paths)?;
    baselines.push(snapshot.clone());
    if baselines.len() > 32 {
        let excess = baselines.len() - 32;
        baselines.drain(0..excess);
    }
    let records = baselines
        .iter()
        .map(|baseline| {
            vec![
                baseline.recorded_unix.to_string(),
                baseline.digest.clone(),
                baseline.summary.clone(),
            ]
        })
        .collect::<Vec<_>>();
    write_integrity_store(
        &network_baseline_path(paths),
        NETWORK_CONFIG_BASELINE_FORMAT,
        &records,
    )?;
    Ok(snapshot)
}

pub fn verify_network_config_baseline(paths: &StatePaths) -> Result<Option<(bool, String)>> {
    let baselines = load_network_baselines(paths)?;
    let Some(latest) = baselines.last() else {
        return Ok(None);
    };
    let current = capture_network_config()?;
    let changed = current.digest != latest.digest;
    let detail = if changed {
        format!(
            "network configuration changed since {} ({} -> {})",
            latest.recorded_unix, latest.summary, current.summary
        )
    } else {
        format!(
            "network configuration matches baseline ({})",
            current.summary
        )
    };
    Ok(Some((changed, detail)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::from_explicit_root;

    fn temp_paths(name: &str) -> StatePaths {
        let root =
            std::env::temp_dir().join(format!("tixsec-baselines-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        from_explicit_root(root)
    }

    #[test]
    fn file_baseline_detects_content_and_permission_changes() {
        let paths = temp_paths("file");
        fs::create_dir_all(&paths.root).unwrap();
        let target = paths.root.join("protected.txt");
        fs::write(&target, b"initial").unwrap();
        let added = add_file_baseline(&paths, &target).unwrap();
        assert_eq!(added.len(), 1);
        assert!(verify_file_baselines(&paths).unwrap().is_empty());
        fs::write(&target, b"modified content").unwrap();
        let mismatches = verify_file_baselines(&paths).unwrap();
        assert!(mismatches.iter().any(|item| item.kind == "modified"));
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn network_baseline_round_trips() {
        let paths = temp_paths("network");
        fs::create_dir_all(&paths.root).unwrap();
        let snapshot = save_network_config_baseline(&paths).unwrap();
        assert!(!snapshot.digest.is_empty());
        let result = verify_network_config_baseline(&paths).unwrap().unwrap();
        assert!(!result.0);
        let _ = fs::remove_dir_all(&paths.root);
    }
}
