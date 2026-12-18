use crate::core::error::{Error, Result};
use crate::platform;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatePaths {
    pub root: PathBuf,
    pub config: PathBuf,
    pub profile: PathBuf,
    pub health: PathBuf,
    pub sentinel_pid: PathBuf,
    pub sentinel_failure: PathBuf,
    pub events: PathBuf,
    pub network_policy: PathBuf,
    pub rules: PathBuf,
    pub evidence_chain: PathBuf,
}

impl StatePaths {
    pub fn resolve() -> Result<Self> {
        let root = if let Some(explicit) = std::env::var_os("TIXSEC_STATE_DIR") {
            PathBuf::from(explicit)
        } else if effective_uid()? == Some(0) {
            PathBuf::from("/var/lib/tixsec")
        } else if let Some(state_home) = std::env::var_os("XDG_STATE_HOME") {
            PathBuf::from(state_home).join("tixsec")
        } else if let Some(home) = std::env::var_os("HOME") {
            PathBuf::from(home).join(".local/state/tixsec")
        } else if let Some(profile) = std::env::var_os("USERPROFILE") {
            PathBuf::from(profile).join("AppData/Local/tixsec")
        } else {
            return Err(Error::storage(
                "unable to determine a local TIXSEC state directory",
            ));
        };
        if root.as_os_str().is_empty() {
            return Err(Error::storage("TIXSEC state directory cannot be empty"));
        }
        Ok(StatePaths {
            root: root.clone(),
            config: root.join("config/settings.conf"),
            profile: root.join("profile/machine.profile"),
            health: root.join("health/latest.snapshot"),
            sentinel_pid: root.join("runtime/sentinel.pid"),
            sentinel_failure: root.join("runtime/sentinel-failure.snapshot"),
            events: root.join("events/events.log"),
            network_policy: root.join("config/network-policy.conf"),
            rules: root.join("config/rules.conf"),
            evidence_chain: root.join("evidence/chain.log"),
        })
    }

    pub fn ensure_root(&self) -> Result<()> {
        match fs::symlink_metadata(&self.root) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(Error::storage(
                        "TIXSEC state directory must not be a symbolic link",
                    ));
                }
                if !metadata.is_dir() {
                    return Err(Error::storage("TIXSEC state path is not a directory"));
                }
                platform::set_private_dir(&self.root)
                    .map_err(|error| Error::io("failed to secure TIXSEC state directory", error))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = platform::dir_builder_private();
                builder
                    .recursive(true)
                    .create(&self.root)
                    .map_err(|error| Error::io("failed to create TIXSEC state directory", error))?;
            }
            Err(error) => {
                return Err(Error::io("failed to inspect TIXSEC state directory", error));
            }
        }
        Ok(())
    }

    pub fn installed(&self) -> bool {
        self.config.exists() && self.profile.exists()
    }
}

pub fn read_optional_text(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::io("failed to read local state file", error)),
    }
}

pub fn write_atomic_with_mode(path: &Path, contents: &str, mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::storage("local state path has no parent directory"))?;
    let mut builder = platform::dir_builder_private();
    builder
        .recursive(true)
        .create(parent)
        .map_err(|error| Error::io("failed to create local state directory", error))?;

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let temporary_name = format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        std::process::id(),
        unique
    );
    let temporary_path = parent.join(temporary_name);
    let write_result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        platform::apply_file_mode(&mut options, mode);
        let mut file = options
            .open(&temporary_path)
            .map_err(|error| Error::io("failed to create temporary local state file", error))?;
        file.write_all(contents.as_bytes())
            .map_err(|error| Error::io("failed to write temporary local state file", error))?;
        file.sync_all()
            .map_err(|error| Error::io("failed to flush temporary local state file", error))?;
        drop(file);
        fs::rename(&temporary_path, path)
            .map_err(|error| Error::io("failed to replace local state file", error))?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    write_result?;
    if let Ok(parent_handle) = File::open(parent) {
        let _ = parent_handle.sync_all();
    }
    Ok(())
}

pub fn write_private_atomic(path: &Path, contents: &str) -> Result<()> {
    write_atomic_with_mode(path, contents, 0o600)
}

pub fn write_binary_atomic_with_mode(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::storage("local state path has no parent directory"))?;
    let mut builder = platform::dir_builder_with_mode(0o755);
    builder
        .recursive(true)
        .create(parent)
        .map_err(|error| Error::io("failed to create output directory", error))?;
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let temporary_path = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("output"),
        std::process::id(),
        unique
    ));
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        platform::apply_file_mode(&mut options, mode);
        let mut file = options
            .open(&temporary_path)
            .map_err(|error| Error::io("failed to create temporary output file", error))?;
        file.write_all(contents)
            .map_err(|error| Error::io("failed to write temporary output file", error))?;
        file.sync_all()
            .map_err(|error| Error::io("failed to flush temporary output file", error))?;
        drop(file);
        fs::rename(&temporary_path, path)
            .map_err(|error| Error::io("failed to replace output file", error))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result?;
    if let Ok(parent_handle) = File::open(parent) {
        let _ = parent_handle.sync_all();
    }
    Ok(())
}

pub fn from_explicit_root(root: PathBuf) -> StatePaths {
    StatePaths {
        config: root.join("config/settings.conf"),
        profile: root.join("profile/machine.profile"),
        health: root.join("health/latest.snapshot"),
        sentinel_pid: root.join("runtime/sentinel.pid"),
        sentinel_failure: root.join("runtime/sentinel-failure.snapshot"),
        events: root.join("events/events.log"),
        network_policy: root.join("config/network-policy.conf"),
        rules: root.join("config/rules.conf"),
        evidence_chain: root.join("evidence/chain.log"),
        root,
    }
}

pub fn current_effective_uid() -> Result<Option<u32>> {
    effective_uid()
}

pub fn state_owner_uid(path: &Path) -> Result<Option<u32>> {
    let metadata = fs::metadata(path)
        .map_err(|error| Error::io("failed to inspect state directory ownership", error))?;
    #[cfg(unix)]
    {
        Ok(Some(platform::metadata_uid(&metadata)))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
fn effective_uid() -> Result<Option<u32>> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| Error::io("failed to read process identity", error))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real_uid = fields.next();
            let effective = fields.next().and_then(|value| value.parse::<u32>().ok());
            return Ok(effective);
        }
    }
    Ok(None)
}

#[cfg(not(target_os = "linux"))]
fn effective_uid() -> Result<Option<u32>> {
    Ok(None)
}
