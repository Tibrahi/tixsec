use crate::core::error::{Error, Result};
use crate::platform;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SYSTEM_STATE_ROOT: &str = "/var/lib/tixsec";

fn is_system_state_path(path: &Path) -> bool {
    path.starts_with(SYSTEM_STATE_ROOT)
}

pub fn dir_mode_for(path: &Path) -> u32 {
    if is_system_state_path(path) {
        0o755
    } else {
        0o700
    }
}

pub fn file_mode_for(path: &Path, private_mode: u32) -> u32 {
    if is_system_state_path(path) && private_mode == 0o600 {
        0o644
    } else {
        private_mode
    }
}

pub fn relax_system_state_permissions(root: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if root != Path::new(SYSTEM_STATE_ROOT) || !root.exists() {
            return Ok(());
        }
        fn walk(dir: &Path) -> Result<()> {
            let metadata = fs::symlink_metadata(dir)
                .map_err(|error| Error::io("failed to inspect system state directory", error))?;
            if metadata.file_type().is_symlink() {
                return Ok(());
            }
            if !metadata.is_dir() {
                return Ok(());
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
                .map_err(|error| Error::io("failed to set system state directory mode", error))?;
            let entries = fs::read_dir(dir)
                .map_err(|error| Error::io("failed to read system state directory", error))?;
            for entry in entries.flatten() {
                let path = entry.path();
                let meta = match fs::symlink_metadata(&path) {
                    Ok(meta) => meta,
                    Err(_) => continue,
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    walk(&path)?;
                } else if meta.is_file() {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).map_err(
                        |error| Error::io("failed to set system state file mode", error),
                    )?;
                }
            }
            Ok(())
        }
        walk(root)?;
    }
    #[cfg(not(unix))]
    {
        let _ = root;
    }
    Ok(())
}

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
            PathBuf::from(SYSTEM_STATE_ROOT)
        } else if Path::new(SYSTEM_STATE_ROOT)
            .join("config/settings.conf")
            .is_file()
        {
            PathBuf::from(SYSTEM_STATE_ROOT)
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
                let expected_mode = dir_mode_for(&self.root);
                if platform::metadata_mode(&metadata) & 0o777 != expected_mode {
                    let effective = effective_uid()?.unwrap_or(1);
                    let owner = platform::metadata_uid(&metadata);
                    if effective == 0 || effective == owner {
                        platform::set_dir_mode(&self.root, expected_mode).map_err(|error| {
                            Error::io("failed to secure TIXSEC state directory", error)
                        })?;
                    } else if !is_system_state_path(&self.root) {
                        return Err(Error::permission(
                            "TIXSEC state directory is owned by another user",
                        ));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = platform::dir_builder_with_mode(dir_mode_for(&self.root));
                builder
                    .recursive(true)
                    .create(&self.root)
                    .map_err(|error| Error::io("failed to create TIXSEC state directory", error))?;
                platform::set_dir_mode(&self.root, dir_mode_for(&self.root))
                    .map_err(|error| Error::io("failed to secure TIXSEC state directory", error))?;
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

pub fn ensure_state_writable(paths: &StatePaths) -> Result<()> {
    if is_system_state_path(&paths.root) && effective_uid()?.unwrap_or(1) != 0 {
        return Err(Error::permission(format!(
            "TIXSEC system state {} is root-managed; run this command with sudo (for example: sudo /usr/local/bin/tixsec <command>) or set TIXSEC_STATE_DIR to a user-writable state directory",
            paths.root.display()
        )));
    }
    Ok(())
}

pub fn read_optional_text(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::io("failed to read local state file", error)),
    }
}

pub fn write_atomic_with_mode(path: &Path, contents: &str, mode: u32) -> Result<()> {
    if is_system_state_path(path) && effective_uid()?.unwrap_or(1) != 0 {
        return Err(Error::permission(format!(
            "cannot write TIXSEC system state {} because {} is root-managed; run the command with sudo or set TIXSEC_STATE_DIR to a user-writable state directory",
            path.display(),
            SYSTEM_STATE_ROOT
        )));
    }
    let mode = file_mode_for(path, mode);
    let parent = path
        .parent()
        .ok_or_else(|| Error::storage("local state path has no parent directory"))?;
    let parent_existed = parent.exists();
    let mut builder = platform::dir_builder_with_mode(dir_mode_for(parent));
    builder
        .recursive(true)
        .create(parent)
        .map_err(|error| Error::io("failed to create local state directory", error))?;
    if !parent_existed {
        platform::set_dir_mode(parent, dir_mode_for(parent))
            .map_err(|error| Error::io("failed to secure local state directory", error))?;
    }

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
        platform::set_file_mode(path, mode)
            .map_err(|error| Error::io("failed to secure local state file", error))?;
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
    let parent_existed = parent.exists();
    let mut builder = platform::dir_builder_with_mode(0o755);
    builder
        .recursive(true)
        .create(parent)
        .map_err(|error| Error::io("failed to create output directory", error))?;
    if !parent_existed {
        platform::set_dir_mode(parent, 0o755)
            .map_err(|error| Error::io("failed to secure output directory", error))?;
    }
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
        platform::set_file_mode(path, mode)
            .map_err(|error| Error::io("failed to secure output file", error))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_state_paths_use_readable_modes() {
        assert_eq!(dir_mode_for(Path::new("/var/lib/tixsec/config")), 0o755);
        assert_eq!(
            file_mode_for(Path::new("/var/lib/tixsec/events/events.log"), 0o600),
            0o644
        );
        assert_eq!(
            dir_mode_for(Path::new("/home/user/.local/state/tixsec")),
            0o700
        );
        assert_eq!(
            file_mode_for(
                Path::new("/home/user/.local/state/tixsec/events/events.log"),
                0o600
            ),
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn atomic_state_writes_apply_the_exact_requested_mode() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "tixsec-mode-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        let path = root.join("runtime/state");
        write_atomic_with_mode(&path, "content", 0o640).expect("state write must succeed");
        let mode = fs::metadata(&path)
            .expect("state metadata must exist")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn system_state_writes_report_root_management_requirement() {
        let local = from_explicit_root(
            std::env::temp_dir().join(format!("tixsec-writable-test-{}", std::process::id())),
        );
        ensure_state_writable(&local).expect("local state must be writable by its user");
        if effective_uid().expect("uid must be readable").unwrap_or(0) != 0 {
            let system = from_explicit_root(PathBuf::from(SYSTEM_STATE_ROOT));
            let error = ensure_state_writable(&system)
                .expect_err("system state must require root for writes");
            assert!(error.to_string().contains("root-managed"));
            let write_error = write_atomic_with_mode(
                Path::new("/var/lib/tixsec/config/settings.conf"),
                "test",
                0o600,
            )
            .expect_err("non-root system state write must fail before touching disk");
            assert!(write_error.to_string().contains("root-managed"));
        }
    }
}
