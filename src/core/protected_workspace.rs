use crate::core::baselines;
use crate::core::config::Config;
use crate::core::error::{Error, Result};
use crate::core::events::{EventInput, EventStore};
use crate::core::recovery;
use crate::core::storage::{ensure_state_writable, write_private_atomic, StatePaths};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn workspace_root() -> Result<PathBuf> {
    if let Some(explicit) = std::env::var_os("TIXSEC_PROTECTED_DIR") {
        return Ok(PathBuf::from(explicit));
    }
    if let Some(home) = invoking_user_home() {
        return Ok(home.join("TixSec"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        return Ok(PathBuf::from(home).join("TixSec"));
    }
    std::env::current_dir()
        .map(|dir| dir.join("tixsec-protected"))
        .map_err(|error| Error::io("failed to resolve the protected workspace folder", error))
}

fn invoking_user_home() -> Option<PathBuf> {
    let user = std::env::var("SUDO_USER").ok()?;
    if user.is_empty() || user == "root" {
        return None;
    }
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 6 && fields[0] == user {
            return Some(PathBuf::from(fields[5]));
        }
    }
    None
}

fn validate_target_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(Error::invalid_argument("a file or folder name is required"));
    }
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(Error::invalid_argument("name contains invalid characters"));
    }
    if trimmed.split('/').any(|part| part == "..") {
        return Err(Error::invalid_argument(
            "name cannot contain '..' path traversal",
        ));
    }
    Ok(())
}

fn resolve_target(name: &str) -> Result<PathBuf> {
    validate_target_name(name)?;
    let path = Path::new(name.trim());
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(workspace_root()?.join(path))
    }
}

fn ensure_protected_path(paths: &StatePaths, target: &Path) -> Result<bool> {
    let mut config = Config::load(&paths.config)?;
    if config
        .protected_paths
        .iter()
        .any(|existing| existing == target)
    {
        return Ok(false);
    }
    if config.protected_paths.len() >= 64 {
        return Err(Error::invalid_argument(
            "protected path limit reached (64); remove a path from settings first",
        ));
    }
    config.protected_paths.push(target.to_path_buf());
    config.validate()?;
    write_private_atomic(&paths.config, &config.render())?;
    Ok(true)
}

fn append_workspace_event(
    paths: &StatePaths,
    operation: &str,
    target: &Path,
    detail: &str,
) -> Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let mut store = EventStore::open(&paths.events)?;
    store.append(EventInput {
        category: "file_integrity".to_owned(),
        source: "tixsec:protected-workspace".to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: "operator_protected_creation".to_owned(),
        actor: "operator".to_owned(),
        process: "tixsec".to_owned(),
        resource: target.to_string_lossy().into_owned(),
        operation: operation.to_owned(),
        result: "observed".to_owned(),
        original: format!("detail={detail}; protected=true"),
    })?;
    Ok(())
}

pub fn create_protected_folder(paths: &StatePaths, name: &str) -> Result<PathBuf> {
    ensure_state_writable(paths)?;
    let target = resolve_target(name)?;
    fs::create_dir_all(&target)
        .map_err(|error| Error::io("failed to create the protected folder", error))?;
    crate::platform::set_private_dir(&target)
        .map_err(|error| Error::io("failed to secure the protected folder", error))?;
    ensure_protected_path(paths, &target)?;
    let entries = baselines::add_file_baseline(paths, &target)?;
    append_workspace_event(
        paths,
        "protected_folder_created",
        &target,
        &format!("baseline_entries={}", entries.len()),
    )?;
    let _ = recovery::write_checkpoint(paths, "protected_folder_created");
    Ok(target)
}

pub fn create_protected_file(paths: &StatePaths, name: &str) -> Result<PathBuf> {
    ensure_state_writable(paths)?;
    let target = resolve_target(name)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| Error::io("failed to create the protected folder", error))?;
    }
    if !target.exists() {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        crate::platform::apply_file_mode(&mut options, 0o600);
        options
            .open(&target)
            .map_err(|error| Error::io("failed to create the protected file", error))?;
    }
    ensure_protected_path(paths, &target)?;
    let entries = baselines::add_file_baseline(paths, &target)?;
    append_workspace_event(
        paths,
        "protected_file_created",
        &target,
        &format!("baseline_entries={}", entries.len()),
    )?;
    let _ = recovery::write_checkpoint(paths, "protected_file_created");
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::from_explicit_root;

    #[test]
    fn protected_folder_and_file_are_created_and_baselined() {
        let root =
            std::env::temp_dir().join(format!("tixsec-protected-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = from_explicit_root(root.join("state"));
        let _ = Config::initialize(&paths.config);
        let _ = crate::core::detection::RuleSet::initialize(&paths.rules);
        let _ = crate::core::network_policy::NetworkPolicy::initialize(&paths.network_policy);
        let _ = crate::core::enforcement::EnforcementPolicy::initialize(
            &paths.root.join("config/enforcement.conf"),
        );
        std::env::set_var("TIXSEC_PROTECTED_DIR", root.join("workspace"));
        let folder = create_protected_folder(&paths, "docs").unwrap();
        assert!(folder.is_dir());
        let file = create_protected_file(&paths, "docs/note.txt").unwrap();
        assert!(file.is_file());
        let config = Config::load(&paths.config).unwrap();
        assert!(config.protected_paths.contains(&folder));
        assert!(config.protected_paths.contains(&file));
        std::env::remove_var("TIXSEC_PROTECTED_DIR");
        let _ = fs::remove_dir_all(&root);
    }
}
