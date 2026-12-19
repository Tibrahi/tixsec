use crate::core::baselines;
use crate::core::config::Config;
use crate::core::error::{Error, Result};
use crate::core::events::{EventInput, EventStore};
use crate::core::recovery;
use crate::core::sha256::sha256_hex;
use crate::core::storage::{
    ensure_state_writable, file_mode_for, write_atomic_with_mode, StatePaths,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const PROTECTED_FOLDERS_FORMAT: &str = "tixsec-protected-folders-v1";
const PROTECTED_FOLDER_LOCK_FORMAT: &str = "tixsec-protected-folder-lock-v1";

fn write_workspace_state(path: &Path, contents: &str) -> Result<()> {
    write_atomic_with_mode(path, contents, file_mode_for(path, 0o600))
}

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

fn protected_folders_path(paths: &StatePaths) -> PathBuf {
    paths.root.join("protected-workspace/folders.conf")
}

fn protected_folder_lock_path(paths: &StatePaths) -> PathBuf {
    paths.root.join("protected-workspace/folder-locks.conf")
}

fn parse_registered_paths(text: &str) -> Vec<PathBuf> {
    text.lines()
        .filter_map(|line| line.strip_prefix("path = "))
        .map(PathBuf::from)
        .collect()
}

fn render_registered_paths(paths: &[PathBuf]) -> String {
    let mut output = format!("format = {PROTECTED_FOLDERS_FORMAT}\n");
    for path in paths {
        output.push_str(&format!("path = {}\n", path.display()));
    }
    output
}

fn load_registered_paths(paths: &StatePaths) -> Result<Vec<PathBuf>> {
    let text = std::fs::read_to_string(protected_folders_path(paths))
        .map_err(|error| Error::io("failed to read protected folder registry", error))?;
    if !text.starts_with(&format!("format = {PROTECTED_FOLDERS_FORMAT}\n")) {
        return Err(Error::storage(
            "protected folder registry format is invalid",
        ));
    }
    Ok(parse_registered_paths(&text))
}

fn register_created_folder(paths: &StatePaths, target: &Path) -> Result<()> {
    let mut folders = if protected_folders_path(paths).exists() {
        load_registered_paths(paths)?
    } else {
        Vec::new()
    };
    if folders.iter().any(|existing| existing == target) {
        return Ok(());
    }
    folders.push(target.to_path_buf());
    folders.sort();
    write_workspace_state(
        &protected_folders_path(paths),
        &render_registered_paths(&folders),
    )
}

fn legacy_creation_event_exists(paths: &StatePaths, target: &Path) -> Result<bool> {
    let records = EventStore::open_query(&paths.events).read_all()?;
    Ok(records.iter().any(|record| {
        record.category == "file_integrity"
            && record.operation == "protected_folder_created"
            && Path::new(&record.resource) == target
    }))
}

fn ensure_tixsec_created_folder(paths: &StatePaths, target: &Path) -> Result<()> {
    let registered = protected_folders_path(paths)
        .exists()
        .then(|| load_registered_paths(paths))
        .transpose()?
        .unwrap_or_default();
    if registered.iter().any(|existing| existing == target) {
        return Ok(());
    }
    if legacy_creation_event_exists(paths, target)? {
        register_created_folder(paths, target)?;
        return Ok(());
    }
    Err(Error::permission(
        "only a folder created with 'tixsec mkdir' can be deleted with 'tixsec del dir'",
    ))
}

fn load_locked_targets(paths: &StatePaths) -> Result<Vec<(PathBuf, String)>> {
    let path = protected_folder_lock_path(paths);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|error| Error::io("failed to read protected folder lock state", error))?;
    if !text.starts_with(&format!("format = {PROTECTED_FOLDER_LOCK_FORMAT}\n")) {
        return Err(Error::storage(
            "protected folder lock state format is invalid",
        ));
    }
    let mut current_path = None;
    let mut reason = None;
    let mut records = Vec::new();
    for line in text.lines().skip(1) {
        if let Some(value) = line.strip_prefix("path = ") {
            if let (Some(path), Some(reason)) = (current_path.take(), reason.take()) {
                records.push((path, reason));
            }
            current_path = Some(PathBuf::from(value));
        } else if let Some(value) = line.strip_prefix("reason = ") {
            reason = Some(value.to_owned());
        }
    }
    if let (Some(path), Some(reason)) = (current_path, reason) {
        records.push((path, reason));
    }
    Ok(records)
}

fn render_locked_targets(records: &[(PathBuf, String)]) -> String {
    let mut output = format!("format = {PROTECTED_FOLDER_LOCK_FORMAT}\n");
    for (path, reason) in records {
        output.push_str(&format!(
            "path = {}\nreason = {}\n",
            path.display(),
            reason.replace(['\r', '\n'], " ")
        ));
    }
    output
}

fn write_delete_lock(paths: &StatePaths, target: &Path, reason: &str) -> Result<()> {
    let mut records = load_locked_targets(paths)?;
    records.retain(|(path, _)| path != target);
    records.push((target.to_path_buf(), reason.to_owned()));
    records.sort_by(|left, right| left.0.cmp(&right.0));
    write_workspace_state(
        &protected_folder_lock_path(paths),
        &render_locked_targets(&records),
    )
}

fn remove_delete_lock(paths: &StatePaths, target: &Path) -> Result<bool> {
    let mut records = load_locked_targets(paths)?;
    let before = records.len();
    records.retain(|(path, _)| path != target);
    let removed = before != records.len();
    write_workspace_state(
        &protected_folder_lock_path(paths),
        &render_locked_targets(&records),
    )?;
    Ok(removed)
}

fn remove_protected_path_config(paths: &StatePaths, target: &Path) -> Result<bool> {
    let mut config = Config::load(&paths.config)?;
    let before = config.protected_paths.len();
    config
        .protected_paths
        .retain(|existing| !existing.starts_with(target));
    let removed = before != config.protected_paths.len();
    config.validate()?;
    write_workspace_state(&paths.config, &config.render())?;
    Ok(removed)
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
    write_workspace_state(&paths.config, &config.render())?;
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
    let (quality, actor) = match operation {
        "protected_folder_created" => ("operator_protected_creation", "operator"),
        "protected_folder_deleted" => ("operator_authenticated_removal", "device-owner"),
        "protected_folder_unlocked" => ("device_owner_authenticated_unlock", "device-owner"),
        _ => ("operator_workspace_action", "operator"),
    };
    let mut store = EventStore::open(&paths.events)?;
    store.append(EventInput {
        category: "file_integrity".to_owned(),
        source: "tixsec:protected-workspace".to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: quality.to_owned(),
        actor: actor.to_owned(),
        process: "tixsec".to_owned(),
        resource: target.to_string_lossy().into_owned(),
        operation: operation.to_owned(),
        result: "observed".to_owned(),
        original: format!("detail={detail}; protected=true"),
    })?;
    Ok(())
}

fn append_lock_alert(paths: &StatePaths, target: &Path, reason: &str) -> Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let mut store = EventStore::open(&paths.events)?;
    store.append(EventInput {
        category: "detection".to_owned(),
        source: "tixsec:protected-workspace".to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: "operator_authenticated_delete_failed".to_owned(),
        actor: "device-owner".to_owned(),
        process: "tixsec".to_owned(),
        resource: "TIXSEC-FOLDER-LOCK-001".to_owned(),
        operation: "protected_folder_delete_locked".to_owned(),
        result: "high".to_owned(),
        original: format!(
            "path={}; reason={}; unlock_command='sudo /usr/local/bin/tixsec unlock dir {}'",
            target.display(),
            reason.replace(['\r', '\n'], " "),
            target
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("")
        ),
    })?;
    Ok(())
}

fn deletion_failure_reason(error: &std::io::Error) -> String {
    if cfg!(unix) && error.raw_os_error() == Some(16) {
        format!("operating system reported the folder is busy (os error 16): {error}")
    } else {
        format!("operating system deletion failed: {error}")
    }
}

fn record_deletion_failure(paths: &StatePaths, target: &Path, reason: &str) -> Result<()> {
    write_delete_lock(paths, target, reason)?;
    if let Err(error) = append_lock_alert(paths, target, reason) {
        return Err(Error::lifecycle(format!(
            "{reason}; TIXSEC lock was recorded, but the dashboard alert could not be recorded: {error}"
        )));
    }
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
    register_created_folder(paths, &target)?;
    append_workspace_event(
        paths,
        "protected_folder_created",
        &target,
        &format!("baseline_entries={}", entries.len()),
    )?;
    let _ = recovery::write_checkpoint(paths, "protected_folder_created");
    Ok(target)
}

pub fn delete_protected_folder(paths: &StatePaths, name: &str) -> Result<PathBuf> {
    ensure_state_writable(paths)?;
    let target = resolve_target(name)?;
    ensure_tixsec_created_folder(paths, &target)?;
    if load_locked_targets(paths)?
        .iter()
        .any(|(locked, _)| locked == &target)
    {
        return Err(Error::permission(format!(
            "protected folder is locked after a failed deletion: {}; run 'sudo /usr/local/bin/tixsec unlock dir {}' after closing applications using it",
            target.display(),
            target.file_name().and_then(|value| value.to_str()).unwrap_or("")
        )));
    }

    match fs::symlink_metadata(&target) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(Error::invalid_argument(
                    "protected folder path is a symbolic link and cannot be deleted safely",
                ));
            }
            if !metadata.is_dir() {
                return Err(Error::invalid_argument(
                    "protected folder path is not a directory",
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            remove_protected_path_config(paths, &target)?;
            baselines::remove_file_baseline(paths, &target)?;
            let mut folders = load_registered_paths(paths)?;
            folders.retain(|existing| existing != &target);
            write_workspace_state(
                &protected_folders_path(paths),
                &render_registered_paths(&folders),
            )?;
            append_workspace_event(
                paths,
                "protected_folder_deleted",
                &target,
                "already_absent_registry_cleanup",
            )?;
            return Ok(target);
        }
        Err(error) => {
            return Err(Error::io("failed to inspect protected folder", error));
        }
    }

    let Some(parent) = target.parent() else {
        return Err(Error::storage("protected folder has no parent directory"));
    };
    let digest = sha256_hex(target.to_string_lossy().as_bytes());
    let staging = parent.join(format!(".tixsec-delete-{digest}"));
    if staging.exists() {
        let reason = format!(
            "a previous protected-folder deletion left staging path {}",
            staging.display()
        );
        record_deletion_failure(paths, &target, &reason)?;
        return Err(Error::lifecycle(format!(
            "{reason}; TIXSEC marked the folder locked"
        )));
    }
    let config_before = fs::read_to_string(&paths.config)
        .map_err(|error| Error::io("failed to snapshot protected configuration", error))?;
    let registry_before = fs::read_to_string(protected_folders_path(paths))
        .map_err(|error| Error::io("failed to snapshot protected folder registry", error))?;

    if let Err(error) = fs::rename(&target, &staging) {
        let reason = deletion_failure_reason(&error);
        record_deletion_failure(paths, &target, &reason)?;
        return Err(Error::io(
            "failed to stage protected folder for deletion; folder remains protected and TIXSEC marked it locked",
            error,
        ));
    }

    let state_result = (|| -> Result<()> {
        remove_protected_path_config(paths, &target)?;
        baselines::remove_file_baseline(paths, &target)?;
        let mut folders = parse_registered_paths(&registry_before);
        folders.retain(|existing| existing != &target);
        write_workspace_state(
            &protected_folders_path(paths),
            &render_registered_paths(&folders),
        )?;
        Ok(())
    })();

    if let Err(error) = state_result {
        let rollback = (|| -> Result<()> {
            fs::rename(&staging, &target)
                .map_err(|failure| Error::io("failed to restore protected folder", failure))?;
            write_workspace_state(&paths.config, &config_before)?;
            baselines::add_file_baseline(paths, &target)?;
            write_workspace_state(&protected_folders_path(paths), &registry_before)?;
            Ok(())
        })();
        return match rollback {
            Ok(()) => {
                let reason = format!("failed to prepare protected folder deletion: {error}");
                record_deletion_failure(paths, &target, &reason)?;
                Err(Error::lifecycle(format!(
                    "{reason}; folder and protection state were restored and TIXSEC marked it locked"
                )))
            }
            Err(rollback_error) => Err(Error::lifecycle(format!(
                "protected folder deletion failed ({error}) and rollback also failed ({rollback_error}); inspect {} and the TIXSEC state directory",
                staging.display()
            ))),
        };
    }

    if let Err(error) = fs::remove_dir_all(&staging) {
        let rollback = (|| -> Result<()> {
            fs::rename(&staging, &target)
                .map_err(|failure| Error::io("failed to restore protected folder", failure))?;
            write_workspace_state(&paths.config, &config_before)?;
            baselines::add_file_baseline(paths, &target)?;
            write_workspace_state(&protected_folders_path(paths), &registry_before)?;
            Ok(())
        })();
        return match rollback {
            Ok(()) => {
                let reason = deletion_failure_reason(&error);
                record_deletion_failure(paths, &target, &reason)?;
                Err(Error::io(
                    "failed to delete protected folder; folder and protection state were restored and TIXSEC marked it locked",
                    error,
                ))
            }
            Err(rollback_error) => Err(Error::lifecycle(format!(
                "protected folder deletion failed ({error}) and rollback also failed ({rollback_error}); inspect {} and the TIXSEC state directory",
                staging.display()
            ))),
        };
    }

    let _ = remove_delete_lock(paths, &target)?;
    append_workspace_event(
        paths,
        "protected_folder_deleted",
        &target,
        "operator_authenticated_removal",
    )?;
    let _ = recovery::write_checkpoint(paths, "protected_folder_deleted");
    Ok(target)
}

pub fn unlock_protected_folder(paths: &StatePaths, name: &str) -> Result<PathBuf> {
    ensure_state_writable(paths)?;
    let target = resolve_target(name)?;
    ensure_tixsec_created_folder(paths, &target)?;
    if !remove_delete_lock(paths, &target)? {
        return Err(Error::invalid_argument(
            "protected folder is not locked by TIXSEC",
        ));
    }
    append_workspace_event(
        paths,
        "protected_folder_unlocked",
        &target,
        "device-owner-authenticated-unlock",
    )?;
    let _ = recovery::write_checkpoint(paths, "protected_folder_unlocked");
    Ok(target)
}

pub fn list_protected_folder_locks(paths: &StatePaths) -> Result<Vec<(PathBuf, String)>> {
    load_locked_targets(paths)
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

        let deleted = delete_protected_folder(&paths, "docs").unwrap();
        assert_eq!(deleted, folder);
        assert!(!folder.exists());
        let config = Config::load(&paths.config).unwrap();
        assert!(!config.protected_paths.contains(&folder));
        assert!(baselines::load_file_baselines(&paths)
            .unwrap()
            .iter()
            .all(|baseline| !Path::new(&baseline.path).starts_with(&folder)));
        assert!(load_registered_paths(&paths).unwrap().is_empty());
        let events = fs::read_to_string(&paths.events).unwrap();
        assert!(events.contains("protected_folder_deleted"));
        assert!(events.contains("operator_authenticated_removal"));

        let locked_folder = create_protected_folder(&paths, "locked").unwrap();
        write_delete_lock(&paths, &locked_folder, "test lock").unwrap();
        assert_eq!(
            list_protected_folder_locks(&paths).unwrap(),
            vec![(locked_folder.clone(), "test lock".to_owned())]
        );
        let delete_while_locked = delete_protected_folder(&paths, "locked");
        assert!(delete_while_locked.is_err());
        let unlocked = unlock_protected_folder(&paths, "locked").unwrap();
        assert_eq!(unlocked, locked_folder);
        assert!(list_protected_folder_locks(&paths).unwrap().is_empty());
        let events = fs::read_to_string(&paths.events).unwrap();
        assert!(events.contains("protected_folder_unlocked"));
        assert!(events.contains("device_owner_authenticated_unlock"));

        let arbitrary = root.join("workspace/not-tixsec");
        fs::create_dir_all(&arbitrary).unwrap();
        let error = delete_protected_folder(&paths, "not-tixsec").unwrap_err();
        assert!(error.to_string().contains("only a folder created with"));

        std::env::remove_var("TIXSEC_PROTECTED_DIR");
        let _ = fs::remove_dir_all(&root);
    }
}
