use crate::core::error::{Error, Result};
use crate::core::sha256::Sha256;
use crate::core::storage::{write_atomic_with_mode, StatePaths};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const BACKUP_MANIFEST_FORMAT: &str = "tixsec-backup-manifest-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupEntry {
    pub sha256: String,
    pub path: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupVerification {
    pub name: String,
    pub entries: usize,
    pub verified: usize,
    pub missing: Vec<String>,
    pub modified: Vec<String>,
    pub issues: Vec<String>,
}

impl BackupVerification {
    pub fn valid(&self) -> bool {
        self.missing.is_empty() && self.modified.is_empty() && self.issues.is_empty()
    }
}

pub fn backup_dir(paths: &StatePaths) -> PathBuf {
    paths.root.join("backups")
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || character == '_'
        })
    {
        return Err(Error::invalid_argument(
            "backup name must use letters, numbers, '-' or '_'",
        ));
    }
    Ok(())
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).map_err(|error| Error::io("failed to open backup file", error))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65_536];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| Error::io("failed to read backup file", error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize_hex())
}

fn parse_manifest(path: &Path) -> Result<Vec<BackupEntry>> {
    let text = fs::read_to_string(path)
        .map_err(|error| Error::io("failed to read backup manifest", error))?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let mut saw_format = false;
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(value) = trimmed.strip_prefix("format = ") {
            if value.trim() != BACKUP_MANIFEST_FORMAT {
                return Err(Error::configuration(format!(
                    "backup manifest line {}: unsupported format",
                    index + 1
                )));
            }
            saw_format = true;
            continue;
        }
        let Some((hash, path_text)) = trimmed.split_once('|') else {
            return Err(Error::configuration(format!(
                "backup manifest line {}: expected '<sha256> | <path>'",
                index + 1
            )));
        };
        let hash = hash.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.chars().all(|character| character.is_ascii_hexdigit()) {
            return Err(Error::configuration(format!(
                "backup manifest line {}: sha256 must be 64 hex characters",
                index + 1
            )));
        }
        let path_text = path_text.trim();
        if path_text.is_empty() {
            return Err(Error::configuration(format!(
                "backup manifest line {}: path is missing",
                index + 1
            )));
        }
        let resolved = if Path::new(path_text).is_absolute() {
            PathBuf::from(path_text)
        } else {
            base.join(path_text)
        };
        entries.push(BackupEntry {
            sha256: hash,
            path: resolved.to_string_lossy().into_owned(),
        });
    }
    if !saw_format {
        return Err(Error::configuration(
            "backup manifest is missing 'format = tixsec-backup-manifest-v1'",
        ));
    }
    if entries.is_empty() {
        return Err(Error::configuration(
            "backup manifest does not list any files",
        ));
    }
    Ok(entries)
}

fn manifest_path(paths: &StatePaths, name: &str) -> PathBuf {
    backup_dir(paths).join(format!("{name}.manifest"))
}

pub fn add_manifest(paths: &StatePaths, name: &str, source: &Path) -> Result<usize> {
    validate_name(name)?;
    let entries = parse_manifest(source)?;
    let mut output = format!("format = {BACKUP_MANIFEST_FORMAT}\n");
    for entry in &entries {
        output.push_str(&format!("{} | {}\n", entry.sha256, entry.path));
    }
    write_atomic_with_mode(&manifest_path(paths, name), &output, 0o600)?;
    Ok(entries.len())
}

pub fn list_manifests(paths: &StatePaths) -> Result<Vec<String>> {
    let dir = backup_dir(paths);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir)
        .map_err(|error| Error::io("failed to read backup manifest directory", error))?
        .flatten()
    {
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) == Some("manifest") {
            if let Some(stem) = path.file_stem().and_then(|value| value.to_str()) {
                names.push(stem.to_owned());
            }
        }
    }
    names.sort();
    Ok(names)
}

pub fn verify_manifest(paths: &StatePaths, name: &str) -> Result<BackupVerification> {
    validate_name(name)?;
    let path = manifest_path(paths, name);
    if !path.exists() {
        return Err(Error::invalid_argument(format!(
            "backup manifest '{name}' does not exist"
        )));
    }
    let entries = parse_manifest(&path)?;
    let mut verification = BackupVerification {
        name: name.to_owned(),
        entries: entries.len(),
        verified: 0,
        missing: Vec::new(),
        modified: Vec::new(),
        issues: Vec::new(),
    };
    for entry in entries {
        let file = Path::new(&entry.path);
        if !file.exists() {
            verification.missing.push(entry.path.clone());
            continue;
        }
        match hash_file(file) {
            Ok(actual) => {
                if actual == entry.sha256 {
                    verification.verified += 1;
                } else {
                    verification.modified.push(entry.path.clone());
                }
            }
            Err(error) => verification.issues.push(format!("{}: {error}", entry.path)),
        }
    }
    Ok(verification)
}

pub fn verify_all(paths: &StatePaths) -> Result<Vec<BackupVerification>> {
    let names = list_manifests(paths)?;
    let mut results = Vec::new();
    for name in names {
        results.push(verify_manifest(paths, &name)?);
    }
    Ok(results)
}

#[cfg(test)]
pub fn create_manifest_from_paths(destination: &Path, paths_to_hash: &[PathBuf]) -> Result<usize> {
    let mut output = format!("format = {BACKUP_MANIFEST_FORMAT}\n");
    let mut count = 0usize;
    for path in paths_to_hash {
        if !path.exists() {
            return Err(Error::invalid_argument(format!(
                "backup source does not exist: {}",
                path.display()
            )));
        }
        let hash = hash_file(path)?;
        output.push_str(&format!("{} | {}\n", hash, path.display()));
        count += 1;
    }
    if count == 0 {
        return Err(Error::invalid_argument(
            "at least one backup source path is required",
        ));
    }
    write_atomic_with_mode(destination, &output, 0o600)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::from_explicit_root;

    #[test]
    fn backup_manifest_verifies_and_detects_tamper() {
        let root = std::env::temp_dir().join(format!("tixsec-backup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = from_explicit_root(root.clone());
        fs::create_dir_all(&root).unwrap();
        let data = root.join("data.bin");
        fs::write(&data, b"backup content").unwrap();
        let manifest = root.join("source.manifest");
        create_manifest_from_paths(&manifest, &[data.clone()]).unwrap();
        let count = add_manifest(&paths, "daily", &manifest).unwrap();
        assert_eq!(count, 1);
        let verification = verify_manifest(&paths, "daily").unwrap();
        assert!(verification.valid());
        fs::write(&data, b"changed content").unwrap();
        let verification = verify_manifest(&paths, "daily").unwrap();
        assert_eq!(verification.modified.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }
}
