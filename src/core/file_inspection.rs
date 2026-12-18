use crate::core::error::{Error, Result};
use crate::core::sha256::Sha256;
use crate::core::storage::{write_private_atomic, StatePaths};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const BAD_HASHES_FORMAT: &str = "tixsec-bad-hashes-v1";
const MAX_INSPECT_BYTES: u64 = 64 * 1024 * 1024;
const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "so", "bin", "sh", "bash", "zsh", "run", "elf", "app", "dylib", "scr", "bat",
    "cmd", "ps1", "py", "pl", "rb", "jar", "msi",
];
const DOCUMENT_EXTENSIONS: &[&str] = &[
    "txt", "pdf", "jpg", "jpeg", "png", "gif", "bmp", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "zip", "rar", "7z", "mp3", "mp4", "csv", "json", "xml", "md", "log",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileInspection {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub indicators: Vec<String>,
}

pub fn bad_hashes_path(paths: &StatePaths) -> PathBuf {
    paths.root.join("config/bad-hashes.conf")
}

pub fn initialize_bad_hashes(path: &Path) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    write_private_atomic(
        path,
        &format!(
            "# TIXSEC local known-bad file hash list\nformat = {BAD_HASHES_FORMAT}\n# Add lines like: <64-hex-sha256> | <label>\n"
        ),
    )
}

pub fn load_bad_hashes(path: &Path) -> Result<Vec<(String, String)>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(Error::io("failed to read the known-bad hash list", error)),
    };
    let mut saw_format = false;
    let mut hashes = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(value) = trimmed.strip_prefix("format = ") {
            if value.trim() != BAD_HASHES_FORMAT {
                return Err(Error::configuration(format!(
                    "bad-hashes line {}: unsupported format",
                    index + 1
                )));
            }
            saw_format = true;
            continue;
        }
        let Some((hash, label)) = trimmed.split_once('|') else {
            return Err(Error::configuration(format!(
                "bad-hashes line {}: expected '<sha256> | <label>'",
                index + 1
            )));
        };
        let hash = hash.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.chars().all(|character| character.is_ascii_hexdigit()) {
            return Err(Error::configuration(format!(
                "bad-hashes line {}: sha256 must be 64 hex characters",
                index + 1
            )));
        }
        let label = label.trim();
        hashes.push((
            hash,
            if label.is_empty() {
                "known-bad hash".to_owned()
            } else {
                label.to_owned()
            },
        ));
    }
    if !saw_format && !hashes.is_empty() {
        return Err(Error::configuration(
            "bad-hashes list is missing 'format = tixsec-bad-hashes-v1'",
        ));
    }
    Ok(hashes)
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).map_err(|error| Error::io("failed to open file for inspection", error))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65_536];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| Error::io("failed to read file for inspection", error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize_hex())
}

fn is_executable_magic(header: &[u8]) -> bool {
    header.starts_with(&[0x7f, b'E', b'L', b'F'])
        || header.starts_with(b"MZ")
        || header.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || header.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || header.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        || header.starts_with(b"#!")
}

pub fn inspect_file(path: &Path, bad_hashes: &[(String, String)]) -> Result<FileInspection> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| Error::io("failed to inspect file metadata", error))?;
    let mode = metadata.mode();
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    let mut indicators = Vec::new();
    if mode & 0o4000 != 0 {
        indicators.push("setuid_bit".to_owned());
    }
    if mode & 0o2000 != 0 {
        indicators.push("setgid_bit".to_owned());
    }
    if mode & 0o0002 != 0 {
        indicators.push("world_writable".to_owned());
    }
    let executable = mode & 0o111 != 0;
    if name.starts_with('.') && executable {
        indicators.push("hidden_executable".to_owned());
    }
    let lower = name.to_ascii_lowercase();
    let parts = lower.split('.').collect::<Vec<_>>();
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1];
        let previous = parts[parts.len() - 2];
        if EXECUTABLE_EXTENSIONS.contains(&last) && DOCUMENT_EXTENSIONS.contains(&previous) {
            indicators.push("double_extension".to_owned());
        }
    }
    let mut header = [0u8; 16];
    let mut read_bytes = 0usize;
    if metadata.is_file() {
        if let Ok(mut file) = File::open(path) {
            if let Ok(count) = file.read(&mut header) {
                read_bytes = count;
            }
        }
    }
    let header = &header[..read_bytes];
    let magic_executable = is_executable_magic(header);
    if magic_executable && parts.len() >= 2 {
        let extension = parts[parts.len() - 1];
        if DOCUMENT_EXTENSIONS.contains(&extension) {
            indicators.push("extension_magic_mismatch".to_owned());
        }
    }
    let sha256 = if metadata.is_file() && metadata.len() <= MAX_INSPECT_BYTES {
        hash_file(path).unwrap_or_else(|_| "unreadable".to_owned())
    } else {
        "not_hashed".to_owned()
    };
    if let Some((_, label)) = bad_hashes.iter().find(|(hash, _)| hash == &sha256) {
        indicators.push(format!("known_bad_hash:{label}"));
    }
    Ok(FileInspection {
        path: path.to_string_lossy().into_owned(),
        size: metadata.len(),
        sha256,
        indicators,
    })
}

pub fn inspect_directory(
    root: &Path,
    bad_hashes: &[(String, String)],
    limit: usize,
) -> Result<Vec<FileInspection>> {
    let mut findings = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((path, depth)) = stack.pop() {
        if visited >= limit || depth > 6 {
            break;
        }
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            if let Ok(entries) = fs::read_dir(&path) {
                for entry in entries.flatten() {
                    stack.push((entry.path(), depth + 1));
                }
            }
            continue;
        }
        visited += 1;
        if let Ok(inspection) = inspect_file(&path, bad_hashes) {
            if !inspection.indicators.is_empty() {
                findings.push(inspection);
            }
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_magic_in_document_extension_is_flagged() {
        let dir = std::env::temp_dir().join(format!("tixsec-inspect-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("report.pdf");
        fs::write(&fake, b"\x7fELF\x02\x01\x01\x00payload").unwrap();
        let inspection = inspect_file(&fake, &[]).unwrap();
        assert!(inspection
            .indicators
            .iter()
            .any(|indicator| indicator == "extension_magic_mismatch"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_hash_list_matches_known_hash() {
        let dir =
            std::env::temp_dir().join(format!("tixsec-inspect-hash-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.bin");
        fs::write(&file, b"bad content").unwrap();
        let sha = hash_file(&file).unwrap();
        let inspection = inspect_file(&file, &[(sha, "test-bad".to_owned())]).unwrap();
        assert!(inspection
            .indicators
            .iter()
            .any(|indicator| indicator == "known_bad_hash:test-bad"));
        let _ = fs::remove_dir_all(&dir);
    }
}
