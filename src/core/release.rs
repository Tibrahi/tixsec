use crate::core::error::{Error, Result};
use crate::core::profile::PRODUCT_VERSION;
use crate::core::sha256::sha256_hex;
use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const DOCUMENTS: &[&str] = &[
    "README.md",
    "SECURITY.md",
    "docs/architecture.md",
    "docs/capability-assessment.md",
    "docs/risk-register.md",
    "docs/implementation-plan.md",
    "docs/requirement-traceability.md",
    "docs/phase-01-report.md",
    "docs/phase-02-report.md",
    "docs/phase-03-report.md",
    "docs/phase-04-report.md",
    "docs/phase-05-report.md",
    "docs/phase-06-report.md",
    "docs/phase-07-report.md",
    "docs/phase-08-report.md",
    "docs/phase-09-report.md",
    "docs/phase-10-report.md",
    "docs/phase-11-report.md",
    "docs/phase-12-report.md",
    "docs/phase-13-report.md",
    "docs/phase-14-report.md",
    "docs/phase-15-report.md",
    "docs/phase-16-report.md",
    "docs/phase-17-report.md",
    "docs/user-guide.md",
    "docs/admin-guide.md",
    "docs/security.md",
    "docs/troubleshooting.md",
    "docs/known-limitations.md",
    "docs/release-notes.md",
    "docs/process-monitoring.md",
    "docs/local-auth-demo.md",
    "docs/system-guide.md",
    "assets/fonts/OFL.txt",
    "assets/icons/FontAwesome-LICENSE.txt",
];

#[derive(Clone, Debug)]
pub struct PackageReport {
    pub path: PathBuf,
    pub bytes: u64,
    pub files: Vec<String>,
    pub sha256: String,
}

pub fn default_package_path() -> PathBuf {
    PathBuf::from(format!(
        "tixsec-{PRODUCT_VERSION}-{}-{}.tar",
        platform_release_name(),
        std::env::consts::ARCH
    ))
}

fn platform_release_name() -> &'static str {
    match std::env::consts::OS {
        "linux" => "linux",
        "windows" => "windows",
        "macos" => "macos",
        other => other,
    }
}

pub fn create_package(destination: &Path) -> Result<PackageReport> {
    if destination.exists() {
        return Err(Error::storage(
            "release package already exists; choose a new output path",
        ));
    }
    if let Some(parent) = destination.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|error| Error::io("failed to create release output directory", error))?;
        }
    }
    let executable = std::env::current_exe()
        .map_err(|error| Error::io("failed to resolve current TIXSEC binary", error))?;
    let mut files = Vec::new();
    let mut archive = Vec::new();
    add_file(
        &mut archive,
        &mut files,
        "tixsec",
        &fs::read(&executable)
            .map_err(|error| Error::io("failed to read current TIXSEC binary", error))?,
        0o755,
    )?;
    for relative in DOCUMENTS {
        let path = Path::new(relative);
        if path.is_file() {
            let bytes = fs::read(path)
                .map_err(|error| Error::io("failed to read release documentation", error))?;
            add_file(&mut archive, &mut files, relative, &bytes, 0o644)?;
        }
    }
    archive.extend_from_slice(&[0u8; 1024]);
    fs::write(destination, &archive)
        .map_err(|error| Error::io("failed to write release package", error))?;
    let sha256 = sha256_hex(&archive);
    Ok(PackageReport {
        path: destination.to_path_buf(),
        bytes: archive.len() as u64,
        files,
        sha256,
    })
}

fn add_file(
    archive: &mut Vec<u8>,
    files: &mut Vec<String>,
    name: &str,
    contents: &[u8],
    mode: u32,
) -> Result<()> {
    if name.len() > 100 {
        return Err(Error::storage(format!(
            "release file path is too long for USTAR: {name}"
        )));
    }
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut header[100..108], mode as u64);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], contents.len() as u64);
    write_octal(&mut header[136..148], unix_now());
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[265..270].copy_from_slice(b"root\0");
    header[297..302].copy_from_slice(b"root\0");
    let checksum: u32 = header.iter().map(|byte| *byte as u32).sum();
    let checksum_text = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum_text.as_bytes());
    archive.extend_from_slice(&header);
    archive.extend_from_slice(contents);
    let padding = (512 - (contents.len() % 512)) % 512;
    archive.extend(std::iter::repeat(0u8).take(padding));
    files.push(name.to_owned());
    Ok(())
}

fn write_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}", width = width);
    let bytes = text.as_bytes();
    let start = width.saturating_sub(bytes.len());
    field[..start].fill(b'0');
    field[start..width].copy_from_slice(&bytes[bytes.len().saturating_sub(width)..]);
    field[width] = 0;
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

pub const RELEASE_BASE_URL: &str = "https://github.com/Tibrahi/tixsec/releases/latest/download";

#[derive(Clone, Debug)]
pub struct UpdateReport {
    pub current_version: String,
    pub latest_version: String,
    pub asset: String,
    pub sha256: String,
    pub already_current: bool,
    pub installed: bool,
    pub restarted: bool,
    pub pid: Option<i32>,
}

pub fn release_base_url() -> String {
    std::env::var("TIXSEC_UPDATE_URL")
        .ok()
        .map(|value| value.trim().trim_end_matches('/').to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| RELEASE_BASE_URL.to_owned())
}

pub fn release_asset_name() -> Result<String> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => {
            return Err(Error::lifecycle(format!(
                "automatic update is not available for architecture {other}"
            )))
        }
    };
    Ok(format!("tixsec-{}-{arch}.tar", platform_release_name()))
}

pub fn parse_checksum_file(text: &str) -> Result<String> {
    let token = text.split_whitespace().next().unwrap_or("");
    let lower = token.to_ascii_lowercase();
    if lower.len() != 64 || !lower.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(Error::storage("release checksum file is invalid"));
    }
    Ok(lower)
}

pub fn parse_semver(version: &str) -> Option<(u64, u64, u64)> {
    let trimmed = version.trim().trim_start_matches('v');
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch_text = parts.next()?;
    let patch = patch_text
        .split(['-', '+'])
        .next()
        .unwrap_or(patch_text)
        .parse::<u64>()
        .ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn compare_versions(left: &str, right: &str) -> Ordering {
    match (parse_semver(left), parse_semver(right)) {
        (Some(a), Some(b)) => a.cmp(&b),
        _ => left.cmp(right),
    }
}

pub fn parse_version_output(text: &str) -> Result<String> {
    for line in text.lines() {
        if let Some(token) = line.split_whitespace().last() {
            if parse_semver(token).is_some() {
                return Ok(token.trim_start_matches('v').to_owned());
            }
        }
    }
    Err(Error::lifecycle(
        "downloaded TIXSEC binary did not report a valid version",
    ))
}

pub fn extract_ustar_member(archive: &[u8], member: &str) -> Result<Vec<u8>> {
    let mut offset = 0usize;
    while offset + 512 <= archive.len() {
        let header = &archive[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let magic = &header[257..263];
        if magic != b"ustar\0" {
            return Err(Error::storage(
                "release archive is not a valid USTAR archive",
            ));
        }
        let name_bytes = &header[0..100];
        let name_end = name_bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).to_string();
        let size_field = &header[124..136];
        let size_text = String::from_utf8_lossy(size_field)
            .trim_matches(|character: char| character == '\0' || character == ' ')
            .to_string();
        let size = u64::from_str_radix(
            if size_text.is_empty() {
                "0"
            } else {
                size_text.as_str()
            },
            8,
        )
        .map_err(|_| Error::storage("release archive has an invalid member size"))?
            as usize;
        let typeflag = header[156];
        let data_start = offset + 512;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| Error::storage("release archive size overflow"))?;
        if data_end > archive.len() {
            return Err(Error::storage("release archive is truncated"));
        }
        if name == member && (typeflag == b'0' || typeflag == 0) {
            return Ok(archive[data_start..data_end].to_vec());
        }
        let padded = (size + 511) & !511;
        offset = data_start
            .checked_add(padded)
            .ok_or_else(|| Error::storage("release archive offset overflow"))?;
    }
    Err(Error::storage(format!(
        "release archive does not contain {member}"
    )))
}

struct TempUpdateDir {
    path: PathBuf,
}

impl TempUpdateDir {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "tixsec-update-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let mut builder = crate::platform::dir_builder_private();
        builder
            .recursive(true)
            .create(&path)
            .map_err(|error| Error::io("failed to create update temporary directory", error))?;
        Ok(TempUpdateDir { path })
    }
}

impl Drop for TempUpdateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn download_to_file(url: &str, destination: &Path) -> Result<()> {
    let destination_text = destination.to_string_lossy().to_string();
    let curl_result = Command::new("curl")
        .arg("-fsSL")
        .args(if url.starts_with("https://") {
            vec!["--proto", "=https", "--tlsv1.2"]
        } else {
            Vec::new()
        })
        .arg("-o")
        .arg(&destination_text)
        .arg(url)
        .output();
    match curl_result {
        Ok(output) if output.status.success() => return Ok(()),
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(Error::lifecycle(format!(
                "failed to download {url}: {}",
                if stderr.is_empty() {
                    "download command failed".to_owned()
                } else {
                    stderr
                }
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::io("failed to run curl", error)),
    }
    let wget_result = Command::new("wget")
        .args(["-q", "-O"])
        .arg(&destination_text)
        .arg(url)
        .output();
    match wget_result {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Err(Error::lifecycle(format!(
                "failed to download {url}: {}",
                if stderr.is_empty() {
                    "download command failed".to_owned()
                } else {
                    stderr
                }
            )))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Error::lifecycle(
            "downloading updates requires curl or wget to be installed",
        )),
        Err(error) => Err(Error::io("failed to run wget", error)),
    }
}

pub fn update_tixsec(check_only: bool, force: bool) -> Result<UpdateReport> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (check_only, force);
        Err(Error::lifecycle(format!(
            "automatic update is not implemented for {} in this build; download the latest release manually from {}",
            crate::platform::platform_name(),
            RELEASE_BASE_URL
        )))
    }
    #[cfg(target_os = "linux")]
    {
        let base = release_base_url();
        let asset = release_asset_name()?;
        let temp = TempUpdateDir::new()?;
        let archive_path = temp.path.join(&asset);
        let checksum_path = temp.path.join(format!("{asset}.sha256"));
        download_to_file(&format!("{base}/{asset}.sha256"), &checksum_path)?;
        let checksum_text = fs::read_to_string(&checksum_path)
            .map_err(|error| Error::io("failed to read release checksum", error))?;
        let expected_sha256 = parse_checksum_file(&checksum_text)?;
        download_to_file(&format!("{base}/{asset}"), &archive_path)?;
        let archive = fs::read(&archive_path)
            .map_err(|error| Error::io("failed to read downloaded release archive", error))?;
        let actual_sha256 = sha256_hex(&archive);
        if actual_sha256 != expected_sha256 {
            return Err(Error::storage(
                "downloaded release failed SHA-256 verification; update aborted",
            ));
        }
        let binary = extract_ustar_member(&archive, "tixsec")?;
        let staged = temp.path.join("tixsec.new");
        fs::write(&staged, &binary)
            .map_err(|error| Error::io("failed to stage downloaded TIXSEC binary", error))?;
        crate::platform::set_dir_mode(&staged, 0o755)
            .map_err(|error| Error::io("failed to make downloaded binary executable", error))?;
        let version_output = Command::new(&staged)
            .arg("--version")
            .output()
            .map_err(|error| Error::io("failed to run downloaded TIXSEC binary", error))?;
        if !version_output.status.success() {
            return Err(Error::lifecycle(
                "downloaded TIXSEC binary failed its version check",
            ));
        }
        let latest_version =
            parse_version_output(&String::from_utf8_lossy(&version_output.stdout))?;
        let current_version = PRODUCT_VERSION.to_owned();
        let ordering = compare_versions(&latest_version, &current_version);
        if !force && ordering == Ordering::Equal {
            return Ok(UpdateReport {
                current_version,
                latest_version,
                asset,
                sha256: actual_sha256,
                already_current: true,
                installed: false,
                restarted: false,
                pid: None,
            });
        }
        if !force && ordering == Ordering::Less {
            return Ok(UpdateReport {
                current_version,
                latest_version,
                asset,
                sha256: actual_sha256,
                already_current: true,
                installed: false,
                restarted: false,
                pid: None,
            });
        }
        if check_only {
            return Ok(UpdateReport {
                current_version,
                latest_version,
                asset,
                sha256: actual_sha256,
                already_current: false,
                installed: false,
                restarted: false,
                pid: None,
            });
        }
        let effective_uid = crate::core::storage::current_effective_uid()?.unwrap_or(1000);
        if effective_uid == 0 {
            let report = crate::core::service::ServiceManager::install_binary(&binary, true)?;
            return Ok(UpdateReport {
                current_version,
                latest_version,
                asset,
                sha256: actual_sha256,
                already_current: false,
                installed: true,
                restarted: report.engine_started,
                pid: report.engine_pid,
            });
        }
        if std::env::var_os("TIXSEC_STATE_DIR").is_none()
            && (Path::new("/usr/local/sbin/tixsec").is_file()
                || Path::new("/etc/systemd/system/tixsec-sentinel.service").exists())
        {
            return Err(Error::permission(
                "TIXSEC is installed system-wide; run 'sudo /usr/local/bin/tixsec update'",
            ));
        }
        let current_exe = std::env::current_exe()
            .map_err(|error| Error::io("failed to resolve current TIXSEC binary", error))?;
        let paths = crate::core::storage::StatePaths::resolve()?;
        let was_running = crate::core::sentinel::SentinelSupervisor::observe(&paths)
            .map(|status| status.running)
            .unwrap_or(false);
        if was_running {
            let _ = crate::core::sentinel::SentinelSupervisor::stop(&paths);
        }
        let parent = current_exe
            .parent()
            .ok_or_else(|| Error::storage("current TIXSEC binary has no parent directory"))?;
        let replacement = parent.join(format!(".tixsec-update-{}.tmp", std::process::id()));
        fs::write(&replacement, &binary)
            .map_err(|error| Error::io("failed to write updated TIXSEC binary", error))?;
        crate::platform::set_dir_mode(&replacement, 0o755)
            .map_err(|error| Error::io("failed to secure updated TIXSEC binary", error))?;
        fs::rename(&replacement, &current_exe)
            .map_err(|error| Error::io("failed to replace TIXSEC binary", error))?;
        let restarted = if was_running {
            Command::new(&current_exe)
                .arg("start")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        } else {
            false
        };
        Ok(UpdateReport {
            current_version,
            latest_version,
            asset,
            sha256: actual_sha256,
            already_current: false,
            installed: true,
            restarted,
            pid: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ustar_archive_header_has_valid_magic_and_size_alignment() {
        let mut archive = Vec::new();
        let mut files = Vec::new();
        add_file(&mut archive, &mut files, "test.txt", b"hello", 0o644).unwrap();
        archive.extend_from_slice(&[0u8; 1024]);
        assert_eq!(archive.len() % 512, 0);
        assert_eq!(&archive[257..263], b"ustar\0");
        let mut header = [0u8; 512];
        header.copy_from_slice(&archive[..512]);
        let stored_checksum = std::str::from_utf8(&header[148..154])
            .unwrap()
            .trim_start_matches('0');
        let stored_checksum = u32::from_str_radix(
            if stored_checksum.is_empty() {
                "0"
            } else {
                stored_checksum
            },
            8,
        )
        .unwrap();
        header[148..156].copy_from_slice(b"        ");
        let computed: u32 = header.iter().map(|byte| *byte as u32).sum();
        assert_eq!(stored_checksum, computed);
        assert_eq!(files, vec!["test.txt".to_owned()]);
    }

    #[test]
    fn checksum_and_version_parsing_are_strict() {
        let checksum = "A".repeat(64);
        assert_eq!(
            parse_checksum_file(&format!("{checksum}  file.tar\n")).unwrap(),
            "a".repeat(64)
        );
        assert!(parse_checksum_file("not-a-checksum").is_err());
        assert_eq!(parse_semver("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver("0.1.0"), Some((0, 1, 0)));
        assert!(parse_semver("1.2").is_none());
        assert_eq!(compare_versions("0.2.0", "0.1.9"), Ordering::Greater);
        assert_eq!(compare_versions("0.1.0", "0.1.0"), Ordering::Equal);
        assert_eq!(
            parse_version_output("TIXSEC 0.1.0\n").unwrap(),
            "0.1.0".to_owned()
        );
    }

    #[test]
    fn ustar_member_extraction_returns_only_the_requested_file() {
        let mut archive = Vec::new();
        let mut files = Vec::new();
        add_file(&mut archive, &mut files, "docs/readme.txt", b"docs", 0o644).unwrap();
        add_file(&mut archive, &mut files, "tixsec", b"binary-bytes", 0o755).unwrap();
        archive.extend_from_slice(&[0u8; 1024]);
        let extracted = extract_ustar_member(&archive, "tixsec").unwrap();
        assert_eq!(extracted, b"binary-bytes");
        assert!(extract_ustar_member(&archive, "missing").is_err());
    }
}
