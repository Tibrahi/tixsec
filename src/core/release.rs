use crate::core::error::{Error, Result};
use crate::core::profile::PRODUCT_VERSION;
use crate::core::sha256::sha256_hex;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const DOCUMENTS: &[&str] = &[
    "README.md",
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
        "tixsec-{PRODUCT_VERSION}-linux-{}.tar",
        std::env::consts::ARCH
    ))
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
}
