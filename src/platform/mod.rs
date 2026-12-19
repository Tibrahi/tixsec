use std::fs::{DirBuilder, Metadata, OpenOptions};
use std::io;
use std::path::Path;

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

pub const fn platform_name() -> &'static str {
    if cfg!(target_os = "linux") {
        "Linux"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Unknown"
    }
}

pub fn dir_builder_private() -> DirBuilder {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

pub fn apply_file_mode(options: &mut OpenOptions, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    {
        let _ = (options, mode);
    }
}

pub fn dir_builder_with_mode(mode: u32) -> DirBuilder {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(mode);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    builder
}

pub fn set_private_dir(path: &Path) -> io::Result<()> {
    set_dir_mode(path, 0o700)
}

pub fn set_file_mode(path: &Path, mode: u32) -> io::Result<()> {
    set_dir_mode(path, mode)
}

pub fn set_dir_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

pub fn metadata_mode(metadata: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.mode()
    }
    #[cfg(not(unix))]
    {
        if metadata.permissions().readonly() {
            0o444
        } else {
            0o644
        }
    }
}

pub fn metadata_uid(metadata: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.uid()
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        0
    }
}

pub fn metadata_gid(metadata: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.gid()
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        0
    }
}

pub fn metadata_mtime(metadata: &Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.mtime()
    }
    #[cfg(not(unix))]
    {
        metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0)
    }
}

pub fn metadata_ino(metadata: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        0
    }
}

pub fn mode_is_executable(mode: u32) -> bool {
    mode & 0o111 != 0
}

pub fn is_private_dir_mode(mode: u32) -> bool {
    #[cfg(unix)]
    {
        mode & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        true
    }
}

pub fn platform_summary() -> String {
    format!(
        "{} native platform layer ({} capabilities listed)",
        platform_name(),
        crate::platform::native_capabilities().len()
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlatformCapability {
    pub name: &'static str,
    pub native_interface: &'static str,
    pub available: bool,
}

pub fn native_capabilities() -> Vec<PlatformCapability> {
    #[cfg(target_os = "linux")]
    {
        vec![
            PlatformCapability {
                name: "service",
                native_interface: "systemd native D-Bus client",
                available: true,
            },
            PlatformCapability {
                name: "identity",
                native_interface: "/etc/passwd, /proc/self/status",
                available: true,
            },
            PlatformCapability {
                name: "file-monitoring",
                native_interface: "inotify",
                available: true,
            },
            PlatformCapability {
                name: "process-monitoring",
                native_interface: "/proc snapshots",
                available: true,
            },
            PlatformCapability {
                name: "network-monitoring",
                native_interface: "/proc/net tcp/udp/arp/dev",
                available: true,
            },
            PlatformCapability {
                name: "operator-authentication",
                native_interface: "PAM (libpam.so.0)",
                available: crate::core::operator_auth::pam_library_available(),
            },
            PlatformCapability {
                name: "lifecycle",
                native_interface: "logind D-Bus + clock_boottime",
                available: true,
            },
            PlatformCapability {
                name: "enforcement",
                native_interface: "SIGSTOP/SIGCONT + netlink blackhole route",
                available: true,
            },
            PlatformCapability {
                name: "gui",
                native_interface: "direct X11 protocol",
                available: true,
            },
        ]
    }
    #[cfg(target_os = "windows")]
    {
        windows::capabilities()
    }
    #[cfg(target_os = "macos")]
    {
        macos::capabilities()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_helpers_report_modes_and_names() {
        assert!(!platform_name().is_empty());
        let capabilities = native_capabilities();
        assert!(!capabilities.is_empty());
        assert!(capabilities
            .iter()
            .any(|capability| capability.name == "service"));
    }
}

#[cfg(target_os = "windows")]
pub fn verify_operator(
    username: Option<&str>,
) -> crate::core::error::Result<crate::core::operator_auth::OperatorVerification> {
    windows::verify_operator(username)
}

#[cfg(target_os = "windows")]
pub fn install_service() -> crate::core::error::Result<()> {
    windows::install_service()
}

#[cfg(target_os = "macos")]
pub fn install_service() -> crate::core::error::Result<()> {
    macos::install_service()
}

#[cfg(target_os = "windows")]
pub fn verify_credentials(
    username: &str,
    password: &str,
) -> crate::core::error::Result<crate::core::operator_auth::OperatorVerification> {
    windows::verify_credentials(username, password)
}

#[cfg(target_os = "windows")]
pub fn read_hidden_password(prompt: &str) -> crate::core::error::Result<String> {
    windows::read_hidden_password(prompt)
}
