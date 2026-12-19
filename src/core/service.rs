use crate::core::config::Config;
use crate::core::dbus::SystemdClient;
use crate::core::detection::RuleSet;
use crate::core::enforcement::EnforcementPolicy;
use crate::core::error::{Error, Result};
use crate::core::network_policy::NetworkPolicy;
use crate::core::profile::MachineProfile;
use crate::core::sentinel::SentinelSupervisor;
use crate::core::storage::{
    current_effective_uid, from_explicit_root, relax_system_state_permissions,
    write_atomic_with_mode, write_binary_atomic_with_mode, StatePaths,
};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, SystemTime};

pub const UNIT_NAME: &str = "tixsec-sentinel.service";
const SYSTEM_UNIT_PATH: &str = "/etc/systemd/system/tixsec-sentinel.service";
const INSTALLED_BINARY_PATH: &str = "/usr/local/sbin/tixsec";
const INSTALLED_CLI_PATH: &str = "/usr/local/bin/tixsec";
const INSTALLED_COMPAT_CLI_PATH: &str = "/usr/bin/tixsec";
const SYSTEM_STATE_ROOT: &str = "/var/lib/tixsec";
const START_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceInstallReport {
    pub binary_installed: bool,
    pub cli_installed: bool,
    pub unit_installed: bool,
    pub unit_enabled: bool,
    pub manager_reload_verified: bool,
    pub engine_started: bool,
    pub engine_pid: Option<i32>,
}

impl ServiceInstallReport {
    fn partial(
        binary_installed: bool,
        cli_installed: bool,
        unit_installed: bool,
        unit_enabled: bool,
    ) -> Self {
        ServiceInstallReport {
            binary_installed,
            cli_installed,
            unit_installed,
            unit_enabled,
            manager_reload_verified: false,
            engine_started: false,
            engine_pid: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceStatus {
    pub unit_installed: bool,
    pub unit_matches_expected: bool,
    pub unit_enabled: bool,
    pub binary_installed: bool,
    pub binary_matches_source: bool,
    pub engine_running: bool,
    pub engine_state: String,
}

pub struct ServiceManager;

impl ServiceManager {
    pub fn unit_definition() -> String {
        format!(
            "[Unit]\nDescription=TIXSEC SENTINEL Background Security Engine\nAfter=local-fs.target\n\n[Service]\nType=simple\nUser=root\nGroup=root\nUMask=0022\nExecStart={INSTALLED_BINARY_PATH} sentinel run\nEnvironment=TIXSEC_STATE_DIR={SYSTEM_STATE_ROOT}\nRestart=on-failure\nRestartSec=2s\nTimeoutStopSec=10s\nKillSignal=SIGTERM\nNoNewPrivileges=true\nPrivateTmp=true\nPrivateDevices=true\nProtectSystem=strict\nProtectHome=true\nProtectKernelTunables=true\nProtectKernelModules=true\nProtectControlGroups=true\nRestrictSUIDSGID=true\nLockPersonality=true\nMemoryDenyWriteExecute=true\nReadWritePaths={SYSTEM_STATE_ROOT}\nLimitNOFILE=65535\n\n[Install]\nWantedBy=multi-user.target\n"
        )
    }

    pub fn install(replace: bool) -> Result<ServiceInstallReport> {
        if std::env::var_os("TIXSEC_STATE_DIR").is_some() {
            return Err(Error::invalid_argument(
                "system service installation cannot use TIXSEC_STATE_DIR; unset it to install the native system service",
            ));
        }
        require_root()?;
        let source_binary = std::env::current_exe()
            .map_err(|error| Error::io("failed to resolve source TIXSEC binary", error))?;
        let source_bytes = fs::read(&source_binary)
            .map_err(|error| Error::io("failed to read source TIXSEC binary", error))?;
        Self::install_binary(&source_bytes, replace)
    }

    pub fn install_binary(source_bytes: &[u8], replace: bool) -> Result<ServiceInstallReport> {
        if std::env::var_os("TIXSEC_STATE_DIR").is_some() {
            return Err(Error::invalid_argument(
                "system service installation cannot use TIXSEC_STATE_DIR; unset it to install the native system service",
            ));
        }
        require_root()?;
        let state_paths = from_explicit_root(PathBuf::from(SYSTEM_STATE_ROOT));
        initialize_system_state(&state_paths)?;
        let installed_binary = Path::new(INSTALLED_BINARY_PATH);
        let binary_changed =
            replace_or_verify_binary(installed_binary, source_bytes, replace, 0o750)?;
        let cli_changed =
            replace_or_verify_binary(Path::new(INSTALLED_CLI_PATH), source_bytes, replace, 0o755)?;
        if Path::new("/usr/bin").is_dir() {
            let _ = replace_or_verify_symlink(
                Path::new(INSTALLED_COMPAT_CLI_PATH),
                Path::new(INSTALLED_CLI_PATH),
                replace,
            );
        }
        let expected_unit = Self::unit_definition();
        let unit_path = Path::new(SYSTEM_UNIT_PATH);
        let unit_changed = replace_or_verify_text(unit_path, &expected_unit, replace)?;
        let enable_path =
            Path::new("/etc/systemd/system/multi-user.target.wants/tixsec-sentinel.service");
        let enabled_changed = enable_unit(unit_path, enable_path, replace)?;
        let mut report = ServiceInstallReport::partial(
            binary_changed,
            cli_changed,
            unit_changed,
            enabled_changed,
        );
        report.binary_installed = true;
        report.cli_installed = true;

        let mut manager = SystemdClient::connect_private()?;
        manager.reload()?;
        report.manager_reload_verified = true;
        manager.restart_unit(UNIT_NAME)?;
        wait_for_engine_start(&state_paths)?;
        let status = SentinelSupervisor::observe(&state_paths)?;
        if !status.running || (status.state != "DEGRADED" && status.state != "ACTIVE") {
            return Err(Error::lifecycle(
                "systemd reported a start request but SENTINEL did not reach verified DEGRADED state",
            ));
        }
        relax_system_state_permissions(&state_paths.root)?;
        report.engine_started = true;
        report.engine_pid = status.pid;
        Ok(report)
    }

    pub fn uninstall() -> Result<()> {
        if std::env::var_os("TIXSEC_STATE_DIR").is_some() {
            return Err(Error::invalid_argument(
                "system service removal cannot use TIXSEC_STATE_DIR",
            ));
        }
        require_root()?;
        let state_paths = from_explicit_root(PathBuf::from(SYSTEM_STATE_ROOT));
        let unit_installed = Path::new(SYSTEM_UNIT_PATH).exists();
        if unit_installed {
            if let Ok(mut manager) = SystemdClient::connect_private() {
                let _ = manager.stop_unit(UNIT_NAME);
                let _ = wait_for_engine_stop(&state_paths);
                remove_enabled_link()?;
                match fs::remove_file(SYSTEM_UNIT_PATH) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(Error::io("failed to remove TIXSEC system unit", error));
                    }
                }
                let _ = manager.reload();
            } else {
                let _ = SentinelSupervisor::stop(&state_paths);
                remove_enabled_link()?;
                match fs::remove_file(SYSTEM_UNIT_PATH) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(Error::io("failed to remove TIXSEC system unit", error));
                    }
                }
            }
        } else if SentinelSupervisor::observe(&state_paths)
            .map(|status| status.running)
            .unwrap_or(false)
        {
            let _ = SentinelSupervisor::stop(&state_paths);
        }
        let _ = remove_managed_symlink(
            Path::new(INSTALLED_COMPAT_CLI_PATH),
            Path::new(INSTALLED_CLI_PATH),
        );
        for path in [INSTALLED_BINARY_PATH, INSTALLED_CLI_PATH] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(Error::io("failed to remove installed TIXSEC binary", error));
                }
            }
        }
        remove_system_state(&state_paths)?;
        Ok(())
    }
    pub fn inspect() -> Result<ServiceStatus> {
        let expected_unit = Self::unit_definition();
        let unit_text = fs::read_to_string(SYSTEM_UNIT_PATH).ok();
        let unit_installed = unit_text.is_some();
        let unit_matches_expected = unit_text.as_deref() == Some(expected_unit.as_str());
        let enable_path =
            Path::new("/etc/systemd/system/multi-user.target.wants/tixsec-sentinel.service");
        let unit_enabled = fs::read_link(enable_path)
            .map(|target| target == Path::new(SYSTEM_UNIT_PATH))
            .unwrap_or(false);
        let source_binary = std::env::current_exe()
            .map_err(|error| Error::io("failed to resolve source TIXSEC binary", error))?;
        let source_bytes = fs::read(&source_binary)
            .map_err(|error| Error::io("failed to read source TIXSEC binary", error))?;
        let binary_installed = Path::new(INSTALLED_BINARY_PATH).is_file();
        let binary_matches_source = [INSTALLED_BINARY_PATH, INSTALLED_CLI_PATH]
            .into_iter()
            .find_map(|path| fs::read(path).ok())
            .map(|installed_bytes| installed_bytes == source_bytes)
            .unwrap_or(false);
        let state_paths = if std::env::var_os("TIXSEC_STATE_DIR").is_some() {
            StatePaths::resolve()?
        } else {
            from_explicit_root(PathBuf::from(SYSTEM_STATE_ROOT))
        };
        let engine = SentinelSupervisor::observe(&state_paths)?;
        Ok(ServiceStatus {
            unit_installed,
            unit_matches_expected,
            unit_enabled,
            binary_installed,
            binary_matches_source,
            engine_running: engine.running,
            engine_state: engine.state,
        })
    }
}

fn require_root() -> Result<()> {
    let uid = current_effective_uid()?.ok_or_else(|| {
        Error::permission("unable to determine effective UID for service management")
    })?;
    if uid != 0 {
        return Err(Error::permission(
            "native Linux system service management requires root privileges",
        ));
    }
    Ok(())
}

fn initialize_system_state(paths: &StatePaths) -> Result<()> {
    paths.ensure_root()?;
    Config::initialize(&paths.config)?;
    MachineProfile::initialize(&paths.profile)?;
    NetworkPolicy::initialize(&paths.network_policy)?;
    RuleSet::initialize(&paths.rules)?;
    EnforcementPolicy::initialize(&paths.root.join("config/enforcement.conf"))?;
    relax_system_state_permissions(&paths.root)?;
    Ok(())
}

fn replace_or_verify_binary(path: &Path, source: &[u8], replace: bool, mode: u32) -> Result<bool> {
    if let Some(existing) = fs::read(path).ok() {
        if existing == source {
            set_owner_mode(path, mode)?;
            return Ok(false);
        }
        if !replace {
            return Err(Error::lifecycle(
                "installed TIXSEC binary differs from this build; use --replace to replace it",
            ));
        }
    }
    write_binary_atomic_with_mode(path, source, mode)?;
    set_owner_mode(path, mode)?;
    Ok(true)
}

fn replace_or_verify_text(path: &Path, expected: &str, replace: bool) -> Result<bool> {
    if let Some(existing) = fs::read_to_string(path).ok() {
        if existing == expected {
            return Ok(false);
        }
        if !replace {
            return Err(Error::lifecycle(
                "installed TIXSEC service unit differs from this version; use --replace to replace it",
            ));
        }
    }
    write_atomic_with_mode(path, expected, 0o644)?;
    Ok(true)
}

fn enable_unit(unit_path: &Path, enable_path: &Path, replace: bool) -> Result<bool> {
    if let Some(existing) = fs::read_link(enable_path).ok() {
        if existing == unit_path {
            return Ok(false);
        }
        if !replace {
            return Err(Error::lifecycle(
                "TIXSEC service enablement link differs from this version; use --replace to replace it",
            ));
        }
        fs::remove_file(enable_path).map_err(|error| {
            Error::io("failed to remove existing service enablement link", error)
        })?;
    } else if enable_path.symlink_metadata().is_ok() {
        return Err(Error::lifecycle(
            "TIXSEC service enablement path exists but is not a symbolic link",
        ));
    }
    if let Some(parent) = enable_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| Error::io("failed to create service enablement directory", error))?;
    }
    std::os::unix::fs::symlink(unit_path, enable_path)
        .map_err(|error| Error::io("failed to enable TIXSEC service", error))?;
    Ok(true)
}

fn replace_or_verify_symlink(path: &Path, target: &Path, replace: bool) -> Result<bool> {
    if let Ok(existing) = fs::read_link(path) {
        if existing == target {
            return Ok(false);
        }
        if !replace {
            return Err(Error::lifecycle(
                "installed TIXSEC command link differs from this version; use --replace to replace it",
            ));
        }
        fs::remove_file(path)
            .map_err(|error| Error::io("failed to remove existing TIXSEC command link", error))?;
    } else if path.symlink_metadata().is_ok() {
        if !replace {
            return Err(Error::lifecycle(
                "TIXSEC command compatibility path exists but is not a symbolic link",
            ));
        }
        fs::remove_file(path).map_err(|error| {
            Error::io("failed to remove conflicting TIXSEC command path", error)
        })?;
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| Error::io("failed to create command link directory", error))?;
    }
    std::os::unix::fs::symlink(target, path)
        .map_err(|error| Error::io("failed to create TIXSEC command link", error))?;
    Ok(true)
}

fn remove_managed_symlink(path: &Path, target: &Path) -> Result<()> {
    match fs::read_link(path) {
        Ok(existing) if existing == target => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Error::io("failed to remove TIXSEC command link", error)),
        },
        _ => Ok(()),
    }
}

fn remove_enabled_link() -> Result<()> {
    let enable_path =
        Path::new("/etc/systemd/system/multi-user.target.wants/tixsec-sentinel.service");
    match fs::remove_file(enable_path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::io(
            "failed to remove TIXSEC service enablement link",
            error,
        )),
    }
}

fn set_owner_mode(path: &Path, mode: u32) -> Result<()> {
    let metadata = fs::metadata(path)
        .map_err(|error| Error::io("failed to inspect installed service file", error))?;
    if metadata.uid() != 0 {
        return Err(Error::permission(
            "installed service file is not owned by root",
        ));
    }
    let mut permissions = metadata.permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions)
        .map_err(|error| Error::io("failed to secure installed service file", error))?;
    Ok(())
}

fn remove_system_state(paths: &StatePaths) -> Result<()> {
    let root = &paths.root;
    if root != Path::new(SYSTEM_STATE_ROOT) {
        return Err(Error::storage(
            "refusing to remove an unexpected system state path",
        ));
    }
    match fs::symlink_metadata(root) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(Error::storage(
                    "refusing to remove an unsafe system state path",
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(Error::io("failed to inspect system state directory", error));
        }
    }
    let has_marker = root.join("config/settings.conf").is_file()
        || root.join("profile/machine.profile").is_file();
    if !has_marker {
        return Err(Error::storage(
            "refusing to remove a directory that is not verified as TIXSEC system state",
        ));
    }
    fs::remove_dir_all(root).map_err(|error| Error::io("failed to remove system state", error))
}

fn wait_for_engine_start(paths: &StatePaths) -> Result<()> {
    let deadline = SystemTime::now() + START_TIMEOUT;
    while SystemTime::now() < deadline {
        if let Ok(status) = SentinelSupervisor::observe(paths) {
            if status.running && (status.state == "DEGRADED" || status.state == "ACTIVE") {
                return Ok(());
            }
        }
        sleep(Duration::from_millis(50));
    }
    Err(Error::lifecycle(
        "SENTINEL did not reach verified DEGRADED state after native systemd start",
    ))
}

fn wait_for_engine_stop(paths: &StatePaths) -> Result<()> {
    let deadline = SystemTime::now() + STOP_TIMEOUT;
    while SystemTime::now() < deadline {
        if let Ok(status) = SentinelSupervisor::observe(paths) {
            if !status.running {
                return Ok(());
            }
        }
        sleep(Duration::from_millis(50));
    }
    Err(Error::lifecycle(
        "SENTINEL did not stop after native systemd stop request",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_definition_is_deterministic_and_native() {
        let unit = ServiceManager::unit_definition();
        assert_eq!(unit, ServiceManager::unit_definition());
        assert!(unit.contains("ExecStart=/usr/local/sbin/tixsec sentinel run"));
        assert!(unit.contains("Environment=TIXSEC_STATE_DIR=/var/lib/tixsec"));
        assert!(unit.contains("UMask=0022"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(!unit.contains("systemctl"));
    }

    #[test]
    fn partial_install_report_does_not_claim_start() {
        let report = ServiceInstallReport::partial(true, true, true, true);
        assert!(report.binary_installed);
        assert!(report.unit_installed);
        assert!(report.unit_enabled);
        assert!(!report.manager_reload_verified);
        assert!(!report.engine_started);
        assert_eq!(report.engine_pid, None);
    }

    #[test]
    fn managed_command_symlink_is_created_and_replaced() {
        let root = std::env::temp_dir().join(format!(
            "tixsec-service-link-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        let first = root.join("first");
        let second = root.join("second");
        let link = root.join("tixsec");
        fs::create_dir_all(&root).expect("test directory must be created");
        fs::write(&first, b"first").expect("first target must be written");
        fs::write(&second, b"second").expect("second target must be written");
        assert!(replace_or_verify_symlink(&link, &first, false).expect("link must be created"));
        assert_eq!(fs::read_link(&link).expect("link must exist"), first);
        assert!(replace_or_verify_symlink(&link, &second, true).expect("link must be replaced"));
        assert_eq!(fs::read_link(&link).expect("link must exist"), second);
        remove_managed_symlink(&link, &second).expect("managed link must be removed");
        assert!(fs::symlink_metadata(&link).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
