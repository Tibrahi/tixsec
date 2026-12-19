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
use std::time::{Duration, Instant, SystemTime};

pub const UNIT_NAME: &str = "tixsec-sentinel.service";
const SYSTEM_UNIT_PATH: &str = "/etc/systemd/system/tixsec-sentinel.service";
const ENABLE_LINK_PATH: &str =
    "/etc/systemd/system/multi-user.target.wants/tixsec-sentinel.service";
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

#[derive(Debug)]
enum PathSnapshot {
    Absent,
    File { bytes: Vec<u8>, mode: u32 },
    Symlink { target: PathBuf },
}

#[derive(Debug)]
struct InstallSnapshot {
    state_root_existed: bool,
    service_was_installed: bool,
    service_was_complete: bool,
    service_was_running: bool,
    service_binary: PathSnapshot,
    cli_binary: PathSnapshot,
    compat_link: PathSnapshot,
    unit_file: PathSnapshot,
    enable_link: PathSnapshot,
}

pub struct ServiceManager;

impl ServiceManager {
    pub fn unit_definition() -> String {
        format!(
            "[Unit]\nDescription=TIXSEC SENTINEL Background Security Engine\nAfter=local-fs.target\nStartLimitIntervalSec=60s\nStartLimitBurst=5\n\n[Service]\nType=simple\nUser=root\nGroup=root\nUMask=0022\nExecStart={INSTALLED_BINARY_PATH} sentinel run\nEnvironment=TIXSEC_STATE_DIR={SYSTEM_STATE_ROOT}\nRestart=on-failure\nRestartSec=2s\nTimeoutStopSec=10s\nKillSignal=SIGTERM\nNoNewPrivileges=true\nPrivateTmp=true\nPrivateDevices=true\nProtectSystem=strict\nProtectHome=read-only\nProtectKernelTunables=true\nProtectKernelModules=true\nProtectControlGroups=true\nRestrictSUIDSGID=true\nLockPersonality=true\nMemoryDenyWriteExecute=true\nReadWritePaths={SYSTEM_STATE_ROOT}\nLimitNOFILE=65535\n\n[Install]\nWantedBy=multi-user.target\n"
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
        SystemdClient::ensure_available()?;
        let state_paths = from_explicit_root(PathBuf::from(SYSTEM_STATE_ROOT));
        let snapshot = capture_install_snapshot(&state_paths)?;
        let mut service_touched = false;
        let result = (|| -> Result<ServiceInstallReport> {
            initialize_system_state(&state_paths)?;
            let installed_binary = Path::new(INSTALLED_BINARY_PATH);
            replace_or_verify_binary(installed_binary, source_bytes, replace, 0o750)?;
            replace_or_verify_binary(Path::new(INSTALLED_CLI_PATH), source_bytes, replace, 0o755)?;
            if Path::new("/usr/bin").is_dir() {
                let _ = replace_or_verify_symlink(
                    Path::new(INSTALLED_COMPAT_CLI_PATH),
                    Path::new(INSTALLED_CLI_PATH),
                    replace,
                )?;
            }
            let expected_unit = Self::unit_definition();
            let unit_path = Path::new(SYSTEM_UNIT_PATH);
            replace_or_verify_text(unit_path, &expected_unit, replace)?;
            let enable_path = Path::new(ENABLE_LINK_PATH);
            enable_unit(unit_path, enable_path, replace)?;
            let mut report = ServiceInstallReport::partial(
                installed_binary.is_file(),
                Path::new(INSTALLED_CLI_PATH).is_file(),
                unit_path.is_file(),
                fs::read_link(enable_path)
                    .map(|target| target == unit_path)
                    .unwrap_or(false),
            );

            let mut manager = SystemdClient::connect_manager()?;
            service_touched = true;
            manager.reload_manager()?;
            manager.reset_failed_unit(UNIT_NAME)?;
            manager.reload_or_restart_unit(UNIT_NAME)?;
            report.manager_reload_verified = true;
            wait_for_engine_start(&state_paths)?;
            let status = SentinelSupervisor::observe(&state_paths)?;
            if !status.running || (status.state != "DEGRADED" && status.state != "ACTIVE") {
                return Err(Error::lifecycle(
                    "systemd reported a start request but SENTINEL did not reach a verified ACTIVE or DEGRADED state",
                ));
            }
            relax_system_state_permissions(&state_paths.root)?;
            report.engine_started = true;
            report.engine_pid = status.pid;
            Ok(report)
        })();
        match result {
            Ok(report) => Ok(report),
            Err(error) => match rollback_install(&snapshot, &state_paths, service_touched) {
                Ok(()) => Err(error),
                Err(rollback_error) => Err(Error::lifecycle(format!(
                    "{error}; installation rollback incomplete: {rollback_error}"
                ))),
            },
        }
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
        let mut errors = Vec::new();
        if unit_installed {
            if let Ok(mut manager) = SystemdClient::connect_manager() {
                match manager.stop_unit(UNIT_NAME) {
                    Ok(()) => {
                        if let Err(error) = wait_for_engine_stop(&state_paths) {
                            errors.push(format!("failed to verify TIXSEC service stop: {error}"));
                        }
                    }
                    Err(error) => {
                        let message = error.to_string();
                        if !message.contains("NoSuchUnit")
                            && !message.contains("not loaded")
                            && !message.contains("not found")
                        {
                            errors.push(format!("failed to stop TIXSEC service: {error}"));
                        }
                    }
                }
                remove_enabled_link()?;
                match fs::remove_file(SYSTEM_UNIT_PATH) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(Error::io("failed to remove TIXSEC system unit", error));
                    }
                }
                if let Err(error) = manager.reload_no_reply() {
                    errors.push(format!("failed to notify systemd of unit removal: {error}"));
                }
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
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Error::lifecycle(errors.join("; ")))
        }
    }
    pub fn inspect() -> Result<ServiceStatus> {
        let expected_unit = Self::unit_definition();
        let unit_text = fs::read_to_string(SYSTEM_UNIT_PATH).ok();
        let unit_installed = unit_text.is_some();
        let unit_matches_expected = unit_text.as_deref() == Some(expected_unit.as_str());
        let enable_path = Path::new(ENABLE_LINK_PATH);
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
            "native system service management requires root privileges",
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

fn capture_path(path: &Path) -> Result<PathSnapshot> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let target = fs::read_link(path)
                .map_err(|error| Error::io("failed to read install snapshot symlink", error))?;
            Ok(PathSnapshot::Symlink { target })
        }
        Ok(metadata) if metadata.is_file() => {
            let bytes = fs::read(path)
                .map_err(|error| Error::io("failed to read install snapshot file", error))?;
            let mode = metadata.permissions().mode() & 0o777;
            Ok(PathSnapshot::File { bytes, mode })
        }
        Ok(_) => Err(Error::lifecycle(format!(
            "cannot snapshot non-file path {}",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(PathSnapshot::Absent),
        Err(error) => Err(Error::io(
            "failed to inspect path for install snapshot",
            error,
        )),
    }
}

fn restore_path(path: &Path, snapshot: &PathSnapshot) -> Result<()> {
    match snapshot {
        PathSnapshot::Absent => match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => Err(Error::lifecycle(format!(
                "rollback refusing to remove unexpected directory {}",
                path.display()
            ))),
            Ok(_) => fs::remove_file(path).map_err(|error| {
                Error::io("failed to remove installed file during rollback", error)
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Error::io("failed to inspect path during rollback", error)),
        },
        PathSnapshot::File { bytes, mode } => {
            write_binary_atomic_with_mode(path, bytes, *mode)?;
            Ok(())
        }
        PathSnapshot::Symlink { target } => {
            match fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_dir() => {
                    return Err(Error::lifecycle(format!(
                        "rollback refusing to remove unexpected directory {}",
                        path.display()
                    )));
                }
                Ok(_) => fs::remove_file(path).map_err(|error| {
                    Error::io("failed to remove installed link during rollback", error)
                })?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(Error::io("failed to inspect path during rollback", error))
                }
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|error| {
                    Error::io("failed to create parent directory during rollback", error)
                })?;
            }
            std::os::unix::fs::symlink(target, path)
                .map_err(|error| Error::io("failed to restore symlink during rollback", error))
        }
    }
}

fn capture_install_snapshot(state_paths: &StatePaths) -> Result<InstallSnapshot> {
    let unit_file = capture_path(Path::new(SYSTEM_UNIT_PATH))?;
    let service_binary = capture_path(Path::new(INSTALLED_BINARY_PATH))?;
    let cli_binary = capture_path(Path::new(INSTALLED_CLI_PATH))?;
    let compat_link = capture_path(Path::new(INSTALLED_COMPAT_CLI_PATH))?;
    let enable_link = capture_path(Path::new(ENABLE_LINK_PATH))?;
    let service_was_installed = !matches!(&unit_file, PathSnapshot::Absent);
    let service_was_complete = state_paths.root.is_dir()
        && matches!(&service_binary, PathSnapshot::File { .. })
        && matches!(&unit_file, PathSnapshot::File { .. });
    let service_was_running = SentinelSupervisor::observe(state_paths)
        .map(|status| status.running)
        .unwrap_or(false);
    Ok(InstallSnapshot {
        state_root_existed: state_paths.root.exists(),
        service_was_installed,
        service_was_complete,
        service_was_running,
        service_binary,
        cli_binary,
        compat_link,
        unit_file,
        enable_link,
    })
}

fn rollback_install(
    snapshot: &InstallSnapshot,
    state_paths: &StatePaths,
    service_touched: bool,
) -> Result<()> {
    let mut errors = Vec::new();
    let mut manager = if service_touched {
        match SystemdClient::connect_manager() {
            Ok(manager) => Some(manager),
            Err(error) => {
                errors.push(format!("systemd unavailable during rollback: {error}"));
                None
            }
        }
    } else {
        None
    };

    if let Some(manager) = manager.as_mut() {
        if !snapshot.service_was_running {
            match manager.stop_unit(UNIT_NAME) {
                Ok(()) => {
                    if let Err(error) = wait_for_engine_stop(state_paths) {
                        errors.push(format!(
                            "failed to verify TIXSEC service stop during rollback: {error}"
                        ));
                    }
                }
                Err(error) => {
                    let message = error.to_string();
                    if !message.contains("NoSuchUnit")
                        && !message.contains("not loaded")
                        && !message.contains("not found")
                    {
                        errors.push(format!(
                            "failed to stop TIXSEC service during rollback: {error}"
                        ));
                    }
                }
            }
        }
    }

    let remove_orphan_unit = should_remove_orphaned_unit(snapshot);
    let absent = PathSnapshot::Absent;
    let unit_restore = if remove_orphan_unit {
        &absent
    } else {
        &snapshot.unit_file
    };
    let enable_restore = if remove_orphan_unit {
        &absent
    } else {
        &snapshot.enable_link
    };
    let restore_items: [(&Path, &PathSnapshot, &str); 5] = [
        (
            Path::new(INSTALLED_BINARY_PATH),
            &snapshot.service_binary,
            "service binary",
        ),
        (
            Path::new(INSTALLED_CLI_PATH),
            &snapshot.cli_binary,
            "CLI binary",
        ),
        (
            Path::new(INSTALLED_COMPAT_CLI_PATH),
            &snapshot.compat_link,
            "compatibility link",
        ),
        (Path::new(SYSTEM_UNIT_PATH), unit_restore, "systemd unit"),
        (
            Path::new(ENABLE_LINK_PATH),
            enable_restore,
            "systemd enablement link",
        ),
    ];
    for (path, state, label) in restore_items {
        if let Err(error) = restore_path(path, state) {
            errors.push(format!("failed to restore {label}: {error}"));
        }
    }

    if !snapshot.state_root_existed {
        if let Err(error) = remove_created_system_state(&state_paths.root) {
            errors.push(format!(
                "failed to remove newly created system state: {error}"
            ));
        }
    }

    if let Some(manager) = manager.as_mut() {
        if let Err(error) = manager.reload_manager() {
            errors.push(format!("failed to reload systemd after rollback: {error}"));
        }
        if snapshot.service_was_complete && snapshot.service_was_running {
            if let Err(error) = manager.reset_failed_unit(UNIT_NAME) {
                errors.push(format!(
                    "failed to reset previous TIXSEC service state: {error}"
                ));
            }
            if let Err(error) = manager.reload_or_restart_unit(UNIT_NAME) {
                errors.push(format!(
                    "failed to restart previous TIXSEC service: {error}"
                ));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(Error::lifecycle(errors.join("; ")))
    }
}

fn should_remove_orphaned_unit(snapshot: &InstallSnapshot) -> bool {
    snapshot.service_was_installed
        && !snapshot.service_was_complete
        && !snapshot.service_was_running
        && snapshot_unit_is_managed(&snapshot.unit_file)
}

fn snapshot_unit_is_managed(snapshot: &PathSnapshot) -> bool {
    match snapshot {
        PathSnapshot::File { bytes, .. } => String::from_utf8_lossy(bytes)
            .lines()
            .any(|line| line.trim() == "ExecStart=/usr/local/sbin/tixsec sentinel run"),
        _ => false,
    }
}

fn remove_created_system_state(root: &Path) -> Result<()> {
    if root != Path::new(SYSTEM_STATE_ROOT) {
        return Err(Error::storage(
            "refusing to remove an unexpected system state path",
        ));
    }
    match fs::symlink_metadata(root) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(Error::storage(
                    "refusing to remove an unsafe newly created system state path",
                ));
            }
            fs::remove_dir_all(root)
                .map_err(|error| Error::io("failed to remove newly created system state", error))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::io(
            "failed to inspect newly created system state",
            error,
        )),
    }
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
        return Err(Error::lifecycle(format!(
            "TIXSEC command compatibility path {} exists and is not a symbolic link; refusing to replace it",
            path.display()
        )));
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
    let enable_path = Path::new(ENABLE_LINK_PATH);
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
    let deadline = Instant::now() + START_TIMEOUT;
    let mut last_status = None;
    let mut last_error = None;
    while Instant::now() < deadline {
        match SentinelSupervisor::observe(paths) {
            Ok(status) => {
                if status.running && (status.state == "DEGRADED" || status.state == "ACTIVE") {
                    return Ok(());
                }
                last_status = Some(format!(
                    "running={}, state={}, reason={}",
                    status.running, status.state, status.reason
                ));
            }
            Err(error) => last_error = Some(error.to_string()),
        }
        sleep(Duration::from_millis(50));
    }
    let detail = last_status
        .or_else(|| last_error.map(|error| format!("status observation failed: {error}")))
        .unwrap_or_else(|| "no SENTINEL health or identity status was observable".to_owned());
    Err(Error::lifecycle(format!(
        "SENTINEL did not become healthy within {} seconds after systemd start; last observation: {detail}",
        START_TIMEOUT.as_secs()
    )))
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
        assert!(unit.contains("ProtectHome=read-only"));
        assert!(unit.contains("StartLimitIntervalSec=60s"));
        assert!(unit.contains("StartLimitBurst=5"));
        assert!(!unit.contains("ProtectHome=true"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(!unit.contains("systemctl"));
    }

    #[test]
    fn rollback_removes_only_a_stopped_managed_orphan_unit() {
        let mut snapshot = InstallSnapshot {
            state_root_existed: false,
            service_was_installed: true,
            service_was_complete: false,
            service_was_running: false,
            service_binary: PathSnapshot::Absent,
            cli_binary: PathSnapshot::Absent,
            compat_link: PathSnapshot::Absent,
            unit_file: PathSnapshot::File {
                bytes: ServiceManager::unit_definition().into_bytes(),
                mode: 0o644,
            },
            enable_link: PathSnapshot::Symlink {
                target: PathBuf::from(SYSTEM_UNIT_PATH),
            },
        };
        assert!(should_remove_orphaned_unit(&snapshot));

        snapshot.service_was_running = true;
        assert!(!should_remove_orphaned_unit(&snapshot));
        snapshot.service_was_running = false;
        snapshot.service_was_complete = true;
        assert!(!should_remove_orphaned_unit(&snapshot));
        snapshot.service_was_complete = false;
        snapshot.unit_file = PathSnapshot::File {
            bytes: b"Description=unmanaged service".to_vec(),
            mode: 0o644,
        };
        assert!(!should_remove_orphaned_unit(&snapshot));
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

    #[test]
    fn managed_command_symlink_refuses_regular_file() {
        let root = std::env::temp_dir().join(format!(
            "tixsec-service-link-conflict-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        let target = root.join("target");
        let link = root.join("tixsec");
        fs::create_dir_all(&root).expect("test directory must be created");
        fs::write(&target, b"target").expect("target must be written");
        fs::write(&link, b"keep").expect("existing file must be written");
        let error = replace_or_verify_symlink(&link, &target, true)
            .expect_err("regular file must not be replaced");
        assert!(error.to_string().contains("refusing to replace it"));
        assert_eq!(fs::read(&link).expect("existing file must remain"), b"keep");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn path_snapshot_restores_files_symlinks_and_absent_paths() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "tixsec-path-snapshot-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&root).expect("test directory must be created");
        let file = root.join("file");
        fs::write(&file, b"original").expect("file must be written");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640))
            .expect("file mode must be set");
        let file_snapshot = capture_path(&file).expect("file snapshot must succeed");
        fs::write(&file, b"changed").expect("file must be changed");
        restore_path(&file, &file_snapshot).expect("file must be restored");
        assert_eq!(fs::read(&file).expect("file must exist"), b"original");
        assert_eq!(
            fs::metadata(&file)
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o640
        );

        let target = root.join("target");
        fs::write(&target, b"target").expect("target must be written");
        let link = root.join("link");
        std::os::unix::fs::symlink(&target, &link).expect("link must be created");
        let link_snapshot = capture_path(&link).expect("link snapshot must succeed");
        fs::remove_file(&link).expect("link must be removed");
        restore_path(&link, &link_snapshot).expect("link must be restored");
        assert_eq!(fs::read_link(&link).expect("link must exist"), target);

        let absent = root.join("absent");
        let absent_snapshot = capture_path(&absent).expect("absent snapshot must succeed");
        fs::write(&absent, b"created").expect("absent path must be created");
        restore_path(&absent, &absent_snapshot).expect("absent path must be removed");
        assert!(fs::symlink_metadata(&absent).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn service_enable_link_is_idempotent() {
        let root = std::env::temp_dir().join(format!(
            "tixsec-enable-link-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        let unit = root.join("tixsec-sentinel.service");
        let enable = root.join("wants/tixsec-sentinel.service");
        fs::create_dir_all(&root).expect("test directory must be created");
        fs::write(&unit, b"unit").expect("unit must be written");
        assert!(enable_unit(&unit, &enable, false).expect("link must be created"));
        assert!(!enable_unit(&unit, &enable, false).expect("existing link must be reused"));
        assert_eq!(fs::read_link(&enable).expect("link must exist"), unit);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unit_file_replacement_is_idempotent() {
        let root = std::env::temp_dir().join(format!(
            "tixsec-unit-idempotent-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        let unit = root.join("tixsec-sentinel.service");
        fs::create_dir_all(&root).expect("test directory must be created");
        let expected = ServiceManager::unit_definition();
        assert!(replace_or_verify_text(&unit, &expected, false).expect("unit must be written"));
        assert!(!replace_or_verify_text(&unit, &expected, false).expect("unit must be reused"));
        assert_eq!(
            fs::read_to_string(&unit).expect("unit must be readable"),
            expected
        );
        let _ = fs::remove_dir_all(&root);
    }
}
