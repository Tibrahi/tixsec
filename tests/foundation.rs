use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const BINARY: &str = env!("CARGO_BIN_EXE_tixsec");

struct TemporaryState {
    path: PathBuf,
}

impl TemporaryState {
    fn new(test_name: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after the Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "tixsec-foundation-{test_name}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("test state directory must be created");
        TemporaryState { path }
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(BINARY);
        command.env("TIXSEC_STATE_DIR", &self.path);
        command.args(arguments);
        command
    }
}

impl Drop for TemporaryState {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn assert_success(state: &TemporaryState, arguments: &[&str], expected: &[&str]) {
    let output = state
        .command(arguments)
        .output()
        .expect("TIXSEC binary must execute");
    assert!(
        output.status.success(),
        "command {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    for line in expected {
        assert!(
            stdout.contains(line),
            "command {arguments:?} output missing {line:?}:\n{stdout}"
        );
    }
}

#[cfg(unix)]
fn assert_private_mode(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::metadata(path).expect("state file metadata must be readable");
    assert_eq!(
        metadata.permissions().mode() & 0o777,
        0o600,
        "{} must use mode 600",
        path.display()
    );
}

#[cfg(unix)]
fn assert_private_directory_mode(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::metadata(path).expect("state directory metadata must be readable");
    assert_eq!(
        metadata.permissions().mode() & 0o777,
        0o700,
        "{} must use mode 700",
        path.display()
    );
}

#[test]
fn help_reports_unimplemented_future_capabilities() {
    let state = TemporaryState::new("help");
    assert_success(
        &state,
        &["help"],
        &["Phase 1 provides the Rust foundation only", "Usage:"],
    );
}

#[test]
fn initialization_and_status_are_truthful() {
    let state = TemporaryState::new("initialization");
    assert_success(
        &state,
        &["init"],
        &[
            "TIXSEC foundation initialized.",
            "Protection state: STOPPED",
            "Continuous protection is not implemented until Phase 2.",
        ],
    );
    assert_success(
        &state,
        &["status"],
        &[
            "Installed: yes",
            "Protection state: STOPPED",
            "sentinel-engine: not-implemented",
            "This capability is not claimed as operational.",
        ],
    );
    assert_private_directory_mode(&state.path);
    assert!(state.path.join("config/settings.conf").is_file());
    assert!(state.path.join("profile/machine.profile").is_file());
    assert!(state.path.join("health/latest.snapshot").is_file());
    assert_private_mode(&state.path.join("config/settings.conf"));
    assert_private_mode(&state.path.join("profile/machine.profile"));
    assert_private_mode(&state.path.join("health/latest.snapshot"));
}

#[test]
fn profile_contains_actual_operating_system_observation_fields() {
    let state = TemporaryState::new("profile");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    assert_success(
        &state,
        &["profile"],
        &[
            "Machine profile:",
            "Product: TIXSEC",
            "Security engine: SENTINEL",
            "Operating system: Linux",
            "Administrator profile:",
            "Local authority:",
            "authentication monitoring: not implemented",
        ],
    );
}

#[test]
fn tampered_machine_profile_is_rejected() {
    let state = TemporaryState::new("tampered-profile");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    let profile_path = state.path.join("profile/machine.profile");
    let original = fs::read_to_string(&profile_path).expect("profile must be readable");
    let tampered = original.replace("product_name = TIXSEC", "product_name = NotTIXSEC");
    assert_ne!(original, tampered);
    fs::write(&profile_path, tampered).expect("test must write tampered profile");
    let output = state
        .command(&["profile"])
        .output()
        .expect("TIXSEC binary must execute");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("machine profile product name is invalid"));
}

#[test]
fn configuration_show_and_validate_use_persisted_settings() {
    let state = TemporaryState::new("configuration");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    assert_success(
        &state,
        &["config", "show"],
        &[
            "Configuration:",
            "Format version: 1",
            "Protection enabled: false",
            "protection_enabled does not make protection operational.",
        ],
    );
    assert_success(
        &state,
        &["config", "validate"],
        &["Configuration is valid."],
    );
}

#[test]
fn invalid_configuration_is_rejected_and_not_claimed_valid() {
    let state = TemporaryState::new("invalid-config");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    let config_path = state.path.join("config/settings.conf");
    let original = fs::read_to_string(&config_path).expect("test must read configuration");
    let invalid = original.replace(
        "health_check_interval_ms = 1000",
        "health_check_interval_ms = 0",
    );
    assert_ne!(original, invalid, "test must modify the health interval");
    fs::write(&config_path, invalid).expect("test must write invalid configuration");
    let output = state
        .command(&["config", "validate"])
        .output()
        .expect("TIXSEC binary must execute");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("health check interval must be greater than zero"));
}

#[test]
fn unknown_commands_fail_with_a_controlled_error() {
    let state = TemporaryState::new("unknown-command");
    let output = state
        .command(&["does-not-exist"])
        .output()
        .expect("TIXSEC binary must execute");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown command"));
}

#[test]
fn dependency_manifest_contains_no_third_party_crates() {
    let manifest = fs::read_to_string("Cargo.toml").expect("Cargo manifest must be readable");
    let dependency_section = manifest
        .split("[dependencies]")
        .nth(1)
        .and_then(|section| section.split("[profile.release]").next())
        .expect("dependency section must exist");
    assert!(
        dependency_section.trim().is_empty(),
        "no third-party crates are permitted: {dependency_section}"
    );
    let _ = Path::new("Cargo.toml");
}
