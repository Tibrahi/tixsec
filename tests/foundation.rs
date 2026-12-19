use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

#[cfg(unix)]
fn assert_sentinel_detached(pid: i32) {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .unwrap_or_else(|error| panic!("failed to read SENTINEL identity: {error}"));
    let after_comm = stat
        .rsplit_once(')')
        .expect("SENTINEL identity must contain an executable field");
    let fields: Vec<&str> = after_comm.1.split_whitespace().collect();
    let session = fields
        .get(3)
        .and_then(|value| value.parse::<i32>().ok())
        .expect("SENTINEL identity must contain a session ID");
    assert_eq!(
        session, pid,
        "SENTINEL must run in its own detached terminal session"
    );
}

fn read_sentinel_sequence(state: &TemporaryState) -> u64 {
    let text = fs::read_to_string(state.path.join("health/latest.snapshot"))
        .expect("SENTINEL health snapshot must be readable");
    text.lines()
        .find_map(|line| line.strip_prefix("sequence = "))
        .and_then(|value| value.parse::<u64>().ok())
        .expect("SENTINEL health sequence must be valid")
}

#[test]
fn help_reports_unimplemented_future_capabilities() {
    let state = TemporaryState::new("help");
    assert_success(
        &state,
        &["help"],
        &[
            "TIXSEC — simple commands",
            "tixsec setup",
            "tixsec gui",
            "tixsec dashboard",
            "opens the native graphical dashboard",
            "del dir <name>",
            "unlock dir <name>",
        ],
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
            "SENTINEL can be started with 'tixsec sentinel start'.",
            "Start the engine with 'tixsec start' to evaluate protection gates.",
        ],
    );
    assert_success(
        &state,
        &["status"],
        &[
            "Installed: yes",
            "Protection state: STOPPED",
            "SENTINEL running: no",
            "sentinel-engine: unavailable (Background engine is not running)",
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
            "process observation and lifecycle tracking: implemented",
            "network connection observation (TCP/UDP IPv4/IPv6): implemented",
            "protected file integrity monitoring: implemented",
            "authentication monitoring and attempt analysis: implemented",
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
    assert!(stderr.contains("machine profile product name 'NotTIXSEC' does not match 'TIXSEC'"));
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
            "Protection enabled: true",
            "protection state is computed from mandatory gates (run 'tixsec protect gates').",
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
fn corrupt_sentinel_pid_record_is_reported_as_failed() {
    let state = TemporaryState::new("corrupt-pid-record");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    fs::create_dir_all(state.path.join("runtime")).expect("runtime directory must be created");
    fs::write(
        state.path.join("runtime/sentinel.pid"),
        "format = tixsec-sentinel-pid-v1\npid = invalid\n",
    )
    .expect("test must write corrupt PID record");
    assert_success(
        &state,
        &["status"],
        &[
            "Protection state: FAILED",
            "SENTINEL running: no",
            "SENTINEL reason: SENTINEL identity record is invalid",
        ],
    );
}

#[test]
fn native_service_preview_contains_real_unit_definition() {
    let state = TemporaryState::new("service-preview");
    assert_success(
        &state,
        &["service", "unit-preview"],
        &[
            "[Unit]",
            "ExecStart=/usr/local/sbin/tixsec sentinel run",
            "Environment=TIXSEC_STATE_DIR=/var/lib/tixsec",
            "WantedBy=multi-user.target",
        ],
    );
}

#[test]
fn native_service_install_refuses_temporary_state_directory() {
    let state = TemporaryState::new("service-install-guard");
    let output = state
        .command(&["service", "install"])
        .output()
        .expect("binary must execute");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot use TIXSEC_STATE_DIR"));
    assert!(!state.path.join("service-install-attempted").exists());
}

#[test]
fn short_setup_dashboard_and_start_stop_commands_work() {
    let state = TemporaryState::new("simple-commands");
    assert_success(
        &state,
        &["setup"],
        &[
            "TIXSEC local state initialized.",
            "SENTINEL started and verified.",
            "Local setup complete.",
            "Protection: ACTIVE",
        ],
    );
    assert_success(
        &state,
        &["dashboard"],
        &["TIXSEC", "Engine: RUNNING", "Protection: ACTIVE"],
    );
    assert_success(
        &state,
        &["collectors"],
        &["Collectors:", "process:", "network:"],
    );
    assert_success(&state, &["gaps"], &["Monitoring gaps:"]);
    assert_success(
        &state,
        &["doctor"],
        &[
            "PASS  state-directory",
            "PASS  event-store",
            "PASS  evidence-chain",
            "Diagnostics: 0 failure(s)",
        ],
    );
    assert_success(
        &state,
        &["maintenance"],
        &["State directory:", "Local storage used:", "Event records:"],
    );
    assert_success(
        &state,
        &["selftest"],
        &[
            "PASS  sha256-vectors",
            "PASS  event-store-roundtrip",
            "PASS  evidence-chain",
            "Self-tests:",
        ],
    );
    assert_success(
        &state,
        &["rules", "validate"],
        &["Detection rules are valid."],
    );
    assert_success(
        &state,
        &["stop"],
        &["TIXSEC stopped safely.", "Protection state: STOPPED"],
    );
    assert_success(
        &state,
        &["start"],
        &["TIXSEC started.", "Protection state: ACTIVE"],
    );
    assert_success(&state, &["stop"], &["TIXSEC stopped safely."]);
}

#[test]
fn authorized_process_containment_is_verified_and_reversible() {
    let state = TemporaryState::new("enforcement");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("test process must spawn");
    let pid = child.id();
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .expect("boot ID must be readable")
        .trim()
        .to_owned();
    let stat =
        fs::read_to_string(format!("/proc/{pid}/stat")).expect("process stat must be readable");
    let after_comm = stat
        .rsplit_once(')')
        .expect("process stat must contain executable field")
        .1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let start_ticks = fields
        .get(19)
        .and_then(|value| value.parse::<u64>().ok())
        .expect("process start time must be readable");
    let identity = format!("boot:{boot_id}/pid:{pid}/start:{start_ticks}");
    let process_state = || {
        fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|text| {
                text.rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().next())
                    .and_then(|value| value.chars().next())
            })
    };
    let denied = state
        .command(&["contain", &identity])
        .output()
        .expect("contain without approval must execute");
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("explicit approval with --yes"));
    assert!(!matches!(process_state(), Some('T') | Some('t')));
    assert_success(
        &state,
        &["contain", &identity, "--yes"],
        &["Process containment verified.", "rollback_available=true"],
    );
    assert!(matches!(process_state(), Some('T') | Some('t')));
    assert_success(
        &state,
        &["release", &identity, "--yes"],
        &["Process release and rollback verified.", "result=reversed"],
    );
    assert!(!matches!(process_state(), Some('T') | Some('t')));
    let _ = child.kill();
    let _ = child.wait();
    assert_success(
        &state,
        &["enforcement"],
        &["process_containment", "process_release", "reversed"],
    );
    let events = fs::read_to_string(state.path.join("events/events.log"))
        .expect("event store must be readable");
    assert!(events.contains("enforcement"));
    assert!(events.contains("rollback_available=true"));
    assert!(events.contains("process_release"));
}

#[test]
fn local_uninstall_stops_engine_and_removes_verified_state() {
    let state = TemporaryState::new("local-uninstall");
    assert_success(
        &state,
        &["setup"],
        &["Local setup complete.", "Protection: ACTIVE"],
    );
    assert_success(
        &state,
        &["uninstall"],
        &[
            "TIXSEC engine stopped safely.",
            "TIXSEC local state removed.",
        ],
    );
    assert!(!state.path.exists());
}

#[test]
fn older_local_state_is_repaired_with_missing_policy_files_before_start() {
    let state = TemporaryState::new("legacy-state-repair");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    fs::remove_file(state.path.join("config/rules.conf")).expect("test must remove rules file");
    fs::remove_file(state.path.join("config/network-policy.conf"))
        .expect("test must remove network policy file");
    fs::remove_file(state.path.join("config/enforcement.conf"))
        .expect("test must remove enforcement policy file");
    assert_success(
        &state,
        &["start"],
        &["TIXSEC started.", "Protection state: ACTIVE"],
    );
    assert!(state.path.join("config/rules.conf").is_file());
    assert!(state.path.join("config/network-policy.conf").is_file());
    assert!(state.path.join("config/enforcement.conf").is_file());
    assert_success(&state, &["stop"], &["TIXSEC stopped safely."]);
}

#[test]
fn sentinel_starts_independently_reports_degraded_and_stops_cleanly() {
    let state = TemporaryState::new("sentinel-lifecycle");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    assert_success(
        &state,
        &["sentinel", "start"],
        &["SENTINEL started and verified.", "Protection state: ACTIVE"],
    );
    assert_success(
        &state,
        &["status"],
        &[
            "Installed: yes",
            "Protection state: ACTIVE",
            "SENTINEL running: yes",
            "sentinel-engine: operational (Independent background process is verified; all mandatory collectors are operational)",
            "system-observation: operational (All mandatory collectors (process, network, authentication, file) are operational)",
            "Collectors:",
            "process:",
            "network:",
            "Monitoring gaps:",
        ],
    );
    assert_success(
        &state,
        &["sentinel", "status"],
        &[
            "SENTINEL running: yes",
            "Reported state: ACTIVE",
            "Reason: all mandatory collectors are operational and protection is enabled",
        ],
    );
    assert_success(
        &state,
        &["events", "status"],
        &[
            "Event store valid: yes",
            "Event records:",
            "Event last sequence:",
        ],
    );
    assert_success(
        &state,
        &["events", "tail", "1000"],
        &[
            "Event:",
            "Category: process_lifecycle",
            "Operation: process_discovered",
            "Quality: snapshot_discovery_not_creation_time",
        ],
    );
    let event_path = state.path.join("events/events.log");
    let first_event_count = fs::read_to_string(&event_path)
        .expect("event store must be readable")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();
    assert!(first_event_count > 0, "real observations must be persisted");

    let pid_path = state.path.join("runtime/sentinel.pid");
    assert!(pid_path.is_file());
    assert_private_mode(&pid_path);
    let pid = fs::read_to_string(&pid_path)
        .expect("SENTINEL PID record must be readable")
        .lines()
        .find_map(|line| line.strip_prefix("pid = "))
        .and_then(|value| value.parse::<i32>().ok())
        .expect("SENTINEL PID record must contain a valid PID");
    assert_sentinel_detached(pid);
    assert_success(
        &state,
        &["sentinel", "stop"],
        &[
            "SENTINEL controlled shutdown verified.",
            "Protection state: STOPPED",
        ],
    );
    assert_success(
        &state,
        &["status"],
        &[
            "Protection state: STOPPED",
            "SENTINEL running: no",
            "sentinel-engine: unavailable (Background engine is not running)",
        ],
    );
    assert!(!pid_path.exists());

    assert_success(
        &state,
        &["sentinel", "start"],
        &["SENTINEL started and verified.", "Protection state: ACTIVE"],
    );
    let second_event_count = fs::read_to_string(&event_path)
        .expect("event store must remain readable")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();
    assert!(
        second_event_count > first_event_count,
        "event records must survive restart and continue sequentially: {first_event_count} -> {second_event_count}"
    );
    assert_success(
        &state,
        &["events", "verify"],
        &["Event store valid: yes", "Event store verification passed."],
    );
    assert_success(
        &state,
        &["sentinel", "stop"],
        &["SENTINEL controlled shutdown verified."],
    );
}

#[test]
fn sentinel_rejects_duplicate_start_and_recovers_from_invalid_configuration() {
    let state = TemporaryState::new("sentinel-failure-recovery");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    let config_path = state.path.join("config/settings.conf");
    let fast = fs::read_to_string(&config_path)
        .expect("configuration must be readable")
        .replace(
            "health_check_interval_ms = 1000",
            "health_check_interval_ms = 50",
        );
    fs::write(&config_path, fast).expect("test must write fast health interval");
    assert_success(
        &state,
        &["sentinel", "start"],
        &["SENTINEL started and verified.", "Protection state: ACTIVE"],
    );
    let initial_sequence = read_sentinel_sequence(&state);
    std::thread::sleep(std::time::Duration::from_millis(800));
    let later_sequence = read_sentinel_sequence(&state);
    assert!(
        later_sequence > initial_sequence,
        "SENTINEL health sequence must advance: {initial_sequence} -> {later_sequence}"
    );
    let duplicate = state
        .command(&["sentinel", "start"])
        .output()
        .expect("binary must execute");
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("already running"));
    let direct_duplicate = state
        .command(&["sentinel", "run"])
        .output()
        .expect("binary must execute");
    assert!(!direct_duplicate.status.success());
    assert!(
        String::from_utf8_lossy(&direct_duplicate.stderr).contains("already running"),
        "direct engine entry point must also reject a duplicate process"
    );

    let invalid = fs::read_to_string(&config_path)
        .expect("configuration must be readable")
        .replace(
            "health_check_interval_ms = 50",
            "health_check_interval_ms = 0",
        );
    fs::write(&config_path, invalid).expect("test must write invalid configuration");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut observed_failure = false;
    while std::time::Instant::now() < deadline {
        let output = state
            .command(&["status"])
            .output()
            .expect("binary must execute");
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stdout.contains("Protection state: FAILED") && stdout.contains("SENTINEL running: no") {
            observed_failure = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        observed_failure,
        "SENTINEL must fail closed and report FAILED after configuration becomes invalid"
    );

    let recovered = fs::read_to_string(&config_path)
        .expect("configuration must be readable")
        .replace(
            "health_check_interval_ms = 0",
            "health_check_interval_ms = 50",
        );
    fs::write(&config_path, recovered).expect("test must restore configuration");
    assert_success(
        &state,
        &["sentinel", "start"],
        &["SENTINEL started and verified.", "Protection state: ACTIVE"],
    );
    assert_success(
        &state,
        &["sentinel", "stop"],
        &["SENTINEL controlled shutdown verified."],
    );
}

#[test]
fn corrupted_event_store_is_detected_by_terminal_verification() {
    let state = TemporaryState::new("event-corruption");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    assert_success(
        &state,
        &["sentinel", "start"],
        &["SENTINEL started and verified.", "Protection state: ACTIVE"],
    );
    assert_success(
        &state,
        &["sentinel", "stop"],
        &["SENTINEL controlled shutdown verified."],
    );
    let event_path = state.path.join("events/events.log");
    let original = fs::read_to_string(&event_path).expect("event store must be readable");
    let corrupted = original.replace(
        "sha256:",
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert_ne!(original, corrupted);
    fs::write(&event_path, corrupted).expect("test must corrupt event store");
    let output = state
        .command(&["events", "verify"])
        .output()
        .expect("binary must execute");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("event store verification failed"));
}

#[ignore = "this sandbox denies local TCP socket creation; run outside the sandbox to validate real network observation"]
#[test]
fn real_network_connections_are_observed_associated_and_policy_evaluated() {
    let state = TemporaryState::new("network-observation");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    let protected = state.path.join("protected.conf");
    fs::write(&protected, b"initial").expect("test file must be written");
    let config_path = state.path.join("config/settings.conf");
    let configured = fs::read_to_string(&config_path)
        .expect("configuration must be readable")
        .replace("health_check_interval_ms = 1000", "health_check_interval_ms = 50")
        .replace(
            "protected_paths = /etc/passwd,/etc/shadow,/etc/sudoers,/etc/ssh/sshd_config,/etc/systemd/system",
            &format!("protected_paths = {}", protected.display()),
        );
    fs::write(&config_path, configured).expect("test must configure protected path");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("test listener must bind");
    let address = listener
        .local_addr()
        .expect("test listener address must be available");
    let accept_task = std::thread::spawn(move || {
        let _ = listener.accept();
    });
    let client = std::net::TcpStream::connect(address).expect("test client must connect");
    std::thread::sleep(std::time::Duration::from_millis(100));

    assert_success(
        &state,
        &["sentinel", "start"],
        &["SENTINEL started and verified.", "Protection state: ACTIVE"],
    );
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_success(
        &state,
        &["sentinel", "stop"],
        &["SENTINEL controlled shutdown verified."],
    );
    drop(client);
    accept_task.join().expect("test accept task must complete");

    let events = fs::read_to_string(state.path.join("events/events.log"))
        .expect("event store must be readable");
    assert!(
        events.contains("network_snapshot"),
        "real network connection must be observed"
    );
    assert!(
        events.contains("network_connection_evaluated"),
        "network policy evaluation must be persisted"
    );
    assert!(
        events.contains("proc_fd_socket_inode_direct_observation"),
        "network socket must be associated with a process through /proc fd evidence"
    );
    assert!(
        events.contains("network_connection_to_process"),
        "network-to-process correlation must be persisted when direct evidence exists"
    );
    assert!(events.contains("pid:") && events.contains("/start:"));
    assert_success(
        &state,
        &["network", "status"],
        &[
            "Network policy version: 1",
            "Network policy rules: 1",
            "Network policy enforcement: no (observation-only)",
        ],
    );
    assert_success(
        &state,
        &["network", "policy", "validate"],
        &[
            "Network policy is valid.",
            "Enforcement: no (observation-only).",
        ],
    );
    assert_success(
        &state,
        &["network", "history", "10"],
        &[
            "Network history:",
            "Type: Network connection",
            "Type: Network policy check",
        ],
    );
}

#[test]
fn real_protected_file_changes_are_detected_and_persisted() {
    let state = TemporaryState::new("file-integrity");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    let protected = state.path.join("protected.conf");
    fs::write(&protected, b"initial").expect("test file must be written");
    let config_path = state.path.join("config/settings.conf");
    let configured = fs::read_to_string(&config_path)
        .expect("configuration must be readable")
        .replace("health_check_interval_ms = 1000", "health_check_interval_ms = 50")
        .replace(
            "protected_paths = /etc/passwd,/etc/shadow,/etc/sudoers,/etc/ssh/sshd_config,/etc/systemd/system",
            &format!("protected_paths = {}", protected.display()),
        );
    fs::write(&config_path, configured).expect("test must configure protected path");
    assert_success(
        &state,
        &["sentinel", "start"],
        &["SENTINEL started and verified.", "Protection state: ACTIVE"],
    );
    std::thread::sleep(std::time::Duration::from_millis(150));
    fs::write(&protected, b"changed").expect("test must change protected file");
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_success(
        &state,
        &["sentinel", "stop"],
        &["SENTINEL controlled shutdown verified."],
    );
    let events = fs::read_to_string(state.path.join("events/events.log"))
        .expect("event store must be readable");
    assert!(events.contains("file_baseline_discovered"));
    assert!(events.contains("file_content_changed"));
    assert!(events.contains("native_inotify_kernel_event"));
    assert!(events.contains("sha256"));
    assert!(events.contains("TIXSEC-FILE-001"));
    assert!(events.contains("rule_matched"));
    assert!(events.contains("detection_supported_by_evidence"));
    assert!(events.contains("correlation_key="));
    assert_success(
        &state,
        &["file", "history", "10"],
        &["File protection history:", "Type: File protection"],
    );
    assert_success(
        &state,
        &["alerts"],
        &[
            "Security alerts:",
            "Protected file changed",
            "Priority: Medium priority",
        ],
    );
    assert_success(
        &state,
        &["rules"],
        &["TIXSEC-FILE-001", "Protected file content changed"],
    );
    assert_success(
        &state,
        &["correlations"],
        &["Category: correlation", "Operation: entities_correlated"],
    );
    let incidents_output = state
        .command(&["incidents"])
        .output()
        .expect("incidents command must execute");
    assert!(incidents_output.status.success());
    let incidents_stdout = String::from_utf8_lossy(&incidents_output.stdout);
    let incident_id = incidents_stdout
        .lines()
        .find_map(|line| {
            line.split_whitespace()
                .next()
                .filter(|token| token.starts_with("INC-"))
        })
        .expect("incident list must contain an incident ID")
        .to_owned();
    assert_success(
        &state,
        &["incident", "show", &incident_id],
        &[
            "Incident:",
            "TIXSEC-FILE-001",
            "Timeline (ordered by event sequence):",
            "Evidence references:",
            "Final investigation status: open",
        ],
    );
    assert_success(
        &state,
        &["incident", "resolve", &incident_id],
        &["status changed to resolved"],
    );
    assert_success(
        &state,
        &["incident", "show", &incident_id],
        &["Final investigation status: resolved"],
    );
    assert_success(
        &state,
        &["evidence", "verify"],
        &[
            "Chain continuity valid: yes",
            "Event match valid: yes",
            "Evidence verification passed.",
        ],
    );
    let export_dir = state.path.join("evidence-export");
    let export_path = export_dir.to_str().expect("export path must be UTF-8");
    assert_success(
        &state,
        &["evidence", "export", export_path],
        &["Evidence export created:", "Exported chain records:"],
    );
    assert_success(
        &state,
        &["evidence", "check-export", export_path],
        &[
            "Export valid: yes",
            "Exported evidence verification passed.",
        ],
    );
    fs::OpenOptions::new()
        .append(true)
        .open(export_dir.join("events.log"))
        .expect("exported event store must be writable")
        .write_all(b"\n")
        .expect("test must tamper exported event store");
    let tampered = state
        .command(&["evidence", "check-export", export_path])
        .output()
        .expect("check-export command must execute");
    assert!(!tampered.status.success());
    assert!(
        String::from_utf8_lossy(&tampered.stderr).contains("exported evidence verification failed")
    );
}

#[test]
fn real_process_lifecycle_changes_are_persisted_with_stable_identity() {
    let state = TemporaryState::new("process-lifecycle");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    let config_path = state.path.join("config/settings.conf");
    let fast = fs::read_to_string(&config_path)
        .expect("configuration must be readable")
        .replace(
            "health_check_interval_ms = 1000",
            "health_check_interval_ms = 50",
        );
    fs::write(&config_path, fast).expect("test must write fast health interval");
    assert_success(
        &state,
        &["sentinel", "start"],
        &["SENTINEL started and verified.", "Protection state: ACTIVE"],
    );
    let mut short_lived = std::process::Command::new("/bin/sleep")
        .arg("0.15")
        .spawn()
        .expect("test must spawn a real process");
    short_lived.wait().expect("test process must exit");
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_success(
        &state,
        &["sentinel", "stop"],
        &["SENTINEL controlled shutdown verified."],
    );
    let events = fs::read_to_string(state.path.join("events/events.log"))
        .expect("event store must be readable");
    assert!(
        events.contains("process_started_observed"),
        "real process appearance must be observed"
    );
    assert!(
        events.contains("process_not_observed"),
        "real process disappearance must be observed without claiming termination proof"
    );
    assert!(
        events.contains("boot:") && events.contains("/start:"),
        "process events must use boot and kernel start-time identity"
    );
    assert_success(
        &state,
        &["process", "history", "10"],
        &["Process history:", "Type: Process activity"],
    );
    assert_success(
        &state,
        &["history", "10"],
        &["| Record", "| Action", "Process started", "/bin/sleep"],
    );
    assert_success(
        &state,
        &["activity", "10"],
        &["Recent activity:", "Process started", "/bin/sleep"],
    );
}

#[test]
fn protected_folder_delete_requires_confirmation_and_owner_authentication() {
    let state = TemporaryState::new("protected-delete");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    let workspace = state.path.join("workspace");
    let create = state
        .command(&["mkdir", "finance"])
        .env("TIXSEC_PROTECTED_DIR", &workspace)
        .output()
        .expect("mkdir command must execute");
    assert!(
        create.status.success(),
        "mkdir failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let create_stdout = String::from_utf8_lossy(&create.stdout);
    assert!(create_stdout.contains("del dir finance"));
    assert!(create_stdout.contains("unlock dir finance"));
    let folder = workspace.join("finance");
    assert!(folder.is_dir());

    let mut wrong_confirmation = state
        .command(&["del", "dir", "finance"])
        .env("TIXSEC_PROTECTED_DIR", &workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("delete command must start");
    wrong_confirmation
        .stdin
        .take()
        .expect("delete command stdin must be available")
        .write_all(b"delete file finance\n")
        .expect("test must write wrong confirmation");
    let wrong = wrong_confirmation
        .wait_with_output()
        .expect("delete command must finish");
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("confirmation did not match"));
    assert!(folder.is_dir());

    let mut no_tty_authentication = state
        .command(&["del", "dir", "finance"])
        .env("TIXSEC_PROTECTED_DIR", &workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("delete command must start");
    no_tty_authentication
        .stdin
        .take()
        .expect("delete command stdin must be available")
        .write_all(b"delete folder finance\n")
        .expect("test must write correct confirmation");
    let unauthenticated = no_tty_authentication
        .wait_with_output()
        .expect("delete command must finish");
    assert!(!unauthenticated.status.success());
    assert!(String::from_utf8_lossy(&unauthenticated.stderr)
        .contains("requires an interactive terminal"));
    assert!(folder.is_dir());
}

#[test]
fn authentication_commands_are_truthful_when_no_events_exist() {
    let state = TemporaryState::new("auth-empty");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    assert_success(
        &state,
        &["auth", "history", "10"],
        &["No sign-in activity recorded yet."],
    );
    assert_success(
        &state,
        &["auth", "investigate"],
        &["No repeated failed-authentication finding at threshold 3 within 300 seconds."],
    );
}

#[test]
fn configured_direct_sshd_log_is_monitored_and_produces_an_incident() {
    let state = TemporaryState::new("auth-direct-log");
    assert_success(&state, &["init"], &["TIXSEC foundation initialized."]);
    let auth_log = state.path.join("auth-demo.log");
    fs::write(&auth_log, "Server listening on 127.0.0.1 port 22222.\n")
        .expect("test authentication log must be created");
    let protected = state.path.join("protected.conf");
    fs::write(&protected, b"baseline").expect("test protected file must be written");
    let config_path = state.path.join("config/settings.conf");
    let configured = fs::read_to_string(&config_path)
        .expect("configuration must be readable")
        .replace("health_check_interval_ms = 1000", "health_check_interval_ms = 50")
        .replace(
            "protected_paths = /etc/passwd,/etc/shadow,/etc/sudoers,/etc/ssh/sshd_config,/etc/systemd/system",
            &format!("protected_paths = {}", protected.display()),
        )
        .replace(
            "authentication_logs = /var/log/auth.log,/var/log/secure",
            &format!("authentication_logs = {}", auth_log.display()),
        );
    fs::write(&config_path, configured).expect("test must configure authentication log");
    assert_success(
        &state,
        &["sentinel", "start"],
        &["SENTINEL started and verified.", "Protection state: ACTIVE"],
    );
    std::thread::sleep(std::time::Duration::from_millis(150));
    let mut log = fs::OpenOptions::new()
        .append(true)
        .open(&auth_log)
        .expect("test authentication log must be appendable");
    for port in [51001u16, 51002, 51003] {
        writeln!(
            log,
            "Failed password for invalid user demo_target from 127.0.0.1 port {port} ssh2"
        )
        .expect("test must append a direct sshd authentication line");
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut detected = false;
    while std::time::Instant::now() < deadline {
        if let Ok(events) = fs::read_to_string(state.path.join("events/events.log")) {
            if events.contains("account:demo_target") && events.contains("TIXSEC-AUTH-001") {
                detected = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_success(
        &state,
        &["sentinel", "stop"],
        &["SENTINEL controlled shutdown verified."],
    );
    assert!(
        detected,
        "configured sshd log must produce authentication detection"
    );
    assert_success(
        &state,
        &["auth", "history", "10"],
        &[
            "Sign-in history:",
            "Sign-in attempt for an unknown account",
            "Account demo_target",
            "Result: Unknown account",
        ],
    );
    assert_success(
        &state,
        &["alerts"],
        &[
            "Security alerts:",
            "Repeated failed sign-in attempts",
            "Priority: High priority",
            "Three or more failed sign-in attempts",
        ],
    );
    assert_success(
        &state,
        &["incidents"],
        &[
            "Repeated failed sign-in attempts",
            "Three or more failed sign-in attempts",
        ],
    );
    let events_before = fs::read_to_string(state.path.join("events/events.log"))
        .expect("event store must be readable before restart");
    let recorded_attempts = events_before
        .matches("Failed password for invalid user demo_target")
        .count();
    assert_eq!(recorded_attempts, 3);
    assert_success(
        &state,
        &["sentinel", "start"],
        &["SENTINEL started and verified."],
    );
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_success(
        &state,
        &["sentinel", "stop"],
        &["SENTINEL controlled shutdown verified."],
    );
    let events_after = fs::read_to_string(state.path.join("events/events.log"))
        .expect("event store must be readable after restart");
    assert_eq!(
        events_after
            .matches("Failed password for invalid user demo_target")
            .count(),
        recorded_attempts,
        "restarting SENTINEL must not replay already-ingested authentication lines"
    );
}

#[test]
fn native_release_package_contains_binary_and_documentation() {
    let state = TemporaryState::new("release-package");
    let output_path = state.path.join("tixsec-release.tar");
    let output_str = output_path.to_str().expect("package path must be UTF-8");
    assert_success(
        &state,
        &["package", output_str],
        &[
            "Release package created:",
            "Included files:",
            "Package SHA-256:",
        ],
    );
    let bytes = fs::read(&output_path).expect("release package must be readable");
    assert!(bytes.len() > 1024);
    assert_eq!(bytes.len() % 512, 0);
    assert_eq!(&bytes[257..263], b"ustar\0");
    assert!(bytes
        .windows(10)
        .any(|window| window == b"README.md\0".as_slice()));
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
