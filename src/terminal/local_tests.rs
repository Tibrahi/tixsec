use crate::core::config::Config;
use crate::core::enforcement::EnforcementPolicy;
use crate::core::error::{Error, Result};
use crate::core::events::EventStore;
use crate::core::evidence::verify_store_and_chain;
use crate::core::incident::IncidentStore;
use crate::core::lifecycle::Application;
use crate::core::network_policy::NetworkPolicy;
use crate::core::profile::{AdministratorProfile, MachineProfile};
use crate::core::selftest::run_self_tests;
use crate::core::sentinel::SentinelSupervisor;
use crate::core::storage::{write_private_atomic, StatePaths};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(super) fn run_test_menu() -> Result<()> {
    print_box(
        "TIXSEC local tests",
        &[
            "1. Check that TIXSEC is installed and working".to_owned(),
            "2. Test a device sign-in".to_owned(),
            "3. Test protected file changes".to_owned(),
        ],
        "36",
    );
    let choice = read_input("Choose 1-3: ")?;
    match choice.as_str() {
        "1" => run_system_test(),
        "2" => run_login_test(),
        "3" => run_file_test(),
        _ => Err(Error::invalid_argument("Choose 1, 2, or 3.")),
    }
}

pub(super) fn run_system_test() -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    let paths = application.paths().clone();
    let mut passed = 0usize;
    let mut total = 0usize;
    print_box(
        "TIXSEC system check",
        &["Checking installation, protection, records, and self-tests.".to_owned()],
        "36",
    );
    let mut check = |label: &str, ok: bool, detail: &str| {
        total += 1;
        if ok {
            passed += 1;
            println!("  {}  {} - {}", style("PASS", "32"), label, detail);
        } else {
            println!("  {}  {} - {}", style("FAIL", "31"), label, detail);
        }
    };
    let state_ok = fs::metadata(&paths.root)
        .map(|metadata| metadata.is_dir())
        .unwrap_or(false);
    check("Installation folder", state_ok, "local state is available");
    check(
        "Configuration",
        Config::load(&paths.config).is_ok(),
        "settings are readable and valid",
    );
    check(
        "Device profile",
        MachineProfile::load(&paths.profile).is_ok(),
        "profile is readable and valid",
    );
    check(
        "Security rules",
        crate::core::detection::RuleSet::load(&paths.rules).is_ok(),
        "detection rules are loaded",
    );
    check(
        "Network policy",
        NetworkPolicy::load(&paths.network_policy).is_ok(),
        "network policy is loaded",
    );
    check(
        "Protection policy",
        EnforcementPolicy::load(&paths.root.join("config/enforcement.conf")).is_ok(),
        "protection action policy is loaded",
    );
    let event_ok = EventStore::verify_read_only(&paths.events)
        .map(|status| status.valid)
        .unwrap_or(false);
    check("Activity record", event_ok, "recorded activity is intact");
    let evidence_ok = verify_store_and_chain(&paths.events, &paths.evidence_chain)
        .map(|report| report.valid())
        .unwrap_or(false);
    check(
        "Evidence record",
        evidence_ok,
        "evidence chain matches recorded activity",
    );
    let sentinel = SentinelSupervisor::observe(&paths)?;
    check(
        "Background protection",
        sentinel.running,
        if sentinel.running {
            "SENTINEL is running"
        } else {
            "SENTINEL is not running"
        },
    );
    let self_tests = run_self_tests()?;
    let self_ok = self_tests.iter().all(|result| result.passed);
    check(
        "Internal self-tests",
        self_ok,
        "internal security checks completed",
    );
    println!("------------------------------------------------------------");
    if passed == total {
        println!(
            "{}",
            style(
                &format!("TIXSEC is working normally. {passed} of {total} checks passed."),
                "1;32"
            )
        );
        Ok(())
    } else {
        println!(
            "{}",
            style(
                &format!(
                    "TIXSEC found {} problem(s). {passed} of {total} checks passed.",
                    total - passed
                ),
                "1;31"
            )
        );
        Err(Error::lifecycle(
            "TIXSEC system check found problems. Review the failed checks above.",
        ))
    }
}

pub(super) fn run_login_test() -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    let paths = application.paths().clone();
    ensure_engine_running_for_test(&paths)?;
    let machine = MachineProfile::load(&paths.profile)?;
    let admin = AdministratorProfile::observe()?;
    let accounts = local_accounts();
    let default_account = admin
        .account_name
        .clone()
        .unwrap_or_else(|| "local user".to_owned());
    let test_code = generate_test_code();
    let test_log =
        std::env::temp_dir().join(format!("tixsec-login-test-{}.log", std::process::id()));
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&test_log)
        .map_err(|error| Error::io("failed to create the sign-in test record", error))?;
    let _log_guard = TempFileGuard {
        path: test_log.clone(),
    };
    let config_guard = TemporaryConfig::add_path(&paths.config, "authentication_logs", &test_log)?;
    let before_incidents = incident_ids(&paths.root)?;
    let mut header = vec![
        format!(
            "Computer: {}  |  {}",
            machine.hostname, machine.operating_system_version
        ),
        format!(
            "Current account: {} ({})",
            default_account,
            if admin.privileged {
                "Administrator"
            } else {
                "Local user"
            }
        ),
    ];
    if !accounts.is_empty() {
        let list = accounts
            .iter()
            .take(5)
            .map(|(name, uid, _, _)| format!("{name} ({uid})"))
            .collect::<Vec<_>>()
            .join(", ");
        header.push(format!("Local accounts: {list}"));
    }
    header.push("Safe test: does not sign you out or use your real password.".to_owned());
    header.push("A 4-digit test code was generated. Type ? to reveal it.".to_owned());
    print_box("TIXSEC  |  Device sign-in test", &header, "36");
    wait_for_authentication_source(&paths, &test_log, Duration::from_secs(6))?;

    let account_input = read_input(&format!("Local account [{default_account}]: "))?;
    let account = if account_input.is_empty() {
        default_account.clone()
    } else {
        account_input
    };
    let account_exists =
        accounts.iter().any(|(name, _, _, _)| name == &account) || account == default_account;
    if !account_exists {
        println!(
            "{}",
            style(
                &format!("Account {account} is not in the local device account list. The test will record unknown-account attempts."),
                "33"
            )
        );
    }

    for attempt in 1..=3 {
        let mut code = String::new();
        if account_exists {
            loop {
                let input = read_input("Test code (type ? to reveal): ")?;
                if input == "?" {
                    println!(
                        "The test code for this session is: {}",
                        style(&test_code, "1;33")
                    );
                    continue;
                }
                code = input;
                break;
            }
        }
        spinner("Checking the local device account and test code...", 8);
        let matched = account_exists && code == test_code;
        let before_sequence = latest_event_sequence(&paths);
        if matched {
            append_login_line(&test_log, &account, true, attempt, true)?;
            wait_for_auth_event(
                &paths,
                before_sequence,
                true,
                Duration::from_secs(8),
                "TIXSEC matched the test sign-in but did not record it in time.",
            )?;
            print_box(
                "Access confirmed",
                &[
                    format!("Account {account} matched the local device profile."),
                    "TIXSEC recorded this test sign-in as successful.".to_owned(),
                ],
                "32",
            );
            config_guard.restore()?;
            return Ok(());
        }
        append_login_line(&test_log, &account, account_exists, attempt, false)?;
        let _ = wait_for_auth_event(
            &paths,
            before_sequence,
            false,
            Duration::from_secs(6),
            "TIXSEC did not record the failed sign-in attempt in time.",
        );
        match attempt {
            1 => {
                print_box(
                    "Attempt 1 of 3 - not confirmed",
                    &[
                        "The account name and test code did not match.".to_owned(),
                        "Check the details and try again.".to_owned(),
                    ],
                    "33",
                );
            }
            2 => {
                print_box(
                    "Attempt 2 of 3 - still not confirmed",
                    &[
                        "One more failed attempt will trigger TIXSEC's automatic response."
                            .to_owned(),
                    ],
                    "33",
                );
            }
            _ => {
                print_box(
                    "Attempt 3 of 3 - TIXSEC reaction triggered",
                    &["The repeated failed sign-in pattern is being assessed.".to_owned()],
                    "31",
                );
                match wait_for_incident(
                    &paths,
                    "TIXSEC-AUTH-001",
                    &before_incidents,
                    Duration::from_secs(6),
                ) {
                    Ok(incident_id) => {
                        print_box(
                            "Security alert raised",
                            &[
                                "Alert: Repeated failed sign-in attempts".to_owned(),
                                format!("Account: {account}"),
                                format!("Incident: {incident_id} (Open)"),
                                "Review with: tixsec alerts  or  tixsec incidents".to_owned(),
                            ],
                            "31",
                        );
                    }
                    Err(_) => {
                        println!(
                            "{}",
                            style(
                                "TIXSEC did not finish processing the test within 6 seconds. Run 'tixsec check' to inspect monitoring.",
                                "33"
                            )
                        );
                    }
                }
            }
        }
    }
    config_guard.restore()?;
    Ok(())
}

pub(super) fn run_file_test() -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    let paths = application.paths().clone();
    ensure_engine_running_for_test(&paths)?;
    let base = match std::env::var_os("TIXSEC_TEST_DIR") {
        Some(value) => {
            let path = PathBuf::from(value);
            if path.is_absolute() {
                path
            } else {
                std::env::current_dir()
                    .map_err(|error| Error::io("failed to resolve the current folder", error))?
                    .join(path)
            }
        }
        None => std::env::temp_dir(),
    };
    let folder = base.join(format!("tixsec-file-test-{}", std::process::id()));
    fs::create_dir_all(&folder)
        .map_err(|error| Error::io("failed to create the test folder", error))?;
    let _folder_guard = TempDirGuard {
        path: folder.clone(),
    };
    let name_input = read_input("File name [security-note.txt]: ")?;
    let name = if name_input.is_empty() {
        "security-note.txt".to_owned()
    } else {
        name_input
    };
    if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(Error::invalid_argument(
            "Use a simple file name without folders.",
        ));
    }
    let file = folder.join(&name);
    let initial_content = format!(
        "TIXSEC file protection test\nCreated: {}\nStatus: initial content\n",
        unix_now()?
    );
    fs::write(&file, initial_content.as_bytes())
        .map_err(|error| Error::io("failed to create the test file", error))?;
    let config_guard = TemporaryConfig::add_path(&paths.config, "protected_paths", &folder)?;
    let before_incidents = incident_ids(&paths.root)?;
    print_box(
        "TIXSEC  |  Protected file test",
        &[
            format!("Folder: {}", folder.display()),
            format!("File: {}", file.display()),
            "Safe test: creates, reads, updates, and deletes only this test file.".to_owned(),
        ],
        "36",
    );
    println!("  {} Created the test file.", style("1/5", "36"));
    println!(
        "  {} Read back: {}",
        style("2/5", "36"),
        initial_content.trim()
    );
    wait_for_file_event(
        &paths,
        &file,
        "file_baseline_discovered",
        "TIXSEC did not start watching the test file in time.",
        Duration::from_secs(6),
    )?;
    println!("  {} TIXSEC is watching the test file.", style("3/5", "36"));
    let flagged = format!(
        "\nFLAGGED TEST CONTENT\nUnauthorized access attempt marker\nUpdated: {}\n",
        unix_now()?
    );
    let mut handle = OpenOptions::new()
        .append(true)
        .open(&file)
        .map_err(|error| Error::io("failed to open the test file for update", error))?;
    handle
        .write_all(flagged.as_bytes())
        .map_err(|error| Error::io("failed to update the test file", error))?;
    handle
        .flush()
        .map_err(|error| Error::io("failed to save the test file update", error))?;
    println!(
        "  {} Updated the file with flagged test content.",
        style("4/5", "36")
    );
    wait_for_file_event(
        &paths,
        &file,
        "file_content_changed",
        "TIXSEC did not notice the file change in time.",
        Duration::from_secs(6),
    )?;
    let incident_id = wait_for_incident(
        &paths,
        "TIXSEC-FILE-001",
        &before_incidents,
        Duration::from_secs(6),
    )?;
    print_box(
        "File change detected",
        &[
            format!("File: {}", file.display()),
            "TIXSEC noticed the content change and raised a security alert.".to_owned(),
            format!("Incident: {incident_id} (Open)"),
            "Review with: tixsec alerts  or  tixsec incidents".to_owned(),
        ],
        "32",
    );
    fs::remove_file(&file).map_err(|error| Error::io("failed to delete the test file", error))?;
    fs::remove_dir_all(&folder)
        .map_err(|error| Error::io("failed to delete the test folder", error))?;
    config_guard.restore()?;
    println!("  {} Deleted the test file and folder.", style("5/5", "36"));
    Ok(())
}

struct TemporaryConfig {
    path: PathBuf,
    original: String,
}

impl TemporaryConfig {
    fn add_path(path: &Path, field: &str, extra: &Path) -> Result<Self> {
        let original = fs::read_to_string(path)
            .map_err(|error| Error::io("failed to read the local settings", error))?;
        let mut config = Config::load(path)?;
        let list = match field {
            "protected_paths" => &mut config.protected_paths,
            "authentication_logs" => &mut config.authentication_logs,
            _ => {
                return Err(Error::invalid_argument(
                    "unsupported temporary test setting",
                ))
            }
        };
        if !list.iter().any(|existing| existing == extra) {
            list.push(extra.to_path_buf());
        }
        config.validate()?;
        write_private_atomic(path, &config.render())?;
        Ok(TemporaryConfig {
            path: path.to_path_buf(),
            original,
        })
    }

    fn restore(&self) -> Result<()> {
        write_private_atomic(&self.path, &self.original)
    }
}

impl Drop for TemporaryConfig {
    fn drop(&mut self) {
        let _ = write_private_atomic(&self.path, &self.original);
    }
}

struct TempFileGuard {
    path: PathBuf,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn ensure_engine_running_for_test(paths: &StatePaths) -> Result<()> {
    if SentinelSupervisor::observe(paths)?.running {
        return Ok(());
    }
    println!(
        "{}",
        style("Starting background protection for this test...", "36")
    );
    SentinelSupervisor::start(paths)?;
    println!("{}", style("Background protection is running.", "32"));
    Ok(())
}

fn local_accounts() -> Vec<(String, u32, String, String)> {
    let Ok(text) = fs::read_to_string("/etc/passwd") else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| {
            let fields = line.split(':').collect::<Vec<_>>();
            if fields.len() < 7 {
                return None;
            }
            let uid = fields[2].parse::<u32>().ok()?;
            if uid < 1000 || fields[0] == "nobody" {
                return None;
            }
            Some((
                fields[0].to_owned(),
                uid,
                fields[5].to_owned(),
                fields[6].to_owned(),
            ))
        })
        .collect()
}

fn append_login_line(
    path: &Path,
    account: &str,
    account_exists: bool,
    attempt: usize,
    success: bool,
) -> Result<()> {
    let line = if success {
        format!(
            "Accepted password for {account} from 127.0.0.1 port {} ssh2\n",
            52000 + attempt
        )
    } else if account_exists {
        format!(
            "Failed password for {account} from 127.0.0.1 port {} ssh2\n",
            52000 + attempt
        )
    } else {
        format!(
            "Failed password for invalid user {account} from 127.0.0.1 port {} ssh2\n",
            52000 + attempt
        )
    };
    let mut file = OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(|error| Error::io("failed to append the sign-in test record", error))?;
    file.write_all(line.as_bytes())
        .map_err(|error| Error::io("failed to write the sign-in test record", error))?;
    file.flush()
        .map_err(|error| Error::io("failed to save the sign-in test record", error))
}

fn wait_for_authentication_source(
    paths: &StatePaths,
    test_log: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let needle = test_log.to_string_lossy();
    loop {
        if let Ok(status) = SentinelSupervisor::observe(paths) {
            if status.collectors.iter().any(|collector| {
                collector.id == "authentication" && collector.source.contains(needle.as_ref())
            }) {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(Error::lifecycle(
                "TIXSEC did not begin watching the sign-in test record in time.",
            ));
        }
        sleep(Duration::from_millis(150));
    }
}

fn latest_event_sequence(paths: &StatePaths) -> u64 {
    Some(EventStore::open_query(&paths.events))
        .and_then(|store| store.read_recent(262_144).ok())
        .and_then(|records| records.last().map(|record| record.sequence))
        .unwrap_or(0)
}

fn wait_for_auth_event(
    paths: &StatePaths,
    after_sequence: u64,
    success: bool,
    timeout: Duration,
    failure_message: &str,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let store = EventStore::open_query(&paths.events);
        if let Ok(records) = store.read_recent(1_000_000) {
            if records.iter().any(|record| {
                record.sequence > after_sequence
                    && record.category == "authentication"
                    && ((record.result == "success") == success)
            }) {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(Error::lifecycle(failure_message));
        }
        sleep(Duration::from_millis(200));
    }
}

fn wait_for_file_event(
    paths: &StatePaths,
    file: &Path,
    operation: &str,
    failure_message: &str,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let needle = file.to_string_lossy();
    loop {
        let store = EventStore::open_query(&paths.events);
        if let Ok(records) = store.read_recent(1_000_000) {
            if records.iter().any(|record| {
                record.category == "file_integrity"
                    && record.operation == operation
                    && record.resource == needle
            }) {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(Error::lifecycle(failure_message));
        }
        sleep(Duration::from_millis(200));
    }
}

fn incident_ids(root: &Path) -> Result<HashSet<String>> {
    Ok(IncidentStore::new(root)
        .list()?
        .into_iter()
        .map(|incident| incident.incident_id)
        .collect())
}

fn wait_for_incident(
    paths: &StatePaths,
    rule_id: &str,
    before: &HashSet<String>,
    timeout: Duration,
) -> Result<String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(incidents) = IncidentStore::new(&paths.root).list() {
            if let Some(incident) = incidents.into_iter().find(|incident| {
                incident.rule_id == rule_id && !before.contains(&incident.incident_id)
            }) {
                return Ok(incident.incident_id);
            }
        }
        if Instant::now() >= deadline {
            return Err(Error::lifecycle("TIXSEC did not open an incident in time."));
        }
        sleep(Duration::from_millis(200));
    }
}

fn generate_test_code() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let value = ((nanos ^ ((std::process::id() as u128) << 16)) % 9000) + 1000;
    value.to_string()
}

fn read_input(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout()
        .flush()
        .map_err(|error| Error::io("failed to show the test prompt", error))?;
    let mut input = String::new();
    let read = io::stdin()
        .read_line(&mut input)
        .map_err(|error| Error::io("failed to read the test response", error))?;
    if read == 0 {
        return Err(Error::invalid_argument(
            "Input ended before a response was received.",
        ));
    }
    Ok(input.trim().to_owned())
}

fn colors_enabled() -> bool {
    io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn style(text: &str, code: &str) -> String {
    if colors_enabled() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

fn spinner(label: &str, steps: usize) {
    if !colors_enabled() {
        println!("{label}");
        return;
    }
    let frames = ["|", "/", "-", "\\"];
    for step in 0..steps.max(1) {
        print!(
            "\r\x1b[2K{} {}",
            style(frames[step % frames.len()], "36"),
            label
        );
        let _ = io::stdout().flush();
        sleep(Duration::from_millis(80));
    }
    print!("\r\x1b[2K");
    let _ = io::stdout().flush();
}

fn print_box(title: &str, lines: &[String], color: &str) {
    let inner = 72usize;
    let border = "─".repeat(inner + 2);
    println!("{}", style(&format!("╭{border}╮"), color));
    let title_text = format!(" {title}");
    let padding = inner.saturating_sub(title_text.chars().count());
    println!(
        "{} {}{} {}",
        style("│", color),
        style(&title_text, &format!("1;{color}")),
        " ".repeat(padding),
        style("│", color)
    );
    println!("{}", style(&format!("├{border}┤"), color));
    for line in lines {
        let truncated = if line.chars().count() > inner {
            line.chars().take(inner).collect::<String>()
        } else {
            line.clone()
        };
        let padding = inner.saturating_sub(truncated.chars().count());
        println!(
            "{} {}{} {}",
            style("│", color),
            truncated,
            " ".repeat(padding),
            style("│", color)
        );
    }
    println!("{}", style(&format!("╰{border}╯"), color));
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::lifecycle("The system clock is before the Unix epoch."))
}
