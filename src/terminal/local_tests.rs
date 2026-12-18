use crate::core::config::Config;
use crate::core::detection::RuleSet;
use crate::core::enforcement::EnforcementPolicy;
use crate::core::error::{Error, Result};
use crate::core::events::{EventInput, EventStore};
use crate::core::evidence::verify_store_and_chain;
use crate::core::humanize::{event_description, event_title, result_label, rule_label};
use crate::core::incident::IncidentStore;
use crate::core::lifecycle::Application;
use crate::core::network_policy::NetworkPolicy;
use crate::core::profile::{AdministratorProfile, MachineProfile};
use crate::core::selftest::run_self_tests;
use crate::core::sentinel::SentinelSupervisor;
use crate::core::test_session;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) fn run_test_menu() -> Result<()> {
    print_box(
        "TIXSEC local tests",
        &[
            "1. Check that TIXSEC is installed and working".to_owned(),
            "2. Start a simulated sign-in test".to_owned(),
            "3. Run a simulated protected-file test".to_owned(),
            "4. End the simulated sign-in session (logout)".to_owned(),
            "5. Stop the test session and clear simulated data".to_owned(),
            "6. Show simulated test events and incidents".to_owned(),
        ],
        "36",
    );
    let choice = read_input("Choose 1-6: ")?;
    match choice.as_str() {
        "1" => run_system_test(),
        "2" => run_login_test(),
        "3" => run_file_test(),
        "4" => run_test_logout(),
        "5" => run_test_stop(),
        "6" => run_test_show(),
        _ => Err(Error::invalid_argument("Choose 1, 2, 3, 4, 5, or 6.")),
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
        RuleSet::load(&paths.rules).is_ok(),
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
                "32"
            )
        );
    } else {
        println!(
            "{}",
            style(
                &format!("TIXSEC needs attention. {passed} of {total} checks passed."),
                "31"
            )
        );
    }
    Ok(())
}

pub(super) fn run_login_test() -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    let paths = application.paths().clone();
    let rules = RuleSet::load(&paths.rules).unwrap_or_default();
    let mut session = test_session::start(&paths, "login")?;
    let machine = MachineProfile::load(&paths.profile)?;
    let admin = AdministratorProfile::observe()?;
    let accounts = local_accounts();
    let default_account = admin
        .account_name
        .clone()
        .unwrap_or_else(|| "local user".to_owned());
    let test_code = generate_test_code();
    let mut header = vec![
        "Mode: SIMULATION (temporary test data only)".to_owned(),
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
        format!("Test session: {}", session.session_id),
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
    header.push("No real sign-in is performed and no production records are changed.".to_owned());
    header.push("A 4-digit test code was generated. Type ? to reveal it.".to_owned());
    print_box("TIXSEC  |  Simulated sign-in test", &header, "36");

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
                &format!("Account {account} is not in the local device account list. The simulation will record unknown-account attempts."),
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
        spinner("Checking the simulated local device account...", 6);
        let matched = account_exists && code == test_code;
        let now = unix_now()?;
        if matched {
            let input = EventInput {
                category: "authentication".to_owned(),
                source: "test-session".to_owned(),
                observed_unix: now,
                collected_unix: now,
                quality: "simulated;not_production".to_owned(),
                actor: account.clone(),
                process: "unavailable".to_owned(),
                resource: "test/login".to_owned(),
                operation: "ssh_login_attempt".to_owned(),
                result: "accepted".to_owned(),
                original: format!(
                    "simulated=true; attempt={attempt}; account_exists={account_exists}; source=test-session"
                ),
            };
            test_session::append_event(&paths, input)?;
            session.state = "logged_in".to_owned();
            session.account = account.clone();
            test_session::save(&paths, &session)?;
            print_box(
                "Access confirmed (simulation)",
                &[
                    format!("Account {account} matched the local device profile."),
                    "The simulated sign-in was recorded in the test session only.".to_owned(),
                    "Run 'tixsec test logout' to end the simulated session.".to_owned(),
                    "Run 'tixsec test stop' to clear all simulated data.".to_owned(),
                ],
                "32",
            );
            return Ok(());
        }
        let result = if account_exists {
            "failed"
        } else {
            "invalid_user"
        };
        let input = EventInput {
            category: "authentication".to_owned(),
            source: "test-session".to_owned(),
            observed_unix: now,
            collected_unix: now,
            quality: "simulated;not_production".to_owned(),
            actor: account.clone(),
            process: "unavailable".to_owned(),
            resource: "test/login".to_owned(),
            operation: "ssh_login_attempt".to_owned(),
            result: result.to_owned(),
            original: format!(
                "simulated=true; attempt={attempt}; account_exists={account_exists}; source=test-session"
            ),
        };
        let detections = test_session::append_and_evaluate(&paths, input, &rules)?;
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
            }
        }
        if !detections.is_empty() {
            let incidents = IncidentStore::new(&test_session::session_dir(&paths))
                .list()
                .unwrap_or_default();
            let incident_line = incidents
                .last()
                .map(|incident| format!("Incident: {} (simulation)", incident.incident_id))
                .unwrap_or_else(|| "Incident: simulation alert".to_owned());
            print_box(
                "Security alert raised (simulation)",
                &[
                    "Alert: Repeated failed sign-in attempts".to_owned(),
                    format!("Account: {account}"),
                    incident_line,
                    "Review with: tixsec test show  |  Clear with: tixsec test stop".to_owned(),
                    "Production records were not changed.".to_owned(),
                ],
                "31",
            );
        }
    }
    Ok(())
}

pub(super) fn run_file_test() -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    let paths = application.paths().clone();
    let rules = RuleSet::load(&paths.rules).unwrap_or_default();
    let session = test_session::start(&paths, "file")?;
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
        "TIXSEC file protection simulation\nCreated: {}\nStatus: initial content\n",
        unix_now()?
    );
    fs::write(&file, initial_content.as_bytes())
        .map_err(|error| Error::io("failed to create the test file", error))?;
    print_box(
        "TIXSEC  |  Simulated protected-file test",
        &[
            "Mode: SIMULATION (temporary test data only)".to_owned(),
            format!("Folder: {}", folder.display()),
            format!("File: {}", file.display()),
            format!("Test session: {}", session.session_id),
            "Safe test: touches only this temporary file and the test session.".to_owned(),
        ],
        "36",
    );
    println!("  {} Created the test file.", style("1/4", "36"));
    let initial_hash = fs::read(&file)
        .map(|bytes| crate::core::sha256::sha256_hex(&bytes))
        .unwrap_or_else(|_| "unavailable".to_owned());
    let now = unix_now()?;
    let resource = file.display().to_string();
    test_session::append_event(
        &paths,
        EventInput {
            category: "file_integrity".to_owned(),
            source: "test-session".to_owned(),
            observed_unix: now,
            collected_unix: now,
            quality: "simulated;not_production".to_owned(),
            actor: "test-session".to_owned(),
            process: "unavailable".to_owned(),
            resource: resource.clone(),
            operation: "file_baseline_discovered".to_owned(),
            result: "observed".to_owned(),
            original: format!(
                "simulated=true; sha256={initial_hash}; size={}",
                initial_content.len()
            ),
        },
    )?;
    println!(
        "  {} Read back and recorded the simulated baseline.",
        style("2/4", "36")
    );
    let flagged = format!(
        "\nFLAGGED TEST CONTENT\nUnauthorized access attempt marker\nUpdated: {}\n",
        unix_now()?
    );
    let mut handle = fs::OpenOptions::new()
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
        style("3/4", "36")
    );
    let changed_now = unix_now()?;
    let detections = test_session::append_and_evaluate(
        &paths,
        EventInput {
            category: "file_integrity".to_owned(),
            source: "test-session".to_owned(),
            observed_unix: changed_now,
            collected_unix: changed_now,
            quality: "simulated;not_production".to_owned(),
            actor: "test-session".to_owned(),
            process: "unavailable".to_owned(),
            resource: resource.clone(),
            operation: "file_content_changed".to_owned(),
            result: "observed".to_owned(),
            original: "simulated=true; reason=simulated content change".to_owned(),
        },
        &rules,
    )?;
    let _ = test_session::append_event(
        &paths,
        EventInput {
            category: "file_integrity".to_owned(),
            source: "test-session".to_owned(),
            observed_unix: changed_now,
            collected_unix: changed_now,
            quality: "simulated;not_production".to_owned(),
            actor: "test-session".to_owned(),
            process: "unavailable".to_owned(),
            resource: resource.clone(),
            operation: "file_delete_event_observed".to_owned(),
            result: "observed".to_owned(),
            original: "simulated=true; reason=simulated deletion".to_owned(),
        },
    )?;
    fs::remove_file(&file).map_err(|error| Error::io("failed to delete the test file", error))?;
    let _ = fs::remove_dir_all(&folder);
    println!("  {} Deleted the temporary test file.", style("4/4", "36"));
    let incident_line = if detections.is_empty() {
        "No detection was raised.".to_owned()
    } else {
        let incidents = IncidentStore::new(&test_session::session_dir(&paths))
            .list()
            .unwrap_or_default();
        incidents
            .last()
            .map(|incident| {
                format!(
                    "Alert: {} | Incident: {} (simulation)",
                    rule_label(&incident.rule_id),
                    incident.incident_id
                )
            })
            .unwrap_or_else(|| "Alert raised (simulation)".to_owned())
    };
    print_box(
        "File change detected (simulation)",
        &[
            incident_line,
            "Recorded in the test session only.".to_owned(),
            "Review with: tixsec test show  |  Clear with: tixsec test stop".to_owned(),
            "Production records were not changed.".to_owned(),
        ],
        "32",
    );
    Ok(())
}

pub(super) fn run_test_logout() -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    let paths = application.paths().clone();
    let session = test_session::logout(&paths)?;
    println!(
        "{}",
        style(
            &format!(
                "Simulated sign-in session ended. Session: {}",
                session.session_id
            ),
            "32"
        )
    );
    println!("Run 'tixsec test stop' to clear the simulated session data.");
    Ok(())
}

pub(super) fn run_test_stop() -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    let paths = application.paths().clone();
    if !test_session::stop(&paths)? {
        return Err(Error::invalid_argument("no test session is active"));
    }
    println!(
        "{}",
        style(
            "Test session stopped and all simulated data cleared. Production records were not changed.",
            "32"
        )
    );
    Ok(())
}

pub(super) fn run_test_show() -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    let paths = application.paths().clone();
    let Some(session) = test_session::load(&paths)? else {
        println!("No test session is active.");
        return Ok(());
    };
    println!("Test session: {}", session.session_id);
    println!(
        "Mode: {}  |  State: {}  |  Started: {}",
        session.mode, session.state, session.started_unix
    );
    if !session.account.is_empty() {
        println!("Simulated account: {}", session.account);
    }
    println!("Simulated events (never stored in production records):");
    let store = EventStore::open_query(&test_session::events_path(&paths));
    let records = store.read_recent(1_048_576).unwrap_or_default();
    if records.is_empty() {
        println!("  No simulated events recorded yet.");
    } else {
        for record in &records {
            let title = event_title(&record.category, &record.operation, &record.result);
            let description = event_description(
                &record.category,
                &record.operation,
                &record.result,
                &record.actor,
                &record.resource,
                &record.original,
            );
            println!(
                "  #{}  {}  {} [{}]",
                record.sequence,
                title,
                result_label(&record.result),
                record.category
            );
            println!("      {description}");
        }
    }
    let incidents = IncidentStore::new(&test_session::session_dir(&paths))
        .list()
        .unwrap_or_default();
    if incidents.is_empty() {
        println!("Simulated incidents: none.");
    } else {
        println!("Simulated incidents:");
        for incident in incidents {
            println!(
                "  {}  {}  {}  [{}]  {}",
                incident.incident_id,
                rule_label(&incident.rule_id),
                result_label(&incident.severity),
                result_label(incident.status.label()),
                incident.summary
            );
        }
    }
    println!("Clear with: tixsec test stop");
    Ok(())
}

struct TempDirGuard {
    path: PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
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
