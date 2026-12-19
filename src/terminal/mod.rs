use crate::core::attempts::{detect_changing_usernames, ingest_from_events, load_attempts};
use crate::core::auth::investigate_failed_authentication;
use crate::core::backup;
use crate::core::baselines;
use crate::core::config::Config;
use crate::core::detection::RuleSet;
use crate::core::enforcement::{EnforcementManager, EnforcementPolicy};
use crate::core::error::{Error, Result};
use crate::core::evaluation;
use crate::core::events::{render_event_summary, EventRecord, EventStore};
use crate::core::evidence::{verify_store_and_chain, EvidenceExporter};
use crate::core::file_inspection::{
    bad_hashes_path, inspect_directory, inspect_file, load_bad_hashes,
};
use crate::core::gates;
use crate::core::humanize::{
    actor_label, category_label, collector_label, confidence_label, event_description, event_title,
    gap_label, is_activity_feed_event, operation_label, process_label, resource_label,
    result_label, rule_label, rule_reason, source_label,
};
use crate::core::incident::{
    reconstruct_incident, render_incident_report, IncidentStatus, IncidentStore,
};
use crate::core::lifecycle::{Application, ProtectionState};
use crate::core::maintenance::{compact_retention, store_statuses};
#[cfg(target_os = "linux")]
use crate::core::network_block;
use crate::core::network_policy::NetworkPolicy;
use crate::core::operator_auth;
use crate::core::profile::{AdministratorProfile, MachineProfile, PRODUCT_NAME, PRODUCT_VERSION};
use crate::core::protected_workspace;
use crate::core::recovery;
use crate::core::release::{create_package, default_package_path};
use crate::core::sentinel::{SentinelEngine, SentinelSupervisor};
#[cfg(target_os = "linux")]
use crate::core::service::ServiceManager;
use crate::core::storage::{current_effective_uid, SYSTEM_STATE_ROOT};
use crate::core::subsystem::SubsystemState;
use std::io::Write;
use std::path::Path;

mod local_tests;

const USAGE: &str = "TIXSEC — simple commands

System installation (recommended):
  sudo tixsec install       Install or update TIXSEC system-wide
  sudo tixsec update        Download and install the latest release
  tixsec update --check     Check for a newer published release
  sudo tixsec uninstall     Remove TIXSEC system-wide

Local development:
  tixsec setup              Initialize and start TIXSEC locally

Everyday use:
  tixsec status             Short status
  tixsec collectors         Collector health
  tixsec gaps               Monitoring gaps
  tixsec doctor             Full local diagnostics
  tixsec selftest           Run non-destructive internal security self-tests
  tixsec maintenance        Storage and maintenance view
  tixsec maintenance compact --yes
  tixsec protect            Protection status and baselines
  tixsec protect auth on|off Require native OS authentication for sensitive actions
  tixsec operator verify    Verify the current operator through native OS authentication
  tixsec protect baseline add <path>
  tixsec protect baseline verify
  tixsec protect startup baseline
  tixsec protect network baseline
  tixsec protect backup add <name> <manifest>
  tixsec protect backup verify [name]
  tixsec protect scan <path>
  tixsec protect gates      Detailed ACTIVE/DEGRADED gate report
  sudo /usr/local/bin/tixsec mkdir <name>
                            Create a protected system-wide folder (local: tixsec mkdir <name>)
  tixsec mkfile <name>      Create a protected file under TixSec control
  sudo /usr/local/bin/tixsec del dir <name>
                            Delete a TIXSEC-created folder after exact confirmation and owner authentication
  sudo /usr/local/bin/tixsec unlock dir <name>
                            Clear a TIXSEC folder lock after owner authentication
  sudo tixsec reset --yes   Clear events, evidence, incidents, and attempts
  tixsec platform           Platform and native capability status
  tixsec monitor            Monitoring status and gaps
  tixsec attempts [count]   Sign-in attempt history and patterns
  tixsec logs [count]       Plain-language security records
  tixsec block <ip> --yes   Apply a verified reversible network block
  tixsec unblock <ip> --yes Remove a network block
  tixsec network blocks     List active network blocks
  tixsec network devices    Show passive network device discovery
  tixsec gui                Open native graphical dashboard
  tixsec dashboard          Clean terminal dashboard view
  tixsec activity           Recent security activity
  tixsec alerts             Recent detections/alerts
  tixsec contain <identity> --yes
  tixsec release <identity> --yes
  tixsec enforcement        List enforcement audit history
  tixsec evidence verify    Verify SHA-256 evidence chain
  tixsec evidence export <dir>
  tixsec evidence check-export <dir>
  tixsec incidents          List reconstructed incidents
  tixsec incident show <id> Show incident report
  tixsec incident investigate <id>
  tixsec incident resolve <id>
  tixsec incident close <id>
  tixsec correlations       Show evidence-backed relationships
  tixsec rules              Show deterministic detection rules
  tixsec rules validate     Validate detection rules
  tixsec check              Health and evidence check
  tixsec menu               Interactive menu

System packaging:
  tixsec package [file.tar] Create a native release archive

Local tests (simulation uses temporary storage only):
  tixsec test               Choose a local test
  tixsec test system        Check that TIXSEC is installed and working
  tixsec test login         Start a simulated sign-in test without signing out
  tixsec test file          Run a simulated protected file test
  tixsec test evaluate      Run the deterministic protection evaluation suite
  tixsec test logout        End the simulated sign-in session
  tixsec test stop          Stop the test session and clear simulated data
  tixsec test show          Show simulated test events and incidents

Advanced commands:
  tixsec details            Full technical status
  tixsec events status
  tixsec events verify
  tixsec events tail <count>
  tixsec network status
  tixsec network policy show
  tixsec network policy validate
  tixsec network history <count>
  tixsec file history <count>
  tixsec process history <count>
  tixsec process ancestry <identity>
  tixsec auth history <count>
  tixsec auth investigate [threshold]
  tixsec service unit-preview
  tixsec service status
  tixsec service install [--replace]
  tixsec service uninstall

Notes:
  `gui` opens the native graphical dashboard. `dashboard` is the terminal view.
  Protection reports ACTIVE when all mandatory gates pass; otherwise DEGRADED.
  If sudo cannot find `tixsec`, use the installed path: sudo /usr/local/bin/tixsec <command>.";

pub fn run(arguments: &[String]) -> Result<u8> {
    if arguments.len() > 5 {
        return Err(Error::invalid_argument("too many arguments"));
    }
    let command = arguments.first().map(String::as_str).unwrap_or("help");
    let result = match command {
        "help" | "--help" | "-h" if arguments.len() == 1 => {
            println!("{USAGE}");
            0
        }
        "version" | "--version" if arguments.len() == 1 => {
            println!("{PRODUCT_NAME} {PRODUCT_VERSION}");
            0
        }
        "gui" | "desktop" if arguments.len() == 1 => {
            crate::gui::run()?;
            0
        }
        "setup" if arguments.len() == 1 => {
            setup_local_tixsec()?;
            0
        }
        "start" if arguments.len() == 1 => {
            start_sentinel()?;
            0
        }
        "stop" if arguments.len() == 1 => {
            stop_sentinel()?;
            0
        }
        "restart" if arguments.len() == 1 => {
            stop_sentinel()?;
            start_sentinel()?;
            0
        }
        "uninstall" | "remove" if arguments.len() == 1 => {
            #[cfg(target_os = "linux")]
            {
                let uid = current_effective_uid()?;
                if uid == Some(0) {
                    uninstall_system_tixsec()?;
                } else if std::env::var_os("TIXSEC_STATE_DIR").is_none()
                    && Path::new("/etc/systemd/system/tixsec-sentinel.service").exists()
                {
                    return Err(Error::permission(
                        "TIXSEC is installed system-wide; run 'sudo /usr/local/bin/tixsec uninstall' to remove it",
                    ));
                } else {
                    uninstall_local_tixsec()?;
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                uninstall_local_tixsec()?;
            }
            0
        }
        "dashboard" | "view" if arguments.len() == 1 => {
            print_dashboard()?;
            0
        }
        "activity" if arguments.len() == 1 => {
            print_activity(20)?;
            0
        }
        "activity" if arguments.len() == 2 => {
            let count = arguments[1].parse::<usize>().map_err(|_| {
                Error::invalid_argument("activity count must be a positive integer")
            })?;
            if count == 0 || count > 1000 {
                return Err(Error::invalid_argument(
                    "activity count must be between 1 and 1000",
                ));
            }
            print_activity(count)?;
            0
        }
        "history" if arguments.len() == 1 => {
            print_history(20)?;
            0
        }
        "history" if arguments.len() == 2 => {
            let count = arguments[1]
                .parse::<usize>()
                .map_err(|_| Error::invalid_argument("history count must be a positive integer"))?;
            if count == 0 || count > 1000 {
                return Err(Error::invalid_argument(
                    "history count must be between 1 and 1000",
                ));
            }
            print_history(count)?;
            0
        }
        "test" if arguments.len() == 1 => {
            local_tests::run_test_menu()?;
            0
        }
        "test" if arguments.len() == 2 && arguments[1] == "system" => {
            local_tests::run_system_test()?;
            0
        }
        "test" if arguments.len() == 2 && arguments[1] == "login" => {
            local_tests::run_login_test()?;
            0
        }
        "test" if arguments.len() == 2 && arguments[1] == "file" => {
            local_tests::run_file_test()?;
            0
        }
        "test" if arguments.len() == 2 && arguments[1] == "logout" => {
            local_tests::run_test_logout()?;
            0
        }
        "test" if arguments.len() == 2 && arguments[1] == "stop" => {
            local_tests::run_test_stop()?;
            0
        }
        "test" if arguments.len() == 2 && arguments[1] == "show" => {
            local_tests::run_test_show()?;
            0
        }
        "test" if arguments.len() == 2 && arguments[1] == "evaluate" => {
            let report = evaluation::run_evaluation()?;
            print!("{}", report.render());
            let path = evaluation::write_report(&report)?;
            println!("Report saved: {}", path.display());
            0
        }
        "block"
            if arguments.len() >= 1
                && arguments[0] == "block"
                && !(arguments.len() == 3 && arguments[2] == "--yes") =>
        {
            return Err(Error::invalid_argument(
                "network block requires explicit approval: tixsec block <ip> --yes",
            ));
        }
        "unblock"
            if arguments.len() >= 1
                && arguments[0] == "unblock"
                && !(arguments.len() == 3 && arguments[2] == "--yes") =>
        {
            return Err(Error::invalid_argument(
                "network unblock requires explicit approval: tixsec unblock <ip> --yes",
            ));
        }
        #[cfg(target_os = "linux")]
        "block" if arguments.len() == 3 && arguments[2] == "--yes" => {
            let application = Application::new()?;
            let config = Config::load(&application.paths().config)?;
            operator_auth::require_operator_if_configured(&config, "network block")?;
            let block = network_block::block_ip(application.paths(), &arguments[1])?;
            println!("Network block applied and verified for {}", block.ip);
            println!("Rollback: tixsec unblock {} --yes", block.ip);
            0
        }
        #[cfg(target_os = "linux")]
        "unblock" if arguments.len() == 3 && arguments[2] == "--yes" => {
            let application = Application::new()?;
            let config = Config::load(&application.paths().config)?;
            operator_auth::require_operator_if_configured(&config, "network unblock")?;
            let ip = network_block::unblock_ip(application.paths(), &arguments[1])?;
            println!("Network block removed for {ip}");
            0
        }
        #[cfg(not(target_os = "linux"))]
        "block" if arguments.len() == 3 && arguments[2] == "--yes" => {
            return Err(Error::lifecycle(
                "network blocking is not implemented on this platform yet",
            ));
        }
        #[cfg(not(target_os = "linux"))]
        "unblock" if arguments.len() == 3 && arguments[2] == "--yes" => {
            return Err(Error::lifecycle(
                "network blocking is not implemented on this platform yet",
            ));
        }
        #[cfg(not(target_os = "linux"))]
        "network" if arguments.len() == 2 && arguments[1] == "blocks" => {
            println!("Network blocking is not implemented on this platform yet.");
            0
        }
        "platform" if arguments.len() == 1 => {
            print_platform();
            0
        }
        "network" if arguments.len() == 2 && arguments[1] == "devices" => {
            let application = Application::new()?;
            let paths = application.paths();
            let neighbors = crate::core::network_monitor::capture_neighbors();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            let _ = crate::core::network_monitor::update_devices(paths, &neighbors, now);
            let devices = crate::core::network_monitor::load_devices(paths)?;
            if devices.is_empty() {
                println!("No network devices are recorded in the local neighbor table.");
            } else {
                println!("Known network devices ({}):", devices.len());
                for device in devices {
                    println!(
                        "  {}  {}  interface={}  first_seen={}  last_seen={}",
                        device.mac,
                        device.ip,
                        device.interface,
                        device.first_seen,
                        device.last_seen
                    );
                }
            }
            0
        }
        #[cfg(target_os = "linux")]
        "network" if arguments.len() == 2 && arguments[1] == "blocks" => {
            let application = Application::new()?;
            let blocks = network_block::load_blocks(application.paths())?;
            if blocks.is_empty() {
                println!("No active network blocks are recorded.");
            } else {
                println!("Active network blocks:");
                for block in blocks {
                    println!(
                        "  {}  {}  created={}  verified={}",
                        block.ip, block.family, block.created_unix, block.verified
                    );
                }
            }
            0
        }
        "alerts" if arguments.len() == 1 => {
            print_alerts(20)?;
            0
        }
        "alerts" if arguments.len() == 2 => {
            let count = arguments[1]
                .parse::<usize>()
                .map_err(|_| Error::invalid_argument("alert count must be a positive integer"))?;
            if count == 0 || count > 1000 {
                return Err(Error::invalid_argument(
                    "alert count must be between 1 and 1000",
                ));
            }
            print_alerts(count)?;
            0
        }
        "evidence"
            if arguments.len() == 2 && (arguments[1] == "status" || arguments[1] == "verify") =>
        {
            let verify = arguments[1] == "verify";
            print_evidence_verification(verify)?;
            0
        }
        "evidence" if arguments.len() == 3 && arguments[1] == "export" => {
            export_evidence(arguments[2].as_str())?;
            0
        }
        "evidence" if arguments.len() == 3 && arguments[1] == "check-export" => {
            verify_evidence_export(arguments[2].as_str())?;
            0
        }
        "contain" if arguments.len() == 3 && arguments[2] == "--yes" => {
            contain_process(arguments[1].as_str())?;
            0
        }
        "release" if arguments.len() == 3 && arguments[2] == "--yes" => {
            release_process(arguments[1].as_str())?;
            0
        }
        "enforcement" if arguments.len() == 1 => {
            print_enforcement_history()?;
            0
        }
        "enforcement" if arguments.len() == 2 && arguments[1] == "policy" => {
            let application = Application::new()?;
            let manager = EnforcementManager::new(&application.paths().root);
            print!("{}", manager.policy()?.render());
            0
        }
        "incidents" if arguments.len() == 1 => {
            print_incidents()?;
            0
        }
        "incident" if arguments.len() == 3 && arguments[1] == "show" => {
            print_incident(arguments[2].as_str())?;
            0
        }
        "incident"
            if arguments.len() == 3
                && matches!(
                    arguments[1].as_str(),
                    "investigate" | "contain" | "resolve" | "close" | "reopen"
                ) =>
        {
            let status = match arguments[1].as_str() {
                "investigate" => IncidentStatus::Investigating,
                "contain" => IncidentStatus::Contained,
                "resolve" => IncidentStatus::Resolved,
                "close" => IncidentStatus::Closed,
                "reopen" => IncidentStatus::Open,
                _ => unreachable!(),
            };
            update_incident(arguments[2].as_str(), status)?;
            0
        }
        "collectors" if arguments.len() == 1 => {
            print_collectors_command()?;
            0
        }
        "gaps" if arguments.len() == 1 => {
            print_gaps_command()?;
            0
        }
        "doctor" if arguments.len() == 1 => {
            run_diagnostics()?;
            0
        }
        "selftest" if arguments.len() == 1 => {
            run_selftest()?;
            0
        }
        "contain" if arguments.len() == 2 => {
            return Err(Error::permission(
                "process containment requires explicit approval with --yes",
            ));
        }
        "release" if arguments.len() == 2 => {
            return Err(Error::permission(
                "process release requires explicit approval with --yes",
            ));
        }
        "maintenance" if arguments.len() == 1 => {
            print_maintenance()?;
            0
        }
        "maintenance"
            if arguments.len() == 3 && arguments[1] == "compact" && arguments[2] == "--yes" =>
        {
            run_maintenance_compact()?;
            0
        }
        #[cfg(target_os = "linux")]
        "install"
            if arguments.len() == 1 || (arguments.len() == 2 && arguments[1] == "--replace") =>
        {
            let report = ServiceManager::install(true)?;
            print_service_install_report(&report);
            if stop_user_local_engine_on_install() {
                println!("Previous user-local TIXSEC engine was stopped and its launcher removed.");
            }
            println!("TIXSEC installed system-wide.");
            println!("Run 'tixsec gui' or 'tixsec status' to use it.");
            0
        }
        #[cfg(not(target_os = "linux"))]
        "install"
            if arguments.len() == 1 || (arguments.len() == 2 && arguments[1] == "--replace") =>
        {
            crate::platform::install_service()?;
            println!("TIXSEC native service installation completed.");
            0
        }
        "protect" => {
            run_protect(arguments)?;
            0
        }
        "mkdir" if arguments.len() == 2 => {
            create_protected_folder_command(&arguments[1])?;
            0
        }
        "mkdir" if arguments.len() == 3 && matches!(arguments[1].as_str(), "name" | "folder") => {
            create_protected_folder_command(&arguments[2])?;
            0
        }
        "del"
            if (3..=5).contains(&arguments.len())
                && arguments[1] == "dir"
                && arguments[2..arguments.len() - 1]
                    .iter()
                    .all(|value| matches!(value.as_str(), "name" | "folder")) =>
        {
            delete_protected_folder_command(&arguments[arguments.len() - 1])?;
            0
        }
        "unlock"
            if (3..=5).contains(&arguments.len())
                && arguments[1] == "dir"
                && arguments[2..arguments.len() - 1]
                    .iter()
                    .all(|value| matches!(value.as_str(), "name" | "folder")) =>
        {
            unlock_protected_folder_command(&arguments[arguments.len() - 1])?;
            0
        }
        "mkfile" if arguments.len() == 2 => {
            let mut application = Application::new()?;
            application.ensure_required_files()?;
            let path =
                protected_workspace::create_protected_file(application.paths(), &arguments[1])?;
            println!(
                "Protected file created, baselined, and monitored: {}",
                path.display()
            );
            0
        }
        "reset" if arguments.len() == 2 && arguments[1] == "--yes" => {
            let application = Application::new()?;
            let report = crate::core::maintenance::reset_records(application.paths())?;
            println!("TIXSEC records reset.");
            let cleared = |flag: bool| if flag { "cleared" } else { "already empty" };
            println!("Events: {}", cleared(report.cleared_events));
            println!("Evidence: {}", cleared(report.cleared_evidence));
            println!("Incidents: {} removed", report.cleared_incidents);
            println!("Attempts: {}", cleared(report.cleared_attempts));
            println!("Recovery checkpoints: {}", cleared(report.cleared_recovery));
            println!("Test session: {}", cleared(report.cleared_test_session));
            if report.stopped_engine {
                println!(
                    "Engine restarted after reset: {}",
                    if report.restarted_engine { "yes" } else { "no" }
                );
            }
            0
        }
        "operator" if arguments.len() == 2 && arguments[1] == "verify" => {
            let verification = operator_auth::verify_operator(None)?;
            println!(
                "Operator verified through native OS authentication: {} ({})",
                verification.username, verification.method
            );
            0
        }
        "monitor" if arguments.len() == 1 => {
            print_monitor()?;
            0
        }
        "attempts" if arguments.len() == 1 => {
            print_attempts(20, 3)?;
            0
        }
        "attempts" if arguments.len() == 2 && arguments[1] == "investigate" => {
            print_attempts(50, 3)?;
            0
        }
        "attempts" if arguments.len() == 2 => {
            let count = parse_count(&arguments[1], "attempts")?;
            print_attempts(count, 3)?;
            0
        }
        "logs" if arguments.len() == 1 => {
            print_history(20)?;
            0
        }
        "logs" if arguments.len() == 2 => {
            let count = parse_count(&arguments[1], "logs")?;
            print_history(count)?;
            0
        }
        "events" if arguments.len() == 1 => {
            print_event_tail(20)?;
            0
        }
        "rules" if arguments.len() == 2 && arguments[1] == "validate" => {
            let application = Application::new()?;
            RuleSet::load(&application.paths().rules)?;
            println!("Detection rules are valid.");
            0
        }
        "policy" if arguments.len() == 1 => {
            let application = Application::new()?;
            let policy = NetworkPolicy::load(&application.paths().network_policy)?;
            print!("{}", policy.render());
            0
        }
        "policy" if arguments.len() == 2 && arguments[1] == "validate" => {
            let application = Application::new()?;
            NetworkPolicy::load(&application.paths().network_policy)?;
            println!("Network policy is valid.");
            println!("Enforcement: no (observation-only).");
            0
        }
        "correlations" | "relations" if arguments.len() == 1 => {
            print_correlations(20)?;
            0
        }
        "correlations" | "relations" if arguments.len() == 2 => {
            let count = arguments[1].parse::<usize>().map_err(|_| {
                Error::invalid_argument("correlation count must be a positive integer")
            })?;
            if count == 0 || count > 1000 {
                return Err(Error::invalid_argument(
                    "correlation count must be between 1 and 1000",
                ));
            }
            print_correlations(count)?;
            0
        }
        "rules" if arguments.len() == 1 => {
            let application = Application::new()?;
            let rules = RuleSet::load(&application.paths().rules)?;
            print!("{}", rules.render());
            0
        }
        "detect" if arguments.len() == 2 && arguments[1] == "rules" => {
            let application = Application::new()?;
            let rules = RuleSet::load(&application.paths().rules)?;
            print!("{}", rules.render());
            0
        }
        "detect" if (arguments.len() == 2 || arguments.len() == 3) && arguments[1] == "alerts" => {
            let count = if arguments.len() == 3 {
                arguments[2].parse::<usize>().map_err(|_| {
                    Error::invalid_argument("alert count must be a positive integer")
                })?
            } else {
                20
            };
            if count == 0 || count > 1000 {
                return Err(Error::invalid_argument(
                    "alert count must be between 1 and 1000",
                ));
            }
            print_alerts(count)?;
            0
        }
        "check" | "health" if arguments.len() == 1 => {
            print_dashboard()?;
            print_event_store_status()?;
            println!("Health check completed.");
            0
        }
        "menu" if arguments.len() == 1 => {
            run_interactive_menu()?;
            0
        }
        "details" if arguments.len() == 1 => {
            print_status(&mut Application::new()?)?;
            0
        }
        "package" if arguments.len() == 1 || arguments.len() == 2 => {
            let destination = if arguments.len() == 2 {
                std::path::PathBuf::from(&arguments[1])
            } else {
                default_package_path()
            };
            let report = create_package(&destination)?;
            println!("Release package created: {}", report.path.display());
            println!("Package bytes: {}", report.bytes);
            println!("Included files: {}", report.files.len());
            println!("Package SHA-256: {}", report.sha256);
            0
        }
        #[cfg(target_os = "linux")]
        "upgrade" if arguments.len() == 1 => {
            let report = ServiceManager::install(true)?;
            print_service_install_report(&report);
            println!("Configuration and local state were preserved.");
            0
        }
        #[cfg(not(target_os = "linux"))]
        "upgrade" if arguments.len() == 1 => {
            crate::platform::install_service()?;
            println!("TIXSEC native service installation completed.");
            0
        }
        #[cfg(target_os = "linux")]
        "enable" if arguments.len() == 1 => {
            let report = ServiceManager::install(false)?;
            print_service_install_report(&report);
            0
        }
        #[cfg(not(target_os = "linux"))]
        "enable" if arguments.len() == 1 => {
            crate::platform::install_service()?;
            0
        }
        #[cfg(target_os = "linux")]
        "disable" if arguments.len() == 1 => {
            ServiceManager::uninstall()?;
            println!("TIXSEC native system service stopped and removed.");
            println!("Local state was preserved.");
            0
        }
        #[cfg(not(target_os = "linux"))]
        "disable" if arguments.len() == 1 => {
            return Err(Error::lifecycle(
                "native service removal is not implemented on this platform yet",
            ));
        }
        "update"
            if arguments.len() == 1
                || (arguments.len() == 2
                    && matches!(arguments[1].as_str(), "--check" | "--force")) =>
        {
            let check_only = arguments
                .get(1)
                .map(|value| value == "--check")
                .unwrap_or(false);
            let force = arguments
                .get(1)
                .map(|value| value == "--force")
                .unwrap_or(false);
            run_update(check_only, force)?;
            0
        }
        "version" | "--version" if arguments.len() == 1 => {
            println!("{PRODUCT_NAME} {PRODUCT_VERSION}");
            0
        }
        "init" if arguments.len() == 1 => {
            let mut application = Application::new()?;
            application.initialize()?;
            application.controlled_shutdown()?;
            println!("TIXSEC foundation initialized.");
            println!("Protection state: {}", ProtectionState::Stopped.label());
            println!("SENTINEL can be started with 'tixsec sentinel start'.");
            println!("Start the engine with 'tixsec start' to evaluate protection gates.");
            0
        }
        "status" if arguments.len() == 1 => {
            print_status(&mut Application::new()?)?;
            0
        }
        "sentinel" if arguments.len() == 2 && arguments[1] == "start" => {
            let mut application = Application::new()?;
            ensure_installed(&mut application)?;
            let identity = SentinelSupervisor::start(application.paths())?;
            println!("SENTINEL started and verified.");
            println!("PID: {}", identity.pid);
            let status = application.status()?;
            println!("Protection state: {}", status.state.label());
            println!("Reason: {}", status.sentinel.reason);
            0
        }
        "sentinel" if arguments.len() == 2 && arguments[1] == "stop" => {
            let mut application = Application::new()?;
            ensure_installed(&mut application)?;
            SentinelSupervisor::stop(application.paths())?;
            println!("SENTINEL controlled shutdown verified.");
            println!("Protection state: {}", ProtectionState::Stopped.label());
            0
        }
        "sentinel" if arguments.len() == 2 && arguments[1] == "status" => {
            let mut application = Application::new()?;
            ensure_installed(&mut application)?;
            print_sentinel_status(&application)?;
            0
        }
        "sentinel" if arguments.len() == 2 && arguments[1] == "run" => {
            let mut application = Application::new()?;
            ensure_installed(&mut application)?;
            let paths = application.paths().clone();
            SentinelEngine::run(paths)?;
            0
        }
        "network" if arguments.len() == 2 && arguments[1] == "status" => {
            print_network_status()?;
            0
        }
        "network" if arguments.len() == 3 && arguments[1] == "policy" && arguments[2] == "show" => {
            let application = Application::new()?;
            let policy = NetworkPolicy::load(&application.paths().network_policy)?;
            print!("{}", policy.render());
            0
        }
        "network"
            if arguments.len() == 3 && arguments[1] == "policy" && arguments[2] == "validate" =>
        {
            let application = Application::new()?;
            NetworkPolicy::load(&application.paths().network_policy)?;
            println!("Network policy is valid.");
            println!("Enforcement: no (observation-only).");
            0
        }
        "network" if arguments.len() == 3 && arguments[1] == "history" => {
            let count = arguments[2].parse::<usize>().map_err(|_| {
                Error::invalid_argument("network history count must be a positive integer")
            })?;
            if count == 0 || count > 1000 {
                return Err(Error::invalid_argument(
                    "network history count must be between 1 and 1000",
                ));
            }
            print_network_history(count)?;
            0
        }
        "file" if arguments.len() == 3 && arguments[1] == "history" => {
            let count = arguments[2].parse::<usize>().map_err(|_| {
                Error::invalid_argument("file history count must be a positive integer")
            })?;
            if count == 0 || count > 1000 {
                return Err(Error::invalid_argument(
                    "file history count must be between 1 and 1000",
                ));
            }
            print_file_history(count)?;
            0
        }
        "process" if arguments.len() == 3 && arguments[1] == "history" => {
            let count = arguments[2].parse::<usize>().map_err(|_| {
                Error::invalid_argument("process history count must be a positive integer")
            })?;
            if count == 0 || count > 1000 {
                return Err(Error::invalid_argument(
                    "process history count must be between 1 and 1000",
                ));
            }
            print_process_history(count)?;
            0
        }
        "process" if arguments.len() == 3 && arguments[1] == "ancestry" => {
            if arguments[2].trim().is_empty() || arguments[2].len() > 512 {
                return Err(Error::invalid_argument("process identity is invalid"));
            }
            print_process_ancestry(arguments[2].as_str())?;
            0
        }
        "auth" if arguments.len() == 3 && arguments[1] == "history" => {
            let count = arguments[2].parse::<usize>().map_err(|_| {
                Error::invalid_argument("authentication history count must be a positive integer")
            })?;
            if count == 0 || count > 1000 {
                return Err(Error::invalid_argument(
                    "authentication history count must be between 1 and 1000",
                ));
            }
            print_authentication_history(count)?;
            0
        }
        "auth"
            if (arguments.len() == 2 || arguments.len() == 3) && arguments[1] == "investigate" =>
        {
            let threshold = if arguments.len() == 3 {
                arguments[2].parse::<usize>().map_err(|_| {
                    Error::invalid_argument("authentication threshold must be a positive integer")
                })?
            } else {
                3
            };
            if threshold == 0 || threshold > 100 {
                return Err(Error::invalid_argument(
                    "authentication threshold must be between 1 and 100",
                ));
            }
            print_authentication_investigation(threshold)?;
            0
        }
        "events" if arguments.len() == 2 && arguments[1] == "status" => {
            print_event_store_status()?;
            0
        }
        "events" if arguments.len() == 2 && arguments[1] == "verify" => {
            print_event_store_status()?;
            println!("Event store verification passed.");
            0
        }
        "events" if arguments.len() == 3 && arguments[1] == "tail" => {
            let count = arguments[2]
                .parse::<usize>()
                .map_err(|_| Error::invalid_argument("event count must be a positive integer"))?;
            if count == 0 || count > 1000 {
                return Err(Error::invalid_argument(
                    "event count must be between 1 and 1000",
                ));
            }
            print_event_tail(count)?;
            0
        }
        #[cfg(target_os = "linux")]
        "service" if arguments.len() == 2 && arguments[1] == "unit-preview" => {
            print!("{}", ServiceManager::unit_definition());
            0
        }
        #[cfg(target_os = "linux")]
        "service" if arguments.len() == 2 && arguments[1] == "status" => {
            print_service_status()?;
            0
        }
        #[cfg(target_os = "linux")]
        "service" if arguments.len() == 2 && arguments[1] == "install" => {
            let report = ServiceManager::install(false)?;
            print_service_install_report(&report);
            0
        }
        #[cfg(target_os = "linux")]
        "service"
            if arguments.len() == 3 && arguments[1] == "install" && arguments[2] == "--replace" =>
        {
            let report = ServiceManager::install(true)?;
            print_service_install_report(&report);
            0
        }
        #[cfg(target_os = "linux")]
        "service" if arguments.len() == 2 && arguments[1] == "uninstall" => {
            ServiceManager::uninstall()?;
            println!("TIXSEC native system service stopped and removed.");
            println!("Installed binary and local state were preserved.");
            0
        }
        #[cfg(not(target_os = "linux"))]
        "service" if arguments.len() == 2 => {
            print_service_status()?;
            0
        }
        "profile" if arguments.len() == 1 => {
            print_profile(&mut Application::new()?)?;
            0
        }
        "config" if arguments.len() == 2 && arguments[1] == "show" => {
            let mut application = Application::new()?;
            ensure_installed(&mut application)?;
            let config = match application.config() {
                Ok(config) => config.clone(),
                Err(_) => Config::load(&application.paths().config)?,
            };
            print_config(&config);
            0
        }
        "config" if arguments.len() == 2 && arguments[1] == "validate" => {
            let mut application = Application::new()?;
            ensure_installed(&mut application)?;
            let config = match application.config() {
                Ok(config) => config.clone(),
                Err(_) => Config::load(&application.paths().config)?,
            };
            config.validate()?;
            println!("Configuration is valid.");
            0
        }
        _ => {
            return Err(Error::invalid_argument(
                "unknown command; run 'tixsec help'",
            ))
        }
    };
    Ok(result)
}

fn ensure_installed(application: &mut Application) -> Result<()> {
    application.status()?;
    Ok(())
}

fn setup_local_tixsec() -> Result<()> {
    let mut application = Application::new()?;
    let was_installed = application.paths().installed();
    application.ensure_required_files()?;
    if !was_installed {
        application.initialize()?;
        application.controlled_shutdown()?;
        println!("TIXSEC local state initialized.");
    }
    let status = application.status()?;
    if !status.sentinel.running {
        let identity = SentinelSupervisor::start(application.paths())?;
        println!("SENTINEL started and verified. PID: {}", identity.pid);
    } else {
        println!("SENTINEL is already running.");
    }
    println!("Local setup complete.");
    println!("Useful next commands: status, dashboard, activity, check, stop.");
    print_dashboard()?;
    Ok(())
}

fn start_sentinel() -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    ensure_installed(&mut application)?;
    let identity = SentinelSupervisor::start(application.paths())?;
    println!("TIXSEC started.");
    println!("Engine PID: {}", identity.pid);
    let status = application.status()?;
    println!("Protection state: {}", status.state.label());
    println!("Reason: {}", status.sentinel.reason);
    Ok(())
}

fn stop_sentinel() -> Result<()> {
    let mut application = Application::new()?;
    ensure_installed(&mut application)?;
    SentinelSupervisor::stop(application.paths())?;
    println!("TIXSEC stopped safely.");
    println!("Protection state: {}", ProtectionState::Stopped.label());
    Ok(())
}

#[cfg(target_os = "linux")]
fn uninstall_system_tixsec() -> Result<()> {
    ServiceManager::uninstall()?;
    let cleaned_user = cleanup_invoking_user_install();
    println!("TIXSEC system installation removed.");
    println!("Service, installed binaries, and system state were removed.");
    if cleaned_user {
        println!("User-local TIXSEC state and launcher were also removed.");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn cleanup_invoking_user_install() -> bool {
    let Some(user) = std::env::var("SUDO_USER")
        .ok()
        .filter(|name| !name.is_empty() && name != "root")
    else {
        return false;
    };
    let Some(home) = passwd_home(&user) else {
        return false;
    };
    let mut cleaned = false;
    let local_state = home.join(".local/state/tixsec");
    if local_state.is_dir() {
        let metadata = match std::fs::symlink_metadata(&local_state) {
            Ok(metadata) => metadata,
            Err(_) => return cleaned,
        };
        if !metadata.file_type().is_symlink() {
            let has_marker = local_state.join("config/settings.conf").is_file()
                || local_state.join("profile/machine.profile").is_file();
            if has_marker {
                let paths = crate::core::storage::from_explicit_root(local_state.clone());
                if crate::core::sentinel::SentinelSupervisor::observe(&paths)
                    .map(|status| status.running)
                    .unwrap_or(false)
                {
                    let _ = crate::core::sentinel::SentinelSupervisor::stop(&paths);
                }
                if std::fs::remove_dir_all(&local_state).is_ok() {
                    cleaned = true;
                }
            }
        }
    }
    let local_bin = home.join(".local/bin/tixsec");
    if let Ok(metadata) = std::fs::symlink_metadata(&local_bin) {
        if metadata.is_file() || metadata.file_type().is_symlink() {
            if std::fs::remove_file(&local_bin).is_ok() {
                cleaned = true;
            }
        }
    }
    let prefs = home.join(".config/tixsec");
    if prefs.is_dir() && std::fs::remove_dir_all(&prefs).is_ok() {
        cleaned = true;
    }
    cleaned
}

#[cfg(target_os = "linux")]
fn passwd_home(user: &str) -> Option<std::path::PathBuf> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let fields = line.split(':').collect::<Vec<_>>();
        if fields.len() >= 6 && fields[0] == user {
            return Some(std::path::PathBuf::from(fields[5]));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn stop_user_local_engine_on_install() -> bool {
    let Some(user) = std::env::var("SUDO_USER")
        .ok()
        .filter(|name| !name.is_empty() && name != "root")
    else {
        return false;
    };
    let Some(home) = passwd_home(&user) else {
        return false;
    };
    let mut cleaned = false;
    let local_state = home.join(".local/state/tixsec");
    if local_state.join("config/settings.conf").is_file() {
        let paths = crate::core::storage::from_explicit_root(local_state);
        if crate::core::sentinel::SentinelSupervisor::observe(&paths)
            .map(|status| status.running)
            .unwrap_or(false)
        {
            let _ = crate::core::sentinel::SentinelSupervisor::stop(&paths);
            cleaned = true;
        }
    }
    let local_bin = home.join(".local/bin/tixsec");
    if let Ok(metadata) = std::fs::symlink_metadata(&local_bin) {
        if metadata.is_file() && std::fs::remove_file(&local_bin).is_ok() {
            cleaned = true;
        }
    }
    cleaned
}

fn uninstall_local_tixsec() -> Result<()> {
    let mut application = Application::new()?;
    let root = application.paths().root.clone();
    let effective_uid = current_effective_uid()?;
    #[cfg(target_os = "linux")]
    if effective_uid == Some(0) {
        let service = ServiceManager::inspect()?;
        if service.unit_installed {
            return Err(Error::permission(
                "native system service is installed; run 'sudo /usr/local/bin/tixsec disable' before local uninstall",
            ));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = effective_uid;
    if !root.exists() {
        println!("TIXSEC local state is already removed.");
        return Ok(());
    }
    let metadata = std::fs::symlink_metadata(&root)
        .map_err(|error| Error::io("failed to inspect local TIXSEC state", error))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Error::storage(
            "refusing to remove an unsafe local TIXSEC state path",
        ));
    }
    let has_marker = root.join("config/settings.conf").is_file()
        || root.join("profile/machine.profile").is_file();
    if !has_marker {
        return Err(Error::storage(
            "refusing to remove a directory that is not verified as TIXSEC local state",
        ));
    }
    let status = application.status()?;
    if status.sentinel.running {
        SentinelSupervisor::stop(application.paths())?;
        println!("TIXSEC engine stopped safely.");
    }
    std::fs::remove_dir_all(&root)
        .map_err(|error| Error::io("failed to remove local TIXSEC state", error))?;
    println!("TIXSEC local state removed.");
    println!("Installed binary and system service configuration were preserved.");
    Ok(())
}

fn terminal_width() -> usize {
    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct TerminalWinSize {
            rows: u16,
            cols: u16,
            x_pixel: u16,
            y_pixel: u16,
        }
        extern "C" {
            fn ioctl(fd: i32, request: u64, ...) -> i32;
        }
        const TIOCGWINSZ: u64 = 0x5413;
        let mut size = TerminalWinSize {
            rows: 0,
            cols: 0,
            x_pixel: 0,
            y_pixel: 0,
        };
        let result = unsafe { ioctl(1, TIOCGWINSZ, &mut size as *mut TerminalWinSize) };
        if result == 0 && size.cols > 0 {
            return (size.cols as usize).clamp(40, 160);
        }
    }
    80
}

fn fit_line(text: &str, max_width: usize) -> String {
    if max_width < 4 {
        return String::new();
    }
    if text.chars().count() <= max_width {
        return text.to_owned();
    }
    let mut result = text.chars().take(max_width - 3).collect::<String>();
    result.push_str("...");
    result
}

fn wrap_line(text: &str, max_width: usize) -> Vec<String> {
    if max_width < 8 {
        return vec![text.to_owned()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if !current.is_empty() {
            if current.chars().count() + 1 + word.chars().count() <= max_width {
                current.push(' ');
                current.push_str(word);
                continue;
            }
            lines.push(std::mem::take(&mut current));
        }
        if word.chars().count() <= max_width {
            current = word.to_owned();
        } else {
            let mut chunk = String::new();
            for character in word.chars() {
                if chunk.chars().count() + 1 > max_width {
                    lines.push(std::mem::take(&mut chunk));
                }
                chunk.push(character);
            }
            current = chunk;
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn print_dashboard() -> Result<()> {
    let width = terminal_width();
    let mut application = Application::new()?;
    let status = application.status()?;
    let profile = MachineProfile::load(&application.paths().profile).ok();
    let incident_count = IncidentStore::new(&application.paths().root)
        .list()
        .map(|incidents| incidents.len())
        .unwrap_or(0);
    let event_count = status.sentinel.event_record_count.unwrap_or(0);
    let administrator = application.administrator_profile().ok();
    let account = administrator
        .as_ref()
        .and_then(|profile| profile.account_name.clone())
        .unwrap_or_else(|| "Local user".to_owned());
    let role = if administrator
        .as_ref()
        .map(|profile| profile.privileged)
        .unwrap_or(false)
    {
        "Administrator"
    } else {
        "Standard user"
    };
    let rule = "-".repeat(width.min(100));
    println!("TIXSEC");
    if let Some(profile) = profile.as_ref() {
        println!(
            "{}",
            fit_line(
                &format!("{}  |  {}  |  {}", profile.hostname, account, role),
                width
            )
        );
        println!(
            "{}",
            fit_line(
                &format!(
                    "System: {}  |  {}",
                    profile.operating_system_version, profile.kernel_version
                ),
                width
            )
        );
    } else {
        println!("{account}  |  {role}");
    }
    println!("{rule}");
    println!(
        "{}",
        fit_line(
            &format!(
                "Engine: {:<8} Protection: {}",
                if status.sentinel.running {
                    "RUNNING"
                } else {
                    "STOPPED"
                },
                status.state.label()
            ),
            width
        )
    );
    println!("Events: {event_count:<8} Incidents: {incident_count}");
    if !status.sentinel.reason.is_empty() {
        for line in wrap_line(&format!("Reason: {}", status.sentinel.reason), width) {
            println!("{line}");
        }
    }
    println!("{rule}");
    if !status.sentinel.collectors.is_empty() {
        println!("Collectors:");
        for collector in &status.sentinel.collectors {
            let label = collector_label(&collector.id);
            let state = result_label(collector.state.label());
            let records = format!("{} records", collector.observations);
            let line = if width >= 64 {
                format!("  {label:<24} {state:<16} {records}")
            } else {
                format!("  {label}  |  {state}  |  {records}")
            };
            println!("{}", fit_line(&line, width));
        }
    } else if status.installed {
        println!("Collectors: unavailable (engine is not running)");
    }
    if !status.sentinel.monitoring_gaps.is_empty() {
        println!("{rule}");
        println!("Monitoring limits:");
        for gap in status.sentinel.monitoring_gaps.iter().take(4) {
            for (index, line) in wrap_line(&gap_label(gap), width.saturating_sub(4))
                .iter()
                .enumerate()
            {
                if index == 0 {
                    println!("  - {line}");
                } else {
                    println!("    {line}");
                }
            }
        }
    }
    println!("{rule}");
    if !status.installed {
        println!("Next: tixsec setup");
    } else if !status.sentinel.running {
        println!("Next: tixsec start");
    } else {
        let next = if status.state == ProtectionState::Active {
            "Next: tixsec gui  |  tixsec protect gates  |  tixsec alerts  |  tixsec check"
        } else {
            "Next: tixsec protect gates  |  tixsec gui  |  tixsec alerts  |  tixsec check"
        };
        println!("{}", fit_line(next, width));
    }
    Ok(())
}

fn contain_process(identity: &str) -> Result<()> {
    let mut application = Application::new()?;
    ensure_installed(&mut application)?;
    let config = Config::load(&application.paths().config)?;
    operator_auth::require_operator_if_configured(&config, "process containment")?;
    let manager = EnforcementManager::new(&application.paths().root);
    let event = manager.contain_process(identity, true)?;
    println!("Process containment verified.");
    println!("Action: {}", event.original);
    println!("Rollback: tixsec release {identity} --yes");
    Ok(())
}

fn release_process(identity: &str) -> Result<()> {
    let mut application = Application::new()?;
    ensure_installed(&mut application)?;
    let config = Config::load(&application.paths().config)?;
    operator_auth::require_operator_if_configured(&config, "process release")?;
    let manager = EnforcementManager::new(&application.paths().root);
    let event = manager.release_process(identity, true)?;
    println!("Process release and rollback verified.");
    println!("Action: {}", event.original);
    Ok(())
}

fn print_enforcement_history() -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open(&application.paths().events)?;
    let records = store.read_all()?;
    let enforcement = records
        .into_iter()
        .filter(|record| record.category == "enforcement")
        .collect::<Vec<_>>();
    if enforcement.is_empty() {
        println!("No enforcement actions recorded.");
        return Ok(());
    }
    println!("TIXSEC enforcement history:");
    for record in enforcement {
        println!(
            "  #{} | {} | {} | {}",
            record.sequence,
            operation_label(&record.operation),
            result_label(&record.result),
            process_label(&record.process)
        );
        println!("    {}", record.original);
    }
    Ok(())
}

fn print_evidence_verification(require_valid: bool) -> Result<()> {
    let application = Application::new()?;
    let event_status = EventStore::verify_read_only(&application.paths().events)?;
    if !event_status.valid {
        return Err(Error::storage(format!(
            "event store verification failed: {}",
            event_status.issues.join("; ")
        )));
    }
    let report = verify_store_and_chain(
        &application.paths().events,
        &application.paths().evidence_chain,
    )?;
    println!("Evidence chain: {}", report.chain_path.display());
    println!("Chain records: {}", report.chain_records);
    println!("Event records: {}", report.event_records);
    println!(
        "Chain continuity valid: {}",
        yes_no(report.chain_continuity_valid)
    );
    println!("Event match valid: {}", yes_no(report.event_match_valid));
    println!("Evidence valid: {}", yes_no(report.valid()));
    for issue in &report.issues {
        println!("Evidence issue: {issue}");
    }
    if require_valid {
        if !report.valid() {
            return Err(Error::storage("evidence verification failed"));
        }
        println!("Evidence verification passed.");
    }
    Ok(())
}

fn export_evidence(destination: &str) -> Result<()> {
    let application = Application::new()?;
    let destination = std::path::Path::new(destination);
    let report = EvidenceExporter::export(
        destination,
        &application.paths().events,
        &application.paths().evidence_chain,
    )?;
    println!("Evidence export created: {}", report.destination.display());
    println!("Exported events: {}", report.event_count);
    println!("Exported chain records: {}", report.chain_count);
    println!("Events SHA-256: {}", report.events_sha256);
    println!("Chain SHA-256: {}", report.chain_sha256);
    Ok(())
}

fn verify_evidence_export(destination: &str) -> Result<()> {
    let destination = std::path::Path::new(destination);
    let report = EvidenceExporter::verify_export(destination)?;
    println!("Export chain records: {}", report.chain_records);
    println!("Export event records: {}", report.event_records);
    println!(
        "Chain continuity valid: {}",
        yes_no(report.chain_continuity_valid)
    );
    println!("Event match valid: {}", yes_no(report.event_match_valid));
    println!("Export valid: {}", yes_no(report.valid()));
    for issue in &report.issues {
        println!("Export issue: {issue}");
    }
    if !report.valid() {
        return Err(Error::storage("exported evidence verification failed"));
    }
    println!("Exported evidence verification passed.");
    Ok(())
}

fn print_incidents() -> Result<()> {
    let application = Application::new()?;
    let store = IncidentStore::new(&application.paths().root);
    let incidents = store.list()?;
    if incidents.is_empty() {
        println!("No incidents recorded.");
        return Ok(());
    }
    println!("Security incidents:");
    for incident in incidents {
        println!(
            "  {} | {} | {} | {}",
            incident.incident_id,
            result_label(incident.status.label()),
            result_label(&incident.severity),
            rule_label(&incident.rule_id)
        );
        println!(
            "    {}",
            rule_reason(&incident.rule_id).unwrap_or(&incident.summary)
        );
    }
    Ok(())
}

fn print_incident(incident_id: &str) -> Result<()> {
    let application = Application::new()?;
    let incident_store = IncidentStore::new(&application.paths().root);
    let incident = incident_store
        .load(incident_id)
        .map_err(|_| Error::invalid_argument(format!("incident {incident_id} was not found")))?;
    let event_store = EventStore::open(&application.paths().events)?;
    let records = event_store.read_all()?;
    let reconstruction = reconstruct_incident(&incident, &records);
    print!("{}", render_incident_report(&reconstruction));
    Ok(())
}

fn update_incident(incident_id: &str, status: IncidentStatus) -> Result<()> {
    let application = Application::new()?;
    let incident_store = IncidentStore::new(&application.paths().root);
    let incident = incident_store.set_status(incident_id, status, unix_now_terminal()?)?;
    println!(
        "Incident {} status changed to {}.",
        incident.incident_id,
        incident.status.label()
    );
    Ok(())
}

fn unix_now_terminal() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::lifecycle("system clock is before the Unix epoch"))
}

fn run_selftest() -> Result<()> {
    let results = crate::core::selftest::run_self_tests()?;
    let mut failures = 0u32;
    for result in &results {
        println!(
            "{}  {:<25} {} ms  {}",
            if result.passed { "PASS" } else { "FAIL" },
            result.name,
            result.elapsed_ms,
            result.detail
        );
        if !result.passed {
            failures += 1;
        }
    }
    println!(
        "Self-tests: {} passed, {} failed",
        results.len() as u32 - failures,
        failures
    );
    if failures > 0 {
        return Err(Error::lifecycle("TIXSEC self-tests reported failures"));
    }
    Ok(())
}

fn print_collectors_command() -> Result<()> {
    let application = Application::new()?;
    let sentinel = SentinelSupervisor::observe(application.paths())?;
    print_collectors(&sentinel);
    Ok(())
}

fn print_gaps_command() -> Result<()> {
    let application = Application::new()?;
    let sentinel = SentinelSupervisor::observe(application.paths())?;
    if sentinel.monitoring_gaps.is_empty() {
        println!("No monitoring gaps reported.");
    } else {
        println!("Monitoring gaps:");
        for gap in sentinel.monitoring_gaps {
            println!("  - {gap}");
        }
    }
    Ok(())
}

fn run_diagnostics() -> Result<()> {
    let application = Application::new()?;
    let paths = application.paths();
    let mut failures = 0u32;
    let mut warnings = 0u32;

    let state_ok = std::fs::metadata(&paths.root)
        .map(|metadata| {
            metadata.is_dir()
                && crate::platform::is_private_dir_mode(
                    crate::platform::metadata_mode(&metadata) & 0o777,
                )
        })
        .unwrap_or(false);
    report_check(
        "state-directory",
        state_ok,
        "exists with mode 0700",
        "missing or unsafe permissions",
        &mut failures,
    );
    report_check(
        "configuration",
        Config::load(&paths.config).is_ok(),
        "valid",
        "invalid or missing",
        &mut failures,
    );
    report_check(
        "machine-profile",
        MachineProfile::load(&paths.profile).is_ok(),
        "valid",
        "invalid or missing",
        &mut failures,
    );
    report_check(
        "detection-rules",
        RuleSet::load(&paths.rules).is_ok(),
        "valid",
        "invalid or missing",
        &mut failures,
    );
    report_check(
        "network-policy",
        NetworkPolicy::load(&paths.network_policy).is_ok(),
        "valid",
        "invalid or missing",
        &mut failures,
    );
    report_check(
        "enforcement-policy",
        EnforcementPolicy::load(&paths.root.join("config/enforcement.conf")).is_ok(),
        "valid",
        "invalid or missing",
        &mut failures,
    );
    let event_status = EventStore::verify_read_only(&paths.events);
    report_check(
        "event-store",
        event_status
            .as_ref()
            .map(|status| status.valid)
            .unwrap_or(false),
        "valid",
        "corrupt or missing",
        &mut failures,
    );
    let chain_ok = verify_store_and_chain(&paths.events, &paths.evidence_chain)
        .map(|report| report.valid())
        .unwrap_or(false);
    report_check(
        "evidence-chain",
        chain_ok,
        "valid",
        "invalid or missing",
        &mut failures,
    );
    report_check(
        "incidents",
        IncidentStore::new(&paths.root).list().is_ok(),
        "readable",
        "unreadable incident records",
        &mut failures,
    );
    let sentinel = SentinelSupervisor::observe(paths)?;
    if sentinel.running {
        println!("PASS  sentinel          running");
    } else {
        warnings += 1;
        println!("WARN  sentinel          not running");
    }
    if sentinel.monitoring_gaps.is_empty() {
        println!("PASS  monitoring-gaps   none reported");
    } else {
        warnings += 1;
        println!(
            "WARN  monitoring-gaps   {} reported",
            sentinel.monitoring_gaps.len()
        );
    }
    println!(
        "Diagnostics: {} failure(s), {} warning(s)",
        failures, warnings
    );
    if failures > 0 {
        return Err(Error::lifecycle("diagnostics found local TIXSEC failures"));
    }
    Ok(())
}

fn report_check(name: &str, passed: bool, ok: &str, failed: &str, failures: &mut u32) {
    if passed {
        println!("PASS  {name:<17} {ok}");
    } else {
        *failures += 1;
        println!("FAIL  {name:<17} {failed}");
    }
}

fn parse_count(value: &str, label: &str) -> Result<usize> {
    let count = value.parse::<usize>().map_err(|_| {
        Error::invalid_argument(format!("{label} count must be a positive integer"))
    })?;
    if count == 0 || count > 1000 {
        return Err(Error::invalid_argument(format!(
            "{label} count must be between 1 and 1000"
        )));
    }
    Ok(count)
}

fn run_maintenance_compact() -> Result<()> {
    let application = Application::new()?;
    let paths = application.paths();
    let config = Config::load(&paths.config)?;
    let summary = compact_retention(paths, config.evidence_retention_days, true)?;
    println!("Retention window: {} days", summary.retention_days);
    println!("Retention cutoff (Unix seconds): {}", summary.cutoff_unix);
    println!("Records pruned: {}", summary.pruned);
    println!("Records kept: {}", summary.kept);
    if let Some(archive) = &summary.archive_path {
        println!("Archive: {}", archive.display());
    }
    println!("Retained sequence starts at: {}", summary.start_sequence);
    Ok(())
}

fn run_protect(arguments: &[String]) -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    let paths = application.paths().clone();
    match (
        arguments.get(1).map(String::as_str),
        arguments.get(2).map(String::as_str),
    ) {
        (None, _) | (Some("status"), None) | (Some("list"), None) => print_protect_status(&paths),
        (Some("auth"), Some("on")) => {
            let mut config = Config::load(&paths.config)?;
            config.require_operator_auth = true;
            config.validate()?;
            crate::core::storage::write_private_atomic(&paths.config, &config.render())?;
            println!("Operator OS authentication is required for sensitive actions.");
            Ok(())
        }
        (Some("auth"), Some("off")) => {
            let mut config = Config::load(&paths.config)?;
            config.require_operator_auth = false;
            config.validate()?;
            crate::core::storage::write_private_atomic(&paths.config, &config.render())?;
            println!("Operator OS authentication is not required for sensitive actions.");
            Ok(())
        }
        (Some("enable"), None) => {
            let mut config = Config::load(&paths.config)?;
            config.protection_enabled = true;
            config.validate()?;
            crate::core::storage::write_private_atomic(&paths.config, &config.render())?;
            println!("Protection setting enabled.");
            println!("Restart SENTINEL with: sudo /usr/local/bin/tixsec install");
            Ok(())
        }
        (Some("disable"), None) => {
            let mut config = Config::load(&paths.config)?;
            config.protection_enabled = false;
            config.validate()?;
            crate::core::storage::write_private_atomic(&paths.config, &config.render())?;
            println!("Protection setting disabled. Restart SENTINEL for the change to take effect.");
            Ok(())
        }
        (Some("baseline"), Some("list")) => {
            let baselines = baselines::load_file_baselines(&paths)?;
            if baselines.is_empty() {
                println!("No approved file baselines are recorded.");
            } else {
                println!("Approved file baselines:");
                for baseline in baselines {
                    println!(
                        "  {}  {}  {}  sha256={}  recorded={}",
                        baseline.baseline_id,
                        baseline.entry_type,
                        baseline.path,
                        &baseline.sha256[..baseline.sha256.len().min(16)],
                        baseline.recorded_unix
                    );
                }
            }
            Ok(())
        }
        (Some("baseline"), Some("add")) => {
            let target = arguments.get(3).ok_or_else(|| {
                Error::invalid_argument("usage: tixsec protect baseline add <path>")
            })?;
            let added = baselines::add_file_baseline(&paths, Path::new(target))?;
            let _ = recovery::write_checkpoint(&paths, "file_baseline_added");
            println!(
                "Added {} approved baseline entr{} for {}.",
                added.len(),
                if added.len() == 1 { "y" } else { "ies" },
                target
            );
            Ok(())
        }
        (Some("baseline"), Some("remove")) => {
            let target = arguments.get(3).ok_or_else(|| {
                Error::invalid_argument("usage: tixsec protect baseline remove <path>")
            })?;
            let removed = baselines::remove_file_baseline(&paths, Path::new(target))?;
            let _ = recovery::write_checkpoint(&paths, "file_baseline_removed");
            println!("Removed {removed} baseline entr(ies).");
            Ok(())
        }
        (Some("baseline"), Some("verify")) => {
            let mismatches = baselines::verify_file_baselines(&paths)?;
            if mismatches.is_empty() {
                println!("All approved file baselines match the current files.");
            } else {
                println!("Baseline mismatches found: {}", mismatches.len());
                for mismatch in &mismatches {
                    println!("  {}  {}  {}", mismatch.kind, mismatch.path, mismatch.detail);
                }
                let _ = record_baseline_event(
                    &paths,
                    "baseline_verification_failed",
                    &format!("mismatches={}", mismatches.len()),
                );
            }
            let _ = recovery::write_checkpoint(&paths, "file_baseline_verified");
            Ok(())
        }
        (Some("startup"), Some("baseline")) => {
            let entries = baselines::save_startup_baseline(&paths)?;
            let _ = recovery::write_checkpoint(&paths, "startup_baseline_saved");
            println!("Saved {} startup integrity baseline entr(ies).", entries.len());
            Ok(())
        }
        (Some("startup"), Some("verify")) => {
            let mismatches = baselines::verify_startup_baseline(&paths)?;
            if mismatches.is_empty() {
                println!("Startup entries match the approved baseline.");
            } else {
                println!("Startup integrity mismatches found: {}", mismatches.len());
                for mismatch in &mismatches {
                    println!("  {}  {}  {}", mismatch.kind, mismatch.path, mismatch.detail);
                }
                let _ = record_baseline_event(
                    &paths,
                    "startup_integrity_failed",
                    &format!("mismatches={}", mismatches.len()),
                );
            }
            Ok(())
        }
        (Some("network"), Some("baseline")) => {
            let snapshot = baselines::save_network_config_baseline(&paths)?;
            println!(
                "Saved network configuration baseline: {} (digest {})",
                snapshot.summary,
                &snapshot.digest[..snapshot.digest.len().min(16)]
            );
            Ok(())
        }
        (Some("network"), Some("verify")) => {
            match baselines::verify_network_config_baseline(&paths)? {
                None => println!("No network configuration baseline is recorded."),
                Some((changed, detail)) => {
                    println!("{} {detail}", if changed { "CHANGED:" } else { "OK:" });
                    if changed {
                        let _ = record_baseline_event(
                            &paths,
                            "network_configuration_changed",
                            &detail,
                        );
                    }
                }
            }
            Ok(())
        }
        (Some("backup"), Some("add")) => {
            let name = arguments.get(3).ok_or_else(|| {
                Error::invalid_argument(
                    "usage: tixsec protect backup add <name> <manifest-file>",
                )
            })?;
            let manifest = arguments.get(4).ok_or_else(|| {
                Error::invalid_argument(
                    "usage: tixsec protect backup add <name> <manifest-file>",
                )
            })?;
            let count = backup::add_manifest(&paths, name, Path::new(manifest))?;
            println!("Saved backup manifest '{name}' with {count} file entr(ies).");
            Ok(())
        }
        (Some("backup"), Some("list")) => {
            let names = backup::list_manifests(&paths)?;
            if names.is_empty() {
                println!("No backup manifests are stored.");
            } else {
                println!("Backup manifests:");
                for name in names {
                    println!("  {name}");
                }
            }
            Ok(())
        }
        (Some("gates"), None) => {
            let mut application = Application::new()?;
            application.ensure_required_files()?;
            let status = application.status()?;
            print!(
                "{}",
                gates::render_gates(&status.gates, status.state == ProtectionState::Active)
            );
            println!("Protection state: {}", status.state.label());
            Ok(())
        }
        (Some("scan"), Some(target)) => {
            let bad_hashes = load_bad_hashes(&bad_hashes_path(&paths))?;
            let path = Path::new(target);
            let metadata = std::fs::symlink_metadata(path)
                .map_err(|error| Error::io("failed to inspect the scan target", error))?;
            let findings = if metadata.is_dir() {
                inspect_directory(path, &bad_hashes, 512)?
            } else {
                let inspection = inspect_file(path, &bad_hashes)?;
                if inspection.indicators.is_empty() {
                    Vec::new()
                } else {
                    vec![inspection]
                }
            };
            if findings.is_empty() {
                println!("No malicious-file indicators were found in {target}.");
            } else {
                println!("Deterministic malicious-file indicators found: {}", findings.len());
                for finding in findings {
                    println!(
                        "  {}  [{}]  sha256={}",
                        finding.path,
                        finding.indicators.join(", "),
                        &finding.sha256[..finding.sha256.len().min(16)]
                    );
                }
            }
            Ok(())
        }
        (Some("backup"), Some("verify")) => {
            if let Some(name) = arguments.get(3) {
                let result = backup::verify_manifest(&paths, name)?;
                print_backup_verification(&result);
                if !result.valid() {
                    let _ = record_baseline_event(
                        &paths,
                        "backup_integrity_failed",
                        &format!("manifest={name}"),
                    );
                }
            } else {
                let results = backup::verify_all(&paths)?;
                if results.is_empty() {
                    println!("No backup manifests are stored.");
                }
                for result in results {
                    print_backup_verification(&result);
                    if !result.valid() {
                        let _ = record_baseline_event(
                            &paths,
                            "backup_integrity_failed",
                            &format!("manifest={}", result.name),
                        );
                    }
                }
            }
            Ok(())
        }
        _ => Err(Error::invalid_argument(
            "usage: tixsec protect [status|enable|disable|baseline list|baseline add <path>|baseline remove <path>|baseline verify|startup baseline|startup verify|network baseline|network verify|backup list|backup add <name> <manifest>|backup verify [name]|scan <path>|gates]",
        )),
    }
}

fn print_backup_verification(result: &backup::BackupVerification) {
    if result.valid() {
        println!(
            "Backup manifest '{}': OK ({} of {} files verified)",
            result.name, result.verified, result.entries
        );
    } else {
        println!(
            "Backup manifest '{}': {} of {} files verified, {} missing, {} modified",
            result.name,
            result.verified,
            result.entries,
            result.missing.len(),
            result.modified.len()
        );
        for path in &result.missing {
            println!("  missing: {path}");
        }
        for path in &result.modified {
            println!("  modified: {path}");
        }
        for issue in &result.issues {
            println!("  issue: {issue}");
        }
    }
}

fn record_baseline_event(
    paths: &crate::core::storage::StatePaths,
    operation: &str,
    detail: &str,
) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let mut store = EventStore::open(&paths.events)?;
    store.append(crate::core::events::EventInput {
        category: "file_integrity".to_owned(),
        source: "tixsec:protect".to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: "manual_protection_check".to_owned(),
        actor: "operator".to_owned(),
        process: "tixsec".to_owned(),
        resource: operation.to_owned(),
        operation: operation.to_owned(),
        result: "observed".to_owned(),
        original: format!("detail={detail}"),
    })?;
    Ok(())
}

fn print_protect_status(paths: &crate::core::storage::StatePaths) -> Result<()> {
    let config = Config::load(&paths.config)?;
    let file_baselines = baselines::load_file_baselines(paths)
        .map(|items| items.len())
        .unwrap_or(0);
    let startup_baselines = baselines::load_startup_baselines(paths)
        .map(|items| items.len())
        .unwrap_or(0);
    let network_baselines = baselines::load_network_baselines(paths)
        .map(|items| items.len())
        .unwrap_or(0);
    let backups = backup::list_manifests(paths)
        .map(|items| items.len())
        .unwrap_or(0);
    println!(
        "Protection setting: {}",
        if config.protection_enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!(
        "Operator OS authentication: {} (native PAM support: {})",
        if config.require_operator_auth {
            "required"
        } else {
            "not required"
        },
        if operator_auth::pam_library_available() {
            "available"
        } else {
            "unavailable"
        }
    );
    println!("Protected locations: {}", config.protected_paths.len());
    for path in &config.protected_paths {
        println!("  {}", path.display());
    }
    println!("Approved file baselines: {file_baselines}");
    println!("Startup baselines: {startup_baselines}");
    println!("Network configuration baselines: {network_baselines}");
    println!("Backup manifests: {backups}");
    println!("Use 'tixsec protect baseline add <path>' to approve a file or folder.");
    Ok(())
}

fn print_monitor() -> Result<()> {
    let application = Application::new()?;
    let paths = application.paths();
    let status = SentinelSupervisor::observe(paths)?;
    let config = Config::load(&paths.config)?;
    println!(
        "Monitoring interval: {} ms",
        config.health_check_interval_ms
    );
    println!(
        "Monitoring configuration: protected_paths={}, authentication_logs={}",
        config.protected_paths.len(),
        config.authentication_logs.len()
    );
    print_collectors(&status);
    let file_baselines = baselines::load_file_baselines(paths)
        .map(|items| items.len())
        .unwrap_or(0);
    let startup_baselines = baselines::load_startup_baselines(paths)
        .map(|items| items.len())
        .unwrap_or(0);
    let attempts = load_attempts(paths).map(|items| items.len()).unwrap_or(0);
    println!("File baselines: {file_baselines}");
    println!("Startup baselines: {startup_baselines}");
    println!("Recorded sign-in attempts: {attempts}");
    Ok(())
}

fn print_attempts(count: usize, threshold: usize) -> Result<()> {
    let application = Application::new()?;
    let paths = application.paths();
    let added = ingest_from_events(paths)?;
    let attempts = load_attempts(paths)?;
    println!(
        "Sign-in attempt history: {} record(s) ({} new from activity record)",
        attempts.len(),
        added
    );
    let start = attempts.len().saturating_sub(count);
    for attempt in &attempts[start..] {
        println!(
            "  {}  {:<10}  {:<20}  from {:<18}  {}  ({})",
            attempt.observed_unix,
            attempt.source,
            attempt.actor,
            attempt.source_address,
            result_label(&attempt.result),
            attempt.reason
        );
    }
    let patterns = detect_changing_usernames(&attempts, threshold, 300);
    if patterns.is_empty() {
        println!(
            "Changing-username patterns: none detected (threshold {threshold} in 300 seconds)."
        );
    } else {
        println!("Changing-username patterns:");
        for pattern in patterns {
            println!(
                "  source {} ({}): {} failed attempts across {} usernames in {} seconds: {}",
                pattern.source_address,
                pattern.source,
                pattern.count,
                pattern.usernames.len(),
                pattern.last_unix.saturating_sub(pattern.first_unix),
                pattern.usernames.join(", ")
            );
        }
    }
    Ok(())
}

fn print_maintenance() -> Result<()> {
    let application = Application::new()?;
    let paths = application.paths();
    let bytes = directory_size(&paths.root);
    let event_count = EventStore::verify_read_only(&paths.events)
        .map(|status| status.record_count)
        .unwrap_or(0);
    let incident_count = IncidentStore::new(&paths.root)
        .list()
        .map(|items| items.len())
        .unwrap_or(0);
    let config = Config::load(&paths.config)?;
    println!("State directory: {}", paths.root.display());
    println!("Local storage used: {} bytes", bytes);
    println!("Event records: {event_count}");
    println!("Incident records: {incident_count}");
    println!(
        "Evidence retention setting: {} days",
        config.evidence_retention_days
    );
    println!("Protected paths: {}", config.protected_paths.len());
    println!("Stores:");
    for status in store_statuses(paths) {
        println!(
            "  {:<20} {:<8} records={:<6} bytes={:<9} {}  {}",
            status.name,
            if status.valid { "OK" } else { "INVALID" },
            status.records,
            status.bytes,
            if status.exists { "present" } else { "missing" },
            status.detail
        );
    }
    println!("Maintenance commands:");
    println!("  tixsec maintenance compact --yes   Apply evidence retention safely");
    println!("  tixsec doctor");
    println!("  tixsec evidence verify");
    println!("  tixsec evidence export <directory>");
    println!("  tixsec uninstall");
    Ok(())
}

fn directory_size(path: &std::path::Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.is_dir() {
            total = total.saturating_add(directory_size(&entry.path()));
        } else {
            total = total.saturating_add(metadata.len());
        }
    }
    total
}

fn print_correlations(count: usize) -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open(&application.paths().events)?;
    let records = store.read_all()?;
    let correlations = records
        .into_iter()
        .filter(|record| record.category == "correlation")
        .collect::<Vec<_>>();
    if correlations.is_empty() {
        println!("No evidence-backed correlations recorded.");
        return Ok(());
    }
    println!("TIXSEC correlations:");
    for record in correlations.iter().rev().take(count).rev() {
        print!("{}", render_event_summary(record));
        println!("  Details: {}", record.original);
    }
    Ok(())
}

fn print_alerts(count: usize) -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open_query(&application.paths().events);
    let mut records = store.read_recent(2_000_000)?;
    let mut detections = records
        .drain(..)
        .into_iter()
        .filter(|record| record.category == "detection")
        .collect::<Vec<_>>();
    if detections.is_empty() {
        detections = store
            .read_all()?
            .into_iter()
            .filter(|record| record.category == "detection")
            .collect::<Vec<_>>();
    }
    if detections.is_empty() {
        println!("No security alerts recorded.");
        return Ok(());
    }
    println!("Security alerts:");
    for record in detections.iter().rev().take(count).rev() {
        let reason = record
            .original
            .split_once("reason=")
            .and_then(|(_, rest)| rest.split(';').next())
            .map(str::trim)
            .unwrap_or("Recent activity matched a TIXSEC security rule.");
        println!("  {}", rule_label(&record.resource));
        println!("    Priority: {}", result_label(&record.result));
        println!(
            "    Time: {}",
            crate::core::time::format_local_time(record.collected_unix)
        );
        println!("    Who or what: {}", actor_label(&record.actor));
        println!(
            "    What happened: {}",
            rule_reason(&record.resource).unwrap_or(reason)
        );
        println!("    Record: #{}", record.sequence);
    }
    Ok(())
}

fn print_activity(count: usize) -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open_query(&application.paths().events);
    let records = store.tail_matching(count, 64 * 1024 * 1024, |record| {
        is_activity_feed_event(&record.category, &record.operation, &record.result)
    })?;
    if records.is_empty() {
        println!("No security activity recorded yet.");
        return Ok(());
    }
    println!("Recent activity:");
    for record in &records {
        print_event_record(record, false);
    }
    println!(
        "{}",
        fit_line(
            &format!("Tip: run 'tixsec history' for full details or 'tixsec events tail {count}' for raw records."),
            terminal_width()
        )
    );
    Ok(())
}

fn create_protected_folder_command(name: &str) -> Result<()> {
    let mut application = Application::new()?;
    application.ensure_required_files()?;
    let path = protected_workspace::create_protected_folder(application.paths(), name)?;
    println!(
        "Protected folder created, baselined, and monitored: {}",
        path.display()
    );
    println!("Any file or folder created inside it is flagged by TIXSEC.");
    let command = if Path::new("/usr/local/bin/tixsec").exists() {
        "sudo /usr/local/bin/tixsec"
    } else {
        "tixsec"
    };
    println!("Delete later with: {command} del dir {name}");
    println!("If deletion is locked, run: {command} unlock dir {name}");
    Ok(())
}

fn confirm_and_authenticate_folder_deletion(name: &str) -> Result<()> {
    print!("Type 'delete folder {name}' to confirm deletion: ");
    let _ = std::io::stdout().flush();
    let mut confirmation = String::new();
    std::io::stdin()
        .read_line(&mut confirmation)
        .map_err(|error| Error::io("failed to read deletion confirmation", error))?;
    if !deletion_confirmation_matches(name, &confirmation) {
        return Err(Error::permission(
            "deletion confirmation did not match the required phrase",
        ));
    }
    operator_auth::verify_device_owner()?;
    Ok(())
}

fn deletion_confirmation_matches(name: &str, confirmation: &str) -> bool {
    let expected = format!("delete folder {}", name.trim());
    confirmation.trim().eq_ignore_ascii_case(&expected)
}

fn delete_protected_folder_command(name: &str) -> Result<()> {
    let application = Application::new()?;
    let paths = application.paths().clone();
    if paths.root == Path::new(SYSTEM_STATE_ROOT) && current_effective_uid()? != Some(0) {
        return Err(Error::permission(format!(
            "TIXSEC is installed system-wide; run 'sudo /usr/local/bin/tixsec del dir {name}'"
        )));
    }
    confirm_and_authenticate_folder_deletion(name)?;
    let path = protected_workspace::delete_protected_folder(&paths, name)?;
    println!(
        "Protected folder deleted and removed from monitoring: {}",
        path.display()
    );
    Ok(())
}

fn unlock_protected_folder_command(name: &str) -> Result<()> {
    let application = Application::new()?;
    let paths = application.paths().clone();
    if paths.root == Path::new(SYSTEM_STATE_ROOT) && current_effective_uid()? != Some(0) {
        return Err(Error::permission(format!(
            "TIXSEC is installed system-wide; run 'sudo /usr/local/bin/tixsec unlock dir {name}'"
        )));
    }
    operator_auth::verify_device_owner()?;
    let path = protected_workspace::unlock_protected_folder(&paths, name)?;
    println!(
        "TIXSEC folder lock cleared for {}. Close any application still using it, then retry 'del dir'.",
        path.display()
    );
    Ok(())
}

fn print_history(count: usize) -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open_query(&application.paths().events);
    let records = store.tail_matching(count, 64 * 1024 * 1024, |record| {
        is_activity_feed_event(&record.category, &record.operation, &record.result)
    })?;
    if records.is_empty() {
        println!("No activity history recorded yet.");
        return Ok(());
    }
    print_history_table(&records);
    Ok(())
}

fn history_table_columns(width: usize) -> Vec<(&'static str, usize)> {
    let width = width.max(72);
    if width >= 120 {
        let flexible = width.saturating_sub(18 + 7 + 8 + 10);
        let action = (flexible * 28) / 100;
        let kind = (flexible * 16) / 100;
        let who = (flexible * 18) / 100;
        let location = flexible.saturating_sub(action + kind + who).max(12);
        vec![
            ("Record", 7),
            ("Time", 8),
            ("Action", action.max(16)),
            ("Type", kind.max(12)),
            ("Who", who.max(10)),
            ("Where", location),
            ("Result", 10),
        ]
    } else if width >= 96 {
        let flexible = width.saturating_sub(15 + 7 + 8 + 10);
        let action = (flexible * 34) / 100;
        let who = (flexible * 24) / 100;
        let location = flexible.saturating_sub(action + who).max(12);
        vec![
            ("Record", 7),
            ("Time", 8),
            ("Action", action.max(16)),
            ("Who", who.max(10)),
            ("Where", location),
            ("Result", 10),
        ]
    } else {
        let flexible = width.saturating_sub(12 + 7 + 8 + 9);
        let action = ((flexible * 42) / 100).max(14);
        let who_where = flexible.saturating_sub(action).max(14);
        vec![
            ("Record", 7),
            ("Time", 8),
            ("Action", action),
            ("Who / Where", who_where),
            ("Result", 9),
        ]
    }
}

fn print_history_table(records: &[EventRecord]) {
    let columns = history_table_columns(terminal_width());
    let widths = columns.iter().map(|(_, width)| *width).collect::<Vec<_>>();
    let headers = columns
        .iter()
        .map(|(header, _)| (*header).to_owned())
        .collect::<Vec<_>>();
    print_history_border(&widths);
    print_history_row(&headers, &widths);
    print_history_border(&widths);
    for record in records {
        let title = event_title(&record.category, &record.operation, &record.result);
        let category = category_label(&record.category);
        let actor = actor_label(&record.actor);
        let location = resource_label(&record.category, &record.resource);
        let result = if record.category == "correlation" {
            confidence_label(&record.result)
        } else {
            result_label(&record.result)
        };
        let cells = if columns.len() == 5 {
            vec![
                format!("#{}", record.sequence),
                crate::core::time::format_local_time(record.collected_unix),
                format!("{title} [{category}]"),
                format!("{actor} | {location}"),
                result,
            ]
        } else if columns.len() == 6 {
            vec![
                format!("#{}", record.sequence),
                crate::core::time::format_local_time(record.collected_unix),
                title,
                actor,
                location,
                result,
            ]
        } else {
            vec![
                format!("#{}", record.sequence),
                crate::core::time::format_local_time(record.collected_unix),
                title,
                category,
                actor,
                location,
                result,
            ]
        };
        print_history_row(&cells, &widths);
        print_history_border(&widths);
    }
}

fn print_history_border(widths: &[usize]) {
    print!("+");
    for width in widths {
        print!("{}+", "-".repeat(width + 2));
    }
    println!();
}

fn print_history_row(cells: &[String], widths: &[usize]) {
    let wrapped = cells
        .iter()
        .zip(widths.iter())
        .map(|(cell, width)| wrap_line(cell, *width))
        .collect::<Vec<_>>();
    let height = wrapped.iter().map(Vec::len).max().unwrap_or(0).max(1);
    for line_index in 0..height {
        print!("|");
        for (column, width) in widths.iter().enumerate() {
            let value = wrapped
                .get(column)
                .and_then(|lines| lines.get(line_index))
                .map(String::as_str)
                .unwrap_or("");
            let padding = width.saturating_sub(value.chars().count());
            print!(" {value}{} |", " ".repeat(padding));
        }
        println!();
    }
}

fn print_event_record(record: &EventRecord, detailed: bool) {
    let width = terminal_width();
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
        "{}",
        fit_line(
            &format!(
                "  {}  {}",
                crate::core::time::format_local_time(record.collected_unix),
                title
            ),
            width
        )
    );
    for line in wrap_line(&description, width.saturating_sub(4)) {
        println!("    {line}");
    }
    if detailed {
        let details = [
            ("Who or what", actor_label(&record.actor)),
            ("Where", resource_label(&record.category, &record.resource)),
            ("Process", process_label(&record.process)),
            ("Source", source_label(&record.source)),
            ("Type", category_label(&record.category)),
            ("Action", operation_label(&record.operation)),
            (
                "Result",
                if record.category == "correlation" {
                    confidence_label(&record.result)
                } else {
                    result_label(&record.result)
                },
            ),
            ("Record", format!("#{}", record.sequence)),
        ];
        for (label, value) in details {
            for (index, line) in wrap_line(&format!("{label}: {value}"), width.saturating_sub(4))
                .iter()
                .enumerate()
            {
                if index == 0 {
                    println!("    {line}");
                } else {
                    println!("      {line}");
                }
            }
        }
    }
}

fn run_interactive_menu() -> Result<()> {
    loop {
        println!("\nTIXSEC menu");
        println!("  1. Status");
        println!("  2. Dashboard");
        println!("  3. Recent activity");
        println!("  4. Health and evidence check");
        println!("  5. Start");
        println!("  6. Stop");
        println!("  7. Advanced help");
        println!("  0. Exit");
        print!("Select: ");
        std::io::stdout()
            .flush()
            .map_err(|error| Error::io("failed to flush menu prompt", error))?;
        let mut input = String::new();
        std::io::stdin()
            .read_line(&mut input)
            .map_err(|error| Error::io("failed to read menu input", error))?;
        match input.trim() {
            "1" => print_status(&mut Application::new()?)?,
            "2" => print_dashboard()?,
            "3" => print_activity(20)?,
            "4" => {
                print_dashboard()?;
                print_event_store_status()?;
            }
            "5" => start_sentinel()?,
            "6" => stop_sentinel()?,
            "7" => println!("{USAGE}"),
            "0" => break,
            other => println!("Unknown choice: {other}"),
        }
    }
    Ok(())
}

fn print_status(application: &mut Application) -> Result<()> {
    let status = application.status()?;
    println!("Product: {PRODUCT_NAME} {}", status.product_version);
    println!("Installed: {}", if status.installed { "yes" } else { "no" });
    println!("Protection state: {}", status.state.label());
    if !status.gates.is_empty() {
        print!(
            "{}",
            gates::render_gates(&status.gates, status.state == ProtectionState::Active)
        );
    }
    println!(
        "SENTINEL running: {}",
        if status.sentinel.running { "yes" } else { "no" }
    );
    println!(
        "SENTINEL PID: {}",
        status
            .sentinel
            .pid
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned())
    );
    println!("SENTINEL reported state: {}", status.sentinel.state);
    println!("SENTINEL reason: {}", status.sentinel.reason);
    println!("Status snapshot (Unix seconds): {}", status.snapshot_unix);
    for issue in &status.issues {
        println!("Issue: {issue}");
    }
    if !status.installed {
        println!(
            "Foundation state directory: {}",
            application.paths().root.display()
        );
        println!("Run 'tixsec init' to initialize the local foundation.");
    }
    println!("Subsystem health:");
    for subsystem in status.subsystems {
        println!(
            "  {}: {} ({})",
            subsystem.name, subsystem.state, subsystem.detail
        );
        if subsystem.state == SubsystemState::NotImplemented {
            println!("    This capability is not claimed as operational.");
        }
    }
    print_collectors(&status.sentinel);
    println!(
        "Event records: {}",
        status
            .sentinel
            .event_record_count
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned())
    );
    println!(
        "Event last sequence: {}",
        status
            .sentinel
            .event_last_sequence
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned())
    );
    Ok(())
}

fn print_collectors(status: &crate::core::sentinel::SentinelStatus) {
    if status.collectors.is_empty() {
        println!("Collectors: unavailable");
    } else {
        println!(
            "{}",
            if status.running {
                "Collectors:"
            } else {
                "Last known collectors (SENTINEL is stopped):"
            }
        );
        for collector in &status.collectors {
            println!(
                "  {}: {} (observations={}, source={})",
                collector.id,
                collector.state.label(),
                collector.observations,
                collector.source
            );
            println!("    {}", collector.detail);
        }
    }
    if status.monitoring_gaps.is_empty() {
        println!(
            "{}",
            if status.running {
                "Monitoring gaps: none reported"
            } else {
                "Last known monitoring gaps: none reported"
            }
        );
    } else {
        println!(
            "{}",
            if status.running {
                "Monitoring gaps:"
            } else {
                "Last known monitoring gaps:"
            }
        );
        for gap in &status.monitoring_gaps {
            println!("  - {gap}");
        }
    }
}

fn print_network_status() -> Result<()> {
    let application = Application::new()?;
    let sentinel = SentinelSupervisor::observe(application.paths())?;
    let policy = NetworkPolicy::load(&application.paths().network_policy)?;
    println!("Network policy version: {}", policy.version);
    println!("Network policy rules: {}", policy.rules.len());
    println!("Network policy enforcement: no (observation-only)");
    let collector = sentinel
        .collectors
        .iter()
        .find(|collector| collector.id == "network");
    if let Some(collector) = collector {
        println!("Network collector: {}", collector.state.label());
        println!("Network observations: {}", collector.observations);
        println!("Network source: {}", collector.source);
        println!("Network detail: {}", collector.detail);
        if let Some(gap) = &collector.monitoring_gap {
            println!("Network monitoring gap: {gap}");
        }
    } else {
        println!("Network collector: unavailable");
    }
    Ok(())
}

fn print_network_history(count: usize) -> Result<()> {
    let application = Application::new()?;
    let network_events = recent_events_for_categories(
        &application.paths().events,
        &[
            "network_snapshot",
            "network_policy",
            "network_snapshot_absence",
        ],
        count,
    )?;
    if network_events.is_empty() {
        println!("No network activity recorded yet.");
        return Ok(());
    }
    println!("Network history:");
    for record in network_events.iter().rev().take(count).rev() {
        print_event_record(record, true);
    }
    Ok(())
}

fn print_file_history(count: usize) -> Result<()> {
    let application = Application::new()?;
    let file_events =
        recent_events_for_categories(&application.paths().events, &["file_integrity"], count)?;
    if file_events.is_empty() {
        println!("No protected file activity recorded yet.");
        return Ok(());
    }
    println!("File protection history:");
    for record in file_events.iter().rev().take(count).rev() {
        print_event_record(record, true);
    }
    Ok(())
}

fn print_process_history(count: usize) -> Result<()> {
    let application = Application::new()?;
    let process_events =
        recent_events_for_categories(&application.paths().events, &["process_lifecycle"], count)?;
    if process_events.is_empty() {
        println!("No process activity recorded yet.");
        return Ok(());
    }
    println!("Process history:");
    for record in process_events.iter().rev().take(count).rev() {
        print_event_record(record, true);
    }
    Ok(())
}

fn print_process_ancestry(identity: &str) -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open(&application.paths().events)?;
    let records = store.read_all()?;
    let mut current = identity.to_owned();
    let mut chain = Vec::new();
    for _ in 0..64 {
        let relationship = records
            .iter()
            .filter(|record| {
                record.category == "process_lifecycle"
                    && record.operation == "process_parent_relationship"
                    && record.process == current
            })
            .last();
        let Some(relationship) = relationship else {
            break;
        };
        let parent = relationship
            .original
            .split_once("parent_instance=")
            .and_then(|(_, rest)| rest.split(';').next())
            .map(str::trim)
            .unwrap_or("unavailable")
            .to_owned();
        chain.push((
            current.clone(),
            relationship.quality.clone(),
            parent.clone(),
        ));
        if parent == "unavailable" {
            break;
        }
        current = parent;
    }
    if chain.is_empty() {
        println!("No observed ancestry evidence for the requested process instance.");
        return Ok(());
    }
    println!("Observed ancestry (newest to oldest):");
    for (child, quality, parent) in chain {
        println!("  {child}");
        println!("    parent: {parent}");
        println!("    evidence quality: {quality}");
    }
    println!("Note: ancestry stops where observed parent-instance evidence is unavailable.");
    Ok(())
}

fn print_authentication_history(count: usize) -> Result<()> {
    let application = Application::new()?;
    let authentication =
        recent_events_for_categories(&application.paths().events, &["authentication"], count)?;
    if authentication.is_empty() {
        println!("No sign-in activity recorded yet.");
        return Ok(());
    }
    println!("Sign-in history:");
    for record in authentication.iter().rev().take(count).rev() {
        print_event_record(record, true);
    }
    Ok(())
}

fn recent_events_for_categories(
    path: &Path,
    categories: &[&str],
    count: usize,
) -> Result<Vec<EventRecord>> {
    let store = EventStore::open_query(path);
    let mut records = store.tail(count.saturating_mul(10).min(1000))?;
    records.retain(|record| categories.contains(&record.category.as_str()));
    if records.len() < count {
        records = store.read_all()?;
        records.retain(|record| categories.contains(&record.category.as_str()));
    }
    Ok(records)
}

fn print_authentication_investigation(threshold: usize) -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open(&application.paths().events)?;
    let records = store.read_all()?;
    let findings = investigate_failed_authentication(&records, threshold, 300);
    if findings.is_empty() {
        println!("No repeated failed-authentication finding at threshold {threshold} within 300 seconds.");
        return Ok(());
    }
    println!("Authentication findings (threshold={threshold}, window=300s):");
    for finding in findings {
        println!("  Account: {}", finding.account);
        println!("  Observed failures: {}", finding.failures);
        println!(
            "  Sequences: {}..{}",
            finding.first_sequence, finding.last_sequence
        );
        println!(
            "  Observed window (Unix): {}..{}",
            finding.first_collected_unix, finding.last_collected_unix
        );
        println!(
            "  Source addresses: {}",
            if finding.source_addresses.is_empty() {
                "unavailable".to_owned()
            } else {
                finding.source_addresses.join(", ")
            }
        );
        println!("  Evidence: {}", finding.evidence_event_ids.join(", "));
    }
    println!("Note: account and source address are observations, not proof of human identity.");
    Ok(())
}

fn print_event_store_status() -> Result<()> {
    let application = Application::new()?;
    let status = EventStore::verify_read_only(&application.paths().events)
        .map_err(|error| Error::storage(format!("event store verification failed: {error}")))?;
    println!("Event store: {}", status.path.display());
    println!("Event store valid: {}", yes_no(status.valid));
    println!("Event records: {}", status.record_count);
    println!(
        "Event last sequence: {}",
        status
            .last_sequence
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned())
    );
    for issue in &status.issues {
        println!("Event store issue: {issue}");
    }
    if !status.valid {
        return Err(Error::storage("event store verification failed"));
    }
    Ok(())
}

fn print_event_tail(count: usize) -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open(&application.paths().events)?;
    let records = store.tail(count)?;
    if records.is_empty() {
        println!("No persisted events.");
        return Ok(());
    }
    for record in records {
        print!("{}", render_event_summary(&record));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn print_service_status() -> Result<()> {
    let status = ServiceManager::inspect()?;
    println!("Service unit installed: {}", yes_no(status.unit_installed));
    println!(
        "Service unit matches this build: {}",
        yes_no(status.unit_matches_expected)
    );
    println!("Service enabled for boot: {}", yes_no(status.unit_enabled));
    println!(
        "Installed binary present: {}",
        yes_no(status.binary_installed)
    );
    println!(
        "Installed binary matches this build: {}",
        yes_no(status.binary_matches_source)
    );
    println!("SENTINEL running: {}", yes_no(status.engine_running));
    println!("SENTINEL reported state: {}", status.engine_state);
    if status.unit_installed && !status.unit_matches_expected {
        println!("Warning: installed service unit differs from this build.");
    }
    if status.binary_installed
        && !status.binary_matches_source
        && current_effective_uid()?.unwrap_or(1) == 0
    {
        println!("Warning: installed service binary differs from this build.");
    }
    if status.unit_enabled && !status.engine_running {
        println!("Service is enabled but SENTINEL is not currently running.");
    }
    Ok(())
}

fn run_update(check_only: bool, force: bool) -> Result<()> {
    println!("Checking for TIXSEC updates...");
    let report = crate::core::release::update_tixsec(check_only, force)?;
    if report.already_current && !report.installed {
        println!(
            "TIXSEC is already up to date (version {}).",
            report.current_version
        );
        if check_only {
            println!("Latest published version: {}", report.latest_version);
        }
        return Ok(());
    }
    if check_only {
        println!(
            "Update available: {} -> {}",
            report.current_version, report.latest_version
        );
        println!("Asset: {} (SHA-256 verified)", report.asset);
        println!("SHA-256: {}", report.sha256);
        println!("Run 'sudo /usr/local/bin/tixsec update' to install it.");
        return Ok(());
    }
    println!("Downloaded {} (SHA-256 verified).", report.asset);
    println!("SHA-256: {}", report.sha256);
    println!(
        "Updated TIXSEC: {} -> {}",
        report.current_version, report.latest_version
    );
    if report.installed {
        if report.restarted {
            println!("SENTINEL restarted and verified.");
        }
        if let Some(pid) = report.pid {
            println!("SENTINEL PID: {pid}");
        }
        println!("Configuration and local state were preserved.");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn print_service_install_report(report: &crate::core::service::ServiceInstallReport) {
    println!(
        "Native systemd manager reload verified: {}",
        yes_no(report.manager_reload_verified)
    );
    println!(
        "Installed binary: {}",
        if report.binary_installed {
            "/usr/local/sbin/tixsec"
        } else {
            "not installed"
        }
    );
    println!(
        "Installed command: {}",
        if report.cli_installed {
            "/usr/local/bin/tixsec"
        } else {
            "not installed"
        }
    );
    println!("Service unit installed: {}", yes_no(report.unit_installed));
    println!("Service enabled for boot: {}", yes_no(report.unit_enabled));
    println!(
        "SENTINEL started and verified: {}",
        yes_no(report.engine_started)
    );
    if let Some(pid) = report.engine_pid {
        println!("SENTINEL PID: {pid}");
    }
    match Application::new().and_then(|mut application| application.status()) {
        Ok(status) => {
            println!("Protection state: {}", status.state.label());
            for gate in status
                .gates
                .iter()
                .filter(|gate| gate.mandatory && !gate.passed)
            {
                println!("Protection issue [{}]: {}", gate.name, gate.detail);
            }
            if status.state != ProtectionState::Active {
                println!("Installation succeeded, but TIXSEC is not in ACTIVE protection state.");
                println!("Review 'sudo /usr/local/bin/tixsec protect gates' before relying on protection.");
            }
        }
        Err(error) => {
            println!("Protection state: unavailable ({error})");
        }
    }
    if let Ok(application) = Application::new() {
        if let Ok(events) = EventStore::verify_read_only(&application.paths().events) {
            if events.record_count > 0 {
                println!(
                    "Stored event records (install does not clear history): {} (state: {})",
                    events.record_count,
                    events.path.display()
                );
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn print_service_status() -> Result<()> {
    println!("Platform: {}", crate::platform::platform_name());
    println!("Native service integration is available through 'tixsec install'.");
    println!("Platform capabilities:");
    for capability in crate::platform::native_capabilities() {
        println!(
            "  {:<24} {:<8} {}",
            capability.name,
            if capability.available {
                "ready"
            } else {
                "pending"
            },
            capability.native_interface
        );
    }
    Ok(())
}

fn print_platform() {
    println!("Platform: {}", crate::platform::platform_name());
    println!("{}", crate::platform::platform_summary());
    println!("Native capability status:");
    for capability in crate::platform::native_capabilities() {
        println!(
            "  {:<24} {:<8} {}",
            capability.name,
            if capability.available {
                "ready"
            } else {
                "pending"
            },
            capability.native_interface
        );
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn print_sentinel_status(application: &Application) -> Result<()> {
    let status = SentinelSupervisor::observe(application.paths())?;
    println!(
        "SENTINEL running: {}",
        if status.running { "yes" } else { "no" }
    );
    println!(
        "PID: {}",
        status
            .pid
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned())
    );
    println!("Reported state: {}", status.state);
    println!("Reason: {}", status.reason);
    if let Some(timestamp) = status.last_snapshot_unix {
        println!("Last health snapshot (Unix seconds): {timestamp}");
    } else {
        println!("Last health snapshot: unavailable");
    }
    if let Some(sequence) = status.last_sequence {
        println!("Last health sequence: {sequence}");
    } else {
        println!("Last health sequence: unavailable");
    }
    if status.stale_pid_record {
        println!("Warning: stale PID record detected.");
    }
    print_collectors(&status);
    println!(
        "Event records: {}",
        status
            .event_record_count
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned())
    );
    println!(
        "Event last sequence: {}",
        status
            .event_last_sequence
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned())
    );
    Ok(())
}

fn print_profile(application: &mut Application) -> Result<()> {
    ensure_installed(application)?;
    let machine = match application.profile() {
        Ok(profile) => profile.clone(),
        Err(_) => MachineProfile::load(&application.paths().profile)?,
    };
    let administrator = application.administrator_profile()?;
    print_machine_profile(&machine);
    print_administrator_profile(&administrator);
    println!("Monitoring capabilities:");
    for capability in &machine.monitoring_capabilities {
        print_capability(capability.name, capability.implemented, capability.phase);
    }
    println!("Enforcement capabilities:");
    for capability in &machine.enforcement_capabilities {
        print_capability(capability.name, capability.implemented, capability.phase);
    }
    Ok(())
}

fn print_machine_profile(profile: &MachineProfile) {
    println!("Machine profile:");
    println!(
        "  Product: {} {}",
        profile.product_name, profile.product_version
    );
    println!("  Security engine: {}", profile.engine_name);
    println!("  Operating system: {}", profile.operating_system);
    println!("  OS release: {}", profile.operating_system_version);
    println!("  Kernel: {}", profile.kernel_version);
    println!("  Architecture: {}", profile.architecture);
    println!("  Hostname: {}", profile.hostname);
    println!(
        "  Machine ID: {}",
        profile.machine_id.as_deref().unwrap_or("unavailable")
    );
    println!(
        "  Installed: {}",
        if profile.installed { "yes" } else { "no" }
    );
}

fn print_administrator_profile(profile: &AdministratorProfile) {
    println!("Administrator profile:");
    println!(
        "  Account: {}",
        profile.account_name.as_deref().unwrap_or("unavailable")
    );
    println!(
        "  UID: {}",
        profile
            .uid
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned())
    );
    println!(
        "  Effective UID: {}",
        profile
            .effective_uid
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned())
    );
    println!(
        "  Privileged: {}",
        if profile.privileged { "yes" } else { "no" }
    );
    println!(
        "  Home: {}",
        profile.home.as_deref().unwrap_or("unavailable")
    );
    println!(
        "  Shell: {}",
        profile.shell.as_deref().unwrap_or("unavailable")
    );
    println!(
        "  Local authority: {}",
        if profile.local_authority { "yes" } else { "no" }
    );
}

fn print_config(config: &Config) {
    println!("Configuration:");
    println!("  Format version: {}", config.format_version);
    println!("  Protection enabled: {}", config.protection_enabled);
    println!(
        "  Health interval (ms): {}",
        config.health_check_interval_ms
    );
    println!("  Event queue capacity: {}", config.event_queue_capacity);
    println!(
        "  Evidence retention (days): {}",
        config.evidence_retention_days
    );
    println!(
        "Note: protection state is computed from mandatory gates (run 'tixsec protect gates')."
    );
}

#[cfg(test)]
mod tests {
    use super::{deletion_confirmation_matches, history_table_columns};

    #[test]
    fn deletion_requires_the_exact_folder_phrase() {
        assert!(deletion_confirmation_matches(
            "finance",
            "delete folder finance"
        ));
        assert!(deletion_confirmation_matches(
            "finance",
            "delete Folder finance"
        ));
        assert!(!deletion_confirmation_matches(
            "finance",
            "delete file finance"
        ));
        assert!(!deletion_confirmation_matches("finance", "delete folder"));
    }

    #[test]
    fn history_table_columns_fit_the_terminal_width() {
        for width in [72, 80, 96, 120, 160] {
            let columns = history_table_columns(width);
            let content: usize = columns.iter().map(|(_, column_width)| *column_width).sum();
            let separators = (columns.len().saturating_sub(1)) * 3;
            assert!(
                content + separators <= width,
                "columns for width {width} exceed terminal width: {}",
                content + separators
            );
        }
    }
}

fn print_capability(name: &str, implemented: bool, _phase: u8) {
    if implemented {
        println!("  {name}: implemented");
    } else {
        println!("  {name}: not implemented");
    }
}
