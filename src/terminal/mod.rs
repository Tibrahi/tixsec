use crate::core::auth::investigate_failed_authentication;
use crate::core::config::Config;
use crate::core::error::{Error, Result};
use crate::core::events::{render_event_summary, EventStore};
use crate::core::lifecycle::{Application, ProtectionState};
use crate::core::network_policy::NetworkPolicy;
use crate::core::profile::{AdministratorProfile, MachineProfile, PRODUCT_NAME, PRODUCT_VERSION};
use crate::core::sentinel::{SentinelEngine, SentinelSupervisor};
use crate::core::service::ServiceManager;
use crate::core::storage::current_effective_uid;
use crate::core::subsystem::SubsystemState;
use std::io::Write;

const USAGE: &str = "TIXSEC — simple commands

First-time local setup:
  tixsec setup              Initialize and start TIXSEC locally

Everyday use:
  tixsec start              Start protection engine
  tixsec stop               Stop protection engine safely
  tixsec uninstall          Stop engine and remove local TIXSEC data
  tixsec status             Short status
  tixsec dashboard          Clean terminal dashboard view
  tixsec activity           Recent security activity
  tixsec check              Health and evidence check
  tixsec menu               Interactive menu

System startup:
  sudo tixsec enable        Install native systemd service
  sudo tixsec disable       Remove native systemd service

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
  The graphical desktop is not implemented yet. `dashboard` is a clean terminal
  view. Protection remains DEGRADED until all required security phases are done.";

pub fn run(arguments: &[String]) -> Result<u8> {
    if arguments.len() > 3 {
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
            uninstall_local_tixsec()?;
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
        "enable" if arguments.len() == 1 => {
            let report = ServiceManager::install(false)?;
            print_service_install_report(&report);
            0
        }
        "disable" if arguments.len() == 1 => {
            ServiceManager::uninstall()?;
            println!("TIXSEC native system service stopped and removed.");
            println!("Local state was preserved.");
            0
        }
        "update" if arguments.len() == 1 => {
            return Err(Error::invalid_argument(
                "update is not implemented yet; replace the binary after a validated release",
            ));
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
            println!("Continuous protection is not active until monitoring phases are complete.");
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
            println!("Protection state: {}", ProtectionState::Degraded.label());
            println!("State is DEGRADED because required protection capabilities are incomplete.");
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
        "service" if arguments.len() == 2 && arguments[1] == "unit-preview" => {
            print!("{}", ServiceManager::unit_definition());
            0
        }
        "service" if arguments.len() == 2 && arguments[1] == "status" => {
            print_service_status()?;
            0
        }
        "service" if arguments.len() == 2 && arguments[1] == "install" => {
            let report = ServiceManager::install(false)?;
            print_service_install_report(&report);
            0
        }
        "service"
            if arguments.len() == 3 && arguments[1] == "install" && arguments[2] == "--replace" =>
        {
            let report = ServiceManager::install(true)?;
            print_service_install_report(&report);
            0
        }
        "service" if arguments.len() == 2 && arguments[1] == "uninstall" => {
            ServiceManager::uninstall()?;
            println!("TIXSEC native system service stopped and removed.");
            println!("Installed binary and local state were preserved.");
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
    let status = application.status()?;
    if !status.installed {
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
    ensure_installed(&mut application)?;
    let identity = SentinelSupervisor::start(application.paths())?;
    println!("TIXSEC started.");
    println!("Engine PID: {}", identity.pid);
    println!("Protection state: {}", ProtectionState::Degraded.label());
    println!("Reason: backend monitoring is active, but protection is incomplete.");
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

fn uninstall_local_tixsec() -> Result<()> {
    let mut application = Application::new()?;
    let root = application.paths().root.clone();
    let effective_uid = current_effective_uid()?;
    if effective_uid == Some(0) {
        let service = ServiceManager::inspect()?;
        if service.unit_installed {
            return Err(Error::permission(
                "native system service is installed; run 'sudo tixsec disable' before local uninstall",
            ));
        }
    }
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

fn print_dashboard() -> Result<()> {
    let mut application = Application::new()?;
    let status = application.status()?;
    let event_count = EventStore::open(&application.paths().events)
        .ok()
        .and_then(|store| store.read_all().ok())
        .map(|records| records.len())
        .unwrap_or(0);
    println!("==============================");
    println!(" TIXSEC");
    println!("==============================");
    println!(
        "Engine: {}",
        if status.sentinel.running {
            "RUNNING"
        } else {
            "STOPPED"
        }
    );
    println!("Protection: {}", status.state.label());
    println!("Events recorded: {event_count}");
    if !status.installed {
        println!("Setup required: tixsec setup");
    } else if !status.sentinel.running {
        println!("Start command: tixsec start");
    } else {
        println!("View activity: tixsec activity");
        println!("Health check:  tixsec check");
        println!("Stop command:  tixsec stop");
    }
    println!("------------------------------");
    if !status.issues.is_empty() {
        println!("Issues:");
        for issue in &status.issues {
            println!("  - {issue}");
        }
    }
    if !status.sentinel.monitoring_gaps.is_empty() {
        println!("Monitoring limits:");
        for gap in status.sentinel.monitoring_gaps.iter().take(4) {
            println!("  - {gap}");
        }
    }
    println!("Graphical desktop: not implemented yet");
    println!("==============================");
    Ok(())
}

fn print_activity(count: usize) -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open(&application.paths().events)?;
    let records = store.read_all()?;
    if records.is_empty() {
        println!("No security activity recorded yet.");
        return Ok(());
    }
    println!("Recent TIXSEC activity:");
    for record in records.iter().rev().take(count).rev() {
        println!(
            "  {} | {} | {} | {}",
            record.sequence, record.category, record.operation, record.result
        );
    }
    Ok(())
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
    let store = EventStore::open(&application.paths().events)?;
    let records = store.read_all()?;
    let network_events = records
        .into_iter()
        .filter(|record| {
            record.category == "network_snapshot" || record.category == "network_policy"
        })
        .collect::<Vec<_>>();
    if network_events.is_empty() {
        println!("No persisted network events.");
        return Ok(());
    }
    for record in network_events.iter().rev().take(count).rev() {
        print!("{}", render_event_summary(record));
        println!("  Original: {}", record.original);
    }
    Ok(())
}

fn print_file_history(count: usize) -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open(&application.paths().events)?;
    let records = store.read_all()?;
    let file_events = records
        .into_iter()
        .filter(|record| record.category == "file_integrity")
        .collect::<Vec<_>>();
    if file_events.is_empty() {
        println!("No persisted protected-file events.");
        return Ok(());
    }
    for record in file_events.iter().rev().take(count).rev() {
        print!("{}", render_event_summary(record));
        println!("  Original: {}", record.original);
    }
    Ok(())
}

fn print_process_history(count: usize) -> Result<()> {
    let application = Application::new()?;
    let store = EventStore::open(&application.paths().events)?;
    let records = store.read_all()?;
    let process_events = records
        .into_iter()
        .filter(|record| record.category == "process_lifecycle")
        .collect::<Vec<_>>();
    if process_events.is_empty() {
        println!("No persisted process lifecycle events.");
        return Ok(());
    }
    for record in process_events.iter().rev().take(count).rev() {
        print!("{}", render_event_summary(record));
        println!("  Original: {}", record.original);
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
    let store = EventStore::open(&application.paths().events)?;
    let records = store.read_all()?;
    let authentication = records
        .into_iter()
        .filter(|record| record.category == "authentication")
        .collect::<Vec<_>>();
    if authentication.is_empty() {
        println!("No persisted authentication events.");
        return Ok(());
    }
    for record in authentication.iter().rev().take(count).rev() {
        print!("{}", render_event_summary(record));
        println!("  Original: {}", record.original);
    }
    Ok(())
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
    let mut store = EventStore::open(&application.paths().events)
        .map_err(|error| Error::storage(format!("event store verification failed: {error}")))?;
    let status = store.verify()?;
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
    if status.binary_installed && !status.binary_matches_source {
        println!("Warning: installed service binary differs from this build.");
    }
    if status.unit_enabled && !status.engine_running {
        println!("Service is enabled but SENTINEL is not currently running.");
    }
    Ok(())
}

fn print_service_install_report(report: &crate::core::service::ServiceInstallReport) {
    println!(
        "Native systemd manager reload verified: {}",
        yes_no(report.manager_reload_verified)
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
    println!("Protection state: {}", ProtectionState::Degraded.label());
    println!("State is DEGRADED because required protection capabilities are incomplete.");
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
    println!("Note: protection_enabled does not make protection operational.");
}

fn print_capability(name: &str, implemented: bool, phase: u8) {
    if implemented {
        println!("  {name}: implemented");
    } else {
        println!("  {name}: not implemented (Phase {phase})");
    }
}
