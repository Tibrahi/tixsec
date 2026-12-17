use crate::core::config::Config;
use crate::core::error::{Error, Result};
use crate::core::lifecycle::{Application, ProtectionState};
use crate::core::profile::{AdministratorProfile, MachineProfile, PRODUCT_NAME, PRODUCT_VERSION};
use crate::core::subsystem::SubsystemState;

const USAGE: &str = "\
TIXSEC native security foundation

Usage:
  tixsec help
  tixsec version
  tixsec init
  tixsec status
  tixsec profile
  tixsec config show
  tixsec config validate

Notes:
  Phase 1 provides the Rust foundation only. Continuous protection, collectors,
  detection, evidence preservation, and enforcement are not yet implemented.";

pub fn run(arguments: &[String]) -> Result<u8> {
    if arguments.len() > 2 {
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
        "init" if arguments.len() == 1 => {
            let mut application = Application::new()?;
            application.initialize()?;
            application.controlled_shutdown()?;
            println!("TIXSEC foundation initialized.");
            println!("Protection state: {}", ProtectionState::Stopped.label());
            println!("Continuous protection is not implemented until Phase 2.");
            0
        }
        "status" if arguments.len() == 1 => {
            print_status(&mut Application::new()?)?;
            0
        }
        "profile" if arguments.len() == 1 => {
            print_profile(&mut Application::new()?)?;
            0
        }
        "config" if arguments.len() == 2 && arguments[1] == "show" => {
            let mut application = Application::new()?;
            ensure_installed(&mut application)?;
            print_config(application.config()?);
            0
        }
        "config" if arguments.len() == 2 && arguments[1] == "validate" => {
            let mut application = Application::new()?;
            ensure_installed(&mut application)?;
            application.config()?.validate()?;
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

fn print_status(application: &mut Application) -> Result<()> {
    let status = application.status()?;
    println!("Product: {PRODUCT_NAME} {}", status.product_version);
    println!("Installed: {}", if status.installed { "yes" } else { "no" });
    println!("Protection state: {}", status.state.label());
    println!("Status snapshot (Unix seconds): {}", status.snapshot_unix);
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
    Ok(())
}

fn print_profile(application: &mut Application) -> Result<()> {
    ensure_installed(application)?;
    let machine = application.profile()?;
    let administrator = application.administrator_profile()?;
    print_machine_profile(machine);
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
