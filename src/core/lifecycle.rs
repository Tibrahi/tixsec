use crate::core::config::Config;
use crate::core::error::{Error, Result};
use crate::core::profile::{AdministratorProfile, MachineProfile};
use crate::core::storage::{write_private_atomic as write_snapshot, StatePaths};
use crate::core::subsystem::{SubsystemState, SubsystemStatus};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Complete product state contract. Phase 1 can only reach Stopped after a
/// command-scoped initialization; future variants exist without being claimed.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectionState {
    Initializing,
    Active,
    Degraded,
    Investigating,
    Containment,
    Recovery,
    Stopped,
    Failed,
}

impl ProtectionState {
    pub fn label(self) -> &'static str {
        match self {
            ProtectionState::Initializing => "INITIALIZING",
            ProtectionState::Active => "ACTIVE",
            ProtectionState::Degraded => "DEGRADED",
            ProtectionState::Investigating => "INVESTIGATING",
            ProtectionState::Containment => "CONTAINMENT",
            ProtectionState::Recovery => "RECOVERY",
            ProtectionState::Stopped => "STOPPED",
            ProtectionState::Failed => "FAILED",
        }
    }
}

impl fmt::Display for ProtectionState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

#[derive(Clone, Debug)]
pub struct SystemStatus {
    pub installed: bool,
    pub state: ProtectionState,
    pub product_version: &'static str,
    pub subsystems: Vec<SubsystemStatus>,
    pub snapshot_unix: u64,
}

pub struct Application {
    paths: StatePaths,
    state: ProtectionState,
    config: Option<Config>,
    profile: Option<MachineProfile>,
}

impl Application {
    pub fn new() -> Result<Self> {
        Ok(Application {
            paths: StatePaths::resolve()?,
            state: ProtectionState::Stopped,
            config: None,
            profile: None,
        })
    }

    pub fn paths(&self) -> &StatePaths {
        &self.paths
    }

    pub fn initialize(&mut self) -> Result<()> {
        if self.state != ProtectionState::Stopped {
            return Err(Error::lifecycle(
                "foundation lifecycle is already initialized",
            ));
        }
        self.state = ProtectionState::Initializing;
        let initialization = (|| -> Result<()> {
            self.paths.ensure_root()?;
            self.config = Some(Config::initialize(&self.paths.config)?);
            self.profile = Some(MachineProfile::initialize(&self.paths.profile)?);
            Ok(())
        })();
        if let Err(error) = initialization {
            self.state = ProtectionState::Failed;
            let _ = self.write_status_snapshot();
            return Err(error);
        }
        // No monitoring or protection subsystems are implemented in Phase 1,
        // so the foundation never reports ACTIVE protection. The only persisted
        // lifecycle state after this command is the real final STOPPED state.
        self.state = ProtectionState::Stopped;
        self.write_status_snapshot()?;
        Ok(())
    }

    pub fn status(&mut self) -> Result<SystemStatus> {
        if !self.paths.installed() {
            return Ok(SystemStatus {
                installed: false,
                state: ProtectionState::Stopped,
                product_version: crate::core::profile::PRODUCT_VERSION,
                subsystems: self.subsystems(false),
                snapshot_unix: unix_now()?,
            });
        }
        let config = Config::load(&self.paths.config)?;
        self.config = Some(config);
        self.profile = Some(MachineProfile::load(&self.paths.profile)?);
        Ok(SystemStatus {
            installed: true,
            state: ProtectionState::Stopped,
            product_version: crate::core::profile::PRODUCT_VERSION,
            subsystems: self.subsystems(true),
            snapshot_unix: unix_now()?,
        })
    }

    pub fn config(&self) -> Result<&Config> {
        self.config
            .as_ref()
            .ok_or_else(|| Error::configuration("configuration is not loaded"))
    }

    pub fn profile(&self) -> Result<&MachineProfile> {
        self.profile
            .as_ref()
            .ok_or_else(|| Error::profile("machine profile is not loaded"))
    }

    pub fn administrator_profile(&self) -> Result<AdministratorProfile> {
        AdministratorProfile::observe()
    }

    pub fn controlled_shutdown(&mut self) -> Result<()> {
        if self.state == ProtectionState::Stopped {
            return Ok(());
        }
        // Phase 1 has no continuously running subsystem. This transition records
        // only a real, immediate stop of the command-scoped foundation lifecycle.
        self.state = ProtectionState::Stopped;
        self.write_status_snapshot()
    }

    fn subsystems(&self, installed: bool) -> Vec<SubsystemStatus> {
        vec![
            SubsystemStatus {
                name: "core-engine",
                state: SubsystemState::Operational,
                detail: if installed {
                    "Foundation loaded configuration and local profile"
                } else {
                    "Foundation is available; installation has not been completed"
                },
            },
            SubsystemStatus {
                name: "terminal-interface",
                state: SubsystemState::Operational,
                detail: "Command validation and local reporting are operational",
            },
            SubsystemStatus {
                name: "sentinel-engine",
                state: SubsystemState::NotImplemented,
                detail: "Independent background engine is scheduled for Phase 2",
            },
            SubsystemStatus {
                name: "system-observation",
                state: SubsystemState::NotImplemented,
                detail: "Operating-system collectors are scheduled for Phase 3",
            },
            SubsystemStatus {
                name: "event-normalization",
                state: SubsystemState::NotImplemented,
                detail: "Unified event records are scheduled for Phase 4",
            },
            SubsystemStatus {
                name: "forensic-evidence",
                state: SubsystemState::NotImplemented,
                detail: "Hash-linked evidence storage is scheduled for Phase 12",
            },
            SubsystemStatus {
                name: "response-enforcement",
                state: SubsystemState::NotImplemented,
                detail: "Verified enforcement is scheduled for Phase 13",
            },
        ]
    }

    fn write_status_snapshot(&self) -> Result<()> {
        let installed = self.paths.installed();
        let snapshot = render_status_snapshot(
            installed,
            self.state,
            self.subsystems(installed),
            unix_now()?,
        );
        write_snapshot(&self.paths.health, &snapshot)
    }
}

pub fn render_status_snapshot(
    installed: bool,
    state: ProtectionState,
    subsystems: Vec<SubsystemStatus>,
    timestamp: u64,
) -> String {
    let mut output = String::from("format = tixsec-health-v1\n");
    output.push_str(&format!(
        "installed = {}\n",
        if installed { "true" } else { "false" }
    ));
    output.push_str(&format!("state = {}\n", state.label()));
    output.push_str(&format!("snapshot_unix = {timestamp}\n"));
    for subsystem in subsystems {
        output.push_str(&format!(
            "subsystem.{} = {} | {}\n",
            subsystem.name, subsystem.state, subsystem.detail
        ));
    }
    output
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::lifecycle("system clock is before the Unix epoch"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_states_use_the_required_labels() {
        assert_eq!(ProtectionState::Initializing.label(), "INITIALIZING");
        assert_eq!(ProtectionState::Active.label(), "ACTIVE");
        assert_eq!(ProtectionState::Degraded.label(), "DEGRADED");
        assert_eq!(ProtectionState::Investigating.label(), "INVESTIGATING");
        assert_eq!(ProtectionState::Containment.label(), "CONTAINMENT");
        assert_eq!(ProtectionState::Recovery.label(), "RECOVERY");
        assert_eq!(ProtectionState::Stopped.label(), "STOPPED");
        assert_eq!(ProtectionState::Failed.label(), "FAILED");
    }
}
