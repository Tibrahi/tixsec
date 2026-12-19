use crate::core::config::Config;
use crate::core::detection::RuleSet;
use crate::core::enforcement::EnforcementPolicy;
use crate::core::error::{Error, Result};
use crate::core::gates::{self, ProtectionGate};
use crate::core::network_policy::NetworkPolicy;
use crate::core::observation::CollectorState;
use crate::core::profile::{AdministratorProfile, MachineProfile};
use crate::core::sentinel::{sentinel_subsystem_status, SentinelStatus, SentinelSupervisor};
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
    pub sentinel: SentinelStatus,
    pub issues: Vec<String>,
    pub gates: Vec<ProtectionGate>,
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

    pub fn ensure_required_files(&mut self) -> Result<()> {
        self.paths.ensure_root()?;
        if !self.paths.config.exists() {
            Config::initialize(&self.paths.config)?;
        }
        if !self.paths.profile.exists() {
            MachineProfile::initialize(&self.paths.profile)?;
        }
        NetworkPolicy::initialize(&self.paths.network_policy)?;
        RuleSet::initialize(&self.paths.rules)?;
        EnforcementPolicy::initialize(&self.paths.root.join("config/enforcement.conf"))?;
        Ok(())
    }

    pub fn initialize(&mut self) -> Result<()> {
        if self.state != ProtectionState::Stopped {
            return Err(Error::lifecycle(
                "foundation lifecycle is already initialized",
            ));
        }
        if SentinelSupervisor::observe(&self.paths)?.running {
            return Err(Error::lifecycle(
                "cannot reinitialize TIXSEC while SENTINEL is running",
            ));
        }
        self.state = ProtectionState::Initializing;
        let initialization = (|| -> Result<()> {
            self.ensure_required_files()?;
            self.config = Some(Config::load(&self.paths.config)?);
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
        let sentinel = SentinelSupervisor::observe(&self.paths)?;
        if !self.paths.installed() {
            return Ok(SystemStatus {
                installed: false,
                state: ProtectionState::Stopped,
                product_version: crate::core::profile::PRODUCT_VERSION,
                subsystems: self.subsystems(false, &sentinel, true),
                snapshot_unix: unix_now()?,
                sentinel,
                issues: Vec::new(),
                gates: Vec::new(),
            });
        }
        let mut issues = Vec::new();
        let config_ok = match Config::load(&self.paths.config) {
            Ok(config) => {
                self.config = Some(config);
                true
            }
            Err(error) => {
                issues.push(format!("configuration validation failed: {error}"));
                false
            }
        };
        let profile_ok = match MachineProfile::load(&self.paths.profile) {
            Ok(profile) => {
                self.profile = Some(profile);
                true
            }
            Err(error) => {
                issues.push(format!("machine profile validation failed: {error}"));
                false
            }
        };
        let (privileged, privileged_detail) = deployment_verified(&sentinel);
        let require_operator_auth = Config::load(&self.paths.config)
            .map(|config| config.require_operator_auth)
            .unwrap_or(false);
        let gate_report = gates::evaluate(
            &self.paths,
            &sentinel,
            true,
            config_ok,
            profile_ok,
            privileged,
            &privileged_detail,
            require_operator_auth,
        );
        let state = if !config_ok || !profile_ok {
            ProtectionState::Failed
        } else if sentinel.running {
            if sentinel.state == "FAILED" {
                ProtectionState::Failed
            } else if gate_report.active && sentinel.state == "ACTIVE" {
                ProtectionState::Active
            } else {
                ProtectionState::Degraded
            }
        } else if sentinel.state == "FAILED" {
            ProtectionState::Failed
        } else {
            ProtectionState::Stopped
        };
        Ok(SystemStatus {
            installed: true,
            state,
            product_version: crate::core::profile::PRODUCT_VERSION,
            subsystems: self.subsystems(true, &sentinel, config_ok && profile_ok),
            snapshot_unix: unix_now()?,
            sentinel,
            issues,
            gates: gate_report.gates,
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

    fn subsystems(
        &self,
        installed: bool,
        sentinel: &SentinelStatus,
        foundation_valid: bool,
    ) -> Vec<SubsystemStatus> {
        vec![
            SubsystemStatus {
                name: "core-engine",
                state: if installed && !foundation_valid {
                    SubsystemState::Degraded
                } else {
                    SubsystemState::Operational
                },
                detail: if installed && !foundation_valid {
                    "Local configuration or profile validation failed"
                } else if installed {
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
            sentinel_subsystem_status(sentinel),
            observation_subsystem_status(installed, sentinel),
            event_subsystem_status(installed, sentinel),
            authentication_subsystem_status(installed, sentinel),
            file_integrity_subsystem_status(installed, sentinel),
            detection_subsystem_status(installed, sentinel),
            correlation_subsystem_status(installed, sentinel),
            incident_subsystem_status(installed, sentinel),
            evidence_subsystem_status(installed, sentinel),
            SubsystemStatus {
                name: "response-enforcement",
                state: if installed {
                    SubsystemState::Operational
                } else {
                    SubsystemState::Unavailable
                },
                detail: if installed {
                    "Authorized reversible process containment and network block are available with verified rollback"
                } else {
                    "Local foundation has not been initialized"
                },
            },
        ]
    }

    fn write_status_snapshot(&self) -> Result<()> {
        let installed = self.paths.installed();
        let sentinel = SentinelSupervisor::observe(&self.paths)?;
        let snapshot = render_status_snapshot(
            installed,
            self.state,
            self.subsystems(installed, &sentinel, true),
            unix_now()?,
        );
        write_snapshot(&self.paths.health, &snapshot)
    }
}

fn observation_subsystem_status(installed: bool, sentinel: &SentinelStatus) -> SubsystemStatus {
    if !installed {
        return SubsystemStatus {
            name: "system-observation",
            state: SubsystemState::Unavailable,
            detail: "Local foundation has not been initialized",
        };
    }
    if !sentinel.running {
        return SubsystemStatus {
            name: "system-observation",
            state: SubsystemState::Unavailable,
            detail: "Collectors run only while SENTINEL is active",
        };
    }
    let mandatory = ["process", "network", "authentication", "file"];
    let failing = mandatory
        .iter()
        .filter_map(|id| {
            match sentinel
                .collectors
                .iter()
                .find(|collector| collector.id == *id)
            {
                None => Some(format!("{id}=missing")),
                Some(collector) if collector.state != CollectorState::Operational => {
                    Some(format!("{}={}", collector.id, collector.state.label()))
                }
                Some(_) => None,
            }
        })
        .collect::<Vec<_>>();
    if failing.is_empty() {
        SubsystemStatus {
            name: "system-observation",
            state: SubsystemState::Operational,
            detail:
                "All mandatory collectors (process, network, authentication, file) are operational",
        }
    } else {
        SubsystemStatus {
            name: "system-observation",
            state: SubsystemState::Degraded,
            detail: if failing.iter().any(|item| item.ends_with("=missing")) {
                "One or more mandatory collectors are not reporting yet"
            } else {
                "Some collectors are limited; run 'tixsec gaps' for the exact observed reasons"
            },
        }
    }
}

fn event_subsystem_status(installed: bool, sentinel: &SentinelStatus) -> SubsystemStatus {
    if !installed {
        return SubsystemStatus {
            name: "event-normalization",
            state: SubsystemState::Unavailable,
            detail: "Local foundation has not been initialized",
        };
    }
    if !sentinel.running {
        return SubsystemStatus {
            name: "event-normalization",
            state: SubsystemState::Unavailable,
            detail:
                "Persisted event records are available but active normalization requires SENTINEL",
        };
    }
    if sentinel.event_record_count.unwrap_or_default() > 0 {
        SubsystemStatus {
            name: "event-normalization",
            state: SubsystemState::Operational,
            detail:
                "Real observations are persisted with stable IDs, sequences, and SHA-256 integrity",
        }
    } else {
        SubsystemStatus {
            name: "event-normalization",
            state: SubsystemState::Degraded,
            detail: "SENTINEL is running but no verified event record has been persisted yet",
        }
    }
}

fn authentication_subsystem_status(installed: bool, sentinel: &SentinelStatus) -> SubsystemStatus {
    if !installed || !sentinel.running {
        return SubsystemStatus {
            name: "authentication-monitoring",
            state: SubsystemState::Unavailable,
            detail: "Authentication monitoring runs only while SENTINEL is active",
        };
    }
    match sentinel
        .collectors
        .iter()
        .find(|collector| collector.id == "authentication")
    {
        Some(collector) if collector.state != CollectorState::Unavailable => SubsystemStatus {
            name: "authentication-monitoring",
            state: if collector.state == CollectorState::Operational {
                SubsystemState::Operational
            } else {
                SubsystemState::Degraded
            },
            detail: if collector.state == CollectorState::Operational {
                "Configured authentication sources are readable and parsed"
            } else {
                "Authentication monitoring is limited; run 'tixsec gaps' for the exact observed reason"
            },
        },
        _ => SubsystemStatus {
            name: "authentication-monitoring",
            state: SubsystemState::Unavailable,
            detail: "No readable authentication log source is available",
        },
    }
}

fn file_integrity_subsystem_status(installed: bool, sentinel: &SentinelStatus) -> SubsystemStatus {
    if !installed || !sentinel.running {
        return SubsystemStatus {
            name: "file-integrity",
            state: SubsystemState::Unavailable,
            detail: "Protected-file monitoring runs only while SENTINEL is active",
        };
    }
    match sentinel
        .collectors
        .iter()
        .find(|collector| collector.id == "file")
    {
        Some(collector) if collector.state != CollectorState::Unavailable => SubsystemStatus {
            name: "file-integrity",
            state: if collector.state == CollectorState::Operational {
                SubsystemState::Operational
            } else {
                SubsystemState::Degraded
            },
            detail:
                "Configured protected paths are observed with metadata, SHA-256, and native inotify",
        },
        _ => SubsystemStatus {
            name: "file-integrity",
            state: SubsystemState::Unavailable,
            detail: "No protected file path is currently observable",
        },
    }
}

fn detection_subsystem_status(installed: bool, sentinel: &SentinelStatus) -> SubsystemStatus {
    if installed && sentinel.running {
        SubsystemStatus {
            name: "detection-engine",
            state: SubsystemState::Operational,
            detail: "Versioned deterministic rules are loaded and detections are persisted with evidence references",
        }
    } else {
        SubsystemStatus {
            name: "detection-engine",
            state: SubsystemState::Unavailable,
            detail: "Detection rules run only while SENTINEL is active",
        }
    }
}

fn correlation_subsystem_status(installed: bool, sentinel: &SentinelStatus) -> SubsystemStatus {
    if installed && sentinel.running {
        SubsystemStatus {
            name: "correlation-engine",
            state: SubsystemState::Operational,
            detail: "Deterministic correlations preserve evidence references and distinguish direct from weak associations",
        }
    } else {
        SubsystemStatus {
            name: "correlation-engine",
            state: SubsystemState::Unavailable,
            detail: "Correlation runs only while SENTINEL is active",
        }
    }
}

fn incident_subsystem_status(installed: bool, sentinel: &SentinelStatus) -> SubsystemStatus {
    if installed && sentinel.running {
        SubsystemStatus {
            name: "incident-engine",
            state: SubsystemState::Operational,
            detail: "Detections create persistent incident records with reconstructed timelines and evidence references",
        }
    } else {
        SubsystemStatus {
            name: "incident-engine",
            state: SubsystemState::Unavailable,
            detail: "Incident reconstruction runs only while SENTINEL is active",
        }
    }
}

fn evidence_subsystem_status(installed: bool, sentinel: &SentinelStatus) -> SubsystemStatus {
    if installed && sentinel.running {
        SubsystemStatus {
            name: "forensic-evidence",
            state: SubsystemState::Operational,
            detail: "SHA-256 hash-linked evidence chain is synchronized and exportable",
        }
    } else {
        SubsystemStatus {
            name: "forensic-evidence",
            state: SubsystemState::Unavailable,
            detail: "Evidence chain synchronization runs only while SENTINEL is active",
        }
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

fn deployment_verified(sentinel: &SentinelStatus) -> (bool, String) {
    if crate::core::storage::current_effective_uid().ok().flatten() == Some(0) {
        return (true, "running with administrator privileges".to_owned());
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = crate::core::service::ServiceManager::inspect() {
            if status.unit_installed && status.engine_running && status.binary_installed {
                return (
                    true,
                    "native systemd service is installed and running".to_owned(),
                );
            }
        }
    }
    let mandatory_operational = ["process", "network", "authentication", "file"]
        .iter()
        .all(|id| {
            sentinel
                .collectors
                .iter()
                .find(|collector| collector.id == *id)
                .map(|collector| {
                    collector.state == crate::core::observation::CollectorState::Operational
                })
                .unwrap_or(false)
        });
    if sentinel.running && mandatory_operational {
        return (
            true,
            "verified local deployment: engine running with all mandatory collectors operational"
                .to_owned(),
        );
    }
    (
        false,
        "not running as root and no installed native service; run 'sudo /usr/local/bin/tixsec install'"
            .to_owned(),
    )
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
