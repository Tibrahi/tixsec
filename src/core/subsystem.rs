use crate::core::error::Result;
use std::fmt;

/// Health vocabulary used across current and future subsystems.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubsystemState {
    Operational,
    Degraded,
    Unavailable,
    NotImplemented,
}

impl fmt::Display for SubsystemState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            SubsystemState::Operational => "operational",
            SubsystemState::Degraded => "degraded",
            SubsystemState::Unavailable => "unavailable",
            SubsystemState::NotImplemented => "not-implemented",
        };
        formatter.write_str(label)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubsystemStatus {
    pub name: &'static str,
    pub state: SubsystemState,
    pub detail: &'static str,
}

/// Interface contract for Phase 2 and later adapters. Defining the contract is
/// not a claim that a subsystem is implemented.
#[allow(dead_code)]
pub trait Subsystem {
    fn status(&self) -> SubsystemStatus;
    fn initialize(&mut self) -> Result<()>;
    fn shutdown(&mut self) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsystem_states_have_stable_labels() {
        assert_eq!(SubsystemState::Operational.to_string(), "operational");
        assert_eq!(SubsystemState::Degraded.to_string(), "degraded");
        assert_eq!(SubsystemState::Unavailable.to_string(), "unavailable");
        assert_eq!(
            SubsystemState::NotImplemented.to_string(),
            "not-implemented"
        );
    }
}
