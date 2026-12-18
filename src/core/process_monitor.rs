use crate::core::events::EventInput;
use crate::core::observation::ProcessObservation;
use std::collections::{BTreeMap, HashMap};
use std::fs;

#[derive(Clone, Debug, Eq, PartialEq)]
struct ProcessInstance {
    identity: String,
    start_time_ticks: u64,
    parent_pid: u32,
    parent_identity: Option<String>,
    executable: Option<String>,
    effective_uid: Option<u32>,
    state: char,
    last_seen_sequence: u64,
    last_relationship: Option<String>,
}

#[derive(Debug)]
pub struct ProcessTracker {
    boot_id: String,
    instances_by_pid: HashMap<u32, ProcessInstance>,
    observation_sequence: u64,
}

impl ProcessTracker {
    pub fn new() -> Result<Self, String> {
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|value| value.trim().to_owned())
            .map_err(|error| format!("failed to read boot identity: {error}"))?;
        if boot_id.is_empty() {
            return Err("boot identity is empty".to_owned());
        }
        Ok(ProcessTracker {
            boot_id,
            instances_by_pid: HashMap::new(),
            observation_sequence: 0,
        })
    }

    pub fn process_identity(&self, pid: u32, start_time_ticks: u64) -> String {
        format!("boot:{}/pid:{pid}/start:{start_time_ticks}", self.boot_id)
    }

    pub fn ingest_snapshot(
        &mut self,
        observations: &[ProcessObservation],
        now: u64,
    ) -> Vec<EventInput> {
        self.observation_sequence = self.observation_sequence.wrapping_add(1);
        let snapshot_sequence = self.observation_sequence;
        let mut current = BTreeMap::new();
        for observation in observations {
            current.insert(
                observation.pid,
                (
                    self.process_identity(observation.pid, observation.start_time_ticks),
                    observation,
                ),
            );
        }

        let mut events = Vec::new();
        let previous: Vec<u32> = self.instances_by_pid.keys().copied().collect();
        for pid in previous {
            if !current.contains_key(&pid) {
                if let Some(previous_instance) = self.instances_by_pid.remove(&pid) {
                    events.push(absence_event(&previous_instance, now, snapshot_sequence));
                }
            }
        }

        for (pid, (identity, observation)) in &current {
            let parent_identity = current
                .get(&observation.ppid)
                .map(|(identity, _)| identity.clone());
            match self.instances_by_pid.get_mut(pid) {
                Some(existing) if existing.identity == *identity => {
                    existing.last_seen_sequence = snapshot_sequence;
                    existing.parent_identity = parent_identity.clone();
                    let meaningful_state_change = existing.state != observation.state
                        && (matches!(existing.state, 'T' | 't' | 'Z')
                            || matches!(observation.state, 'T' | 't' | 'Z'));
                    if existing.executable != observation.executable
                        || existing.effective_uid != observation.effective_uid
                        || meaningful_state_change
                    {
                        events.push(attribute_change_event(
                            existing,
                            observation,
                            now,
                            snapshot_sequence,
                            "snapshot_observed_attribute_change",
                        ));
                        existing.executable = observation.executable.clone();
                        existing.effective_uid = observation.effective_uid;
                    }
                    existing.state = observation.state;
                }
                Some(existing) => {
                    events.push(identity_change_event(existing, now, snapshot_sequence));
                    let instance = current_instance(
                        identity.clone(),
                        observation,
                        parent_identity.clone(),
                        snapshot_sequence,
                    );
                    events.push(started_event(
                        &instance,
                        now,
                        snapshot_sequence,
                        "snapshot_appearance",
                    ));
                    self.instances_by_pid.insert(*pid, instance);
                }
                None => {
                    let instance = current_instance(
                        identity.clone(),
                        observation,
                        parent_identity.clone(),
                        snapshot_sequence,
                    );
                    let first_snapshot = self.observation_sequence == 1;
                    events.push(if first_snapshot {
                        discovered_event(&instance, now, snapshot_sequence)
                    } else {
                        started_event(&instance, now, snapshot_sequence, "snapshot_appearance")
                    });
                    self.instances_by_pid.insert(*pid, instance);
                }
            }
        }

        for (pid, (_identity, observation)) in &current {
            let parent_identity = current
                .get(&observation.ppid)
                .map(|(identity, _)| identity.clone());
            let relationship_key = format!(
                "{}:{}",
                observation.ppid,
                parent_identity.as_deref().unwrap_or("unavailable")
            );
            if let Some(instance) = self.instances_by_pid.get_mut(pid) {
                if instance.last_relationship.as_deref() != Some(relationship_key.as_str()) {
                    events.push(parent_relationship_event(
                        instance,
                        observation,
                        now,
                        snapshot_sequence,
                    ));
                    instance.last_relationship = Some(relationship_key);
                }
            }
        }
        events
    }
}

fn current_instance(
    identity: String,
    observation: &ProcessObservation,
    parent_identity: Option<String>,
    snapshot_sequence: u64,
) -> ProcessInstance {
    ProcessInstance {
        identity,
        start_time_ticks: observation.start_time_ticks,
        parent_pid: observation.ppid,
        parent_identity,
        executable: observation.executable.clone(),
        effective_uid: observation.effective_uid,
        state: observation.state,
        last_seen_sequence: snapshot_sequence,
        last_relationship: None,
    }
}

fn base_event(
    instance: &ProcessInstance,
    operation: &str,
    result: &str,
    quality: &str,
    now: u64,
    snapshot_sequence: u64,
    original: String,
) -> EventInput {
    EventInput {
        category: "process_lifecycle".to_owned(),
        source: "/proc".to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: format!("{quality};snapshot_sequence={snapshot_sequence}"),
        actor: instance
            .effective_uid
            .map(|uid| format!("uid:{uid}"))
            .unwrap_or_else(|| "unavailable".to_owned()),
        process: instance.identity.clone(),
        resource: instance
            .executable
            .clone()
            .unwrap_or_else(|| "unavailable".to_owned()),
        operation: operation.to_owned(),
        result: result.to_owned(),
        original,
    }
}

fn discovered_event(instance: &ProcessInstance, now: u64, sequence: u64) -> EventInput {
    base_event(
        instance,
        "process_discovered",
        "observed",
        "snapshot_discovery_not_creation_time",
        now,
        sequence,
        format!(
            "instance={} parent_pid={}",
            instance.identity, instance.parent_pid
        ),
    )
}

fn started_event(instance: &ProcessInstance, now: u64, sequence: u64, quality: &str) -> EventInput {
    base_event(
        instance,
        "process_started_observed",
        "appeared_between_snapshots",
        quality,
        now,
        sequence,
        format!(
            "instance={} parent_pid={}",
            instance.identity, instance.parent_pid
        ),
    )
}

fn absence_event(instance: &ProcessInstance, now: u64, sequence: u64) -> EventInput {
    base_event(
        instance,
        "process_not_observed",
        "absent_between_snapshots",
        "snapshot_absence_not_termination_proof",
        now,
        sequence,
        format!(
            "instance={} last_seen_snapshot={} note=absence does not prove termination",
            instance.identity, instance.last_seen_sequence
        ),
    )
}

fn identity_change_event(instance: &ProcessInstance, now: u64, sequence: u64) -> EventInput {
    base_event(
        instance,
        "process_identity_changed",
        "pid_reuse_detected",
        "kernel_start_time_evidence",
        now,
        sequence,
        format!(
            "previous_instance={} pid={} note=same PID now maps to a different kernel start time",
            instance.identity, instance.parent_pid
        ),
    )
}

fn attribute_change_event(
    instance: &ProcessInstance,
    observation: &ProcessObservation,
    now: u64,
    sequence: u64,
    operation: &str,
) -> EventInput {
    base_event(
        instance,
        operation,
        "observed",
        "snapshot_attribute_change",
        now,
        sequence,
        format!(
            "instance={} state_before={} state_after={} uid_before={:?} uid_after={:?} exe_before={:?} exe_after={:?}",
            instance.identity,
            instance.state,
            observation.state,
            instance.effective_uid,
            observation.effective_uid,
            instance.executable,
            observation.executable
        ),
    )
}

fn parent_relationship_event(
    instance: &ProcessInstance,
    observation: &ProcessObservation,
    now: u64,
    sequence: u64,
) -> EventInput {
    let relationship_quality = if instance.parent_identity.is_some() {
        "directly_observed_parent_pid_and_matching_parent_instance"
    } else {
        "observed_parent_pid_without_parent_instance"
    };
    base_event(
        instance,
        "process_parent_relationship",
        if instance.parent_identity.is_some() { "observed" } else { "parent_missing" },
        relationship_quality,
        now,
        sequence,
        format!(
            "child_instance={}; parent_pid={}; parent_instance={}; note=parent PID is observed directly and parent instance match depends on simultaneous snapshot visibility",
            instance.identity,
            observation.ppid,
            instance.parent_identity.clone().unwrap_or_else(|| "unavailable".to_owned())
        ),
    )
}

#[cfg(target_os = "linux")]
extern "C" {
    fn socket(domain: i32, socket_type: i32, protocol: i32) -> i32;
    fn close(file_descriptor: i32) -> i32;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessEventSourceProbe {
    pub kernel_connector_supported: bool,
    pub socket_available: bool,
    pub detail: String,
}

pub fn probe_process_event_source() -> ProcessEventSourceProbe {
    let kernel_connector_supported = kernel_config_has_process_events();
    #[cfg(target_os = "linux")]
    let (socket_available, detail) = {
        let fd = unsafe { socket(16, 3, 11) }; // AF_NETLINK, SOCK_RAW, NETLINK_CONNECTOR
        if fd >= 0 {
            unsafe {
                close(fd);
            }
            (
                true,
                "kernel process-connector socket is available; event ingestion is not yet active, so snapshot fallback remains in use".to_owned(),
            )
        } else {
            (
                false,
                format!(
                    "kernel process-connector socket is unavailable: {}; snapshot polling can miss short-lived processes",
                    std::io::Error::last_os_error()
                ),
            )
        }
    };
    #[cfg(not(target_os = "linux"))]
    let (socket_available, detail) = (
        false,
        "process-connector event source is Linux-specific".to_owned(),
    );
    ProcessEventSourceProbe {
        kernel_connector_supported,
        socket_available,
        detail,
    }
}

fn kernel_config_has_process_events() -> bool {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|value| value.trim().to_owned())
        .unwrap_or_default();
    let boot_config = format!("/boot/config-{release}");
    if let Ok(text) = std::fs::read_to_string(boot_config) {
        return text.lines().any(|line| line == "CONFIG_PROC_EVENTS=y");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(pid: u32, ppid: u32, start: u64) -> ProcessObservation {
        ProcessObservation {
            raw: format!("pid={pid}"),
            pid,
            ppid,
            effective_uid: Some(1000),
            name: "test".to_owned(),
            state: 'S',
            start_time_ticks: start,
            executable: Some("/test".to_owned()),
        }
    }

    #[test]
    fn tracker_detects_start_absence_and_pid_reuse_without_false_termination() {
        let mut tracker = ProcessTracker::new().unwrap();
        let first = tracker.ingest_snapshot(&[observation(10, 1, 100), observation(1, 0, 50)], 100);
        assert!(first
            .iter()
            .any(|event| event.operation == "process_discovered"));
        let same = tracker.ingest_snapshot(&[observation(10, 1, 100), observation(1, 0, 50)], 200);
        assert!(!same
            .iter()
            .any(|event| event.operation == "process_started_observed"));

        let reuse = tracker.ingest_snapshot(&[observation(10, 1, 999), observation(1, 0, 50)], 300);
        assert!(reuse
            .iter()
            .any(|event| event.operation == "process_identity_changed"));
        assert!(reuse
            .iter()
            .any(|event| event.operation == "process_started_observed"));

        let absent = tracker.ingest_snapshot(&[observation(1, 0, 50)], 400);
        assert!(absent
            .iter()
            .any(|event| event.operation == "process_not_observed"));
        assert!(absent.iter().any(|event| event
            .quality
            .contains("snapshot_absence_not_termination_proof")));
    }

    #[test]
    fn tracker_records_observed_and_missing_parent_relationships() {
        let mut tracker = ProcessTracker::new().unwrap();
        let events = tracker.ingest_snapshot(&[observation(10, 1, 100)], 100);
        assert!(events
            .iter()
            .any(|event| event.operation == "process_parent_relationship"
                && event.quality.contains("without_parent_instance")));
        let events =
            tracker.ingest_snapshot(&[observation(10, 1, 100), observation(1, 0, 50)], 200);
        assert!(events
            .iter()
            .any(|event| event.operation == "process_parent_relationship"
                && event.quality.contains("matching_parent_instance")));
        let repeated =
            tracker.ingest_snapshot(&[observation(10, 1, 100), observation(1, 0, 50)], 300);
        assert!(!repeated
            .iter()
            .any(|event| event.operation == "process_parent_relationship"));
    }
}
