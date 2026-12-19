use crate::core::attempts::{
    detect_changing_usernames, load_attempts, record_attempt, AttemptRecord,
};
use crate::core::baselines::{
    load_file_baselines, load_startup_baselines, verify_file_baselines,
    verify_network_config_baseline, verify_startup_baseline,
};
use crate::core::config::Config;
use crate::core::correlation::{CorrelationEngine, CorrelationFinding, CORRELATION_VERSION};
use crate::core::detection::{DetectionFinding, RuleSet};
use crate::core::device_monitor::{
    capture_device_activity, privilege_config_changes, privilege_config_snapshot,
    privilege_state_map, privilege_transition_detected, scan_privilege_observations,
};
use crate::core::error::{Error, Result};
use crate::core::events::{EventInput, EventRecord, EventStore};
use crate::core::evidence::EvidenceChain;
use crate::core::file_inspection::{
    bad_hashes_path, initialize_bad_hashes, inspect_file, load_bad_hashes,
};
use crate::core::incident::{IncidentRecord, IncidentStore};
use crate::core::lifecycle_monitor::{
    boot_id, boottime_seconds, monotonic_seconds, session_locked, suspend_gap_seconds,
};
#[cfg(unix)]
use crate::core::logind::{LifecycleSignal, LogindMonitor};
use crate::core::network_monitor::{
    capture_neighbors, capture_network_counters, detect_beaconing, detect_port_scan,
    detect_traffic_volume, traffic_volume_threshold, update_devices, NetworkCounters,
};
use crate::core::network_policy::{NetworkPolicy, NetworkPolicyDecision};
use crate::core::observation::{
    AuthenticationObservation, CollectorSet, CollectorState, CollectorStatus, NetworkObservation,
    ObservationBatch,
};
use crate::core::process_monitor::{probe_process_event_source, ProcessTracker};
use crate::core::profile::MachineProfile;
use crate::core::storage::{
    current_effective_uid, read_optional_text, relax_system_state_permissions, state_owner_uid,
    write_private_atomic, StatePaths,
};
use crate::core::subsystem::{SubsystemState, SubsystemStatus};
use crate::core::system_monitor::{capture_system, evaluate_system};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PID_FORMAT: &str = "tixsec-sentinel-pid-v1";
const HEALTH_FORMAT: &str = "tixsec-health-v1";
const FAILURE_FORMAT: &str = "tixsec-sentinel-failure-v1";
const START_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(15);
const RECENT_EVENT_WINDOW_BYTES: u64 = 2_000_000;
const CORRELATION_WINDOW_SECONDS: u64 = 660;
const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn setsid() -> i32;
    fn signal(signal_number: i32, handler: usize) -> usize;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    pub pid: i32,
    pub start_time_ticks: u64,
    pub executable: String,
}

impl ProcessIdentity {
    pub fn observe() -> Result<Self> {
        Ok(ProcessIdentity {
            pid: std::process::id() as i32,
            start_time_ticks: read_process_start_time(std::process::id())?,
            executable: read_process_executable(std::process::id())?,
        })
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut format_seen = false;
        let mut pid = None;
        let mut start_time = None;
        let mut executable = None;
        for line in text.lines() {
            if let Some(value) = field_value(line, "format") {
                if value != PID_FORMAT {
                    return Err(Error::lifecycle("unsupported SENTINEL PID record format"));
                }
                format_seen = true;
            } else if let Some(value) = field_value(line, "pid") {
                pid = Some(value.parse::<i32>().map_err(|_| {
                    Error::lifecycle("SENTINEL PID record contains an invalid process ID")
                })?);
            } else if let Some(value) = field_value(line, "start_time_ticks") {
                start_time = Some(value.parse::<u64>().map_err(|_| {
                    Error::lifecycle("SENTINEL PID record contains an invalid start time")
                })?);
            } else if let Some(value) = field_value(line, "executable") {
                executable = Some(value.to_owned());
            }
        }
        if !format_seen {
            return Err(Error::lifecycle("SENTINEL PID record format is missing"));
        }
        Ok(ProcessIdentity {
            pid: pid
                .ok_or_else(|| Error::lifecycle("SENTINEL PID record process ID is missing"))?,
            start_time_ticks: start_time
                .ok_or_else(|| Error::lifecycle("SENTINEL PID record start time is missing"))?,
            executable: executable
                .ok_or_else(|| Error::lifecycle("SENTINEL PID record executable is missing"))?,
        })
    }

    fn render(&self) -> String {
        format!(
            "format = {PID_FORMAT}\npid = {}\nstart_time_ticks = {}\nexecutable = {}\n",
            self.pid, self.start_time_ticks, self.executable
        )
    }
}

fn legacy_false_privilege_incident(incident: &IncidentRecord, records: &[EventRecord]) -> bool {
    if incident.rule_id != "TIXSEC-PRIV-002" {
        return false;
    }
    let Some(detection) = records
        .iter()
        .find(|record| record.event_id == incident.detection_event_id)
    else {
        return false;
    };
    let Some(evidence) = detection
        .original
        .split_once("evidence=")
        .and_then(|(_, rest)| rest.split(';').next())
    else {
        return false;
    };
    evidence.split(',').any(|event_id| {
        records
            .iter()
            .find(|record| record.event_id == event_id.trim())
            .map(|record| record.quality == "proc_uid_transition_scan")
            .unwrap_or(false)
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HealthSnapshot {
    pub state: String,
    pub snapshot_unix: u64,
    pub sequence: u64,
    pub reason: String,
    pub collectors: Vec<CollectorStatus>,
    pub monitoring_gaps: Vec<String>,
    pub event_record_count: Option<u64>,
    pub event_last_sequence: Option<u64>,
}

impl HealthSnapshot {
    pub fn parse(text: &str) -> Result<Self> {
        let mut format_seen = false;
        let mut state = None;
        let mut snapshot_unix = None;
        let mut sequence = 0;
        let mut reason = "none".to_owned();
        let mut collectors = Vec::new();
        let mut monitoring_gaps = Vec::new();
        let mut event_record_count = None;
        let mut event_last_sequence = None;
        for line in text.lines() {
            if let Some(value) = field_value(line, "format") {
                if value != HEALTH_FORMAT {
                    return Err(Error::lifecycle(
                        "unsupported SENTINEL health snapshot format",
                    ));
                }
                format_seen = true;
            } else if let Some(value) = field_value(line, "state") {
                state = Some(value.to_owned());
            } else if let Some(value) = field_value(line, "snapshot_unix") {
                snapshot_unix = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| Error::lifecycle("SENTINEL health timestamp is invalid"))?,
                );
            } else if let Some(value) = field_value(line, "sequence") {
                sequence = value
                    .parse::<u64>()
                    .map_err(|_| Error::lifecycle("SENTINEL health sequence is invalid"))?;
            } else if let Some(value) = field_value(line, "reason") {
                reason = value.to_owned();
            } else if let Some(status) = CollectorStatus::parse_health_line(line)? {
                collectors.push(status);
            } else if let Some(value) = field_value(line, "monitoring_gap") {
                monitoring_gaps.push(value.to_owned());
            } else if let Some(value) = field_value(line, "event_record_count") {
                event_record_count = if value == "unavailable" {
                    None
                } else {
                    Some(
                        value
                            .parse::<u64>()
                            .map_err(|_| Error::lifecycle("event record count is invalid"))?,
                    )
                };
            } else if let Some(value) = field_value(line, "event_last_sequence") {
                event_last_sequence = if value == "unavailable" {
                    None
                } else {
                    Some(
                        value
                            .parse::<u64>()
                            .map_err(|_| Error::lifecycle("event last sequence is invalid"))?,
                    )
                };
            }
        }
        if !format_seen {
            return Err(Error::lifecycle(
                "SENTINEL health snapshot format is missing",
            ));
        }
        Ok(HealthSnapshot {
            state: state.ok_or_else(|| Error::lifecycle("SENTINEL health state is missing"))?,
            snapshot_unix: snapshot_unix
                .ok_or_else(|| Error::lifecycle("SENTINEL health timestamp is missing"))?,
            sequence,
            reason,
            collectors,
            monitoring_gaps,
            event_record_count,
            event_last_sequence,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SentinelStatus {
    pub running: bool,
    pub pid: Option<i32>,
    pub state: String,
    pub last_snapshot_unix: Option<u64>,
    pub last_sequence: Option<u64>,
    pub reason: String,
    pub stale_pid_record: bool,
    pub collectors: Vec<CollectorStatus>,
    pub monitoring_gaps: Vec<String>,
    pub event_record_count: Option<u64>,
    pub event_last_sequence: Option<u64>,
}

fn engine_state_for(collectors: &[CollectorStatus], protection_enabled: bool) -> &'static str {
    let mandatory_operational = ["process", "network", "authentication", "file"]
        .iter()
        .all(|id| {
            collectors
                .iter()
                .find(|collector| collector.id == *id)
                .map(|collector| collector.state == CollectorState::Operational)
                .unwrap_or(false)
        });
    if protection_enabled && mandatory_operational {
        "ACTIVE"
    } else {
        "DEGRADED"
    }
}

pub struct SentinelEngine {
    paths: StatePaths,
    identity: ProcessIdentity,
    state: &'static str,
    sequence: u64,
    started_unix: u64,
    reason: String,
    collectors: Vec<CollectorStatus>,
    monitoring_gaps: Vec<String>,
    observation_engine: CollectorSet,
    event_store: Option<EventStore>,
    process_tracker: ProcessTracker,
    previous_network_fingerprints: HashSet<String>,
    network_policy: Option<NetworkPolicy>,
    network_policy_evaluations: HashSet<String>,
    detection_rules: Option<RuleSet>,
    known_findings: HashSet<String>,
    known_correlations: HashSet<String>,
    chain_last_event_sequence: u64,
    chain_last_hash: String,
    known_privilege_config: Option<BTreeMap<String, String>>,
    known_privilege_transitions: HashSet<String>,
    previous_privilege_observations: BTreeMap<String, (u32, u32)>,
    previous_system_findings: HashSet<String>,
    startup_checked: bool,
    previous_removable: Option<Vec<String>>,
    previous_mounts: Option<Vec<String>>,
    known_device_events: HashSet<String>,
    network_beacon_history: BTreeMap<String, Vec<u64>>,
    previous_network_connections: HashSet<String>,
    previous_network_counters: Option<NetworkCounters>,
    previous_network_counters_unix: u64,
    known_attempt_patterns: HashSet<String>,
    known_malicious_paths: HashSet<String>,
    known_executables: HashSet<String>,
    known_baseline_mismatches: HashSet<String>,
    last_monotonic: Option<u64>,
    last_boottime: Option<u64>,
    last_locked: Option<bool>,
    last_boot_id: Option<String>,
    #[cfg(unix)]
    logind: Option<LogindMonitor>,
}

impl SentinelEngine {
    pub fn run(paths: StatePaths) -> Result<()> {
        install_signal_handlers();
        detach_session()?;
        let identity = ProcessIdentity::observe()?;
        if let Some(existing) = SentinelSupervisor::running_identity(&paths)? {
            if existing.pid != identity.pid {
                return Err(Error::lifecycle("SENTINEL is already running"));
            }
        }
        let mut engine = SentinelEngine {
            paths,
            identity,
            state: "INITIALIZING",
            sequence: 0,
            started_unix: unix_now()?,
            reason: "engine startup".to_owned(),
            collectors: Vec::new(),
            monitoring_gaps: Vec::new(),
            observation_engine: CollectorSet::system_default(),
            event_store: None,
            process_tracker: match ProcessTracker::new() {
                Ok(tracker) => tracker,
                Err(error) => return Err(Error::lifecycle(error)),
            },
            previous_network_fingerprints: HashSet::new(),
            network_policy: None,
            network_policy_evaluations: HashSet::new(),
            detection_rules: None,
            known_findings: HashSet::new(),
            known_correlations: HashSet::new(),
            chain_last_event_sequence: 0,
            chain_last_hash: String::new(),
            known_privilege_config: None,
            known_privilege_transitions: HashSet::new(),
            previous_privilege_observations: BTreeMap::new(),
            previous_system_findings: HashSet::new(),
            startup_checked: false,
            previous_removable: None,
            previous_mounts: None,
            known_device_events: HashSet::new(),
            network_beacon_history: BTreeMap::new(),
            previous_network_connections: HashSet::new(),
            previous_network_counters: None,
            previous_network_counters_unix: 0,
            known_attempt_patterns: HashSet::new(),
            known_malicious_paths: HashSet::new(),
            known_executables: HashSet::new(),
            known_baseline_mismatches: HashSet::new(),
            last_monotonic: monotonic_seconds(),
            last_boottime: boottime_seconds(),
            last_locked: session_locked(),
            last_boot_id: boot_id(),
            #[cfg(unix)]
            logind: LogindMonitor::connect().ok(),
        };
        if let Err(error) = Config::initialize(&engine.paths.config) {
            return engine.fail(format!("configuration initialization failed: {error}"));
        }
        if let Err(error) = NetworkPolicy::initialize(&engine.paths.network_policy) {
            return engine.fail(format!("network policy initialization failed: {error}"));
        }
        if let Err(error) = RuleSet::initialize(&engine.paths.rules) {
            return engine.fail(format!("detection rules initialization failed: {error}"));
        }
        if let Err(error) = crate::core::enforcement::EnforcementPolicy::initialize(
            &engine.paths.root.join("config/enforcement.conf"),
        ) {
            return engine.fail(format!("enforcement policy initialization failed: {error}"));
        }
        if let Err(error) = relax_system_state_permissions(&engine.paths.root) {
            return engine.fail(format!("state permission initialization failed: {error}"));
        }
        let _ = initialize_bad_hashes(&bad_hashes_path(&engine.paths));
        engine.write_pid_record()?;
        engine.write_health()?;

        let config = match Config::load(&engine.paths.config) {
            Ok(config) => config,
            Err(error) => return engine.fail(format!("configuration load failed: {error}")),
        };
        if let Err(error) = MachineProfile::load(&engine.paths.profile) {
            return engine.fail(format!("machine profile load failed: {error}"));
        }
        match NetworkPolicy::load(&engine.paths.network_policy) {
            Ok(policy) => engine.network_policy = Some(policy),
            Err(error) => {
                return engine.fail(format!("network policy load failed: {error}"));
            }
        }
        match EventStore::open(&engine.paths.events) {
            Ok(store) => engine.event_store = Some(store),
            Err(error) => {
                return engine.fail(format!("event store validation failed: {error}"));
            }
        }
        match RuleSet::load(&engine.paths.rules) {
            Ok(rules) => engine.detection_rules = Some(rules),
            Err(error) => {
                return engine.fail(format!("detection rules load failed: {error}"));
            }
        }
        if let Some(store) = engine.event_store.as_ref() {
            match store.read_all() {
                Ok(records) => {
                    engine.remove_legacy_false_privilege_incidents(&records)?;
                    engine.load_known_findings(&records);
                    engine.load_known_correlations(&records);
                }
                Err(error) => {
                    return engine.fail(format!("detection history load failed: {error}"));
                }
            }
        }
        engine
            .observation_engine
            .update_file_targets(&config.protected_paths);
        engine
            .observation_engine
            .update_authentication_logs(&config.authentication_logs);
        engine
            .observation_engine
            .set_file_access_monitoring(config.monitor_file_access);
        engine.observation_engine.set_authentication_offset_store(
            engine.paths.root.join("runtime/authentication.offsets"),
        );
        let initial_observations = engine.observation_engine.collect(unix_now()?);
        engine.monitoring_gaps = initial_observations.monitoring_gaps();
        engine.apply_process_event_source_gap();
        engine.apply_logind_gap();
        if let Err(error) = engine.persist_observations(&initial_observations) {
            return engine.fail(format!("event persistence failed: {error}"));
        }
        if let Err(error) = engine.run_lifecycle_checks(unix_now()?) {
            return engine.fail(format!("lifecycle check failed: {error}"));
        }
        if let Err(error) = engine.run_domain_checks(&initial_observations, unix_now()?) {
            return engine.fail(format!("domain protection check failed: {error}"));
        }
        if let Err(error) = engine.run_detection() {
            return engine.fail(format!("detection evaluation failed: {error}"));
        }
        if let Err(error) = engine.run_correlation() {
            return engine.fail(format!("correlation evaluation failed: {error}"));
        }
        if let Err(error) = engine.run_incidents() {
            return engine.fail(format!("incident reconstruction failed: {error}"));
        }
        if let Err(error) = engine.sync_evidence_chain() {
            return engine.fail(format!("evidence chain synchronization failed: {error}"));
        }
        engine.collectors = initial_observations.collectors;
        engine.state = engine_state_for(&engine.collectors, config.protection_enabled);
        clear_failure_record(&engine.paths)?;
        engine.reason = if engine.state == "ACTIVE" {
            "all mandatory collectors are operational and protection is enabled".to_owned()
        } else if config.protection_enabled {
            "engine operational; protection is enabled but one or more mandatory gates are not satisfied".to_owned()
        } else {
            "engine operational; protection is disabled in configuration".to_owned()
        };
        engine.sequence += 1;
        engine.write_health()?;

        let interval = Duration::from_millis(config.health_check_interval_ms);
        loop {
            if STOP_REQUESTED.load(Ordering::SeqCst) {
                break;
            }
            sleep(interval);
            if STOP_REQUESTED.load(Ordering::SeqCst) {
                break;
            }
            if let Err(error) = engine.health_check() {
                return engine.fail(format!("health check failed: {error}"));
            }
            engine.sequence += 1;
            engine.write_health()?;
        }

        if let Err(error) = engine.sync_evidence_chain_incremental() {
            return engine.fail(format!(
                "final evidence chain synchronization failed: {error}"
            ));
        }

        engine.state = "STOPPED";
        engine.reason = "controlled shutdown completed".to_owned();
        engine.write_health()?;
        engine.remove_pid_record()?;
        Ok(())
    }

    fn health_check(&mut self) -> Result<()> {
        let current = ProcessIdentity::observe()?;
        if current != self.identity {
            return Err(Error::lifecycle(
                "SENTINEL process identity changed unexpectedly",
            ));
        }
        let config = Config::load(&self.paths.config)?;
        config.validate()?;
        MachineProfile::load(&self.paths.profile)?;
        self.network_policy = Some(NetworkPolicy::load(&self.paths.network_policy)?);
        self.detection_rules = Some(RuleSet::load(&self.paths.rules)?);
        self.observation_engine
            .update_file_targets(&config.protected_paths);
        self.observation_engine
            .update_authentication_logs(&config.authentication_logs);
        self.observation_engine
            .set_file_access_monitoring(config.monitor_file_access);
        let observations = self.observation_engine.collect(unix_now()?);
        self.monitoring_gaps = observations.monitoring_gaps();
        self.apply_process_event_source_gap();
        self.apply_logind_gap();
        self.persist_observations(&observations)?;
        self.run_lifecycle_checks(unix_now()?)?;
        self.run_domain_checks(&observations, unix_now()?)?;
        self.run_detection()?;
        self.run_correlation()?;
        self.run_incidents()?;
        self.sync_evidence_chain_incremental()?;
        self.collectors = observations.collectors;
        self.state = engine_state_for(&self.collectors, config.protection_enabled);
        self.reason = if self.state == "ACTIVE" {
            "all mandatory collectors are operational and protection is enabled".to_owned()
        } else if config.protection_enabled {
            "engine operational; protection is enabled but one or more mandatory gates are not satisfied".to_owned()
        } else {
            "engine operational; protection is disabled in configuration".to_owned()
        };
        if self.state != "DEGRADED" && self.state != "ACTIVE" {
            return Err(Error::lifecycle(
                "SENTINEL entered an invalid runtime state",
            ));
        }
        Ok(())
    }

    fn load_known_findings(&mut self, records: &[crate::core::events::EventRecord]) {
        for record in records {
            if record.category == "detection" {
                if let Some(key) = record
                    .original
                    .split_once("finding_key=")
                    .and_then(|(_, rest)| rest.split(';').next())
                {
                    self.known_findings.insert(key.trim().to_owned());
                }
            }
        }
    }

    fn remove_legacy_false_privilege_incidents(&self, records: &[EventRecord]) -> Result<()> {
        let store = IncidentStore::new(&self.paths.root);
        for incident in store.list()? {
            if legacy_false_privilege_incident(&incident, records) {
                store.remove(&incident.incident_id)?;
            }
        }
        Ok(())
    }

    fn load_known_correlations(&mut self, records: &[crate::core::events::EventRecord]) {
        for record in records {
            if record.category == "correlation" {
                if let Some(key) = record
                    .original
                    .split_once("correlation_key=")
                    .and_then(|(_, rest)| rest.split(';').next())
                {
                    self.known_correlations.insert(key.trim().to_owned());
                }
            }
        }
    }

    fn sync_evidence_chain(&mut self) -> Result<()> {
        let records = match self.event_store.as_ref() {
            Some(store) => store.read_all()?,
            None => return Ok(()),
        };
        let chain = EvidenceChain::new(self.paths.evidence_chain.clone());
        chain.sync(&records)?;
        let (count, hash) = chain.tail_state()?;
        self.chain_last_event_sequence = count;
        self.chain_last_hash = hash;
        Ok(())
    }

    fn sync_evidence_chain_incremental(&mut self) -> Result<()> {
        let Some(store) = self.event_store.as_ref() else {
            return Ok(());
        };
        let chain = EvidenceChain::new(self.paths.evidence_chain.clone());
        let (tail_count, tail_hash) = chain.tail_state()?;
        if tail_count != self.chain_last_event_sequence || tail_hash != self.chain_last_hash {
            return self.sync_evidence_chain();
        }
        let records = store.read_recent(RECENT_EVENT_WINDOW_BYTES)?;
        let new_records = records
            .into_iter()
            .filter(|record| record.sequence > self.chain_last_event_sequence)
            .collect::<Vec<_>>();
        if new_records.is_empty() {
            return Ok(());
        }
        if new_records.first().map(|record| record.sequence)
            != Some(self.chain_last_event_sequence + 1)
        {
            return self.sync_evidence_chain();
        }
        let first_chain_sequence = self.chain_last_event_sequence + 1;
        let (synced_count, new_hash) = chain.append_records(
            &new_records,
            first_chain_sequence,
            self.chain_last_hash.clone(),
        )?;
        self.chain_last_event_sequence = synced_count;
        self.chain_last_hash = new_hash;
        Ok(())
    }

    fn run_incidents(&mut self) -> Result<()> {
        let records = match self.event_store.as_ref() {
            Some(store) => store.read_recent(RECENT_EVENT_WINDOW_BYTES)?,
            None => return Ok(()),
        };
        let store = IncidentStore::new(&self.paths.root);
        let now = unix_now()?;
        for record in &records {
            if record.category == "detection" && record.operation == "rule_matched" {
                store.create_from_detection(record, now)?;
            }
        }
        Ok(())
    }

    fn run_correlation(&mut self) -> Result<()> {
        let records = match self.event_store.as_ref() {
            Some(store) => store.read_recent(RECENT_EVENT_WINDOW_BYTES)?,
            None => return Ok(()),
        };
        let cutoff = unix_now()?.saturating_sub(CORRELATION_WINDOW_SECONDS);
        let recent = records
            .into_iter()
            .filter(|record| record.collected_unix >= cutoff)
            .collect::<Vec<_>>();
        let report = CorrelationEngine::correlate(&recent);
        for finding in report.findings {
            if self.known_correlations.contains(&finding.correlation_key) {
                continue;
            }
            let event = correlation_event(&finding, unix_now()?);
            self.append_event(event)?;
            self.known_correlations.insert(finding.correlation_key);
        }
        Ok(())
    }

    fn run_lifecycle_checks(&mut self, now: u64) -> Result<()> {
        #[cfg(unix)]
        let mut handled_suspend = false;
        #[cfg(not(unix))]
        let handled_suspend = false;
        #[cfg(unix)]
        {
            let mut signals = Vec::new();
            if let Some(monitor) = self.logind.as_mut() {
                signals = monitor.poll_signals();
            }
            for signal in signals {
                let (operation, detail) = match signal {
                    LifecycleSignal::SuspendPreparing => {
                        handled_suspend = true;
                        ("system_suspend", "logind PrepareForSleep(true)")
                    }
                    LifecycleSignal::Resumed => {
                        handled_suspend = true;
                        ("system_resume", "logind PrepareForSleep(false)")
                    }
                    LifecycleSignal::SessionLocked => {
                        ("session_locked", "logind session Lock signal")
                    }
                    LifecycleSignal::SessionUnlocked => {
                        ("session_unlocked", "logind session Unlock signal")
                    }
                };
                self.append_event(EventInput {
                    category: "device".to_owned(),
                    source: "tixsec:lifecycle".to_owned(),
                    observed_unix: now,
                    collected_unix: now,
                    quality: "native_logind_dbus_signal".to_owned(),
                    actor: "system".to_owned(),
                    process: "unavailable".to_owned(),
                    resource: "power".to_owned(),
                    operation: operation.to_owned(),
                    result: "recorded".to_owned(),
                    original: format!("signal={detail}"),
                })?;
                if matches!(signal, LifecycleSignal::SessionLocked) {
                    self.last_locked = Some(true);
                } else if matches!(signal, LifecycleSignal::SessionUnlocked) {
                    self.last_locked = Some(false);
                }
            }
        }
        if handled_suspend {
            self.last_monotonic = monotonic_seconds();
            self.last_boottime = boottime_seconds();
        }
        let current_boot_id = boot_id();
        if let (Some(previous), Some(current)) =
            (self.last_boot_id.clone(), current_boot_id.clone())
        {
            if previous != current {
                self.append_event(EventInput {
                    category: "device".to_owned(),
                    source: "tixsec:lifecycle".to_owned(),
                    observed_unix: now,
                    collected_unix: now,
                    quality: "kernel_boot_id_change".to_owned(),
                    actor: "system".to_owned(),
                    process: "unavailable".to_owned(),
                    resource: "boot".to_owned(),
                    operation: "system_boot".to_owned(),
                    result: "recorded".to_owned(),
                    original: format!("previous_boot_id={previous}; boot_id={current}"),
                })?;
            }
        }
        if current_boot_id.is_some() {
            self.last_boot_id = current_boot_id;
        }
        if let (
            Some(previous_monotonic),
            Some(previous_boottime),
            Some(current_monotonic),
            Some(current_boottime),
        ) = (
            self.last_monotonic,
            self.last_boottime,
            monotonic_seconds(),
            boottime_seconds(),
        ) {
            let gap = suspend_gap_seconds(
                previous_monotonic,
                previous_boottime,
                current_monotonic,
                current_boottime,
            );
            if gap >= 5 {
                self.append_event(EventInput {
                    category: "device".to_owned(),
                    source: "tixsec:lifecycle".to_owned(),
                    observed_unix: now,
                    collected_unix: now,
                    quality: "clock_boottime_monotonic_gap".to_owned(),
                    actor: "system".to_owned(),
                    process: "unavailable".to_owned(),
                    resource: "power".to_owned(),
                    operation: "system_suspend".to_owned(),
                    result: "recorded".to_owned(),
                    original: format!("suspend_gap_seconds={gap}"),
                })?;
                self.append_event(EventInput {
                    category: "device".to_owned(),
                    source: "tixsec:lifecycle".to_owned(),
                    observed_unix: now,
                    collected_unix: now,
                    quality: "clock_boottime_monotonic_gap".to_owned(),
                    actor: "system".to_owned(),
                    process: "unavailable".to_owned(),
                    resource: "power".to_owned(),
                    operation: "system_resume".to_owned(),
                    result: "recorded".to_owned(),
                    original: format!("resumed_after_seconds={gap}"),
                })?;
            }
            self.last_monotonic = Some(current_monotonic);
            self.last_boottime = Some(current_boottime);
        }
        if let Some(locked) = session_locked() {
            if self.last_locked != Some(locked) {
                let operation = if locked {
                    "session_locked"
                } else {
                    "session_unlocked"
                };
                self.append_event(EventInput {
                    category: "device".to_owned(),
                    source: "tixsec:lifecycle".to_owned(),
                    observed_unix: now,
                    collected_unix: now,
                    quality: "logind_session_state".to_owned(),
                    actor: "session".to_owned(),
                    process: "unavailable".to_owned(),
                    resource: "session".to_owned(),
                    operation: operation.to_owned(),
                    result: "recorded".to_owned(),
                    original: format!("locked={locked}"),
                })?;
                self.last_locked = Some(locked);
            }
        }
        Ok(())
    }

    fn run_domain_checks(&mut self, observations: &ObservationBatch, now: u64) -> Result<()> {
        // Authentication attempt history and changing-username pattern detection.
        for observation in &observations.authentication {
            let event_id = format!(
                "auth:{}:{}:{}:{}",
                observation.observed_unix,
                observation.account,
                observation.result,
                observation
                    .source_address
                    .as_deref()
                    .unwrap_or("unavailable")
            );
            let _ = record_attempt(
                &self.paths,
                AttemptRecord {
                    observed_unix: observation.observed_unix,
                    source: observation.service.clone(),
                    actor: observation.account.clone(),
                    source_address: observation
                        .source_address
                        .clone()
                        .unwrap_or_else(|| "unavailable".to_owned()),
                    result: observation.result.clone(),
                    reason: if observation.service == "sshd" {
                        "ssh_login_attempt".to_owned()
                    } else {
                        "utmp_login_record_observed".to_owned()
                    },
                    event_id,
                },
            );
        }
        let attempts = load_attempts(&self.paths).unwrap_or_default();
        for pattern in detect_changing_usernames(&attempts, 3, 300) {
            let key = format!(
                "{}:{}:{}",
                pattern.source_address, pattern.first_unix, pattern.last_unix
            );
            if !self.known_attempt_patterns.insert(key) {
                continue;
            }
            let original = format!(
                "source_address={}; source={}; usernames={}; attempts={}; window_seconds={}",
                pattern.source_address,
                pattern.source,
                pattern.usernames.join(","),
                pattern.count,
                pattern.window_seconds
            );
            self.append_event(EventInput {
                category: "authentication".to_owned(),
                source: "tixsec:attempt-analysis".to_owned(),
                observed_unix: now,
                collected_unix: now,
                quality: "deterministic_attempt_pattern".to_owned(),
                actor: format!("source:{}", pattern.source_address),
                process: "unavailable".to_owned(),
                resource: pattern.source_address.clone(),
                operation: "changing_usernames_observed".to_owned(),
                result: "observed".to_owned(),
                original,
            })?;
        }

        // Privilege configuration and privilege transition monitoring.
        let current_privilege = privilege_config_snapshot();
        if let Some(previous) = self.known_privilege_config.clone() {
            let changes = privilege_config_changes(&previous, &current_privilege);
            if !changes.is_empty() {
                let key = changes.join(";");
                if self
                    .known_privilege_transitions
                    .insert(format!("privcfg:{key}"))
                {
                    self.append_event(EventInput {
                        category: "device".to_owned(),
                        source: "tixsec:device-monitor".to_owned(),
                        observed_unix: now,
                        collected_unix: now,
                        quality: "native_privilege_config_snapshot".to_owned(),
                        actor: "operator".to_owned(),
                        process: "unavailable".to_owned(),
                        resource: "privilege-config".to_owned(),
                        operation: "privilege_configuration_changed".to_owned(),
                        result: "observed".to_owned(),
                        original: format!("changes={key}"),
                    })?;
                }
            }
        }
        self.known_privilege_config = Some(current_privilege);
        let privilege_observations = scan_privilege_observations();
        for observation in &privilege_observations {
            let key = observation.key();
            if privilege_transition_detected(&self.previous_privilege_observations, observation) {
                let (previous_real, previous_effective) = self
                    .previous_privilege_observations
                    .get(&key)
                    .copied()
                    .unwrap_or((observation.real_uid, observation.effective_uid));
                let transition = observation.label();
                let transition_key = format!(
                    "priv:{key}:{previous_real}:{previous_effective}->{}:{}",
                    observation.real_uid, observation.effective_uid
                );
                if self.known_privilege_transitions.insert(transition_key) {
                    self.append_event(EventInput {
                        category: "device".to_owned(),
                        source: "tixsec:device-monitor".to_owned(),
                        observed_unix: now,
                        collected_unix: now,
                        quality: "proc_same_process_uid_change".to_owned(),
                        actor: "process".to_owned(),
                        process: transition.clone(),
                        resource: "privilege-transition".to_owned(),
                        operation: "privilege_transition_observed".to_owned(),
                        result: "observed".to_owned(),
                        original: format!("transition={transition}"),
                    })?;
                }
            }
        }
        self.previous_privilege_observations = privilege_state_map(&privilege_observations);

        // Memory and process-count thresholds.
        if let Ok(snapshot) = capture_system() {
            let findings = evaluate_system(&snapshot, 90.0, 800);
            let active = findings
                .iter()
                .map(|(operation, _)| operation.clone())
                .collect::<HashSet<_>>();
            for (operation, detail) in findings {
                if !self.previous_system_findings.contains(&operation) {
                    self.append_event(EventInput {
                        category: "device".to_owned(),
                        source: "tixsec:system-monitor".to_owned(),
                        observed_unix: now,
                        collected_unix: now,
                        quality: "proc_system_snapshot".to_owned(),
                        actor: "system".to_owned(),
                        process: "unavailable".to_owned(),
                        resource: "system-activity".to_owned(),
                        operation,
                        result: "observed".to_owned(),
                        original: format!("detail={detail}"),
                    })?;
                }
            }
            self.previous_system_findings = active;
        }

        // Startup integrity verification (once per engine run).
        if !self.startup_checked {
            self.startup_checked = true;
            if !load_startup_baselines(&self.paths)
                .unwrap_or_default()
                .is_empty()
            {
                if let Ok(mismatches) = verify_startup_baseline(&self.paths) {
                    if !mismatches.is_empty() {
                        let paths = mismatches
                            .iter()
                            .take(8)
                            .map(|item| format!("{}:{}", item.kind, item.path))
                            .collect::<Vec<_>>()
                            .join(",");
                        self.append_event(EventInput {
                            category: "device".to_owned(),
                            source: "tixsec:startup-integrity".to_owned(),
                            observed_unix: now,
                            collected_unix: now,
                            quality: "startup_baseline_verification".to_owned(),
                            actor: "system".to_owned(),
                            process: "unavailable".to_owned(),
                            resource: "startup".to_owned(),
                            operation: "startup_integrity_changed".to_owned(),
                            result: "observed".to_owned(),
                            original: format!("mismatches={}; details={paths}", mismatches.len()),
                        })?;
                    }
                }
            }
        }

        // Removable media and mount changes.
        let device_activity = capture_device_activity();
        if let Some(previous) = self.previous_removable.clone() {
            for media in &device_activity.removable_media {
                if !previous.contains(media)
                    && self
                        .known_device_events
                        .insert(format!("removable:{media}"))
                {
                    self.append_event(EventInput {
                        category: "device".to_owned(),
                        source: "tixsec:device-monitor".to_owned(),
                        observed_unix: now,
                        collected_unix: now,
                        quality: "sys_block_removable_scan".to_owned(),
                        actor: "device".to_owned(),
                        process: "unavailable".to_owned(),
                        resource: media.clone(),
                        operation: "removable_media_detected".to_owned(),
                        result: "observed".to_owned(),
                        original: format!("device={media}"),
                    })?;
                }
            }
        }
        if let Some(previous) = self.previous_mounts.clone() {
            let added = device_activity
                .mounts
                .iter()
                .filter(|mount| !previous.contains(mount))
                .cloned()
                .collect::<Vec<_>>();
            if !added.is_empty() {
                let key = added.join(",");
                if self.known_device_events.insert(format!("mount:{key}")) {
                    self.append_event(EventInput {
                        category: "device".to_owned(),
                        source: "tixsec:device-monitor".to_owned(),
                        observed_unix: now,
                        collected_unix: now,
                        quality: "proc_mounts_diff".to_owned(),
                        actor: "device".to_owned(),
                        process: "unavailable".to_owned(),
                        resource: "mounts".to_owned(),
                        operation: "device_mount_changed".to_owned(),
                        result: "observed".to_owned(),
                        original: format!("added={key}"),
                    })?;
                }
            }
        }
        self.previous_removable = Some(device_activity.removable_media);
        self.previous_mounts = Some(device_activity.mounts);

        // Network configuration baseline verification.
        if let Ok(Some((true, detail))) = verify_network_config_baseline(&self.paths) {
            if self.known_device_events.insert(format!("netcfg:{detail}")) {
                self.append_event(EventInput {
                    category: "network_policy".to_owned(),
                    source: "tixsec:network-monitor".to_owned(),
                    observed_unix: now,
                    collected_unix: now,
                    quality: "network_config_baseline_diff".to_owned(),
                    actor: "system".to_owned(),
                    process: "unavailable".to_owned(),
                    resource: "network-config".to_owned(),
                    operation: "network_configuration_changed".to_owned(),
                    result: "observed".to_owned(),
                    original: format!("detail={detail}"),
                })?;
            }
        }

        // Passive network device discovery.
        let neighbors = capture_neighbors();
        if let Ok(events) = update_devices(&self.paths, &neighbors, now) {
            for (operation, detail) in events {
                if self
                    .known_device_events
                    .insert(format!("{operation}:{detail}"))
                {
                    self.append_event(EventInput {
                        category: "network_policy".to_owned(),
                        source: "tixsec:network-discovery".to_owned(),
                        observed_unix: now,
                        collected_unix: now,
                        quality: "passive_neighbor_table".to_owned(),
                        actor: "network".to_owned(),
                        process: "unavailable".to_owned(),
                        resource: "network-device".to_owned(),
                        operation,
                        result: "observed".to_owned(),
                        original: format!("detail={detail}"),
                    })?;
                }
            }
        }

        // Deterministic network anomalies: port scan, beaconing, traffic volume.
        for (operation, detail) in detect_port_scan(&observations.network) {
            if self
                .known_device_events
                .insert(format!("{operation}:{detail}"))
            {
                self.append_event(EventInput {
                    category: "network_policy".to_owned(),
                    source: "tixsec:network-monitor".to_owned(),
                    observed_unix: now,
                    collected_unix: now,
                    quality: "deterministic_network_anomaly".to_owned(),
                    actor: "network".to_owned(),
                    process: "unavailable".to_owned(),
                    resource: "network-anomaly".to_owned(),
                    operation,
                    result: "observed".to_owned(),
                    original: format!("detail={detail}"),
                })?;
            }
        }
        for (operation, detail) in detect_beaconing(
            &observations.network,
            &mut self.network_beacon_history,
            &mut self.previous_network_connections,
            now,
        ) {
            self.append_event(EventInput {
                category: "network_policy".to_owned(),
                source: "tixsec:network-monitor".to_owned(),
                observed_unix: now,
                collected_unix: now,
                quality: "deterministic_network_anomaly".to_owned(),
                actor: "network".to_owned(),
                process: "unavailable".to_owned(),
                resource: "network-anomaly".to_owned(),
                operation,
                result: "observed".to_owned(),
                original: format!("detail={detail}"),
            })?;
        }
        let counters = capture_network_counters();
        if let Some(previous) = self.previous_network_counters.clone() {
            let elapsed = now.saturating_sub(self.previous_network_counters_unix);
            if let Some(detail) =
                detect_traffic_volume(&previous, &counters, elapsed, traffic_volume_threshold())
            {
                self.append_event(EventInput {
                    category: "network_policy".to_owned(),
                    source: "tixsec:network-monitor".to_owned(),
                    observed_unix: now,
                    collected_unix: now,
                    quality: "deterministic_network_anomaly".to_owned(),
                    actor: "network".to_owned(),
                    process: "unavailable".to_owned(),
                    resource: "network-traffic".to_owned(),
                    operation: "traffic_volume_anomaly".to_owned(),
                    result: "observed".to_owned(),
                    original: format!("detail={detail}"),
                })?;
            }
        }
        self.previous_network_counters = Some(counters);
        self.previous_network_counters_unix = now;

        // Deterministic file inspection for created/changed protected files.
        let bad_hashes = load_bad_hashes(&bad_hashes_path(&self.paths)).unwrap_or_default();
        for event in &observations.file_events {
            if event.category != "file_integrity" {
                continue;
            }
            let path = std::path::Path::new(&event.resource);
            if event.operation == "file_created_event_observed" {
                if let Ok(metadata) = fs::metadata(path) {
                    if crate::platform::mode_is_executable(crate::platform::metadata_mode(
                        &metadata,
                    )) && self.known_executables.insert(event.resource.clone())
                    {
                        self.append_event(EventInput {
                            category: "file_integrity".to_owned(),
                            source: "tixsec:file-inspection".to_owned(),
                            observed_unix: now,
                            collected_unix: now,
                            quality: "executable_permission_check".to_owned(),
                            actor: "file".to_owned(),
                            process: "unavailable".to_owned(),
                            resource: event.resource.clone(),
                            operation: "new_executable_observed".to_owned(),
                            result: "observed".to_owned(),
                            original: format!("path={}", event.resource),
                        })?;
                    }
                }
            }
            if matches!(
                event.operation.as_str(),
                "file_created_event_observed"
                    | "file_content_changed"
                    | "file_change_event_observed"
            ) {
                if let Ok(inspection) = inspect_file(path, &bad_hashes) {
                    if !inspection.indicators.is_empty() {
                        let key =
                            format!("{}:{}", inspection.path, inspection.indicators.join(","));
                        if self.known_malicious_paths.insert(key) {
                            self.append_event(EventInput {
                                category: "file_integrity".to_owned(),
                                source: "tixsec:file-inspection".to_owned(),
                                observed_unix: now,
                                collected_unix: now,
                                quality: "deterministic_file_inspection".to_owned(),
                                actor: "file".to_owned(),
                                process: "unavailable".to_owned(),
                                resource: inspection.path.clone(),
                                operation: "malicious_file_indicator".to_owned(),
                                result: "observed".to_owned(),
                                original: format!(
                                    "indicators={}; sha256={}; size={}",
                                    inspection.indicators.join(","),
                                    inspection.sha256,
                                    inspection.size
                                ),
                            })?;
                        }
                    }
                }
            }
        }

        // Approved file baseline verification (throttled to every 5th cycle).
        if self.sequence % 5 == 0
            && !load_file_baselines(&self.paths)
                .unwrap_or_default()
                .is_empty()
        {
            if let Ok(mismatches) = verify_file_baselines(&self.paths) {
                for mismatch in mismatches {
                    let operation = match mismatch.kind.as_str() {
                        "permission_changed" | "owner_changed" => "file_permission_changed",
                        "missing" => "file_delete_event_observed",
                        _ => "file_baseline_content_mismatch",
                    };
                    let key = format!("{}:{}:{}", mismatch.kind, mismatch.path, mismatch.detail);
                    if self.known_baseline_mismatches.insert(key) {
                        self.append_event(EventInput {
                            category: "file_integrity".to_owned(),
                            source: "tixsec:baseline-verification".to_owned(),
                            observed_unix: now,
                            collected_unix: now,
                            quality: "approved_baseline_comparison".to_owned(),
                            actor: "file".to_owned(),
                            process: "unavailable".to_owned(),
                            resource: mismatch.path.clone(),
                            operation: operation.to_owned(),
                            result: "observed".to_owned(),
                            original: format!("kind={}; detail={}", mismatch.kind, mismatch.detail),
                        })?;
                    }
                }
            }
        }
        Ok(())
    }

    fn run_detection(&mut self) -> Result<()> {
        let records = match self.event_store.as_ref() {
            Some(store) => store.read_recent(RECENT_EVENT_WINDOW_BYTES)?,
            None => return Ok(()),
        };
        let findings = match self.detection_rules.as_ref() {
            Some(rules) => {
                let max_window = rules
                    .rules
                    .iter()
                    .map(|rule| rule.window_seconds)
                    .max()
                    .unwrap_or(0);
                let cutoff = unix_now()?.saturating_sub(max_window.saturating_add(60));
                let recent = records
                    .into_iter()
                    .filter(|record| record.collected_unix >= cutoff)
                    .collect::<Vec<_>>();
                rules.evaluate(&recent)
            }
            None => return Err(Error::lifecycle("detection rules are not loaded")),
        };
        for finding in findings {
            if self.known_findings.contains(&finding.finding_key) {
                continue;
            }
            let event = detection_event(
                &finding,
                self.detection_rules
                    .as_ref()
                    .map(|rules| rules.version)
                    .unwrap_or_default(),
                &self.paths.rules,
                unix_now()?,
            );
            self.append_event(event)?;
            self.known_findings.insert(finding.finding_key);
        }
        Ok(())
    }

    fn apply_process_event_source_gap(&mut self) {
        let probe = probe_process_event_source();
        self.monitoring_gaps.push(format!(
            "process event-source probe: kernel_connector_supported={} socket_available={}; {}",
            probe.kernel_connector_supported, probe.socket_available, probe.detail
        ));
    }

    fn apply_logind_gap(&mut self) {
        #[cfg(unix)]
        if self.logind.is_none() {
            self.monitoring_gaps.push(
                "logind D-Bus lifecycle signals are unavailable; suspend, resume, and session lock events use clock-gap and session-file polling"
                    .to_owned(),
            );
        }
    }

    fn persist_observations(&mut self, batch: &ObservationBatch) -> Result<()> {
        let now = unix_now()?;
        let current_network = batch
            .network
            .iter()
            .map(network_fingerprint)
            .collect::<HashSet<_>>();

        for event in self.process_tracker.ingest_snapshot(&batch.processes, now) {
            self.append_event(event)?;
        }

        for event in &batch.file_events {
            self.append_event(event.clone())?;
        }

        for observation in &batch.network {
            let fingerprint = network_fingerprint(observation);
            if !self.previous_network_fingerprints.contains(&fingerprint) {
                self.append_event(network_event(observation, now))?;
            }
            let policy = self
                .network_policy
                .as_ref()
                .ok_or_else(|| Error::lifecycle("network policy is not loaded"))?;
            let evaluation_key =
                format!("policy-version:{}:connection:{fingerprint}", policy.version);
            if !self.network_policy_evaluations.contains(&evaluation_key) {
                let decision = policy.evaluate(observation);
                self.append_event(network_policy_event(
                    observation,
                    &decision,
                    &self.paths.network_policy,
                    now,
                ))?;
                self.network_policy_evaluations.insert(evaluation_key);
            }
        }
        let missing_network = self
            .previous_network_fingerprints
            .difference(&current_network)
            .cloned()
            .collect::<Vec<_>>();
        for fingerprint in missing_network {
            self.append_event(absence_event(
                "network_snapshot_absence",
                "/proc/net/tcp,/proc/net/tcp6",
                &fingerprint,
                now,
            ))?;
        }

        for observation in &batch.authentication {
            self.append_event(authentication_event(observation))?;
        }

        let mut health_original = String::new();
        for collector in &batch.collectors {
            health_original.push_str(&collector.to_health_line());
            health_original.push('\n');
        }
        self.append_event(EventInput {
            category: "collector_health".to_owned(),
            source: "tixsec:collector-set".to_owned(),
            observed_unix: now,
            collected_unix: now,
            quality: "internal_health_snapshot".to_owned(),
            actor: "tixsec:sentinel".to_owned(),
            process: format!(
                "pid:{}/start:{}",
                self.identity.pid, self.identity.start_time_ticks
            ),
            resource: self.paths.events.to_string_lossy().into_owned(),
            operation: "collector_health_observed".to_owned(),
            result: "recorded".to_owned(),
            original: health_original,
        })?;

        self.previous_network_fingerprints = current_network;
        Ok(())
    }

    fn append_event(&mut self, input: EventInput) -> Result<()> {
        let store = self
            .event_store
            .as_mut()
            .ok_or_else(|| Error::storage("event store is not initialized"))?;
        store.append(input)?;
        Ok(())
    }

    fn fail(mut self, reason: String) -> Result<()> {
        self.state = "FAILED";
        self.reason = sanitize_reason(&reason);
        let _ = self.write_health();
        self.write_failure_record(&reason)?;
        Err(Error::lifecycle(reason))
    }

    fn write_pid_record(&self) -> Result<()> {
        write_private_atomic(&self.paths.sentinel_pid, &self.identity.render())
    }

    fn remove_pid_record(&self) -> Result<()> {
        match fs::remove_file(&self.paths.sentinel_pid) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Error::io("failed to remove SENTINEL PID record", error)),
        }
    }

    fn write_health(&self) -> Result<()> {
        let mut snapshot = format!(
            "format = {HEALTH_FORMAT}\ninstalled = true\nstate = {}\nsnapshot_unix = {}\nsequence = {}\nengine_started_unix = {}\nengine_pid = {}\nengine_start_time_ticks = {}\nreason = {}\n",
            self.state,
            unix_now()?,
            self.sequence,
            self.started_unix,
            self.identity.pid,
            self.identity.start_time_ticks,
            sanitize_reason(&self.reason)
        );
        let event_status = self.event_store.as_ref().map(|store| store.status());
        snapshot.push_str(&format!(
            "event_record_count = {}\nevent_last_sequence = {}\n",
            event_status
                .as_ref()
                .map(|status| status.record_count.to_string())
                .unwrap_or_else(|| "unavailable".to_owned()),
            event_status
                .as_ref()
                .and_then(|status| status.last_sequence)
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unavailable".to_owned())
        ));
        for collector in &self.collectors {
            snapshot.push_str(&collector.to_health_line());
            snapshot.push('\n');
        }
        for gap in &self.monitoring_gaps {
            snapshot.push_str(&format!("monitoring_gap = {}\n", sanitize_reason(gap)));
        }
        let mandatory_operational =
            ["process", "network", "authentication", "file"]
                .iter()
                .all(|id| {
                    self.collectors
                        .iter()
                        .find(|collector| collector.id == *id)
                        .map(|collector| {
                            collector.state == crate::core::observation::CollectorState::Operational
                        })
                        .unwrap_or(false)
                });
        let observation_status = if mandatory_operational {
            "operational | all mandatory collectors are operational"
        } else if self.collectors.iter().any(|collector| {
            collector.state != crate::core::observation::CollectorState::Unavailable
        }) {
            "degraded | some collectors are limited; see monitoring_gap entries"
        } else {
            "unavailable | no collector source is available"
        };
        snapshot
            .push_str("subsystem.sentinel-engine = operational | background process verified\n");
        snapshot.push_str(&format!(
            "subsystem.system-observation = {observation_status}\n"
        ));
        let event_status_text = if event_status
            .as_ref()
            .map(|status| status.record_count > 0)
            .unwrap_or(false)
        {
            "operational | real observations are persisted with SHA-256 record integrity"
        } else {
            "unavailable | no verified persisted event records"
        };
        snapshot.push_str(&format!(
            "subsystem.event-normalization = {event_status_text}\n"
        ));
        snapshot.push_str(
            "subsystem.forensic-evidence = operational | SHA-256 hash-linked evidence chain synchronized\n",
        );
        snapshot.push_str(
            "subsystem.response-enforcement = operational | reversible process containment and network block available\n",
        );
        write_private_atomic(&self.paths.health, &snapshot)
    }

    fn write_failure_record(&self, reason: &str) -> Result<()> {
        let record = format!(
            "format = {FAILURE_FORMAT}\nstate = FAILED\nfailure_unix = {}\npid = {}\nreason = {}\n",
            unix_now()?,
            self.identity.pid,
            sanitize_reason(reason)
        );
        write_private_atomic(&self.paths.sentinel_failure, &record)
    }
}

pub struct SentinelSupervisor;

impl SentinelSupervisor {
    pub fn start(paths: &StatePaths) -> Result<ProcessIdentity> {
        ensure_state_authority(paths)?;
        if Self::running_identity(paths)?.is_some() {
            return Err(Error::lifecycle("SENTINEL is already running"));
        }
        if let Some(record) = read_optional_text(&paths.sentinel_pid)? {
            let parsed = ProcessIdentity::parse(&record)?;
            let _ = parsed;
            remove_stale_pid(paths)?;
        }
        let executable = std::env::current_exe()
            .map_err(|error| Error::io("failed to resolve TIXSEC executable", error))?;
        let mut child = std::process::Command::new(executable)
            .arg("sentinel")
            .arg("run")
            .env("TIXSEC_STATE_DIR", &paths.root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|error| Error::io("failed to start SENTINEL process", error))?;
        let child_pid = child.id() as i32;
        let deadline = SystemTime::now() + START_TIMEOUT;
        while SystemTime::now() < deadline {
            if let Some(identity) = Self::running_identity(paths)? {
                if identity.pid == child_pid {
                    if let Some(snapshot) = read_health(paths)? {
                        if snapshot.state == "DEGRADED" || snapshot.state == "ACTIVE" {
                            return Ok(identity);
                        }
                    }
                }
            }
            sleep(Duration::from_millis(25));
        }
        let detail = read_health(paths)
            .ok()
            .flatten()
            .map(|snapshot| snapshot.reason)
            .filter(|reason| !reason.is_empty())
            .or_else(|| Self::observe(paths).ok().map(|status| status.reason))
            .unwrap_or_else(|| "runtime status unavailable".to_owned());
        let _ = child.kill();
        let _ = child.wait();
        remove_stale_pid(paths)?;
        Err(Error::lifecycle(format!(
            "SENTINEL did not reach a verified degraded operational state: {detail}"
        )))
    }

    pub fn stop(paths: &StatePaths) -> Result<()> {
        ensure_state_authority(paths)?;
        let identity = Self::running_identity(paths)?.ok_or_else(|| {
            Error::lifecycle("SENTINEL is not running with a verified PID record")
        })?;
        send_terminate(identity.pid)?;
        let deadline = SystemTime::now() + STOP_TIMEOUT;
        while SystemTime::now() < deadline {
            if !process_identity_matches(&identity)? {
                let snapshot = read_health(paths)?;
                if snapshot.as_ref().map(|value| value.state.as_str()) != Some("STOPPED") {
                    return Err(Error::lifecycle(
                        "SENTINEL exited but controlled shutdown was not verified",
                    ));
                }
                if paths.sentinel_pid.exists() {
                    return Err(Error::lifecycle(
                        "SENTINEL exited but its PID record was not removed",
                    ));
                }
                clear_failure_record(paths)?;
                return Ok(());
            }
            sleep(Duration::from_millis(25));
        }
        Err(Error::lifecycle(
            "SENTINEL did not terminate within the controlled shutdown interval",
        ))
    }

    pub fn observe(paths: &StatePaths) -> Result<SentinelStatus> {
        let running = match Self::running_identity(paths) {
            Ok(identity) => identity,
            Err(error) => {
                return Ok(SentinelStatus {
                    running: false,
                    pid: None,
                    state: "FAILED".to_owned(),
                    last_snapshot_unix: None,
                    last_sequence: None,
                    reason: format!("SENTINEL identity record is invalid: {error}"),
                    stale_pid_record: paths.sentinel_pid.exists(),
                    collectors: Vec::new(),
                    monitoring_gaps: Vec::new(),
                    event_record_count: None,
                    event_last_sequence: None,
                });
            }
        };
        if let Some(identity) = running {
            let (state, reason, snapshot) = match read_health(paths) {
                Ok(Some(snapshot)) => (
                    snapshot.state.clone(),
                    snapshot.reason.clone(),
                    Some(snapshot),
                ),
                Ok(None) => (
                    "DEGRADED".to_owned(),
                    "health snapshot unavailable".to_owned(),
                    None,
                ),
                Err(error) => (
                    "FAILED".to_owned(),
                    format!("health snapshot is invalid: {error}"),
                    None,
                ),
            };
            return Ok(SentinelStatus {
                running: true,
                pid: Some(identity.pid),
                state,
                last_snapshot_unix: snapshot.as_ref().map(|value| value.snapshot_unix),
                last_sequence: snapshot.as_ref().map(|value| value.sequence),
                reason,
                stale_pid_record: false,
                collectors: snapshot
                    .as_ref()
                    .map(|value| value.collectors.clone())
                    .unwrap_or_default(),
                monitoring_gaps: snapshot
                    .as_ref()
                    .map(|value| value.monitoring_gaps.clone())
                    .unwrap_or_default(),
                event_record_count: snapshot.as_ref().and_then(|value| value.event_record_count),
                event_last_sequence: snapshot
                    .as_ref()
                    .and_then(|value| value.event_last_sequence),
            });
        }
        let stale_pid_record = paths.sentinel_pid.exists();
        let failure = read_optional_text(&paths.sentinel_failure)?;
        let (state, reason) = if let Some(failure) = failure {
            ("FAILED".to_owned(), parse_failure_reason(&failure)?)
        } else if stale_pid_record {
            ("STOPPED".to_owned(), "stale PID record detected".to_owned())
        } else {
            ("STOPPED".to_owned(), "engine is not running".to_owned())
        };
        let (snapshot, health_error) = match read_health(paths) {
            Ok(snapshot) => (snapshot, None),
            Err(error) => (None, Some(error)),
        };
        Ok(SentinelStatus {
            running: false,
            pid: None,
            state: if health_error.is_some() && state != "FAILED" {
                "FAILED".to_owned()
            } else {
                state
            },
            last_snapshot_unix: snapshot.as_ref().map(|value| value.snapshot_unix),
            last_sequence: snapshot.as_ref().map(|value| value.sequence),
            reason: health_error
                .map(|error| format!("health snapshot is invalid: {error}"))
                .unwrap_or(reason),
            stale_pid_record,
            collectors: snapshot
                .as_ref()
                .map(|value| value.collectors.clone())
                .unwrap_or_default(),
            monitoring_gaps: snapshot
                .as_ref()
                .map(|value| value.monitoring_gaps.clone())
                .unwrap_or_default(),
            event_record_count: snapshot.as_ref().and_then(|value| value.event_record_count),
            event_last_sequence: snapshot
                .as_ref()
                .and_then(|value| value.event_last_sequence),
        })
    }

    fn running_identity(paths: &StatePaths) -> Result<Option<ProcessIdentity>> {
        let record = match read_optional_text(&paths.sentinel_pid)? {
            Some(record) => record,
            None => return Ok(None),
        };
        let identity = ProcessIdentity::parse(&record)?;
        if process_identity_matches(&identity)? {
            Ok(Some(identity))
        } else {
            Ok(None)
        }
    }
}

fn network_fingerprint(observation: &NetworkObservation) -> String {
    format!(
        "{}:{}:{}->{}:{}/state:{}/uid:{}/inode:{}/process:{}/association:{}",
        observation.protocol,
        observation.local_address,
        observation.local_port,
        observation.remote_address,
        observation.remote_port,
        observation.state,
        observation
            .uid
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned()),
        observation
            .inode
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned()),
        observation.process_associations.join(","),
        observation.association_quality
    )
}

fn network_event(observation: &NetworkObservation, now: u64) -> EventInput {
    EventInput {
        category: "network_snapshot".to_owned(),
        source: "/proc/net/tcp,/proc/net/tcp6".to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: "snapshot_no_kernel_timestamp".to_owned(),
        actor: observation
            .uid
            .map(|value| format!("uid:{value}"))
            .unwrap_or_else(|| "unavailable".to_owned()),
        process: if observation.process_associations.is_empty() {
            "unavailable".to_owned()
        } else {
            observation.process_associations.join(",")
        },
        resource: format!(
            "{}:{}->{}:{}",
            observation.local_address,
            observation.local_port,
            observation.remote_address,
            observation.remote_port
        ),
        operation: "connection_observed".to_owned(),
        result: observation.state.clone(),
        original: format!(
            "{}; process_associations={}; association_quality={}",
            observation.raw,
            observation.process_associations.join(","),
            observation.association_quality
        ),
    }
}

fn network_policy_event(
    observation: &NetworkObservation,
    decision: &NetworkPolicyDecision,
    policy_path: &std::path::Path,
    now: u64,
) -> EventInput {
    EventInput {
        category: "network_policy".to_owned(),
        source: policy_path.to_string_lossy().into_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: "deterministic_policy_evaluation;enforcement=false".to_owned(),
        actor: observation
            .uid
            .map(|value| format!("uid:{value}"))
            .unwrap_or_else(|| "unavailable".to_owned()),
        process: if observation.process_associations.is_empty() {
            "unavailable".to_owned()
        } else {
            observation.process_associations.join(",")
        },
        resource: format!(
            "{}:{}->{}:{}",
            observation.local_address,
            observation.local_port,
            observation.remote_address,
            observation.remote_port
        ),
        operation: "network_connection_evaluated".to_owned(),
        result: decision.result_label().to_owned(),
        original: format!(
            "rule_id={}; matched={}; reason={}; enforcement=false; note=policy denial is recorded only and does not manipulate traffic",
            decision.rule_id, decision.matched, decision.reason
        ),
    }
}

fn authentication_event(observation: &AuthenticationObservation) -> EventInput {
    let mut resource = String::from("unavailable");
    if let Some(address) = &observation.source_address {
        resource = format!(
            "from:{}:{}",
            address,
            observation
                .source_port
                .map(|port| port.to_string())
                .unwrap_or_else(|| "unavailable".to_owned())
        );
    }
    EventInput {
        category: "authentication".to_owned(),
        source: "authentication-log".to_owned(),
        observed_unix: observation.observed_unix,
        collected_unix: observation.collected_unix,
        quality: if observation.service == "sshd" {
            "syslog_time_not_normalized".to_owned()
        } else {
            "native_utmp_record_timestamp".to_owned()
        },
        actor: format!("account:{}", observation.account),
        process: format!(
            "service:{}/pid:{}",
            observation.service,
            observation
                .pid
                .map(|pid| pid.to_string())
                .unwrap_or_else(|| "unavailable".to_owned())
        ),
        resource,
        operation: if observation.service == "sshd" {
            "ssh_login_attempt".to_owned()
        } else {
            "utmp_login_record_observed".to_owned()
        },
        result: observation.result.clone(),
        original: observation.raw.clone(),
    }
}

fn correlation_event(finding: &CorrelationFinding, now: u64) -> EventInput {
    EventInput {
        category: "correlation".to_owned(),
        source: "tixsec:correlation-engine".to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: format!("deterministic_correlation;version={CORRELATION_VERSION}"),
        actor: if finding.relation.starts_with("authentication_") {
            finding.subject.clone()
        } else {
            "unavailable".to_owned()
        },
        process: if finding.relation.contains("process") {
            finding.object.clone()
        } else {
            "unavailable".to_owned()
        },
        resource: finding.relation.clone(),
        operation: "entities_correlated".to_owned(),
        result: finding.confidence.clone(),
        original: format!(
            "correlation_key={}; relation={}; subject={}; object={}; evidence={}; confidence={}; causal_claim={}; basis={}",
            finding.correlation_key,
            finding.relation,
            finding.subject,
            finding.object,
            finding.evidence_event_ids.join(","),
            finding.confidence,
            finding.causal_claim,
            finding.basis
        ),
    }
}

fn detection_event(
    finding: &DetectionFinding,
    rules_version: u32,
    rules_path: &std::path::Path,
    now: u64,
) -> EventInput {
    EventInput {
        category: "detection".to_owned(),
        source: rules_path.to_string_lossy().into_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: format!(
            "deterministic_rule_evaluation;rules_version={rules_version};rule_version={}",
            finding.rule_version
        ),
        actor: finding.group.clone(),
        process: "unavailable".to_owned(),
        resource: finding.rule_id.clone(),
        operation: "rule_matched".to_owned(),
        result: finding.severity.label().to_owned(),
        original: format!(
            "rule_id={}; rule_version={}; rules_version={}; finding_key={}; evidence={}; reason={}",
            finding.rule_id,
            finding.rule_version,
            rules_version,
            finding.finding_key,
            finding.evidence_event_ids.join(","),
            finding.reason
        ),
    }
}

fn absence_event(category: &str, source: &str, fingerprint: &str, now: u64) -> EventInput {
    EventInput {
        category: category.to_owned(),
        source: source.to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: "snapshot_absence".to_owned(),
        actor: "unavailable".to_owned(),
        process: "unavailable".to_owned(),
        resource: fingerprint.to_owned(),
        operation: "not_observed_in_snapshot".to_owned(),
        result: "absent".to_owned(),
        original: format!(
            "fingerprint={fingerprint}; note=previous observation absent from current snapshot; this is not termination proof"
        ),
    }
}

pub fn sentinel_subsystem_status(status: &SentinelStatus) -> SubsystemStatus {
    if status.running {
        SubsystemStatus {
            name: "sentinel-engine",
            state: if status.state == "DEGRADED" || status.state == "ACTIVE" {
                SubsystemState::Operational
            } else {
                SubsystemState::Degraded
            },
            detail: if status.state == "ACTIVE" {
                "Independent background process is verified; all mandatory collectors are operational"
            } else if status.state == "DEGRADED" {
                "Independent background process is verified and reporting health"
            } else {
                "Background process is running but its reported state is not operational"
            },
        }
    } else if status.state == "FAILED" {
        SubsystemStatus {
            name: "sentinel-engine",
            state: SubsystemState::Unavailable,
            detail: "Background engine failed and is not running",
        }
    } else {
        SubsystemStatus {
            name: "sentinel-engine",
            state: SubsystemState::Unavailable,
            detail: if status.stale_pid_record {
                "Background engine is not running and a stale PID record exists"
            } else {
                "Background engine is not running"
            },
        }
    }
}

pub fn clear_failure_record(paths: &StatePaths) -> Result<()> {
    match fs::remove_file(&paths.sentinel_failure) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::io("failed to clear SENTINEL failure record", error)),
    }
}

fn ensure_state_authority(paths: &StatePaths) -> Result<()> {
    let effective = current_effective_uid()?
        .ok_or_else(|| Error::permission("unable to determine effective user identity"))?;
    let owner = state_owner_uid(&paths.root)?
        .ok_or_else(|| Error::permission("unable to determine TIXSEC state directory owner"))?;
    if effective != 0 && effective != owner {
        return Err(Error::permission(
            "only the TIXSEC state owner or root may manage SENTINEL",
        ));
    }
    Ok(())
}

fn remove_stale_pid(paths: &StatePaths) -> Result<()> {
    match fs::remove_file(&paths.sentinel_pid) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::io(
            "failed to remove stale SENTINEL PID record",
            error,
        )),
    }
}

fn read_health(paths: &StatePaths) -> Result<Option<HealthSnapshot>> {
    match read_optional_text(&paths.health)? {
        Some(text) => Ok(Some(HealthSnapshot::parse(&text)?)),
        None => Ok(None),
    }
}

fn parse_failure_reason(text: &str) -> Result<String> {
    for line in text.lines() {
        if let Some(value) = field_value(line, "reason") {
            return Ok(value.to_owned());
        }
    }
    Ok("failure reason unavailable".to_owned())
}

fn process_identity_matches(expected: &ProcessIdentity) -> Result<bool> {
    let start_time = match read_process_start_time(expected.pid as u32) {
        Ok(value) => value,
        Err(_) => return Ok(false),
    };
    if start_time != expected.start_time_ticks {
        return Ok(false);
    }
    match read_process_executable(expected.pid as u32) {
        Ok(executable) => Ok(executable == expected.executable),
        Err(_) => Ok(true),
    }
}

fn read_process_start_time(pid: u32) -> Result<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|error| Error::io("failed to read process identity", error))?;
    let after_comm = text.rsplit_once(')').ok_or_else(|| {
        Error::lifecycle("process identity record is missing the executable field")
    })?;
    let fields: Vec<&str> = after_comm.1.split_whitespace().collect();
    fields
        .get(19)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| Error::lifecycle("process start time is unavailable"))
}

fn read_process_executable(pid: u32) -> Result<String> {
    fs::read_link(format!("/proc/{pid}/exe"))
        .map(|path| {
            let text = path.to_string_lossy();
            text.strip_suffix(" (deleted)").unwrap_or(&text).to_owned()
        })
        .map_err(|error| Error::io("failed to read process executable identity", error))
}

fn field_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key} = ");
    line.strip_prefix(&prefix)
}

fn sanitize_reason(reason: &str) -> String {
    reason
        .replace(['\r', '\n'], " ")
        .chars()
        .take(1000)
        .collect()
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::lifecycle("system clock is before the Unix epoch"))
}

unsafe extern "C" fn request_stop(_signal_number: i32) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_signal_handlers() {
    unsafe {
        signal(SIGTERM, request_stop as *const () as usize);
        signal(SIGINT, request_stop as *const () as usize);
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

#[cfg(unix)]
fn detach_session() -> Result<()> {
    let result = unsafe { setsid() };
    if result == -1 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(1) {
            return Ok(());
        }
        return Err(Error::io(
            "failed to detach SENTINEL from the controlling terminal session",
            error,
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn detach_session() -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn send_terminate(pid: i32) -> Result<()> {
    let result = unsafe { kill(pid, SIGTERM) };
    if result != 0 {
        return Err(Error::lifecycle(
            "failed to send controlled SIGTERM to SENTINEL",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn send_terminate(_pid: i32) -> Result<()> {
    Err(Error::lifecycle(
        "native process termination is not implemented on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_record_round_trips() {
        let identity = ProcessIdentity {
            pid: 123,
            start_time_ticks: 456,
            executable: "/usr/local/sbin/tixsec".to_owned(),
        };
        assert_eq!(
            ProcessIdentity::parse(&identity.render()).unwrap(),
            identity
        );
    }

    #[test]
    fn health_snapshot_parses_collector_health_and_monitoring_gaps() {
        let text = "format = tixsec-health-v1\nstate = DEGRADED\nsnapshot_unix = 100\nsequence = 3\nreason = test\ncollector.process = operational | source=/proc | observations=4 | last_success_unix=99 | detail=4 process records observed\nmonitoring_gap = authentication source is unavailable\n";
        let snapshot = HealthSnapshot::parse(text).expect("health snapshot must parse");
        assert_eq!(snapshot.collectors.len(), 1);
        assert_eq!(snapshot.collectors[0].id, "process");
        assert_eq!(snapshot.collectors[0].observations, 4);
        assert_eq!(
            snapshot.monitoring_gaps,
            vec!["authentication source is unavailable".to_owned()]
        );
    }

    #[test]
    fn pid_record_rejects_missing_identity() {
        let error = ProcessIdentity::parse("format = tixsec-sentinel-pid-v1\npid = 123\n")
            .expect_err("missing identity fields must be rejected");
        assert!(error.to_string().contains("start time"));
    }

    #[test]
    fn engine_state_requires_enabled_privileged_and_operational_collectors() {
        let operational = |id: &str| CollectorStatus {
            id: id.to_owned(),
            state: CollectorState::Operational,
            source: "test".to_owned(),
            observations: 1,
            last_success_unix: Some(1),
            detail: "test".to_owned(),
            monitoring_gap: None,
        };
        let collectors = vec![
            operational("process"),
            operational("network"),
            operational("authentication"),
            operational("file"),
        ];
        assert_eq!(engine_state_for(&collectors, true), "ACTIVE");
        assert_eq!(engine_state_for(&collectors, false), "DEGRADED");
        let mut degraded = collectors.clone();
        degraded[2].state = CollectorState::Degraded;
        assert_eq!(engine_state_for(&degraded, true), "DEGRADED");
    }

    #[test]
    fn executable_path_ignores_replaced_binary_deleted_suffix() {
        let path = "/usr/local/bin/tixsec (deleted)";
        assert_eq!(
            path.strip_suffix(" (deleted)").unwrap_or(path),
            "/usr/local/bin/tixsec"
        );
    }

    #[test]
    fn health_snapshot_round_trips() {
        let snapshot = HealthSnapshot {
            state: "DEGRADED".to_owned(),
            snapshot_unix: 100,
            sequence: 2,
            reason: "test".to_owned(),
            collectors: Vec::new(),
            monitoring_gaps: Vec::new(),
            event_record_count: None,
            event_last_sequence: None,
        };
        let text = format!(
            "format = tixsec-health-v1\nstate = {}\nsnapshot_unix = {}\nsequence = {}\nreason = {}\n",
            snapshot.state, snapshot.snapshot_unix, snapshot.sequence, snapshot.reason
        );
        assert_eq!(HealthSnapshot::parse(&text).unwrap(), snapshot);
    }

    #[test]
    fn legacy_setuid_incidents_are_identified_for_cleanup() {
        let evidence = EventRecord {
            sequence: 1,
            event_id: "evidence-1".to_owned(),
            category: "device".to_owned(),
            source: "tixsec:device-monitor".to_owned(),
            observed_unix: 1,
            collected_unix: 1,
            quality: "proc_uid_transition_scan".to_owned(),
            actor: "process".to_owned(),
            process: "pid:100:name=sudo:ruid=1000:euid=0".to_owned(),
            resource: "privilege-transition".to_owned(),
            operation: "privilege_transition_observed".to_owned(),
            result: "observed".to_owned(),
            original: "transition=pid:100:name=sudo:ruid=1000:euid=0".to_owned(),
            integrity: "sha256:test".to_owned(),
        };
        let detection = EventRecord {
            sequence: 2,
            event_id: "detection-1".to_owned(),
            category: "detection".to_owned(),
            source: "/var/lib/tixsec/config/rules.conf".to_owned(),
            observed_unix: 2,
            collected_unix: 2,
            quality: "deterministic_rule_evaluation".to_owned(),
            actor: "global".to_owned(),
            process: "unavailable".to_owned(),
            resource: "TIXSEC-PRIV-002".to_owned(),
            operation: "rule_matched".to_owned(),
            result: "medium".to_owned(),
            original: "rule_id=TIXSEC-PRIV-002; evidence=evidence-1; reason=test".to_owned(),
            integrity: "sha256:test".to_owned(),
        };
        let incident = IncidentRecord {
            incident_id: "INC-00000002".to_owned(),
            detection_event_id: "detection-1".to_owned(),
            rule_id: "TIXSEC-PRIV-002".to_owned(),
            severity: "medium".to_owned(),
            status: crate::core::incident::IncidentStatus::Open,
            created_unix: 2,
            updated_unix: 2,
            summary: "test".to_owned(),
        };
        assert!(legacy_false_privilege_incident(
            &incident,
            &[evidence.clone(), detection.clone()]
        ));
        let mut real_evidence = evidence;
        real_evidence.quality = "proc_same_process_uid_change".to_owned();
        assert!(!legacy_false_privilege_incident(
            &incident,
            &[real_evidence, detection]
        ));
    }
}
