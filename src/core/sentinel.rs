use crate::core::config::Config;
use crate::core::correlation::{CorrelationEngine, CorrelationFinding, CORRELATION_VERSION};
use crate::core::detection::{DetectionFinding, RuleSet};
use crate::core::error::{Error, Result};
use crate::core::events::{EventInput, EventStore};
use crate::core::evidence::EvidenceChain;
use crate::core::incident::IncidentStore;
use crate::core::network_policy::{NetworkPolicy, NetworkPolicyDecision};
use crate::core::observation::{
    AuthenticationObservation, CollectorSet, CollectorStatus, NetworkObservation, ObservationBatch,
};
use crate::core::process_monitor::{probe_process_event_source, ProcessTracker};
use crate::core::profile::MachineProfile;
use crate::core::storage::{
    current_effective_uid, read_optional_text, state_owner_uid, write_private_atomic, StatePaths,
};
use crate::core::subsystem::{SubsystemState, SubsystemStatus};
use std::collections::HashSet;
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

#[cfg(target_os = "linux")]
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
        engine.observation_engine.set_authentication_offset_store(
            engine.paths.root.join("runtime/authentication.offsets"),
        );
        let initial_observations = engine.observation_engine.collect(unix_now()?);
        engine.monitoring_gaps = initial_observations.monitoring_gaps();
        engine.apply_process_event_source_gap();
        if let Err(error) = engine.persist_observations(&initial_observations) {
            return engine.fail(format!("event persistence failed: {error}"));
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
        engine.state = "DEGRADED";
        clear_failure_record(&engine.paths)?;
        engine.reason = if config.protection_enabled {
            "engine operational; initial Linux collectors are active but protection capabilities are incomplete".to_owned()
        } else {
            "engine operational; protection is disabled and protection capabilities are incomplete"
                .to_owned()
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
        let observations = self.observation_engine.collect(unix_now()?);
        self.monitoring_gaps = observations.monitoring_gaps();
        self.apply_process_event_source_gap();
        self.persist_observations(&observations)?;
        self.run_detection()?;
        self.run_correlation()?;
        self.run_incidents()?;
        self.sync_evidence_chain_incremental()?;
        self.collectors = observations.collectors;
        if self.state != "DEGRADED" {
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
        let (appended, new_hash) = chain.append_records(
            &new_records,
            first_chain_sequence,
            self.chain_last_hash.clone(),
        )?;
        self.chain_last_event_sequence += appended;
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
        let observation_status = if self.collectors.iter().any(|collector| {
            collector.state != crate::core::observation::CollectorState::Unavailable
        }) {
            "degraded | initial Linux collectors are active; monitoring gaps are explicit"
        } else {
            "unavailable | no initial Linux collector source is available"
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
        snapshot.push_str("subsystem.forensic-evidence = not-implemented | Phase 12\n");
        snapshot.push_str("subsystem.response-enforcement = not-implemented | Phase 13\n");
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
                        if snapshot.state == "DEGRADED" {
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
            state: if status.state == "DEGRADED" {
                SubsystemState::Operational
            } else {
                SubsystemState::Degraded
            },
            detail: if status.state == "DEGRADED" {
                "Independent background process is verified and reporting health"
            } else {
                "Background process is running but its reported state is not degraded operational"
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
    let executable = match read_process_executable(expected.pid as u32) {
        Ok(value) => value,
        Err(_) => return Ok(false),
    };
    Ok(start_time == expected.start_time_ticks && executable == expected.executable)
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

fn install_signal_handlers() {
    unsafe {
        signal(SIGTERM, request_stop as *const () as usize);
        signal(SIGINT, request_stop as *const () as usize);
    }
}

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

fn send_terminate(pid: i32) -> Result<()> {
    let result = unsafe { kill(pid, SIGTERM) };
    if result != 0 {
        return Err(Error::lifecycle(
            "failed to send controlled SIGTERM to SENTINEL",
        ));
    }
    Ok(())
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
}
