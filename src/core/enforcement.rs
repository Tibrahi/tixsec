use crate::core::error::{Error, Result};
use crate::core::events::{EventInput, EventStore};
use crate::core::evidence::EvidenceChain;
use crate::core::storage::{current_effective_uid, write_private_atomic};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const POLICY_FORMAT: &str = "tixsec-enforcement-v1";
const ROLLBACK_FORMAT: &str = "tixsec-rollback-v1";
const SIGCONT: i32 = 18;
const SIGSTOP: i32 = 19;

#[cfg(target_os = "linux")]
extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnforcementPolicy {
    pub version: u32,
    pub allow_process_containment: bool,
    pub allow_process_release: bool,
}

impl Default for EnforcementPolicy {
    fn default() -> Self {
        EnforcementPolicy {
            version: 1,
            allow_process_containment: true,
            allow_process_release: true,
        }
    }
}

impl EnforcementPolicy {
    pub fn initialize(path: &Path) -> Result<Self> {
        if path.exists() {
            return Self::load(path);
        }
        let policy = Self::default();
        write_private_atomic(path, &policy.render())?;
        Ok(policy)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .map_err(|error| Error::io("failed to read enforcement policy", error))?;
        Self::parse(&text)
    }

    pub fn render(&self) -> String {
        format!(
            "format = {POLICY_FORMAT}\nversion = {}\nallow_process_containment = {}\nallow_process_release = {}\n",
            self.version,
            self.allow_process_containment,
            self.allow_process_release
        )
    }

    fn parse(text: &str) -> Result<Self> {
        let mut format_seen = false;
        let mut version = None;
        let mut contain = None;
        let mut release = None;
        for (line_number, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or_else(|| {
                Error::configuration(format!(
                    "enforcement policy line {} is missing '='",
                    line_number + 1
                ))
            })?;
            let key = key.trim();
            let value = value.trim();
            match key {
                "format" => {
                    if value != POLICY_FORMAT {
                        return Err(Error::configuration(
                            "unsupported enforcement policy format",
                        ));
                    }
                    format_seen = true;
                }
                "version" => {
                    version = Some(value.parse::<u32>().map_err(|_| {
                        Error::configuration("enforcement policy version is invalid")
                    })?)
                }
                "allow_process_containment" => contain = Some(parse_bool(value, line_number + 1)?),
                "allow_process_release" => release = Some(parse_bool(value, line_number + 1)?),
                _ => {
                    return Err(Error::configuration(format!(
                        "unknown enforcement policy key '{key}'"
                    )))
                }
            }
        }
        if !format_seen {
            return Err(Error::configuration(
                "enforcement policy format is required",
            ));
        }
        Ok(EnforcementPolicy {
            version: version
                .ok_or_else(|| Error::configuration("enforcement policy version is required"))?,
            allow_process_containment: contain
                .ok_or_else(|| Error::configuration("allow_process_containment is required"))?,
            allow_process_release: release
                .ok_or_else(|| Error::configuration("allow_process_release is required"))?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessIdentityParts {
    pub boot_id: String,
    pub pid: u32,
    pub start_ticks: u64,
}

impl ProcessIdentityParts {
    pub fn parse(value: &str) -> Result<Self> {
        let boot_id = value
            .strip_prefix("boot:")
            .and_then(|rest| rest.split("/pid:").next())
            .ok_or_else(|| Error::invalid_argument("process identity must start with boot:"))?;
        let pid = value
            .split_once("/pid:")
            .and_then(|(_, rest)| rest.split("/start:").next())
            .ok_or_else(|| Error::invalid_argument("process identity is missing /pid:"))?
            .parse::<u32>()
            .map_err(|_| Error::invalid_argument("process identity PID is invalid"))?;
        let start_ticks = value
            .split_once("/start:")
            .and_then(|(_, rest)| rest.split('/').next())
            .ok_or_else(|| Error::invalid_argument("process identity is missing /start:"))?
            .parse::<u64>()
            .map_err(|_| Error::invalid_argument("process identity start time is invalid"))?;
        Ok(ProcessIdentityParts {
            boot_id: boot_id.to_owned(),
            pid,
            start_ticks,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RollbackRecord {
    pub action_id: String,
    pub identity: String,
    pub pid: u32,
    pub start_ticks: u64,
    pub original_state: char,
    pub created_unix: u64,
}

impl RollbackRecord {
    fn render(&self) -> String {
        format!(
            "format = {ROLLBACK_FORMAT}\naction_id = {}\nidentity = {}\npid = {}\nstart_ticks = {}\noriginal_state = {}\ncreated_unix = {}\n",
            self.action_id,
            self.identity,
            self.pid,
            self.start_ticks,
            self.original_state,
            self.created_unix
        )
    }

    fn parse(text: &str) -> Result<Self> {
        let mut format_seen = false;
        let mut fields = std::collections::BTreeMap::new();
        for line in text.lines() {
            let Some((key, value)) = line.split_once(" = ") else {
                continue;
            };
            if key == "format" {
                if value != ROLLBACK_FORMAT {
                    return Err(Error::configuration("unsupported rollback record format"));
                }
                format_seen = true;
            } else {
                fields.insert(key.trim(), value.trim());
            }
        }
        if !format_seen {
            return Err(Error::configuration("rollback record format is missing"));
        }
        let required = |key: &str| -> Result<&str> {
            fields
                .get(key)
                .copied()
                .ok_or_else(|| Error::configuration(format!("rollback field '{key}' is missing")))
        };
        Ok(RollbackRecord {
            action_id: required("action_id")?.to_owned(),
            identity: required("identity")?.to_owned(),
            pid: required("pid")?
                .parse()
                .map_err(|_| Error::configuration("rollback PID is invalid"))?,
            start_ticks: required("start_ticks")?
                .parse()
                .map_err(|_| Error::configuration("rollback start time is invalid"))?,
            original_state: required("original_state")?
                .chars()
                .next()
                .ok_or_else(|| Error::configuration("rollback state is invalid"))?,
            created_unix: required("created_unix")?
                .parse()
                .map_err(|_| Error::configuration("rollback timestamp is invalid"))?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct EnforcementManager {
    policy_path: PathBuf,
    rollback_dir: PathBuf,
    events_path: PathBuf,
    chain_path: PathBuf,
}

impl EnforcementManager {
    pub fn new(root: &Path) -> Self {
        EnforcementManager {
            policy_path: root.join("config/enforcement.conf"),
            rollback_dir: root.join("enforcement"),
            events_path: root.join("events/events.log"),
            chain_path: root.join("evidence/chain.log"),
        }
    }

    pub fn policy(&self) -> Result<EnforcementPolicy> {
        EnforcementPolicy::load(&self.policy_path)
    }

    pub fn contain_process(&self, identity: &str, confirmed: bool) -> Result<EventInput> {
        if !confirmed {
            return Err(Error::permission(
                "process containment requires explicit approval with --yes",
            ));
        }
        let policy = self.policy()?;
        if !policy.allow_process_containment {
            return Err(Error::permission(
                "process containment is disabled by local enforcement policy",
            ));
        }
        let parts = self.verify_identity(identity)?;
        self.verify_os_authority(parts.pid)?;
        let state_before = process_state(parts.pid)?;
        if matches!(state_before, 'T' | 't') {
            return Err(Error::lifecycle("process is already contained (stopped)"));
        }
        let action_id = format!("ENF-{}-{}", parts.pid, parts.start_ticks);
        let original_state = state_before;
        send_signal(parts.pid, SIGSTOP)?;
        let verified = wait_for_state(parts.pid, true);
        if !verified {
            let event = enforcement_event(
                &action_id,
                identity,
                "process_containment",
                "failed",
                "signal sent but process did not reach verified stopped state",
                original_state,
                false,
            );
            self.record_event(event.clone())?;
            return Err(Error::lifecycle("process containment failed verification"));
        }
        let rollback = RollbackRecord {
            action_id: action_id.clone(),
            identity: identity.to_owned(),
            pid: parts.pid,
            start_ticks: parts.start_ticks,
            original_state,
            created_unix: unix_now()?,
        };
        self.save_rollback(&rollback)?;
        let event = enforcement_event(
            &action_id,
            identity,
            "process_containment",
            "verified",
            "SIGSTOP applied and stopped process state verified",
            original_state,
            true,
        );
        self.record_event(event.clone())?;
        Ok(event)
    }

    pub fn release_process(&self, identity: &str, confirmed: bool) -> Result<EventInput> {
        if !confirmed {
            return Err(Error::permission(
                "process release requires explicit approval with --yes",
            ));
        }
        let policy = self.policy()?;
        if !policy.allow_process_release {
            return Err(Error::permission(
                "process release is disabled by local enforcement policy",
            ));
        }
        let parts = self.verify_identity(identity)?;
        self.verify_os_authority(parts.pid)?;
        let rollback = self.load_rollback(identity).ok();
        let original_state = rollback
            .as_ref()
            .map(|record| record.original_state)
            .unwrap_or('S');
        let action_id = rollback
            .as_ref()
            .map(|record| record.action_id.clone())
            .unwrap_or_else(|| format!("REL-{}-{}", parts.pid, parts.start_ticks));
        send_signal(parts.pid, SIGCONT)?;
        let verified = wait_for_state(parts.pid, false);
        if !verified {
            let event = enforcement_event(
                &action_id,
                identity,
                "process_release",
                "failed",
                "SIGCONT sent but process did not leave stopped state",
                original_state,
                false,
            );
            self.record_event(event.clone())?;
            return Err(Error::lifecycle("process release failed verification"));
        }
        self.remove_rollback(identity)?;
        let event = enforcement_event(
            &action_id,
            identity,
            "process_release",
            "reversed",
            "SIGCONT applied and process resumed state verified; rollback completed",
            original_state,
            false,
        );
        self.record_event(event.clone())?;
        Ok(event)
    }

    fn verify_identity(&self, identity: &str) -> Result<ProcessIdentityParts> {
        let parts = ProcessIdentityParts::parse(identity)?;
        let current_boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|value| value.trim().to_owned())
            .map_err(|error| Error::io("failed to read boot identity", error))?;
        if parts.boot_id != current_boot {
            return Err(Error::lifecycle(
                "process identity belongs to a different boot",
            ));
        }
        let current_start = process_start_ticks(parts.pid)?;
        if current_start != parts.start_ticks {
            return Err(Error::lifecycle(
                "process identity no longer matches the PID; possible PID reuse",
            ));
        }
        Ok(parts)
    }

    fn verify_os_authority(&self, pid: u32) -> Result<()> {
        let effective = current_effective_uid()?
            .ok_or_else(|| Error::permission("unable to determine effective user identity"))?;
        if effective == 0 {
            return Ok(());
        }
        let process_uid = process_effective_uid(pid)?;
        if process_uid != effective {
            return Err(Error::permission(
                "only root or the process owner may contain or release this process",
            ));
        }
        Ok(())
    }

    fn rollback_path(&self, identity: &str) -> PathBuf {
        let safe = identity
            .chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                    character
                } else {
                    '_'
                }
            })
            .collect::<String>();
        self.rollback_dir.join(format!("{safe}.rollback"))
    }

    fn save_rollback(&self, record: &RollbackRecord) -> Result<()> {
        fs::create_dir_all(&self.rollback_dir)
            .map_err(|error| Error::io("failed to create enforcement rollback directory", error))?;
        write_private_atomic(&self.rollback_path(&record.identity), &record.render())
    }

    fn load_rollback(&self, identity: &str) -> Result<RollbackRecord> {
        let text = fs::read_to_string(self.rollback_path(identity))
            .map_err(|error| Error::io("failed to read rollback record", error))?;
        RollbackRecord::parse(&text)
    }

    fn remove_rollback(&self, identity: &str) -> Result<()> {
        match fs::remove_file(self.rollback_path(identity)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Error::io("failed to remove rollback record", error)),
        }
    }

    fn record_event(&self, input: EventInput) -> Result<()> {
        let mut store = EventStore::open(&self.events_path)?;
        store.append(input)?;
        let records = store.read_all()?;
        EvidenceChain::new(self.chain_path.clone()).sync(&records)?;
        Ok(())
    }
}

fn enforcement_event(
    action_id: &str,
    identity: &str,
    operation: &str,
    result: &str,
    detail: &str,
    original_state: char,
    rollback_available: bool,
) -> EventInput {
    EventInput {
        category: "enforcement".to_owned(),
        source: "tixsec:enforcement-engine".to_owned(),
        observed_unix: unix_now().unwrap_or_default(),
        collected_unix: unix_now().unwrap_or_default(),
        quality: "explicit_authorization;verified_os_action".to_owned(),
        actor: "administrator:local".to_owned(),
        process: identity.to_owned(),
        resource: "process".to_owned(),
        operation: operation.to_owned(),
        result: result.to_owned(),
        original: format!(
            "action_id={}; operation={}; result={}; original_state={}; rollback_available={}; detail={}",
            action_id, operation, result, original_state, rollback_available, detail
        ),
    }
}

fn parse_bool(value: &str, line_number: usize) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(Error::configuration(format!(
            "invalid boolean on enforcement policy line {line_number}"
        ))),
    }
}

fn process_start_ticks(pid: u32) -> Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|error| Error::io("failed to read process identity", error))?;
    let after = stat
        .rsplit_once(')')
        .ok_or_else(|| Error::lifecycle("process stat executable field is missing"))?
        .1;
    let fields: Vec<&str> = after.split_whitespace().collect();
    fields
        .get(19)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| Error::lifecycle("process start time is unavailable"))
}

fn process_state(pid: u32) -> Result<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|error| Error::io("failed to read process state", error))?;
    let after = stat
        .rsplit_once(')')
        .ok_or_else(|| Error::lifecycle("process stat executable field is missing"))?
        .1;
    after
        .split_whitespace()
        .next()
        .and_then(|value| value.chars().next())
        .ok_or_else(|| Error::lifecycle("process state is unavailable"))
}

fn process_effective_uid(pid: u32) -> Result<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|error| Error::io("failed to read process identity status", error))?;
    status
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("Uid:")?;
            let mut fields = rest.split_whitespace();
            let _real = fields.next()?;
            fields.next()?.parse::<u32>().ok()
        })
        .ok_or_else(|| Error::lifecycle("process effective UID is unavailable"))
}

fn send_signal(pid: u32, signal: i32) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let result = unsafe { kill(pid as i32, signal) };
        if result != 0 {
            return Err(Error::lifecycle(
                "operating system rejected enforcement signal",
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, signal);
        Err(Error::lifecycle(
            "process containment is not implemented on this platform",
        ))
    }
}

fn wait_for_state(pid: u32, expect_stopped: bool) -> bool {
    for _ in 0..40 {
        if let Ok(state) = process_state(pid) {
            let stopped = matches!(state, 'T' | 't');
            if stopped == expect_stopped {
                return true;
            }
        }
        sleep(Duration::from_millis(25));
    }
    false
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
    fn policy_round_trips() {
        let policy = EnforcementPolicy::default();
        assert_eq!(EnforcementPolicy::parse(&policy.render()).unwrap(), policy);
    }

    #[test]
    fn process_identity_parser_rejects_malformed_values() {
        assert!(ProcessIdentityParts::parse("pid:1").is_err());
        let parsed = ProcessIdentityParts::parse("boot:b/pid:12/start:34").unwrap();
        assert_eq!(parsed.pid, 12);
        assert_eq!(parsed.start_ticks, 34);
    }
}
