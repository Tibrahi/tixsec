use crate::core::detection::{DetectionFinding, RuleSet};
use crate::core::error::{Error, Result};
use crate::core::events::{EventInput, EventRecord, EventStore};
use crate::core::incident::IncidentStore;
use crate::core::storage::{write_private_atomic, StatePaths};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TEST_SESSION_FORMAT: &str = "tixsec-test-session-v1";
pub const TEST_SESSION_DIR: &str = "runtime/test-session";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestSession {
    pub session_id: String,
    pub started_unix: u64,
    pub mode: String,
    pub pid: u32,
    pub state: String,
    pub account: String,
}

impl TestSession {
    pub fn render(&self) -> String {
        format!(
            "format = {TEST_SESSION_FORMAT}\nsession_id = {}\nstarted_unix = {}\nmode = {}\npid = {}\nstate = {}\naccount = {}\n",
            self.session_id,
            self.started_unix,
            self.mode,
            self.pid,
            self.state,
            if self.account.is_empty() {
                "none"
            } else {
                &self.account
            }
        )
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut format = None;
        let mut session_id = None;
        let mut started_unix = None;
        let mut mode = None;
        let mut pid = None;
        let mut state = None;
        let mut account = None;
        for line in text.lines() {
            let Some((key, value)) = line.split_once(" = ") else {
                continue;
            };
            match key.trim() {
                "format" => format = Some(value.trim().to_owned()),
                "session_id" => session_id = Some(value.trim().to_owned()),
                "started_unix" => {
                    started_unix = Some(
                        value
                            .trim()
                            .parse::<u64>()
                            .map_err(|_| Error::storage("test session started_unix is invalid"))?,
                    )
                }
                "mode" => mode = Some(value.trim().to_owned()),
                "pid" => {
                    pid = Some(
                        value
                            .trim()
                            .parse::<u32>()
                            .map_err(|_| Error::storage("test session pid is invalid"))?,
                    )
                }
                "state" => state = Some(value.trim().to_owned()),
                "account" => account = Some(value.trim().to_owned()),
                _ => {}
            }
        }
        if format.as_deref() != Some(TEST_SESSION_FORMAT) {
            return Err(Error::storage("test session metadata format is invalid"));
        }
        let state = state.ok_or_else(|| Error::storage("test session state is missing"))?;
        if !matches!(state.as_str(), "active" | "logged_in" | "logged_out") {
            return Err(Error::storage("test session state is invalid"));
        }
        let account = account.unwrap_or_else(|| "none".to_owned());
        Ok(TestSession {
            session_id: session_id.ok_or_else(|| Error::storage("test session id is missing"))?,
            started_unix: started_unix
                .ok_or_else(|| Error::storage("test session start time is missing"))?,
            mode: mode.unwrap_or_else(|| "simulation".to_owned()),
            pid: pid.unwrap_or_default(),
            state,
            account: if account == "none" {
                String::new()
            } else {
                account
            },
        })
    }
}

pub fn session_dir(paths: &StatePaths) -> PathBuf {
    paths.root.join(TEST_SESSION_DIR)
}

pub fn isolated_user_paths(uid: u32) -> StatePaths {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    crate::core::storage::from_explicit_root(runtime.join(format!("tixsec-test-{uid}")))
}

pub fn meta_path(paths: &StatePaths) -> PathBuf {
    session_dir(paths).join("session.meta")
}

pub fn events_path(paths: &StatePaths) -> PathBuf {
    session_dir(paths).join("events.log")
}

fn ensure_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        let mut builder = crate::platform::dir_builder_private();
        builder
            .recursive(true)
            .create(dir)
            .map_err(|error| Error::io("failed to create the test session directory", error))?;
    }
    Ok(())
}

pub fn load(paths: &StatePaths) -> Result<Option<TestSession>> {
    let path = meta_path(paths);
    match fs::read_to_string(&path) {
        Ok(text) => Ok(Some(TestSession::parse(&text)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::io("failed to read test session metadata", error)),
    }
}

#[allow(dead_code)]
pub fn is_active(paths: &StatePaths) -> bool {
    matches!(
        load(paths),
        Ok(Some(session)) if matches!(session.state.as_str(), "active" | "logged_in")
    )
}

pub fn save(paths: &StatePaths, session: &TestSession) -> Result<()> {
    ensure_dir(&session_dir(paths))?;
    write_private_atomic(&meta_path(paths), &session.render())
}

pub fn start(paths: &StatePaths, mode: &str) -> Result<TestSession> {
    if let Some(existing) = load(paths)? {
        if matches!(existing.state.as_str(), "active" | "logged_in") {
            return Ok(existing);
        }
        stop(paths)?;
    }
    ensure_dir(&session_dir(paths))?;
    let now = unix_now()?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let session = TestSession {
        session_id: format!("TEST-{now}-{}-{nonce}", std::process::id()),
        started_unix: now,
        mode: mode.to_owned(),
        pid: std::process::id(),
        state: "active".to_owned(),
        account: String::new(),
    };
    save(paths, &session)?;
    Ok(session)
}

pub fn logout(paths: &StatePaths) -> Result<TestSession> {
    let mut session =
        load(paths)?.ok_or_else(|| Error::invalid_argument("no test session is active"))?;
    session.state = "logged_out".to_owned();
    session.account = String::new();
    let dir = session_dir(paths);
    for path in [events_path(paths), dir.join("incidents")] {
        if path.is_dir() {
            let _ = clear_directory(&path);
            let _ = fs::remove_dir(&path);
        } else if path.exists() {
            let _ = secure_clear_file(&path);
            let _ = fs::remove_file(&path);
        }
    }
    save(paths, &session)?;
    Ok(session)
}

pub fn append_event(paths: &StatePaths, input: EventInput) -> Result<EventRecord> {
    ensure_dir(&session_dir(paths))?;
    let mut store = EventStore::open(&events_path(paths))?;
    store.append(input)
}

pub fn append_and_evaluate(
    paths: &StatePaths,
    input: EventInput,
    rules: &RuleSet,
) -> Result<Vec<EventRecord>> {
    append_event(paths, input)?;
    evaluate(paths, rules)
}

pub fn evaluate(paths: &StatePaths, rules: &RuleSet) -> Result<Vec<EventRecord>> {
    let events_file = events_path(paths);
    if !events_file.exists() {
        return Ok(Vec::new());
    }
    let records = EventStore::open_query(&events_file).read_all()?;
    let findings = rules.evaluate(&records);
    if findings.is_empty() {
        return Ok(Vec::new());
    }
    let existing_keys = records
        .iter()
        .filter(|record| record.category == "detection")
        .filter_map(|record| {
            record
                .original
                .split_once("finding_key=")
                .and_then(|(_, rest)| rest.split(';').next())
                .map(|value| value.trim().to_owned())
        })
        .collect::<Vec<_>>();
    let mut store = EventStore::open(&events_file)?;
    let incidents = IncidentStore::new(&session_dir(paths));
    let now = unix_now()?;
    let mut created = Vec::new();
    for finding in findings {
        if existing_keys.contains(&finding.finding_key) {
            continue;
        }
        let event = detection_event(&finding, rules.version, &paths.rules, now);
        let record = store.append(event)?;
        let _ = incidents.create_from_detection(&record, now)?;
        created.push(record);
    }
    Ok(created)
}

fn detection_event(
    finding: &DetectionFinding,
    rules_version: u32,
    rules_path: &Path,
    now: u64,
) -> EventInput {
    EventInput {
        category: "detection".to_owned(),
        source: "test-session".to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: format!(
            "simulated_deterministic_rule_evaluation;rules_version={rules_version};rule_version={}",
            finding.rule_version
        ),
        actor: finding.group.clone(),
        process: "unavailable".to_owned(),
        resource: finding.rule_id.clone(),
        operation: "rule_matched".to_owned(),
        result: finding.severity.label().to_owned(),
        original: format!(
            "rule_id={}; rule_version={}; rules_version={}; finding_key={}; evidence={}; reason={}; simulated=true; rules_source={}",
            finding.rule_id,
            finding.rule_version,
            rules_version,
            finding.finding_key,
            finding.evidence_event_ids.join(","),
            finding.reason,
            rules_path.display()
        ),
    }
}

pub fn stop(paths: &StatePaths) -> Result<bool> {
    let dir = session_dir(paths);
    if !dir.exists() {
        return Ok(false);
    }
    clear_directory(&dir)?;
    let _ = fs::remove_dir(&dir);
    Ok(true)
}

fn clear_directory(dir: &Path) -> Result<()> {
    let entries = fs::read_dir(dir)
        .map_err(|error| Error::io("failed to read the test session directory", error))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            clear_directory(&path)?;
            let _ = fs::remove_dir(&path);
        } else {
            secure_clear_file(&path)?;
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

fn secure_clear_file(path: &Path) -> Result<()> {
    if let Ok(metadata) = fs::metadata(path) {
        let length = metadata.len().min(16 * 1024 * 1024);
        if length > 0 {
            let zeros = vec![0u8; length as usize];
            let _ = fs::write(path, zeros);
        }
    }
    Ok(())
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
    use crate::core::storage::from_explicit_root;

    fn temp_paths(name: &str) -> StatePaths {
        let root =
            std::env::temp_dir().join(format!("tixsec-test-session-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        from_explicit_root(root)
    }

    #[test]
    fn session_lifecycle_round_trips_and_clears() {
        let paths = temp_paths("lifecycle");
        let session = start(&paths, "login").unwrap();
        assert!(is_active(&paths));
        assert_eq!(
            load(&paths).unwrap().unwrap().session_id,
            session.session_id
        );
        let logged_out = logout(&paths).unwrap();
        assert_eq!(logged_out.state, "logged_out");
        assert!(!is_active(&paths));
        assert!(stop(&paths).unwrap());
        assert!(!is_active(&paths));
        assert!(!stop(&paths).unwrap());
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn starting_after_logout_creates_a_fresh_active_session() {
        let paths = temp_paths("restart-after-logout");
        let first = start(&paths, "login").unwrap();
        logout(&paths).unwrap();
        let second = start(&paths, "file").unwrap();
        assert_ne!(first.session_id, second.session_id);
        assert_eq!(second.mode, "file");
        assert!(is_active(&paths));
        stop(&paths).unwrap();
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn simulated_failures_create_test_incident_without_production_writes() {
        let paths = temp_paths("incident");
        start(&paths, "login").unwrap();
        let rules = RuleSet::default();
        let now = unix_now().unwrap();
        let mut created = Vec::new();
        for attempt in 1..=3 {
            let input = EventInput {
                category: "authentication".to_owned(),
                source: "test-session".to_owned(),
                observed_unix: now,
                collected_unix: now,
                quality: "simulated".to_owned(),
                actor: "testuser".to_owned(),
                process: "unavailable".to_owned(),
                resource: "test/login".to_owned(),
                operation: "ssh_login_attempt".to_owned(),
                result: "failed".to_owned(),
                original: format!("simulated=true; attempt={attempt}"),
            };
            created = append_and_evaluate(&paths, input, &rules).unwrap();
        }
        assert!(!created.is_empty());
        let incidents = IncidentStore::new(&session_dir(&paths)).list().unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq_rule(&incidents[0].rule_id);
        assert!(!paths.events.exists());
        assert!(!paths.root.join("incidents").exists());
        stop(&paths).unwrap();
        let _ = fs::remove_dir_all(&paths.root);
    }

    fn assert_eq_rule(rule_id: &str) {
        assert_eq!(rule_id, "TIXSEC-AUTH-001");
    }

    #[test]
    fn invalid_metadata_is_rejected() {
        assert!(TestSession::parse("format = wrong").is_err());
        let valid = TestSession {
            session_id: "TEST-1".to_owned(),
            started_unix: 1,
            mode: "login".to_owned(),
            pid: 1,
            state: "active".to_owned(),
            account: String::new(),
        };
        let parsed = TestSession::parse(&valid.render()).unwrap();
        assert_eq!(parsed, valid);
    }
}
