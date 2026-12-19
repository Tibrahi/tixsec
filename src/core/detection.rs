use crate::core::error::{Error, Result};
use crate::core::events::EventRecord;
use crate::core::storage::write_private_atomic;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

const RULES_FORMAT: &str = "tixsec-rules-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            _ => Err(Error::configuration(
                "rule severity must be low, medium, high, or critical",
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectionRule {
    pub id: String,
    pub name: String,
    pub version: u32,
    pub severity: Severity,
    pub category: String,
    pub operation: String,
    pub results: Vec<String>,
    pub exclude_results: Vec<String>,
    pub threshold: usize,
    pub window_seconds: u64,
    pub group_by: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleSet {
    pub version: u32,
    pub rules: Vec<DetectionRule>,
}

impl Default for RuleSet {
    fn default() -> Self {
        RuleSet {
            version: 1,
            rules: vec![
                DetectionRule {
                    id: "TIXSEC-AUTH-001".to_owned(),
                    name: "Repeated failed authentication".to_owned(),
                    version: 1,
                    severity: Severity::High,
                    category: "authentication".to_owned(),
                    operation: "ssh_login_attempt".to_owned(),
                    results: vec!["failed".to_owned(), "invalid_user".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 3,
                    window_seconds: 300,
                    group_by: Some("actor".to_owned()),
                    reason: "Three or more failed authentication attempts for the same observed account within 300 seconds".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-FILE-001".to_owned(),
                    name: "Protected file content changed".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "file_integrity".to_owned(),
                    operation: "file_content_changed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A configured protected file changed content relative to its observed baseline".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-NET-001".to_owned(),
                    name: "Network policy denied connection".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "network_policy".to_owned(),
                    operation: "network_connection_evaluated".to_owned(),
                    results: vec!["policy_denied_observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A network connection matched an explicit deny policy rule".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-PROC-001".to_owned(),
                    name: "PID reuse detected".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "process_lifecycle".to_owned(),
                    operation: "process_identity_changed".to_owned(),
                    results: vec!["pid_reuse_detected".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A PID now maps to a different kernel start-time process instance".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-FILE-002".to_owned(),
                    name: "Protected file permission changed".to_owned(),
                    version: 1,
                    severity: Severity::High,
                    category: "file_integrity".to_owned(),
                    operation: "file_permission_changed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A protected file's permissions or ownership changed relative to its approved baseline".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-FILE-003".to_owned(),
                    name: "New executable in protected location".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "file_integrity".to_owned(),
                    operation: "new_executable_observed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A new executable file appeared in a protected location".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-FILE-004".to_owned(),
                    name: "Protected file deleted".to_owned(),
                    version: 1,
                    severity: Severity::High,
                    category: "file_integrity".to_owned(),
                    operation: "file_delete_event_observed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A protected file deletion was observed".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-FILE-005".to_owned(),
                    name: "Malicious file indicator".to_owned(),
                    version: 1,
                    severity: Severity::High,
                    category: "file_integrity".to_owned(),
                    operation: "malicious_file_indicator".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A file matched a deterministic malicious-file indicator".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-FILE-006".to_owned(),
                    name: "Backup integrity verification failed".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "file_integrity".to_owned(),
                    operation: "backup_integrity_failed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A backup manifest verification found missing or modified files".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-FILE-007".to_owned(),
                    name: "New file in protected folder".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "file_integrity".to_owned(),
                    operation: "file_created_event_observed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A new file or folder was created inside a protected location".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-AUTH-002".to_owned(),
                    name: "Changing usernames sign-in pattern".to_owned(),
                    version: 1,
                    severity: Severity::High,
                    category: "authentication".to_owned(),
                    operation: "changing_usernames_observed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "Repeated failed sign-in attempts used different usernames from the same source within the time window".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-PRIV-001".to_owned(),
                    name: "Privilege configuration changed".to_owned(),
                    version: 1,
                    severity: Severity::High,
                    category: "device".to_owned(),
                    operation: "privilege_configuration_changed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "An account or privilege configuration file changed".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-PRIV-002".to_owned(),
                    name: "Privilege transition observed".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "device".to_owned(),
                    operation: "privilege_transition_observed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A running process changed privilege identity".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-SYS-001".to_owned(),
                    name: "Memory pressure threshold".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "device".to_owned(),
                    operation: "memory_pressure_threshold".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "System memory use crossed the warning threshold".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-SYS-002".to_owned(),
                    name: "Process count anomaly".to_owned(),
                    version: 1,
                    severity: Severity::Low,
                    category: "device".to_owned(),
                    operation: "process_count_anomaly".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "The number of running processes crossed the configured threshold".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-START-001".to_owned(),
                    name: "Startup integrity changed".to_owned(),
                    version: 1,
                    severity: Severity::High,
                    category: "device".to_owned(),
                    operation: "startup_integrity_changed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A startup entry changed relative to its approved baseline".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-DEV-001".to_owned(),
                    name: "Removable media detected".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "device".to_owned(),
                    operation: "removable_media_detected".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "New removable media was detected".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-DEV-002".to_owned(),
                    name: "Device mount changed".to_owned(),
                    version: 1,
                    severity: Severity::Low,
                    category: "device".to_owned(),
                    operation: "device_mount_changed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A mounted device changed".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-NET-002".to_owned(),
                    name: "Possible port scan".to_owned(),
                    version: 2,
                    severity: Severity::High,
                    category: "network_policy".to_owned(),
                    operation: "port_scan_pattern".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "One directly attributed process had at least ten pending TCP connection attempts to distinct endpoints in one observation".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-NET-003".to_owned(),
                    name: "Possible beaconing connection".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "network_policy".to_owned(),
                    operation: "beaconing_pattern".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "Repeated connections to the same remote endpoint occurred at regular intervals".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-NET-004".to_owned(),
                    name: "Network traffic volume anomaly".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "network_policy".to_owned(),
                    operation: "traffic_volume_anomaly".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "Network traffic rate crossed the deterministic volume threshold".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-NET-005".to_owned(),
                    name: "New network device".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "network_policy".to_owned(),
                    operation: "new_network_device".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A new device appeared in the local network neighbor table".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-NET-006".to_owned(),
                    name: "Network device address changed".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "network_policy".to_owned(),
                    operation: "network_device_changed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "A known network device changed its address".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-NET-007".to_owned(),
                    name: "Network configuration changed".to_owned(),
                    version: 1,
                    severity: Severity::High,
                    category: "network_policy".to_owned(),
                    operation: "network_configuration_changed".to_owned(),
                    results: vec!["observed".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "Network interfaces, routes, or DNS configuration changed relative to the baseline".to_owned(),
                },
                DetectionRule {
                    id: "TIXSEC-NET-008".to_owned(),
                    name: "Network block applied".to_owned(),
                    version: 1,
                    severity: Severity::Medium,
                    category: "enforcement".to_owned(),
                    operation: "network_block_applied".to_owned(),
                    results: vec!["verified".to_owned()],
                    exclude_results: Vec::new(),
                    threshold: 1,
                    window_seconds: 0,
                    group_by: None,
                    reason: "An approved network block was applied and verified".to_owned(),
                },
            ],
        }
    }
}

impl RuleSet {
    pub fn initialize(path: &Path) -> Result<Self> {
        if path.exists() {
            let mut rules = Self::load(path)?;
            let current = Self::default()
                .rules
                .into_iter()
                .find(|rule| rule.id == "TIXSEC-NET-002")
                .expect("built-in port-scan rule must exist");
            if let Some(existing) = rules.rules.iter_mut().find(|rule| rule.id == current.id) {
                if existing.version == 1
                    && existing.reason
                        == "One actor connected to many distinct remote endpoints in a short period"
                {
                    let effective_uid =
                        crate::core::storage::current_effective_uid()?.unwrap_or_default();
                    if rule_migration_allowed(path, effective_uid) {
                        existing.version = current.version;
                        existing.reason = current.reason;
                        write_private_atomic(path, &rules.render())?;
                    }
                }
            }
            return Ok(rules);
        }
        let rules = Self::default();
        write_private_atomic(path, &rules.render())?;
        Ok(rules)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| Error::io("failed to read detection rules", error))?;
        Self::parse(&text)
    }

    pub fn render(&self) -> String {
        let mut output = format!("format = {RULES_FORMAT}\nversion = {}\n", self.version);
        for rule in &self.rules {
            let mut fields = vec![
                format!("name={}", rule.name.replace('|', " ")),
                format!("version={}", rule.version),
                format!("severity={}", rule.severity.label()),
                format!("category={}", rule.category),
                format!("operation={}", rule.operation),
                format!("threshold={}", rule.threshold),
                format!("window_seconds={}", rule.window_seconds),
                format!("reason={}", rule.reason.replace('|', " ")),
            ];
            if !rule.results.is_empty() {
                fields.push(format!("results={}", rule.results.join(",")));
            }
            if !rule.exclude_results.is_empty() {
                fields.push(format!(
                    "exclude_results={}",
                    rule.exclude_results.join(",")
                ));
            }
            if let Some(group) = &rule.group_by {
                fields.push(format!("group_by={group}"));
            }
            let _ = writeln!(output, "rule.{} = {}", rule.id, fields.join("|"));
        }
        output
    }

    fn parse(text: &str) -> Result<Self> {
        let mut format_seen = false;
        let mut version = None;
        let mut rules = Vec::new();
        let mut rule_ids = HashSet::new();
        for (line_number, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let separator = line.find('=').ok_or_else(|| {
                Error::configuration(format!("rule line {} is missing '='", line_number + 1))
            })?;
            let key = line[..separator].trim();
            let value = line[separator + 1..].trim();
            if key == "format" {
                if value != RULES_FORMAT {
                    return Err(Error::configuration("unsupported detection rules format"));
                }
                format_seen = true;
            } else if key == "version" {
                version =
                    Some(value.parse::<u32>().map_err(|_| {
                        Error::configuration("detection rule set version is invalid")
                    })?);
            } else if let Some(rule_id) = key.strip_prefix("rule.") {
                if rule_id.is_empty()
                    || !rule_id.chars().all(|character| {
                        character.is_ascii_alphanumeric() || character == '-' || character == '_'
                    })
                {
                    return Err(Error::configuration(format!(
                        "invalid rule ID on line {}",
                        line_number + 1
                    )));
                }
                if !rule_ids.insert(rule_id.to_owned()) {
                    return Err(Error::configuration(format!(
                        "duplicate detection rule '{rule_id}'"
                    )));
                }
                let mut fields = BTreeMap::new();
                for field in value.split('|') {
                    let (field_key, field_value) = field.split_once('=').ok_or_else(|| {
                        Error::configuration(format!(
                            "invalid rule field on line {}",
                            line_number + 1
                        ))
                    })?;
                    fields.insert(field_key.trim(), field_value.trim());
                }
                let required = |name: &str| -> Result<&str> {
                    fields.get(name).copied().ok_or_else(|| {
                        Error::configuration(format!(
                            "rule '{rule_id}' is missing required field '{name}'"
                        ))
                    })
                };
                let threshold = required("threshold")?.parse::<usize>().map_err(|_| {
                    Error::configuration("rule threshold must be a positive integer")
                })?;
                if threshold == 0 || threshold > 100_000 {
                    return Err(Error::configuration(
                        "rule threshold must be between 1 and 100000",
                    ));
                }
                let window_seconds = required("window_seconds")?
                    .parse::<u64>()
                    .map_err(|_| Error::configuration("rule window_seconds is invalid"))?;
                let group_by = fields.get("group_by").copied().map(str::to_owned);
                if let Some(group_by) = &group_by {
                    if !matches!(
                        group_by.as_str(),
                        "actor" | "process" | "resource" | "source"
                    ) {
                        return Err(Error::configuration(
                            "rule group_by must be actor, process, resource, or source",
                        ));
                    }
                    if threshold > 1 && window_seconds == 0 {
                        return Err(Error::configuration(
                            "threshold rules require a non-zero window_seconds",
                        ));
                    }
                }
                let results = parse_list(fields.get("results").copied());
                let exclude_results = parse_list(fields.get("exclude_results").copied());
                if !results.is_empty() && !exclude_results.is_empty() {
                    return Err(Error::configuration(
                        "rule cannot define both results and exclude_results",
                    ));
                }
                let rule = DetectionRule {
                    id: rule_id.to_owned(),
                    name: required("name")?.to_owned(),
                    version: required("version")?
                        .parse::<u32>()
                        .map_err(|_| Error::configuration("rule version is invalid"))?,
                    severity: Severity::parse(required("severity")?)?,
                    category: required("category")?.to_owned(),
                    operation: required("operation")?.to_owned(),
                    results,
                    exclude_results,
                    threshold,
                    window_seconds,
                    group_by,
                    reason: required("reason")?.to_owned(),
                };
                if rule.version == 0 {
                    return Err(Error::configuration(
                        "rule version must be greater than zero",
                    ));
                }
                rules.push(rule);
            } else {
                return Err(Error::configuration(format!(
                    "unknown detection rules key '{key}'"
                )));
            }
        }
        if !format_seen {
            return Err(Error::configuration("detection rules format is required"));
        }
        if rules.is_empty() {
            return Err(Error::configuration(
                "at least one detection rule is required",
            ));
        }
        Ok(RuleSet {
            version: version
                .ok_or_else(|| Error::configuration("detection rule set version is required"))?,
            rules,
        })
    }

    pub fn evaluate(&self, records: &[EventRecord]) -> Vec<DetectionFinding> {
        let source_records = records
            .iter()
            .filter(|record| record.category != "detection")
            .collect::<Vec<_>>();
        let mut findings = Vec::new();
        for rule in &self.rules {
            let matching = source_records
                .iter()
                .copied()
                .filter(|record| rule_matches(rule, record))
                .collect::<Vec<_>>();
            if rule.threshold == 1 {
                for record in matching {
                    findings.push(finding_for_rule(rule, vec![record]));
                }
            } else {
                let group_by = rule.group_by.as_deref().unwrap_or("actor");
                let mut groups: BTreeMap<String, Vec<&EventRecord>> = BTreeMap::new();
                for record in matching {
                    groups
                        .entry(group_value(record, group_by))
                        .or_default()
                        .push(record);
                }
                for (group, mut group_records) in groups {
                    group_records.sort_by_key(|record| record.sequence);
                    let mut window: Vec<&EventRecord> = Vec::new();
                    for record in group_records {
                        window.push(record);
                        while let Some(first) = window.first() {
                            if record.collected_unix.saturating_sub(first.collected_unix)
                                > rule.window_seconds
                            {
                                window.remove(0);
                            } else {
                                break;
                            }
                        }
                        if window.len() >= rule.threshold {
                            let evidence = window.drain(..).collect::<Vec<_>>();
                            findings.push(finding_for_rule(rule, evidence));
                        }
                    }
                    let _ = group;
                }
            }
        }
        findings.sort_by(|left, right| left.finding_key.cmp(&right.finding_key));
        findings
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectionFinding {
    pub rule_id: String,
    pub rule_version: u32,
    pub severity: Severity,
    pub group: String,
    pub evidence_event_ids: Vec<String>,
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub reason: String,
    pub finding_key: String,
}

fn rule_migration_allowed(path: &Path, effective_uid: u32) -> bool {
    !path.starts_with(crate::core::storage::SYSTEM_STATE_ROOT) || effective_uid == 0
}

fn rule_matches(rule: &DetectionRule, record: &EventRecord) -> bool {
    if record.category != rule.category || record.operation != rule.operation {
        return false;
    }
    if !rule.results.is_empty() && !rule.results.contains(&record.result) {
        return false;
    }
    if !rule.exclude_results.is_empty() && rule.exclude_results.contains(&record.result) {
        return false;
    }
    true
}

fn group_value(record: &EventRecord, group_by: &str) -> String {
    let value = match group_by {
        "actor" => &record.actor,
        "process" => &record.process,
        "resource" => &record.resource,
        "source" => &record.source,
        _ => "unavailable",
    };
    if value.is_empty() {
        "unavailable".to_owned()
    } else {
        value.to_owned()
    }
}

fn finding_for_rule(rule: &DetectionRule, evidence: Vec<&EventRecord>) -> DetectionFinding {
    let first = evidence.first().expect("evidence must not be empty");
    let last = evidence.last().expect("evidence must not be empty");
    let group = rule
        .group_by
        .as_deref()
        .map(|group_by| group_value(first, group_by))
        .unwrap_or_else(|| "global".to_owned());
    let evidence_event_ids = evidence
        .iter()
        .map(|record| record.event_id.clone())
        .collect::<Vec<_>>();
    let finding_key = format!(
        "{}:v{}:{}:{}:{}",
        rule.id, rule.version, group, first.sequence, last.sequence
    );
    DetectionFinding {
        rule_id: rule.id.clone(),
        rule_version: rule.version,
        severity: rule.severity,
        group,
        evidence_event_ids,
        first_sequence: first.sequence,
        last_sequence: last.sequence,
        reason: rule.reason.clone(),
        finding_key,
    }
}

fn parse_list(value: Option<&str>) -> Vec<String> {
    value
        .map(|text| {
            text.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        sequence: u64,
        category: &str,
        operation: &str,
        result: &str,
        time: u64,
    ) -> EventRecord {
        EventRecord {
            sequence,
            event_id: format!("tixsec-event-{sequence:020}"),
            category: category.to_owned(),
            source: "test".to_owned(),
            observed_unix: time,
            collected_unix: time,
            quality: "test".to_owned(),
            actor: "account:alice".to_owned(),
            process: "unavailable".to_owned(),
            resource: "resource".to_owned(),
            operation: operation.to_owned(),
            result: result.to_owned(),
            original: "test".to_owned(),
            integrity: "test".to_owned(),
        }
    }

    #[test]
    fn default_rules_round_trip() {
        let rules = RuleSet::default();
        assert_eq!(RuleSet::parse(&rules.render()).unwrap(), rules);
    }

    #[test]
    fn initialize_migrates_only_legacy_builtin_port_scan_rule() {
        let path = std::env::temp_dir().join(format!(
            "tixsec-rules-migration-{}-{}.conf",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        let mut legacy = RuleSet::default();
        let port_scan = legacy
            .rules
            .iter_mut()
            .find(|rule| rule.id == "TIXSEC-NET-002")
            .expect("built-in port-scan rule must exist");
        port_scan.version = 1;
        port_scan.threshold = 17;
        port_scan.reason =
            "One actor connected to many distinct remote endpoints in a short period".to_owned();
        write_private_atomic(&path, &legacy.render()).expect("legacy rules must be stored");

        let migrated = RuleSet::initialize(&path).expect("legacy rule must migrate");
        let port_scan = migrated
            .rules
            .iter()
            .find(|rule| rule.id == "TIXSEC-NET-002")
            .expect("migrated port-scan rule must exist");
        assert_eq!(port_scan.version, 2);
        assert_eq!(port_scan.threshold, 17);
        assert!(port_scan.reason.contains("pending TCP connection attempts"));
        assert_eq!(migrated.rules.len(), legacy.rules.len());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn system_rule_migration_is_deferred_for_unprivileged_readers() {
        assert!(!rule_migration_allowed(
            Path::new("/var/lib/tixsec/config/rules.conf"),
            1000
        ));
        assert!(rule_migration_allowed(
            Path::new("/var/lib/tixsec/config/rules.conf"),
            0
        ));
        assert!(rule_migration_allowed(
            Path::new("/home/user/state/rules.conf"),
            1000
        ));
    }

    #[test]
    fn repeated_authentication_rule_is_deterministic_and_evidence_backed() {
        let rules = RuleSet::default();
        let records = vec![
            record(1, "authentication", "ssh_login_attempt", "failed", 100),
            record(2, "authentication", "ssh_login_attempt", "failed", 110),
            record(
                3,
                "authentication",
                "ssh_login_attempt",
                "invalid_user",
                120,
            ),
        ];
        let first = rules.evaluate(&records);
        let second = rules.evaluate(&records);
        assert_eq!(first, second);
        let auth = first
            .iter()
            .find(|finding| finding.rule_id == "TIXSEC-AUTH-001")
            .unwrap();
        assert_eq!(auth.evidence_event_ids.len(), 3);
        assert_eq!(auth.severity, Severity::High);
    }

    #[test]
    fn simple_file_rule_does_not_fire_for_unrelated_events() {
        let rules = RuleSet::default();
        let records = vec![
            record(
                1,
                "file_integrity",
                "file_baseline_discovered",
                "observed",
                100,
            ),
            record(2, "file_integrity", "file_content_changed", "observed", 101),
        ];
        let findings = rules.evaluate(&records);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "TIXSEC-FILE-001");
        assert_eq!(findings[0].evidence_event_ids.len(), 1);
    }

    #[test]
    fn invalid_rules_are_rejected() {
        let invalid = RuleSet::parse(
            "format = tixsec-rules-v1\nversion = 1\nrule.bad = name=bad|version=1|severity=extreme|category=x|operation=y|threshold=1|window_seconds=0|reason=bad\n",
        );
        assert!(invalid.is_err());
    }
}
