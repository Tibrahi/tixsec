use crate::core::error::{Error, Result};
use crate::core::events::EventRecord;
use crate::core::storage::write_private_atomic;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const INCIDENT_FORMAT: &str = "tixsec-incident-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IncidentStatus {
    Open,
    Investigating,
    Contained,
    Resolved,
    Closed,
}

impl IncidentStatus {
    pub fn label(self) -> &'static str {
        match self {
            IncidentStatus::Open => "open",
            IncidentStatus::Investigating => "investigating",
            IncidentStatus::Contained => "contained",
            IncidentStatus::Resolved => "resolved",
            IncidentStatus::Closed => "closed",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "open" => Ok(IncidentStatus::Open),
            "investigating" => Ok(IncidentStatus::Investigating),
            "contained" => Ok(IncidentStatus::Contained),
            "resolved" => Ok(IncidentStatus::Resolved),
            "closed" => Ok(IncidentStatus::Closed),
            _ => Err(Error::configuration("unsupported incident status")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncidentRecord {
    pub incident_id: String,
    pub detection_event_id: String,
    pub rule_id: String,
    pub severity: String,
    pub status: IncidentStatus,
    pub created_unix: u64,
    pub updated_unix: u64,
    pub summary: String,
}

impl IncidentRecord {
    pub fn render(&self) -> String {
        format!(
            "format = {INCIDENT_FORMAT}\nincident_id = {}\ndetection_event_id = {}\nrule_id = {}\nseverity = {}\nstatus = {}\ncreated_unix = {}\nupdated_unix = {}\nsummary = {}\n",
            self.incident_id,
            self.detection_event_id,
            self.rule_id,
            self.severity,
            self.status.label(),
            self.created_unix,
            self.updated_unix,
            sanitize(&self.summary)
        )
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut format_seen = false;
        let mut fields = std::collections::BTreeMap::new();
        for line in text.lines() {
            let Some((key, value)) = line.split_once(" = ") else {
                continue;
            };
            if key == "format" {
                if value != INCIDENT_FORMAT {
                    return Err(Error::configuration("unsupported incident record format"));
                }
                format_seen = true;
            } else {
                fields.insert(key.trim(), value.trim());
            }
        }
        if !format_seen {
            return Err(Error::configuration("incident record format is missing"));
        }
        let required = |key: &str| -> Result<&str> {
            fields
                .get(key)
                .copied()
                .ok_or_else(|| Error::configuration(format!("incident field '{key}' is missing")))
        };
        Ok(IncidentRecord {
            incident_id: required("incident_id")?.to_owned(),
            detection_event_id: required("detection_event_id")?.to_owned(),
            rule_id: required("rule_id")?.to_owned(),
            severity: required("severity")?.to_owned(),
            status: IncidentStatus::parse(required("status")?)?,
            created_unix: required("created_unix")?
                .parse()
                .map_err(|_| Error::configuration("incident created_unix is invalid"))?,
            updated_unix: required("updated_unix")?
                .parse()
                .map_err(|_| Error::configuration("incident updated_unix is invalid"))?,
            summary: required("summary")?.to_owned(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct IncidentStore {
    directory: PathBuf,
}

impl IncidentStore {
    pub fn new(root: &Path) -> Self {
        IncidentStore {
            directory: root.join("incidents"),
        }
    }

    pub fn list(&self) -> Result<Vec<IncidentRecord>> {
        if !self.directory.exists() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&self.directory)
            .map_err(|error| Error::io("failed to read incident directory", error))?;
        let mut incidents = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("incident") {
                continue;
            }
            let text = fs::read_to_string(&path)
                .map_err(|error| Error::io("failed to read incident record", error))?;
            incidents.push(IncidentRecord::parse(&text)?);
        }
        incidents.sort_by(|left, right| left.incident_id.cmp(&right.incident_id));
        Ok(incidents)
    }

    pub fn load(&self, incident_id: &str) -> Result<IncidentRecord> {
        validate_incident_id(incident_id)?;
        let path = self.directory.join(format!("{incident_id}.incident"));
        let text = fs::read_to_string(&path)
            .map_err(|error| Error::io("failed to read incident record", error))?;
        IncidentRecord::parse(&text)
    }

    pub fn save(&self, incident: &IncidentRecord) -> Result<()> {
        validate_incident_id(&incident.incident_id)?;
        fs::create_dir_all(&self.directory)
            .map_err(|error| Error::io("failed to create incident directory", error))?;
        let path = self
            .directory
            .join(format!("{}.incident", incident.incident_id));
        write_private_atomic(&path, &incident.render())
    }

    pub fn create_from_detection(
        &self,
        detection: &EventRecord,
        now: u64,
    ) -> Result<Option<IncidentRecord>> {
        if detection.category != "detection" || detection.operation != "rule_matched" {
            return Ok(None);
        }
        let incident_id = incident_id_for_detection(detection);
        let path = self.directory.join(format!("{incident_id}.incident"));
        if path.exists() {
            return Ok(None);
        }
        let rule_id = detection
            .original
            .split_once("rule_id=")
            .and_then(|(_, rest)| rest.split(';').next())
            .unwrap_or("unknown-rule")
            .trim()
            .to_owned();
        let reason = detection
            .original
            .split_once("reason=")
            .and_then(|(_, rest)| rest.split(';').next())
            .unwrap_or("detection reason unavailable")
            .trim()
            .to_owned();
        let incident = IncidentRecord {
            incident_id,
            detection_event_id: detection.event_id.clone(),
            rule_id,
            severity: detection.result.clone(),
            status: IncidentStatus::Open,
            created_unix: now,
            updated_unix: now,
            summary: reason,
        };
        self.save(&incident)?;
        Ok(Some(incident))
    }

    pub fn set_status(
        &self,
        incident_id: &str,
        status: IncidentStatus,
        now: u64,
    ) -> Result<IncidentRecord> {
        let mut incident = self.load(incident_id)?;
        incident.status = status;
        incident.updated_unix = now;
        self.save(&incident)?;
        Ok(incident)
    }

    pub fn remove(&self, incident_id: &str) -> Result<()> {
        validate_incident_id(incident_id)?;
        let path = self.directory.join(format!("{incident_id}.incident"));
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Error::io("failed to remove incident record", error)),
        }
    }
}

pub fn incident_id_for_detection(detection: &EventRecord) -> String {
    format!("INC-{:08}", detection.sequence)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimelineEntry {
    pub sequence: u64,
    pub event_id: String,
    pub category: String,
    pub operation: String,
    pub result: String,
    pub source: String,
    pub collected_unix: u64,
    pub resource: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncidentReconstruction {
    pub incident: IncidentRecord,
    pub timeline: Vec<TimelineEntry>,
    pub evidence_event_ids: Vec<String>,
    pub related_accounts: Vec<String>,
    pub related_processes: Vec<String>,
    pub related_resources: Vec<String>,
    pub network_context: Vec<String>,
    pub correlations: Vec<String>,
    pub unverified_relationships: Vec<String>,
    pub missing_evidence: Vec<String>,
    pub unknown_information: Vec<String>,
}

pub fn reconstruct_incident(
    incident: &IncidentRecord,
    records: &[EventRecord],
) -> IncidentReconstruction {
    let detection = records
        .iter()
        .find(|record| record.event_id == incident.detection_event_id);
    let mut evidence_ids = Vec::new();
    if let Some(detection) = detection {
        evidence_ids.push(detection.event_id.clone());
        if let Some(evidence) = detection
            .original
            .split_once("evidence=")
            .and_then(|(_, rest)| rest.split(';').next())
        {
            evidence_ids.extend(
                evidence
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned),
            );
        }
    }
    evidence_ids.sort();
    evidence_ids.dedup();

    let mut related_correlations = records
        .iter()
        .filter(|record| {
            record.category == "correlation"
                && evidence_ids
                    .iter()
                    .any(|evidence| record.original.contains(evidence))
        })
        .collect::<Vec<_>>();
    related_correlations.sort_by_key(|record| record.sequence);
    let mut timeline_ids = evidence_ids.clone();
    timeline_ids.extend(
        related_correlations
            .iter()
            .map(|record| record.event_id.clone()),
    );
    timeline_ids.sort();
    timeline_ids.dedup();

    let mut timeline = records
        .iter()
        .filter(|record| timeline_ids.contains(&record.event_id))
        .map(|record| TimelineEntry {
            sequence: record.sequence,
            event_id: record.event_id.clone(),
            category: record.category.clone(),
            operation: record.operation.clone(),
            result: record.result.clone(),
            source: record.source.clone(),
            collected_unix: record.collected_unix,
            resource: record.resource.clone(),
        })
        .collect::<Vec<_>>();
    timeline.sort_by_key(|entry| entry.sequence);

    let timeline_records = records
        .iter()
        .filter(|record| timeline_ids.contains(&record.event_id))
        .collect::<Vec<_>>();
    let mut related_accounts = timeline_records
        .iter()
        .filter_map(|record| record.actor.strip_prefix("account:").map(str::to_owned))
        .collect::<Vec<_>>();
    related_accounts.sort();
    related_accounts.dedup();

    let mut related_processes = timeline_records
        .iter()
        .filter(|record| record.process != "unavailable" && !record.process.is_empty())
        .map(|record| record.process.clone())
        .collect::<Vec<_>>();
    related_processes.sort();
    related_processes.dedup();

    let mut related_resources = timeline_records
        .iter()
        .filter(|record| record.resource != "unavailable" && !record.resource.is_empty())
        .map(|record| record.resource.clone())
        .collect::<Vec<_>>();
    related_resources.sort();
    related_resources.dedup();

    let network_context = timeline_records
        .iter()
        .filter(|record| record.category.starts_with("network"))
        .map(|record| {
            format!(
                "{} {} {} {}",
                record.event_id, record.operation, record.resource, record.result
            )
        })
        .collect();

    let correlations = related_correlations
        .iter()
        .map(|record| {
            format!(
                "{} {} confidence={}",
                record.event_id, record.resource, record.result
            )
        })
        .collect();

    let unverified_relationships = related_correlations
        .iter()
        .filter(|record| record.result != "high" || record.original.contains("causal_claim=false"))
        .map(|record| {
            format!(
                "{} ({}) — causal claim is not established",
                record.resource, record.event_id
            )
        })
        .collect();

    let missing_evidence = evidence_ids
        .iter()
        .filter(|evidence_id| {
            !records
                .iter()
                .any(|record| record.event_id == **evidence_id)
        })
        .map(|evidence_id| {
            format!("Referenced evidence event {evidence_id} is not present in the event store")
        })
        .collect();

    let mut unknown_information = Vec::new();
    if detection.is_none() {
        unknown_information
            .push("The original detection event is not present in the event store".to_owned());
    }
    for record in &timeline_records {
        if record.actor == "unavailable" {
            unknown_information.push(format!("Event {} has no observed actor", record.event_id));
        }
        if record.process == "unavailable" {
            unknown_information.push(format!(
                "Event {} has no observed process attribution",
                record.event_id
            ));
        }
    }

    IncidentReconstruction {
        incident: incident.clone(),
        timeline,
        evidence_event_ids: evidence_ids,
        related_accounts,
        related_processes,
        related_resources,
        network_context,
        correlations,
        unverified_relationships,
        missing_evidence,
        unknown_information,
    }
}

pub fn render_incident_report(reconstruction: &IncidentReconstruction) -> String {
    let mut output = String::new();
    let incident = &reconstruction.incident;
    let _ = writeln!(output, "Incident: {}", incident.incident_id);
    let _ = writeln!(output, "Status: {}", incident.status.label());
    let _ = writeln!(output, "Severity: {}", incident.severity);
    let _ = writeln!(output, "Rule: {}", incident.rule_id);
    let _ = writeln!(output, "Detection event: {}", incident.detection_event_id);
    let _ = writeln!(output, "Created (Unix): {}", incident.created_unix);
    let _ = writeln!(output, "Updated (Unix): {}", incident.updated_unix);
    let _ = writeln!(output, "Detection reason: {}", incident.summary);
    let _ = writeln!(output, "\nTimeline (ordered by event sequence):");
    if reconstruction.timeline.is_empty() {
        let _ = writeln!(output, "  No timeline events could be reconstructed.");
    } else {
        for entry in &reconstruction.timeline {
            let _ = writeln!(
                output,
                "  #{} {} | {} | {} | {} | {}",
                entry.sequence,
                entry.event_id,
                entry.category,
                entry.operation,
                entry.result,
                entry.resource
            );
        }
    }
    let _ = writeln!(output, "\nEvidence references:");
    if reconstruction.evidence_event_ids.is_empty() {
        let _ = writeln!(output, "  unavailable");
    } else {
        for evidence in &reconstruction.evidence_event_ids {
            let _ = writeln!(output, "  {evidence}");
        }
    }
    let _ = writeln!(output, "\nInvolved accounts:");
    if reconstruction.related_accounts.is_empty() {
        let _ = writeln!(output, "  none observed");
    } else {
        for account in &reconstruction.related_accounts {
            let _ = writeln!(output, "  {account}");
        }
    }
    let _ = writeln!(output, "\nInvolved processes:");
    if reconstruction.related_processes.is_empty() {
        let _ = writeln!(output, "  none observed");
    } else {
        for process in &reconstruction.related_processes {
            let _ = writeln!(output, "  {process}");
        }
    }
    let _ = writeln!(output, "\nAffected resources:");
    if reconstruction.related_resources.is_empty() {
        let _ = writeln!(output, "  none observed");
    } else {
        for resource in &reconstruction.related_resources {
            let _ = writeln!(output, "  {resource}");
        }
    }
    let _ = writeln!(output, "\nRelated network activity:");
    if reconstruction.network_context.is_empty() {
        let _ = writeln!(output, "  none observed");
    } else {
        for item in &reconstruction.network_context {
            let _ = writeln!(output, "  {item}");
        }
    }
    let _ = writeln!(output, "\nCorrelations:");
    if reconstruction.correlations.is_empty() {
        let _ = writeln!(output, "  none recorded");
    } else {
        for correlation in &reconstruction.correlations {
            let _ = writeln!(output, "  {correlation}");
        }
    }
    let _ = writeln!(output, "\nUnverified or non-causal relationships:");
    if reconstruction.unverified_relationships.is_empty() {
        let _ = writeln!(output, "  none");
    } else {
        for item in &reconstruction.unverified_relationships {
            let _ = writeln!(output, "  {item}");
        }
    }
    let _ = writeln!(output, "\nMissing evidence:");
    if reconstruction.missing_evidence.is_empty() {
        let _ = writeln!(output, "  none identified");
    } else {
        for item in &reconstruction.missing_evidence {
            let _ = writeln!(output, "  {item}");
        }
    }
    let _ = writeln!(output, "\nUnknown information:");
    if reconstruction.unknown_information.is_empty() {
        let _ = writeln!(output, "  none identified");
    } else {
        for item in &reconstruction.unknown_information {
            let _ = writeln!(output, "  {item}");
        }
    }
    let _ = writeln!(output, "\nContradictory evidence:");
    let _ = writeln!(output, "  none automatically identified");
    let _ = writeln!(output, "\nResponse history:");
    let _ = writeln!(output, "  no response action recorded");
    let _ = writeln!(
        output,
        "\nFinal investigation status: {}",
        incident.status.label()
    );
    output
}

fn validate_incident_id(incident_id: &str) -> Result<()> {
    if !incident_id.starts_with("INC-")
        || incident_id.len() > 64
        || !incident_id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        return Err(Error::invalid_argument("invalid incident ID"));
    }
    Ok(())
}

fn sanitize(value: &str) -> String {
    value.replace(['\r', '\n'], " ").chars().take(500).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(
        sequence: u64,
        category: &str,
        operation: &str,
        result: &str,
        original: &str,
        process: &str,
        resource: &str,
    ) -> EventRecord {
        EventRecord {
            sequence,
            event_id: format!("tixsec-event-{sequence:020}"),
            category: category.to_owned(),
            source: "test".to_owned(),
            observed_unix: 100 + sequence,
            collected_unix: 100 + sequence,
            quality: "test".to_owned(),
            actor: "account:alice".to_owned(),
            process: process.to_owned(),
            resource: resource.to_owned(),
            operation: operation.to_owned(),
            result: result.to_owned(),
            original: original.to_owned(),
            integrity: "test".to_owned(),
        }
    }

    #[test]
    fn incident_reconstruction_preserves_timeline_evidence_and_uncertainty() {
        let records = vec![
            event(1, "file_integrity", "file_content_changed", "observed", "hash changed", "unavailable", "/etc/passwd"),
            event(2, "detection", "rule_matched", "medium", "rule_id=TIXSEC-FILE-001; evidence=tixsec-event-00000000000000000001; reason=protected file changed", "global", "TIXSEC-FILE-001"),
            event(3, "correlation", "entities_correlated", "high", "correlation_key=k; evidence=tixsec-event-00000000000000000001,tixsec-event-00000000000000000002; causal_claim=false", "unavailable", "detection_supported_by_evidence"),
        ];
        let detection = &records[1];
        let incident = IncidentRecord {
            incident_id: incident_id_for_detection(detection),
            detection_event_id: detection.event_id.clone(),
            rule_id: "TIXSEC-FILE-001".to_owned(),
            severity: "medium".to_owned(),
            status: IncidentStatus::Open,
            created_unix: 10,
            updated_unix: 10,
            summary: "protected file changed".to_owned(),
        };
        let reconstruction = reconstruct_incident(&incident, &records);
        assert_eq!(reconstruction.timeline.len(), 3);
        assert_eq!(reconstruction.timeline[0].sequence, 1);
        assert!(reconstruction.evidence_event_ids.len() >= 2);
        assert_eq!(reconstruction.unverified_relationships.len(), 1);
        assert!(
            render_incident_report(&reconstruction).contains("Final investigation status: open")
        );
    }

    #[test]
    fn incident_lifecycle_status_persists() {
        let root =
            std::env::temp_dir().join(format!("tixsec-incident-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = IncidentStore::new(&root);
        let incident = IncidentRecord {
            incident_id: "INC-00000001".to_owned(),
            detection_event_id: "tixsec-event-00000000000000000001".to_owned(),
            rule_id: "TEST".to_owned(),
            severity: "low".to_owned(),
            status: IncidentStatus::Open,
            created_unix: 1,
            updated_unix: 1,
            summary: "test".to_owned(),
        };
        store.save(&incident).unwrap();
        let updated = store
            .set_status("INC-00000001", IncidentStatus::Investigating, 2)
            .unwrap();
        assert_eq!(updated.status, IncidentStatus::Investigating);
        assert_eq!(
            store.load("INC-00000001").unwrap().status,
            IncidentStatus::Investigating
        );
        let _ = fs::remove_dir_all(root);
    }
}
