/// Plain-language labels for user-facing terminal and dashboard surfaces.
/// These helpers never alter raw evidence; they only translate internal
/// identifiers into readable text.

pub fn humanize_identifier(value: &str) -> String {
    let words = value
        .split(|character: char| character == '_' || character == '-')
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>();
    if words.is_empty() {
        return "Unknown".to_owned();
    }
    words
        .into_iter()
        .map(|word| {
            let mut characters = word.chars();
            match characters.next() {
                Some(first) => {
                    let mut result = first.to_uppercase().collect::<String>();
                    result.push_str(characters.as_str());
                    result
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn category_label(category: &str) -> String {
    match category {
        "process_lifecycle" => "Process activity".to_owned(),
        "network_snapshot" => "Network connection".to_owned(),
        "network_snapshot_absence" => "Network connection ended".to_owned(),
        "network_policy" => "Network policy check".to_owned(),
        "file_integrity" => "File protection".to_owned(),
        "authentication" => "Sign-in activity".to_owned(),
        "detection" => "Security alert".to_owned(),
        "correlation" => "Related activity".to_owned(),
        "enforcement" => "Protection action".to_owned(),
        "collector_health" => "Monitoring health".to_owned(),
        "incident" => "Security incident".to_owned(),
        "device" => "Device protection".to_owned(),
        other => humanize_identifier(other),
    }
}

pub fn operation_label(operation: &str) -> String {
    match operation {
        "process_discovered" => "Process observed".to_owned(),
        "process_started_observed" => "Process started".to_owned(),
        "process_not_observed" => "Process no longer visible".to_owned(),
        "process_identity_changed" => "Process identity changed".to_owned(),
        "process_parent_relationship" => "Parent process recorded".to_owned(),
        "connection_observed" => "Connection observed".to_owned(),
        "not_observed_in_snapshot" => "Connection no longer visible".to_owned(),
        "network_connection_evaluated" => "Connection checked".to_owned(),
        "file_baseline_discovered" => "File protection started".to_owned(),
        "file_content_changed" => "File content changed".to_owned(),
        "file_change_event_observed" => "File modified".to_owned(),
        "file_created_event_observed" | "file_created_observed" => "File created".to_owned(),
        "file_delete_event_observed" | "file_absent_observed" => "File removed".to_owned(),
        "file_renamed_observed" => "File renamed".to_owned(),
        "file_metadata_changed" => "File details changed".to_owned(),
        "ssh_login_attempt" => "Sign-in attempt".to_owned(),
        "utmp_login_record_observed" => "Login record observed".to_owned(),
        "rule_matched" => "Security rule matched".to_owned(),
        "entities_correlated" => "Activity linked".to_owned(),
        "process_containment" => "Process paused".to_owned(),
        "process_release" => "Process resumed".to_owned(),
        "collector_health_observed" => "Monitoring check recorded".to_owned(),
        "file_permission_changed" => "File permissions changed".to_owned(),
        "new_executable_observed" => "New executable appeared".to_owned(),
        "malicious_file_indicator" => "Malicious file indicator".to_owned(),
        "backup_integrity_failed" => "Backup check failed".to_owned(),
        "changing_usernames_observed" => "Changing usernames pattern".to_owned(),
        "privilege_configuration_changed" => "Privilege settings changed".to_owned(),
        "privilege_transition_observed" => "Privilege transition".to_owned(),
        "memory_pressure_threshold" => "Memory pressure".to_owned(),
        "process_count_anomaly" => "Process count anomaly".to_owned(),
        "startup_integrity_changed" => "Startup entry changed".to_owned(),
        "removable_media_detected" => "Removable media detected".to_owned(),
        "device_mount_changed" => "Device mount changed".to_owned(),
        "port_scan_pattern" => "Possible port scan".to_owned(),
        "beaconing_pattern" => "Possible beaconing".to_owned(),
        "traffic_volume_anomaly" => "Traffic volume anomaly".to_owned(),
        "new_network_device" => "New network device".to_owned(),
        "network_device_changed" => "Network device changed".to_owned(),
        "network_configuration_changed" => "Network configuration changed".to_owned(),
        "network_block_applied" => "Network block applied".to_owned(),
        "network_block_removed" => "Network block removed".to_owned(),
        "protected_folder_created" => "Protected folder created".to_owned(),
        "protected_file_created" => "Protected file created".to_owned(),
        "protected_folder_deleted" => "Protected folder deleted".to_owned(),
        "protected_folder_unlocked" => "Protected folder unlocked".to_owned(),
        "protected_folder_delete_locked" => "Protected folder locked".to_owned(),
        other => humanize_identifier(other),
    }
}

pub fn result_label(result: &str) -> String {
    match result {
        "observed" => "Recorded".to_owned(),
        "failed" => "Failed".to_owned(),
        "success" => "Succeeded".to_owned(),
        "accepted" => "Succeeded".to_owned(),
        "invalid_user" => "Unknown account".to_owned(),
        "policy_denied_observed" => "Denied by policy".to_owned(),
        "observe" => "Recorded for review".to_owned(),
        "absent" | "absent_between_snapshots" => "No longer visible".to_owned(),
        "appeared_between_snapshots" => "Appeared".to_owned(),
        "kernel_event_observed" => "Change recorded".to_owned(),
        "high" => "High priority".to_owned(),
        "medium" => "Medium priority".to_owned(),
        "low" => "Low priority".to_owned(),
        "critical" => "Critical priority".to_owned(),
        "open" => "Open".to_owned(),
        "investigating" => "Under review".to_owned(),
        "contained" => "Contained".to_owned(),
        "resolved" => "Resolved".to_owned(),
        "closed" => "Closed".to_owned(),
        "operational" => "Working normally".to_owned(),
        "degraded" => "Limited".to_owned(),
        "unavailable" => "Unavailable".to_owned(),
        "reversed" => "Reversed".to_owned(),
        "parent_missing" => "Parent not visible".to_owned(),
        "pid_reuse_detected" => "Process identity reused".to_owned(),
        "recorded" => "Recorded".to_owned(),
        "ESTABLISHED" => "Connected".to_owned(),
        "LISTEN" => "Listening".to_owned(),
        "TIME_WAIT" | "CLOSE_WAIT" | "FIN_WAIT1" | "FIN_WAIT2" | "CLOSING" => "Closing".to_owned(),
        "SYN_SENT" | "SYN_RECV" => "Connecting".to_owned(),
        other => humanize_identifier(other),
    }
}

pub fn confidence_label(value: &str) -> String {
    match value {
        "high" => "High confidence".to_owned(),
        "medium" => "Medium confidence".to_owned(),
        "low" => "Low confidence".to_owned(),
        other => humanize_identifier(other),
    }
}

pub fn actor_label(actor: &str) -> String {
    if actor == "unavailable" || actor.is_empty() {
        return "Unknown".to_owned();
    }
    if let Some(account) = actor.strip_prefix("account:") {
        return format!("Account {account}");
    }
    if let Some(uid) = actor.strip_prefix("uid:") {
        let uid = uid.split(':').next().unwrap_or(uid);
        if uid == "0" {
            return "System account".to_owned();
        }
        return format!("User {uid}");
    }
    if actor == "administrator:local" {
        return "Local administrator".to_owned();
    }
    if actor == "tixsec:sentinel" {
        return "TIXSEC engine".to_owned();
    }
    if actor == "global" {
        return "System-wide".to_owned();
    }
    if actor.starts_with("boot:") {
        return "Process record".to_owned();
    }
    if let Some(service) = actor.strip_prefix("service:") {
        return format!("Service {service}");
    }
    if actor.starts_with("pid:") {
        return "Process record".to_owned();
    }
    humanize_identifier(actor)
}

pub fn source_label(source: &str) -> String {
    match source {
        "/proc" => "System process list".to_owned(),
        "/proc/net/tcp,/proc/net/tcp6" => "Network connection list".to_owned(),
        "authentication-log" => "Sign-in records".to_owned(),
        "protected-file-monitor" => "File protection monitor".to_owned(),
        "inotify" => "File change monitor".to_owned(),
        "tixsec:correlation-engine" => "Related activity engine".to_owned(),
        "tixsec:enforcement-engine" => "Protection action engine".to_owned(),
        "tixsec:collector-set" => "Monitoring engine".to_owned(),
        "local-device-test" => "Local device test".to_owned(),
        other if other.ends_with("rules.conf") => "Security rules".to_owned(),
        other if other.ends_with("network-policy.conf") => "Network policy".to_owned(),
        other if other.contains('/') => "Local system source".to_owned(),
        other => humanize_identifier(other),
    }
}

pub fn rule_label(rule_id: &str) -> String {
    match rule_id {
        "TIXSEC-AUTH-001" => "Repeated failed sign-in attempts".to_owned(),
        "TIXSEC-AUTH-002" => "Changing usernames sign-in pattern".to_owned(),
        "TIXSEC-FILE-001" => "Protected file changed".to_owned(),
        "TIXSEC-FILE-002" => "Protected file permissions changed".to_owned(),
        "TIXSEC-FILE-003" => "New executable in protected location".to_owned(),
        "TIXSEC-FILE-004" => "Protected file deleted".to_owned(),
        "TIXSEC-FILE-005" => "Malicious file indicator".to_owned(),
        "TIXSEC-FILE-006" => "Backup integrity check failed".to_owned(),
        "TIXSEC-FILE-007" => "New file in protected folder".to_owned(),
        "TIXSEC-PRIV-001" => "Privilege configuration changed".to_owned(),
        "TIXSEC-PRIV-002" => "Privilege transition observed".to_owned(),
        "TIXSEC-SYS-001" => "Memory pressure threshold".to_owned(),
        "TIXSEC-SYS-002" => "Process count anomaly".to_owned(),
        "TIXSEC-START-001" => "Startup integrity changed".to_owned(),
        "TIXSEC-DEV-001" => "Removable media detected".to_owned(),
        "TIXSEC-DEV-002" => "Device mount changed".to_owned(),
        "TIXSEC-NET-001" => "Network connection denied".to_owned(),
        "TIXSEC-NET-002" => "Possible port scan".to_owned(),
        "TIXSEC-NET-003" => "Possible beaconing connection".to_owned(),
        "TIXSEC-NET-004" => "Network traffic volume anomaly".to_owned(),
        "TIXSEC-NET-005" => "New network device".to_owned(),
        "TIXSEC-NET-006" => "Network device address changed".to_owned(),
        "TIXSEC-NET-007" => "Network configuration changed".to_owned(),
        "TIXSEC-NET-008" => "Network block applied".to_owned(),
        "TIXSEC-PROC-001" => "Process identity changed".to_owned(),
        "TIXSEC-FOLDER-LOCK-001" => "Protected folder deletion locked".to_owned(),
        other => humanize_identifier(other),
    }
}

pub fn rule_reason(rule_id: &str) -> Option<&'static str> {
    match rule_id {
        "TIXSEC-AUTH-001" => Some(
            "Three or more failed sign-in attempts were recorded for the same account within 5 minutes.",
        ),
        "TIXSEC-FILE-001" => Some(
            "A protected file changed after its earlier content fingerprint was recorded.",
        ),
        "TIXSEC-NET-001" => {
            Some("A network connection matched a deny rule in the local network policy.")
        }
        "TIXSEC-AUTH-002" => Some(
            "Repeated failed sign-in attempts used different usernames from the same source within the time window.",
        ),
        "TIXSEC-FILE-002" => Some(
            "A protected file's permissions or ownership changed relative to its approved baseline.",
        ),
        "TIXSEC-FILE-003" => Some("A new executable file appeared in a protected location."),
        "TIXSEC-FILE-004" => Some("A protected file deletion was observed."),
        "TIXSEC-FILE-005" => Some("A file matched a deterministic malicious-file indicator."),
        "TIXSEC-FILE-006" => {
            Some("A backup manifest verification found missing or modified files.")
        }
        "TIXSEC-FILE-007" => Some("A new file or folder was created inside a protected location."),
        "TIXSEC-PRIV-001" => Some("An account or privilege configuration file changed."),
        "TIXSEC-PRIV-002" => Some("A running process changed privilege identity."),
        "TIXSEC-SYS-001" => Some("System memory use crossed the warning threshold."),
        "TIXSEC-SYS-002" => Some("The number of running processes crossed the threshold."),
        "TIXSEC-START-001" => Some("A startup entry changed relative to its approved baseline."),
        "TIXSEC-DEV-001" => Some("New removable media was detected."),
        "TIXSEC-DEV-002" => Some("A mounted device changed."),
        "TIXSEC-NET-002" => {
            Some("One actor connected to many distinct remote endpoints in a short period.")
        }
        "TIXSEC-NET-003" => Some(
            "Repeated connections to the same remote endpoint occurred at regular intervals.",
        ),
        "TIXSEC-NET-004" => {
            Some("Network traffic rate crossed the deterministic volume threshold.")
        }
        "TIXSEC-NET-005" => {
            Some("A new device appeared in the local network neighbor table.")
        }
        "TIXSEC-NET-006" => Some("A known network device changed its address."),
        "TIXSEC-NET-007" => Some(
            "Network interfaces, routes, or DNS configuration changed relative to the baseline.",
        ),
        "TIXSEC-NET-008" => Some("An approved network block was applied and verified."),
        "TIXSEC-FOLDER-LOCK-001" => Some(
            "A protected folder could not be deleted safely. TIXSEC restored it and recorded a deletion lock.",
        ),
        "TIXSEC-PROC-001" => {
            Some("A process ID now belongs to a different running program.")
        }
        _ => None,
    }
}

pub fn collector_label(id: &str) -> String {
    match id {
        "process" => "Process monitoring".to_owned(),
        "network" => "Network monitoring".to_owned(),
        "authentication" => "Sign-in monitoring".to_owned(),
        "file" => "File protection".to_owned(),
        other => humanize_identifier(other),
    }
}

pub fn gap_label(gap: &str) -> String {
    let trimmed = gap.trim();
    if trimmed.is_empty() {
        "No monitoring limit reported.".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Routine monitoring churn stays in the raw event store and dedicated
/// network/process views; the main activity feed shows meaningful, observable
/// state changes that an operator can act on.
pub fn is_activity_feed_event(category: &str, operation: &str, result: &str) -> bool {
    match category {
        "authentication" | "enforcement" => true,
        "network_policy" => result == "policy_denied_observed",
        "process_lifecycle" => operation == "process_started_observed",
        "file_integrity" => operation != "file_baseline_discovered",
        "device" => matches!(
            operation,
            "privilege_transition_observed"
                | "privilege_configuration_changed"
                | "removable_media_detected"
                | "device_mount_changed"
                | "startup_integrity_changed"
        ),
        _ => false,
    }
}

pub fn event_title(category: &str, operation: &str, result: &str) -> String {
    match category {
        "authentication" => match result {
            "success" | "accepted" => "Sign-in succeeded".to_owned(),
            "failed" => "Sign-in attempt failed".to_owned(),
            "invalid_user" => "Sign-in attempt for an unknown account".to_owned(),
            _ => "Sign-in activity recorded".to_owned(),
        },
        "file_integrity" => match operation {
            "file_baseline_discovered" => "File protection started".to_owned(),
            "file_content_changed" => "Protected file changed".to_owned(),
            "file_created_event_observed" | "file_created_observed" => {
                "New file observed".to_owned()
            }
            "file_delete_event_observed" | "file_absent_observed" => {
                "File deletion observed".to_owned()
            }
            "file_change_event_observed" => "File modified".to_owned(),
            "protected_folder_created" => "Protected folder created".to_owned(),
            "protected_file_created" => "Protected file created".to_owned(),
            "protected_folder_deleted" => "Protected folder deleted".to_owned(),
            "protected_folder_unlocked" => "Protected folder unlocked".to_owned(),
            _ => "File activity recorded".to_owned(),
        },
        "network_snapshot" | "network_snapshot_absence" => {
            if operation == "not_observed_in_snapshot" {
                "Connection no longer visible".to_owned()
            } else {
                "Network connection observed".to_owned()
            }
        }
        "network_policy" => {
            if result == "policy_denied_observed" {
                "Connection denied by policy".to_owned()
            } else {
                "Connection checked against policy".to_owned()
            }
        }
        "process_lifecycle" => match operation {
            "process_started_observed" => "Process started".to_owned(),
            "process_discovered" => "Process observed".to_owned(),
            "process_not_observed" => "Process no longer visible".to_owned(),
            "process_identity_changed" => "Process identity changed".to_owned(),
            "process_parent_relationship" => "Parent process recorded".to_owned(),
            _ => "Process activity recorded".to_owned(),
        },
        "detection" => match operation {
            "protected_folder_delete_locked" => "Protected folder locked".to_owned(),
            _ => "Security alert raised".to_owned(),
        },
        "enforcement" => {
            if operation.contains("containment") {
                "Process paused by administrator".to_owned()
            } else if operation.contains("release") {
                "Process resumed by administrator".to_owned()
            } else {
                "Protection action taken".to_owned()
            }
        }
        "correlation" => "Related activity linked".to_owned(),
        "collector_health" => "Monitoring health checked".to_owned(),
        _ => humanize_identifier(operation),
    }
}

pub fn event_description(
    category: &str,
    operation: &str,
    result: &str,
    actor: &str,
    resource: &str,
    original: &str,
) -> String {
    match category {
        "authentication" => {
            let account = actor.strip_prefix("account:").unwrap_or("unknown");
            let source = friendly_authentication_source(resource);
            let source_text = if source.is_empty() {
                String::new()
            } else {
                format!(" from {source}")
            };
            let outcome = match result {
                "success" | "accepted" => "The sign-in succeeded.",
                "failed" => "The sign-in did not succeed.",
                "invalid_user" => "The account was not recognized by the system.",
                _ => "The result was recorded.",
            };
            format!("Account {account} attempted to sign in{source_text}. {outcome}")
        }
        "file_integrity" => match operation {
            "file_baseline_discovered" => format!(
                "File protection started tracking {resource}. The current content fingerprint was recorded."
            ),
            "file_content_changed" => format!(
                "{resource} changed after its earlier content fingerprint was recorded."
            ),
            "file_created_event_observed" | "file_created_observed" => {
                format!("A new file was observed at {resource}.")
            }
            "file_delete_event_observed" | "file_absent_observed" => {
                format!("{resource} is no longer present.")
            }
            "file_change_event_observed" => format!("{resource} was modified."),
            "file_metadata_changed" => format!("The details of {resource} changed."),
            "protected_folder_deleted" => format!(
                "The TIXSEC-created folder {resource} was deleted after owner authentication, and its protection records were removed."
            ),
            "protected_folder_unlocked" => format!(
                "The TIXSEC deletion lock for {resource} was cleared after owner authentication."
            ),
            _ => format!("File protection recorded activity for {resource}."),
        },
        "network_policy" => format!(
            "A network connection {} was checked against the local policy. {}",
            friendly_network_resource(resource),
            result_label(result)
        ),
        "network_snapshot" | "network_snapshot_absence" => {
            if operation == "not_observed_in_snapshot" {
                format!(
                    "A previously observed connection {} is no longer visible.",
                    friendly_network_resource(resource)
                )
            } else {
                format!(
                    "A network connection {} was observed.",
                    friendly_network_resource(resource)
                )
            }
        }
        "process_lifecycle" => {
            if operation == "process_parent_relationship" {
                "A child process and its parent were observed in the same system check.".to_owned()
            } else if operation == "process_identity_changed" {
                "A process ID now belongs to a different running program.".to_owned()
            } else if operation == "process_started_observed" {
                format!(
                    "A process was observed starting between monitoring checks: {resource}."
                )
            } else if operation == "process_not_observed" {
                "A previously observed process is no longer visible; absence does not prove termination.".to_owned()
            } else {
                format!("The system process list changed. {resource} was observed.")
            }
        }
        "detection" if operation == "protected_folder_delete_locked" => {
            let path = extract_field(original, "path").unwrap_or_else(|| resource.to_owned());
            let reason = extract_field(original, "reason")
                .unwrap_or_else(|| "the operating system could not complete deletion".to_owned());
            format!(
                "TIXSEC restored the protected folder {path} because deletion failed: {reason}. The folder remains protected and marked locked. Close applications using it, run the owner-authenticated unlock command, then retry deletion."
            )
        }
        "detection" => {
            let rule = rule_label(resource);
            let reason = rule_reason(resource)
                .map(str::to_owned)
                .or_else(|| extract_field(original, "reason"))
                .unwrap_or_else(|| "Recent activity matched a TIXSEC security rule.".to_owned());
            format!("TIXSEC's rule '{rule}' matched recent activity. {reason}")
        }
        "enforcement" => format!(
            "An administrator action changed a process state. Result: {}.",
            result_label(result)
        ),
        "correlation" => {
            "TIXSEC linked related pieces of recorded activity using shared evidence.".to_owned()
        }
        "collector_health" => {
            "TIXSEC checked its monitoring sources and recorded their current health.".to_owned()
        }
        _ => format!(
            "{} was recorded. {} Result: {}.",
            category_label(category),
            operation_label(operation),
            result_label(result)
        ),
    }
}

pub fn resource_label(category: &str, resource: &str) -> String {
    if resource == "unavailable" || resource.is_empty() {
        return "Not identified".to_owned();
    }
    match category {
        "authentication" => {
            if resource.starts_with("from:") {
                let source = friendly_authentication_source(resource);
                if source.is_empty() {
                    "Not identified".to_owned()
                } else {
                    format!("From {source}")
                }
            } else {
                resource.to_owned()
            }
        }
        "network_snapshot" | "network_snapshot_absence" | "network_policy" => {
            friendly_network_resource(resource)
        }
        "detection" => rule_label(resource),
        "correlation" => match resource {
            "process_parent_child" => "Process and parent relationship".to_owned(),
            "detection_supported_by_evidence" => "Alert supported by evidence".to_owned(),
            "authentication_source_address_shared_with_network_observation" => {
                "Sign-in address matched network activity".to_owned()
            }
            other => humanize_identifier(other),
        },
        _ => resource.to_owned(),
    }
}

pub fn process_label(process: &str) -> String {
    if process == "unavailable" || process.is_empty() {
        return "Not identified".to_owned();
    }
    if let Some(service) = process.strip_prefix("service:") {
        let name = service.split('/').next().unwrap_or(service);
        return format!("Service {name}");
    }
    if let Some(rest) = process.strip_prefix("pid:") {
        if let Some(executable) = rest.split("/exe:").nth(1) {
            return format!("Process {executable}");
        }
        return "Process record".to_owned();
    }
    if process.starts_with("boot:") {
        if let Some(executable) = process.split("/exe:").nth(1) {
            return format!("Process {executable}");
        }
        return "Process record".to_owned();
    }
    process.to_owned()
}

pub fn friendly_authentication_source(resource: &str) -> String {
    let Some(rest) = resource.strip_prefix("from:") else {
        return String::new();
    };
    if let Some((address, port)) = rest.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            return format!("{address} (port {port})");
        }
    }
    rest.to_owned()
}

pub fn friendly_network_resource(resource: &str) -> String {
    let base = resource.split("/state:").next().unwrap_or(resource);
    let base = base
        .strip_prefix("tcp6:")
        .or_else(|| base.strip_prefix("tcp:"))
        .unwrap_or(base);
    let Some((local, remote)) = base.split_once("->") else {
        return base.replace("->", " to ");
    };
    let (_local_address, local_port) = split_endpoint(local);
    let (remote_address, remote_port) = split_endpoint(remote);
    if remote_port == "0"
        && (remote_address == "0.0.0.0" || remote_address == "::" || remote_address == ":::")
    {
        if local_port == "0" {
            return "Network endpoint".to_owned();
        }
        return format!("Listening on port {local_port}");
    }
    if remote_port.is_empty() {
        return format!("Connection to {remote_address}");
    }
    if remote_address == "127.0.0.1"
        || remote_address == "::1"
        || remote_address == "::ffff:127.0.0.1"
    {
        return format!("Connection to this computer on port {remote_port}");
    }
    if local_port.is_empty() || local_port == "0" {
        format!("Connection to {remote_address} on port {remote_port}")
    } else {
        format!(
            "Connection to {remote_address} on port {remote_port} (from local port {local_port})"
        )
    }
}

fn split_endpoint(endpoint: &str) -> (&str, &str) {
    match endpoint.rsplit_once(':') {
        Some((address, port))
            if !address.is_empty() && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            (address, port)
        }
        _ => (endpoint, ""),
    }
}

pub fn extract_field(original: &str, field: &str) -> Option<String> {
    let needle = format!("{field}=");
    original
        .split_once(&needle)
        .map(|(_, rest)| rest.split(';').next().unwrap_or(rest).trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_become_readable_labels() {
        assert_eq!(category_label("file_integrity"), "File protection");
        assert_eq!(
            operation_label("file_content_changed"),
            "File content changed"
        );
        assert_eq!(result_label("invalid_user"), "Unknown account");
        assert_eq!(result_label("accepted"), "Succeeded");
        assert_eq!(
            event_title("authentication", "ssh_login_attempt", "accepted"),
            "Sign-in succeeded"
        );
        assert_eq!(actor_label("account:ibrahim"), "Account ibrahim");
        assert_eq!(
            rule_label("TIXSEC-AUTH-001"),
            "Repeated failed sign-in attempts"
        );
        assert!(!humanize_identifier("some_internal_name").contains('_'));
    }

    #[test]
    fn gap_labels_return_the_actual_observed_gap() {
        let raw = "2 protected files could not be read for SHA-256 integrity";
        assert_eq!(gap_label(raw), raw);
        assert_eq!(gap_label("   "), "No monitoring limit reported.");
    }

    #[test]
    fn network_resources_read_as_sentences() {
        assert_eq!(
            friendly_network_resource("tcp:0.0.0.0:22->0.0.0.0:0/state:LISTEN/uid:0"),
            "Listening on port 22"
        );
        assert_eq!(
            friendly_network_resource(
                "tcp6:2c0f:eb68:0000:0000:0000:0000:0001:34654->2a06:98c1:0000:0000:0000:0000:6812:202f:443/state:ESTABLISHED"
            ),
            "Connection to 2a06:98c1:0000:0000:0000:0000:6812:202f on port 443 (from local port 34654)"
        );
    }

    #[test]
    fn activity_feed_hides_routine_churn() {
        assert!(!is_activity_feed_event(
            "network_snapshot_absence",
            "not_observed_in_snapshot",
            "absent"
        ));
        assert!(!is_activity_feed_event(
            "collector_health",
            "collector_health_observed",
            "recorded"
        ));
        assert!(!is_activity_feed_event(
            "network_policy",
            "network_connection_evaluated",
            "observe"
        ));
        assert!(!is_activity_feed_event(
            "process_lifecycle",
            "process_discovered",
            "observed"
        ));
        assert!(!is_activity_feed_event(
            "process_lifecycle",
            "process_parent_relationship",
            "observed"
        ));
        assert!(is_activity_feed_event(
            "process_lifecycle",
            "process_started_observed",
            "appeared_between_snapshots"
        ));
        assert!(!is_activity_feed_event(
            "process_lifecycle",
            "process_not_observed",
            "absent_between_snapshots"
        ));
        assert!(!is_activity_feed_event(
            "process_lifecycle",
            "process_identity_changed",
            "pid_reuse_detected"
        ));
        assert!(!is_activity_feed_event(
            "detection",
            "rule_matched",
            "medium"
        ));
        assert!(is_activity_feed_event(
            "network_policy",
            "network_connection_evaluated",
            "policy_denied_observed"
        ));
        assert!(is_activity_feed_event(
            "authentication",
            "ssh_login_attempt",
            "failed"
        ));
        assert!(is_activity_feed_event(
            "file_integrity",
            "file_content_changed",
            "observed"
        ));
    }

    #[test]
    fn protected_workspace_actions_have_explicit_titles() {
        assert_eq!(
            event_title("file_integrity", "protected_folder_created", "observed"),
            "Protected folder created"
        );
        assert_eq!(
            event_title("file_integrity", "protected_file_created", "observed"),
            "Protected file created"
        );
        assert!(event_description(
            "file_integrity",
            "protected_folder_created",
            "observed",
            "operator",
            "/home/ibrahim/TixSec/tix",
            ""
        )
        .contains("/home/ibrahim/TixSec/tix"));
    }
}
