use crate::core::error::{Error, Result};
use crate::core::observation::NetworkObservation;
use crate::core::storage::write_private_atomic;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

const POLICY_FORMAT: &str = "tixsec-network-policy-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkPolicyRule {
    pub id: String,
    pub action: NetworkPolicyAction,
    pub protocol: Option<String>,
    pub remote_address: Option<String>,
    pub remote_port: Option<u16>,
    pub local_port: Option<u16>,
    pub state: Option<String>,
    pub uid: Option<u32>,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkPolicyAction {
    Observe,
    Allow,
    Deny,
}

impl NetworkPolicyAction {
    fn label(self) -> &'static str {
        match self {
            NetworkPolicyAction::Observe => "observe",
            NetworkPolicyAction::Allow => "allow",
            NetworkPolicyAction::Deny => "deny",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "observe" => Ok(NetworkPolicyAction::Observe),
            "allow" => Ok(NetworkPolicyAction::Allow),
            "deny" => Ok(NetworkPolicyAction::Deny),
            _ => Err(Error::configuration(
                "network policy action must be observe, allow, or deny",
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkPolicy {
    pub version: u32,
    pub rules: Vec<NetworkPolicyRule>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        NetworkPolicy {
            version: 1,
            rules: vec![NetworkPolicyRule {
                id: "observe-all".to_owned(),
                action: NetworkPolicyAction::Observe,
                protocol: None,
                remote_address: None,
                remote_port: None,
                local_port: None,
                state: None,
                uid: None,
                reason: "Default observation-only policy".to_owned(),
            }],
        }
    }
}

impl NetworkPolicy {
    pub fn initialize(path: &Path) -> Result<Self> {
        if path.exists() {
            return Self::load(path);
        }
        let policy = Self::default();
        write_private_atomic(path, &policy.render())?;
        Ok(policy)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| Error::io("failed to read network policy", error))?;
        Self::parse(&text)
    }

    pub fn render(&self) -> String {
        let mut output = format!("format = {POLICY_FORMAT}\nversion = {}\n", self.version);
        for rule in &self.rules {
            let mut fields = vec![
                format!("action={}", rule.action.label()),
                format!(
                    "reason={}",
                    rule.reason.replace('|', " ").replace('\n', " ")
                ),
            ];
            if let Some(protocol) = &rule.protocol {
                fields.push(format!("protocol={protocol}"));
            }
            if let Some(address) = &rule.remote_address {
                fields.push(format!("remote_address={address}"));
            }
            if let Some(port) = rule.remote_port {
                fields.push(format!("remote_port={port}"));
            }
            if let Some(port) = rule.local_port {
                fields.push(format!("local_port={port}"));
            }
            if let Some(state) = &rule.state {
                fields.push(format!("state={state}"));
            }
            if let Some(uid) = rule.uid {
                fields.push(format!("uid={uid}"));
            }
            let _ = writeln!(output, "rule.{} = {}", rule.id, fields.join("|"));
        }
        output
    }

    fn parse(text: &str) -> Result<Self> {
        let mut format_seen = false;
        let mut version = None;
        let mut rules = Vec::new();
        let mut rule_ids = std::collections::HashSet::new();
        for (line_number, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let separator = line.find('=').ok_or_else(|| {
                Error::configuration(format!(
                    "network policy line {} is missing '='",
                    line_number + 1
                ))
            })?;
            let key = line[..separator].trim();
            let value = line[separator + 1..].trim();
            if key == "format" {
                if value != POLICY_FORMAT {
                    return Err(Error::configuration("unsupported network policy format"));
                }
                format_seen = true;
            } else if key == "version" {
                version = Some(
                    value
                        .parse::<u32>()
                        .map_err(|_| Error::configuration("network policy version is invalid"))?,
                );
            } else if let Some(rule_id) = key.strip_prefix("rule.") {
                if !rule_id.chars().all(|character| {
                    character.is_ascii_alphanumeric() || character == '-' || character == '_'
                }) || rule_id.is_empty()
                {
                    return Err(Error::configuration(format!(
                        "invalid network policy rule ID on line {}",
                        line_number + 1
                    )));
                }
                if !rule_ids.insert(rule_id.to_owned()) {
                    return Err(Error::configuration(format!(
                        "duplicate network policy rule '{rule_id}'"
                    )));
                }
                let mut fields = BTreeMap::new();
                for field in value.split('|') {
                    let (field_key, field_value) = field.split_once('=').ok_or_else(|| {
                        Error::configuration(format!(
                            "invalid network policy field on line {}",
                            line_number + 1
                        ))
                    })?;
                    fields.insert(field_key.trim(), field_value.trim());
                }
                let action =
                    NetworkPolicyAction::parse(fields.get("action").copied().unwrap_or_default())?;
                let reason = fields
                    .get("reason")
                    .copied()
                    .unwrap_or("no reason supplied")
                    .to_owned();
                let protocol = fields.get("protocol").copied().map(str::to_owned);
                if let Some(protocol) = &protocol {
                    if !matches!(protocol.as_ref(), "tcp" | "tcp6") {
                        return Err(Error::configuration(
                            "network policy protocol must be tcp or tcp6",
                        ));
                    }
                }
                let remote_address = fields.get("remote_address").copied().map(str::to_owned);
                if let Some(address) = &remote_address {
                    validate_address_selector(address)?;
                }
                let remote_port = parse_optional_u16(fields.get("remote_port").copied())?;
                let local_port = parse_optional_u16(fields.get("local_port").copied())?;
                let state = fields.get("state").copied().map(str::to_owned);
                let uid = fields
                    .get("uid")
                    .map(|value| {
                        value
                            .parse::<u32>()
                            .map_err(|_| Error::configuration("network policy UID is invalid"))
                    })
                    .transpose()?;
                rules.push(NetworkPolicyRule {
                    id: rule_id.to_owned(),
                    action,
                    protocol,
                    remote_address,
                    remote_port,
                    local_port,
                    state,
                    uid,
                    reason,
                });
            } else {
                return Err(Error::configuration(format!(
                    "unknown network policy key '{key}' on line {}",
                    line_number + 1
                )));
            }
        }
        if !format_seen {
            return Err(Error::configuration("network policy format is required"));
        }
        if rules.is_empty() {
            return Err(Error::configuration(
                "at least one network policy rule is required",
            ));
        }
        Ok(NetworkPolicy {
            version: version
                .ok_or_else(|| Error::configuration("network policy version is required"))?,
            rules,
        })
    }

    pub fn evaluate(&self, observation: &NetworkObservation) -> NetworkPolicyDecision {
        for rule in &self.rules {
            if rule_matches(rule, observation) {
                return NetworkPolicyDecision {
                    action: rule.action,
                    rule_id: rule.id.clone(),
                    reason: rule.reason.clone(),
                    matched: true,
                };
            }
        }
        NetworkPolicyDecision {
            action: NetworkPolicyAction::Observe,
            rule_id: "no-match".to_owned(),
            reason: "No explicit rule matched; observation-only default retained".to_owned(),
            matched: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkPolicyDecision {
    pub action: NetworkPolicyAction,
    pub rule_id: String,
    pub reason: String,
    pub matched: bool,
}

impl NetworkPolicyDecision {
    pub fn result_label(&self) -> &'static str {
        match self.action {
            NetworkPolicyAction::Observe => "observe",
            NetworkPolicyAction::Allow => "allow",
            NetworkPolicyAction::Deny => "policy_denied_observed",
        }
    }
}

fn parse_optional_u16(value: Option<&str>) -> Result<Option<u16>> {
    value
        .map(|text| {
            text.parse::<u16>()
                .map_err(|_| Error::configuration("network policy port is invalid"))
        })
        .transpose()
}

fn validate_address_selector(value: &str) -> Result<()> {
    if let Some((address, prefix)) = value.split_once('/') {
        let address: IpAddr = address
            .parse()
            .map_err(|_| Error::configuration("network policy address is invalid"))?;
        let maximum = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix
            .parse::<u8>()
            .map_err(|_| Error::configuration("network policy prefix is invalid"))?;
        if prefix > maximum {
            return Err(Error::configuration(
                "network policy prefix is invalid for address family",
            ));
        }
    } else {
        value
            .parse::<IpAddr>()
            .map_err(|_| Error::configuration("network policy address is invalid"))?;
    }
    Ok(())
}

fn rule_matches(rule: &NetworkPolicyRule, observation: &NetworkObservation) -> bool {
    if let Some(protocol) = &rule.protocol {
        if *protocol != observation.protocol {
            return false;
        }
    }
    if let Some(selector) = &rule.remote_address {
        if !address_matches(selector, &observation.remote_address) {
            return false;
        }
    }
    if let Some(port) = rule.remote_port {
        if port != observation.remote_port {
            return false;
        }
    }
    if let Some(port) = rule.local_port {
        if port != observation.local_port {
            return false;
        }
    }
    if let Some(state) = &rule.state {
        if *state != observation.state {
            return false;
        }
    }
    if let Some(uid) = rule.uid {
        if observation.uid != Some(uid) {
            return false;
        }
    }
    true
}

fn address_matches(selector: &str, observed: &str) -> bool {
    let Ok(observed_address) = observed.parse::<IpAddr>() else {
        return false;
    };
    if let Some((address, prefix)) = selector.split_once('/') {
        let Ok(network_address) = address.parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix.parse::<u8>() else {
            return false;
        };
        match (network_address, observed_address) {
            (IpAddr::V4(network), IpAddr::V4(observed)) => ipv4_matches(network, observed, prefix),
            (IpAddr::V6(network), IpAddr::V6(observed)) => ipv6_matches(network, observed, prefix),
            _ => false,
        }
    } else {
        selector.parse::<IpAddr>().ok() == Some(observed_address)
    }
}

fn ipv4_matches(network: Ipv4Addr, observed: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 32 {
        return false;
    }
    let shift = 32 - prefix;
    let network_bits = u32::from(network) >> shift;
    let observed_bits = u32::from(observed) >> shift;
    network_bits == observed_bits
}

fn ipv6_matches(network: Ipv6Addr, observed: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 128 {
        return false;
    }
    let network_bits = u128::from(network);
    let observed_bits = u128::from(observed);
    let shift = 128 - prefix;
    (network_bits >> shift) == (observed_bits >> shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(
        protocol: &str,
        remote: &str,
        remote_port: u16,
        state: &str,
    ) -> NetworkObservation {
        NetworkObservation {
            raw: "test".to_owned(),
            protocol: protocol.to_owned(),
            local_address: "127.0.0.1".to_owned(),
            local_port: 50000,
            remote_address: remote.to_owned(),
            remote_port,
            state: state.to_owned(),
            uid: Some(1000),
            inode: Some(123),
            process_associations: Vec::new(),
            association_quality: "unavailable".to_owned(),
        }
    }

    #[test]
    fn default_policy_round_trips() {
        let policy = NetworkPolicy::default();
        assert_eq!(NetworkPolicy::parse(&policy.render()).unwrap(), policy);
    }

    #[test]
    fn exact_and_cidr_rules_evaluate_reproducibly() {
        let policy = NetworkPolicy::parse(
            "format = tixsec-network-policy-v1\nversion = 2\nrule.test-deny = action=deny|protocol=tcp|remote_address=192.0.2.0/24|remote_port=443|state=ESTABLISHED|reason=Test denied network\nrule.observe-all = action=observe|reason=Default\n",
        )
        .unwrap();
        let target = observation("tcp", "192.0.2.10", 443, "ESTABLISHED");
        let first = policy.evaluate(&target);
        let second = policy.evaluate(&target);
        assert_eq!(first, second);
        assert_eq!(first.rule_id, "test-deny");
        assert_eq!(first.result_label(), "policy_denied_observed");
        let allowed = observation("tcp", "198.51.100.10", 443, "ESTABLISHED");
        assert_eq!(policy.evaluate(&allowed).rule_id, "observe-all");
    }

    #[test]
    fn invalid_policy_actions_and_addresses_are_rejected() {
        let invalid = NetworkPolicy::parse(
            "format = tixsec-network-policy-v1\nversion = 1\nrule.bad = action=block|reason=bad\n",
        );
        assert!(invalid.is_err());
        let invalid = NetworkPolicy::parse(
            "format = tixsec-network-policy-v1\nversion = 1\nrule.bad = action=deny|remote_address=999.1.2.3/24|reason=bad\n",
        );
        assert!(invalid.is_err());
    }
}
