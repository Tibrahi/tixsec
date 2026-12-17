use crate::core::error::{Error, Result};
use crate::core::storage::write_private_atomic;
use std::fs;
use std::path::Path;

const CONFIG_FORMAT: &str = "tixsec-config-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub format_version: u32,
    pub protection_enabled: bool,
    pub health_check_interval_ms: u64,
    pub event_queue_capacity: u64,
    pub evidence_retention_days: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            format_version: 1,
            protection_enabled: false,
            health_check_interval_ms: 1_000,
            event_queue_capacity: 10_000,
            evidence_retention_days: 365,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.format_version != 1 {
            return Err(Error::configuration(
                "only configuration format version 1 is supported",
            ));
        }
        if self.health_check_interval_ms == 0 {
            return Err(Error::configuration(
                "health check interval must be greater than zero",
            ));
        }
        if self.event_queue_capacity == 0 {
            return Err(Error::configuration(
                "event queue capacity must be greater than zero",
            ));
        }
        if self.evidence_retention_days == 0 {
            return Err(Error::configuration(
                "evidence retention must be greater than zero",
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        format!(
            "format = {CONFIG_FORMAT}\nformat_version = {}\nprotection_enabled = {}\nhealth_check_interval_ms = {}\nevent_queue_capacity = {}\nevidence_retention_days = {}\n",
            self.format_version,
            render_bool(self.protection_enabled),
            self.health_check_interval_ms,
            self.event_queue_capacity,
            self.evidence_retention_days
        )
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes =
            fs::read(path).map_err(|error| Error::io("failed to read configuration", error))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::configuration("configuration must be valid UTF-8"))?;
        Self::parse(&text)
    }

    pub fn initialize(path: &Path) -> Result<Self> {
        if path.exists() {
            return Self::load(path);
        }
        let config = Config::default();
        config.validate()?;
        write_private_atomic(path, &config.render())?;
        Ok(config)
    }

    fn parse(text: &str) -> Result<Self> {
        let mut format_seen = false;
        let mut values = ParsedConfig::default();
        let mut seen_keys = std::collections::HashSet::new();
        for (line_number, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let separator = line.find('=').ok_or_else(|| {
                Error::configuration(format!("line {} is missing '='", line_number + 1))
            })?;
            let key = line[..separator].trim();
            let value = line[separator + 1..].trim();
            if !seen_keys.insert(key) {
                return Err(Error::configuration(format!(
                    "duplicate configuration key '{key}' on line {}",
                    line_number + 1
                )));
            }
            match key {
                "format" => {
                    if value != CONFIG_FORMAT {
                        return Err(Error::configuration("unsupported configuration format"));
                    }
                    format_seen = true;
                }
                "format_version" => {
                    values.format_version = Some(parse_u64(value, line_number + 1)?)
                }
                "protection_enabled" => {
                    values.protection_enabled = Some(parse_bool(value, line_number + 1)?)
                }
                "health_check_interval_ms" => {
                    values.health_check_interval_ms = Some(parse_u64(value, line_number + 1)?)
                }
                "event_queue_capacity" => {
                    values.event_queue_capacity = Some(parse_u64(value, line_number + 1)?)
                }
                "evidence_retention_days" => {
                    values.evidence_retention_days = Some(parse_u64(value, line_number + 1)?)
                }
                _ => {
                    return Err(Error::configuration(format!(
                        "unknown configuration key '{key}' on line {}",
                        line_number + 1
                    )))
                }
            }
        }
        if !format_seen {
            return Err(Error::configuration(
                "configuration format identifier is required",
            ));
        }
        let config = Config {
            format_version: values
                .format_version
                .ok_or_else(|| Error::configuration("format_version is required"))?
                as u32,
            protection_enabled: values
                .protection_enabled
                .ok_or_else(|| Error::configuration("protection_enabled is required"))?,
            health_check_interval_ms: values
                .health_check_interval_ms
                .ok_or_else(|| Error::configuration("health_check_interval_ms is required"))?,
            event_queue_capacity: values
                .event_queue_capacity
                .ok_or_else(|| Error::configuration("event_queue_capacity is required"))?,
            evidence_retention_days: values
                .evidence_retention_days
                .ok_or_else(|| Error::configuration("evidence_retention_days is required"))?,
        };
        if config.format_version as u64 != values.format_version.unwrap_or_default() {
            return Err(Error::configuration(
                "format version is outside the supported range",
            ));
        }
        config.validate()?;
        Ok(config)
    }
}

#[derive(Default)]
struct ParsedConfig {
    format_version: Option<u64>,
    protection_enabled: Option<bool>,
    health_check_interval_ms: Option<u64>,
    event_queue_capacity: Option<u64>,
    evidence_retention_days: Option<u64>,
}

fn parse_u64(value: &str, line_number: usize) -> Result<u64> {
    value.parse::<u64>().map_err(|_| {
        Error::configuration(format!(
            "invalid non-negative integer on line {line_number}"
        ))
    })
}

fn parse_bool(value: &str, line_number: usize) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(Error::configuration(format!(
            "invalid boolean on line {line_number}; expected true or false"
        ))),
    }
}

fn render_bool(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_configuration_is_valid_and_round_trips() {
        let config = Config::default();
        config.validate().expect("default config must be valid");
        let parsed = Config::parse(&config.render()).expect("rendered config must parse");
        assert_eq!(config, parsed);
    }

    #[test]
    fn configuration_rejects_unknown_keys() {
        let error =
            Config::parse("format = tixsec-config-v1\nformat_version = 1\nunknown = value\n")
                .expect_err("unknown keys must be rejected");
        assert!(error.to_string().contains("unknown configuration key"));
    }

    #[test]
    fn configuration_rejects_duplicate_keys() {
        let error =
            Config::parse("format = tixsec-config-v1\nformat_version = 1\nformat_version = 1\n")
                .expect_err("duplicate keys must be rejected");
        assert!(error.to_string().contains("duplicate configuration key"));
    }

    #[test]
    fn configuration_rejects_invalid_thresholds() {
        let mut config = Config::default();
        config.health_check_interval_ms = 0;
        let error = config
            .validate()
            .expect_err("zero interval must be rejected");
        assert!(error.to_string().contains("health check interval"));
    }
}
