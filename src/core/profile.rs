use crate::core::error::{Error, Result};
use crate::core::storage::{read_optional_text, write_private_atomic};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PRODUCT_NAME: &str = "TIXSEC";
pub const ENGINE_NAME: &str = "SENTINEL";
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Capability {
    pub name: &'static str,
    pub implemented: bool,
    pub phase: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineProfile {
    pub product_name: &'static str,
    pub engine_name: &'static str,
    pub product_version: &'static str,
    pub operating_system: String,
    pub operating_system_version: String,
    pub kernel_version: String,
    pub architecture: &'static str,
    pub hostname: String,
    pub machine_id: Option<String>,
    pub profile_created_unix: u64,
    pub installed: bool,
    pub monitoring_capabilities: Vec<Capability>,
    pub enforcement_capabilities: Vec<Capability>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdministratorProfile {
    pub account_name: Option<String>,
    pub uid: Option<u32>,
    pub effective_uid: Option<u32>,
    pub privileged: bool,
    pub home: Option<String>,
    pub shell: Option<String>,
    pub local_authority: bool,
}

impl MachineProfile {
    pub fn observe() -> Result<Self> {
        let operating_system = operating_system_name();
        let operating_system_version = read_trimmed("/etc/os-release")
            .and_then(|text| key_from_os_release(&text, "PRETTY_NAME"))
            .unwrap_or_else(|| "unavailable".to_owned());
        let kernel_version =
            read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unavailable".to_owned());
        let hostname =
            read_trimmed("/proc/sys/kernel/hostname").unwrap_or_else(|| "unavailable".to_owned());
        let machine_id = read_trimmed("/etc/machine-id").filter(|value| !value.is_empty());
        Ok(MachineProfile {
            product_name: PRODUCT_NAME,
            engine_name: ENGINE_NAME,
            product_version: PRODUCT_VERSION,
            operating_system,
            operating_system_version,
            kernel_version,
            architecture: std::env::consts::ARCH,
            hostname,
            machine_id,
            profile_created_unix: unix_now()?,
            installed: false,
            monitoring_capabilities: monitoring_capabilities(),
            enforcement_capabilities: enforcement_capabilities(),
        })
    }

    pub fn render(&self) -> String {
        let machine_id = self.machine_id.as_deref().unwrap_or("unavailable");
        format!(
            "format = tixsec-profile-v1\nproduct_name = {}\nengine_name = {}\nproduct_version = {}\noperating_system = {}\noperating_system_version = {}\nkernel_version = {}\narchitecture = {}\nhostname = {}\nmachine_id = {}\nprofile_created_unix = {}\ninstalled = {}\n",
            self.product_name,
            self.engine_name,
            self.product_version,
            self.operating_system,
            self.operating_system_version,
            self.kernel_version,
            self.architecture,
            self.hostname,
            machine_id,
            self.profile_created_unix,
            if self.installed { "true" } else { "false" }
        )
    }

    pub fn initialize(path: &Path) -> Result<Self> {
        let mut profile = Self::observe()?;
        if let Some(existing) = read_optional_text(path)? {
            let stored = StoredProfile::parse(&existing)?;
            profile.profile_created_unix = stored.profile_created_unix;
        }
        profile.installed = true;
        write_private_atomic(path, &profile.render())?;
        Ok(profile)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = read_optional_text(path)?
            .ok_or_else(|| Error::profile("local machine profile is not initialized"))?;
        let stored = StoredProfile::parse(&text)?;
        let mut current = Self::observe()?;
        current.profile_created_unix = stored.profile_created_unix;
        current.installed = true;
        Ok(current)
    }
}

impl AdministratorProfile {
    pub fn observe() -> Result<Self> {
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|error| Error::io("failed to read process identity", error))?;
        let mut uid = None;
        let mut effective_uid = None;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut fields = rest.split_whitespace();
                uid = fields.next().and_then(|value| value.parse::<u32>().ok());
                effective_uid = fields.next().and_then(|value| value.parse::<u32>().ok());
            }
        }
        let account = passwd_entry(uid);
        Ok(AdministratorProfile {
            account_name: account.as_ref().and_then(|entry| entry.get(0).cloned()),
            uid,
            effective_uid,
            privileged: effective_uid == Some(0),
            home: account.as_ref().and_then(|entry| entry.get(5).cloned()),
            shell: account.as_ref().and_then(|entry| entry.get(6).cloned()),
            local_authority: effective_uid == Some(0),
        })
    }
}

#[derive(Debug)]
struct StoredProfile {
    profile_created_unix: u64,
}

impl StoredProfile {
    fn parse(text: &str) -> Result<Self> {
        let mut fields: Vec<(&str, &str)> = Vec::new();
        let mut seen_keys = std::collections::HashSet::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let separator = line
                .find('=')
                .ok_or_else(|| Error::profile("machine profile line is missing '='"))?;
            let key = line[..separator].trim();
            let value = line[separator + 1..].trim();
            if !seen_keys.insert(key) {
                return Err(Error::profile(format!(
                    "duplicate machine profile field '{key}'"
                )));
            }
            fields.push((key, value));
        }
        let value = |name: &str| -> Option<&str> {
            fields
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| *value)
        };
        let required = |name: &str| -> Result<&str> {
            value(name)
                .ok_or_else(|| Error::profile(format!("machine profile field '{name}' is missing")))
        };
        if required("format")? != "tixsec-profile-v1" {
            return Err(Error::profile("unsupported machine profile format"));
        }
        if required("product_name")? != PRODUCT_NAME {
            return Err(Error::profile("machine profile product name is invalid"));
        }
        if required("engine_name")? != ENGINE_NAME {
            return Err(Error::profile(
                "machine profile security engine name is invalid",
            ));
        }
        if required("product_version")? != PRODUCT_VERSION {
            return Err(Error::profile(
                "machine profile product version does not match this build",
            ));
        }
        if required("installed")? != "true" {
            return Err(Error::profile(
                "stored machine profile is not marked installed",
            ));
        }
        match required("architecture")? {
            "x86_64" | "aarch64" => {}
            other => {
                return Err(Error::profile(format!(
                    "unsupported stored architecture '{other}'"
                )))
            }
        }
        for field in [
            "operating_system",
            "operating_system_version",
            "kernel_version",
            "hostname",
        ] {
            required(field)?;
        }
        if required("machine_id")? == "" {
            return Err(Error::profile("machine identifier cannot be empty"));
        }
        Ok(StoredProfile {
            profile_created_unix: required("profile_created_unix")?
                .parse()
                .map_err(|_| Error::profile("stored profile timestamp is invalid"))?,
        })
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
}

fn key_from_os_release(text: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    text.lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))
        .map(|value| value.trim_matches('"').to_owned())
}

fn operating_system_name() -> String {
    let family = std::env::consts::OS;
    if family == "linux" {
        "Linux".to_owned()
    } else {
        family.to_owned()
    }
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::profile("system clock is before the Unix epoch"))
}

fn passwd_entry(uid: Option<u32>) -> Option<Vec<String>> {
    let uid = uid?;
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    text.lines()
        .map(|line| line.split(':').map(str::to_owned).collect::<Vec<String>>())
        .find(|fields| fields.get(2).and_then(|value| value.parse::<u32>().ok()) == Some(uid))
}

fn monitoring_capabilities() -> Vec<Capability> {
    vec![
        Capability {
            name: "initial process observation",
            implemented: true,
            phase: 3,
        },
        Capability {
            name: "initial network observation",
            implemented: true,
            phase: 3,
        },
        Capability {
            name: "authentication source probing",
            implemented: true,
            phase: 3,
        },
        Capability {
            name: "OpenSSH sshd authentication monitoring",
            implemented: true,
            phase: 5,
        },
        Capability {
            name: "process lifecycle monitoring",
            implemented: false,
            phase: 6,
        },
        Capability {
            name: "protected file integrity monitoring",
            implemented: true,
            phase: 7,
        },
        Capability {
            name: "network observation and policy evaluation",
            implemented: true,
            phase: 8,
        },
        Capability {
            name: "deterministic detection rules",
            implemented: true,
            phase: 9,
        },
        Capability {
            name: "incident reconstruction",
            implemented: true,
            phase: 11,
        },
        Capability {
            name: "hash-linked forensic evidence",
            implemented: true,
            phase: 12,
        },
    ]
}

fn enforcement_capabilities() -> Vec<Capability> {
    vec![
        Capability {
            name: "process containment and rollback",
            implemented: true,
            phase: 13,
        },
        Capability {
            name: "network restriction",
            implemented: false,
            phase: 13,
        },
        Capability {
            name: "configuration rollback",
            implemented: false,
            phase: 13,
        },
    ]
}
