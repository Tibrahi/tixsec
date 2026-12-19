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
        let kernel_version = kernel_version();
        let hostname = hostname();
        let machine_id = machine_id();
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
        let format = required("format")?;
        if format != "tixsec-profile-v1" {
            return Err(Error::profile(format!(
                "unsupported machine profile format '{format}' (expected 'tixsec-profile-v1')"
            )));
        }
        let product_name = required("product_name")?;
        if product_name != PRODUCT_NAME {
            return Err(Error::profile(format!(
                "machine profile product name '{product_name}' does not match '{PRODUCT_NAME}'"
            )));
        }
        let engine_name = required("engine_name")?;
        if engine_name != ENGINE_NAME {
            return Err(Error::profile(format!(
                "machine profile engine name '{engine_name}' does not match '{ENGINE_NAME}'"
            )));
        }
        let stored_version = required("product_version")?;
        if stored_version.is_empty() {
            return Err(Error::profile(
                "machine profile product_version cannot be empty",
            ));
        }
        let installed = required("installed")?;
        if installed != "true" {
            return Err(Error::profile(format!(
                "stored machine profile is not marked installed (installed = '{installed}')"
            )));
        }
        let architecture = required("architecture")?;
        match architecture {
            "x86_64" | "aarch64" => {}
            other => {
                return Err(Error::profile(format!(
                    "unsupported stored architecture '{other}' (supported: x86_64, aarch64)"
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
        let created = required("profile_created_unix")?;
        Ok(StoredProfile {
            profile_created_unix: created.parse().map_err(|_| {
                Error::profile(format!("stored profile timestamp '{created}' is invalid"))
            })?,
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
    match std::env::consts::OS {
        "linux" => "Linux".to_owned(),
        "windows" => "Windows".to_owned(),
        "macos" => "macOS".to_owned(),
        other => other.to_owned(),
    }
}

fn kernel_version() -> String {
    #[cfg(target_os = "linux")]
    {
        read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unavailable".to_owned())
    }
    #[cfg(not(target_os = "linux"))]
    {
        "unavailable".to_owned()
    }
}

fn hostname() -> String {
    #[cfg(target_os = "linux")]
    {
        return read_trimmed("/proc/sys/kernel/hostname")
            .unwrap_or_else(|| "unavailable".to_owned());
    }
    #[cfg(target_os = "macos")]
    {
        return crate::platform::macos::hostname().unwrap_or_else(|| "unavailable".to_owned());
    }
    #[cfg(target_os = "windows")]
    {
        return crate::platform::windows::computer_name()
            .unwrap_or_else(|| "unavailable".to_owned());
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        "unavailable".to_owned()
    }
}

fn machine_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        read_trimmed("/etc/machine-id").filter(|value| !value.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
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
    [
        "process observation and lifecycle tracking",
        "network connection observation (TCP/UDP IPv4/IPv6)",
        "authentication monitoring and attempt analysis",
        "protected file integrity monitoring",
        "file baseline verification",
        "deterministic malicious-file inspection",
        "deterministic detection rules",
        "evidence-backed correlation",
        "incident reconstruction",
        "hash-linked forensic evidence",
        "system and memory activity monitoring",
        "privilege-change monitoring",
        "startup integrity verification",
        "removable media and mount monitoring",
        "passive network device discovery",
        "network configuration monitoring",
        "network anomaly detection",
    ]
    .into_iter()
    .map(|name| Capability {
        name,
        implemented: true,
        phase: 0,
    })
    .collect()
}

fn enforcement_capabilities() -> Vec<Capability> {
    [
        "process containment and rollback",
        "network block and rollback",
        "backup integrity verification",
        "operator OS authentication",
    ]
    .into_iter()
    .map(|name| Capability {
        name,
        implemented: true,
        phase: 0,
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_profile_path(label: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "tixsec-profile-test-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&root).expect("test profile directory must be created");
        root.join("machine.profile")
    }

    fn legacy_profile(version: &str) -> String {
        format!(
            "format = tixsec-profile-v1\nproduct_name = {PRODUCT_NAME}\nengine_name = {ENGINE_NAME}\nproduct_version = {version}\noperating_system = Linux\noperating_system_version = Test OS\nkernel_version = test-kernel\narchitecture = x86_64\nhostname = test-host\nmachine_id = test-machine-id\nprofile_created_unix = 1797530239\ninstalled = true\n"
        )
    }

    #[test]
    fn previous_version_profile_migrates_and_preserves_creation_time() {
        let path = temp_profile_path("migrate");
        fs::write(&path, legacy_profile("0.1.0")).expect("legacy profile must be written");
        let profile = MachineProfile::initialize(&path).expect("legacy profile must migrate");
        assert_eq!(profile.profile_created_unix, 1_797_530_239);
        let rendered = fs::read_to_string(&path).expect("migrated profile must exist");
        assert!(rendered.contains(&format!("product_version = {PRODUCT_VERSION}")));
        let loaded = MachineProfile::load(&path).expect("migrated profile must load");
        assert_eq!(loaded.profile_created_unix, 1_797_530_239);
        let _ = fs::remove_dir_all(path.parent().expect("profile parent"));
    }

    #[test]
    fn profile_load_accepts_a_previous_product_version() {
        let path = temp_profile_path("load-legacy");
        fs::write(&path, legacy_profile("0.0.9")).expect("legacy profile must be written");
        let loaded = MachineProfile::load(&path).expect("previous version must remain readable");
        assert_eq!(loaded.product_version, PRODUCT_VERSION);
        let _ = fs::remove_dir_all(path.parent().expect("profile parent"));
    }

    #[test]
    fn profile_rejects_wrong_product_with_exact_values() {
        let path = temp_profile_path("wrong-product");
        let text = legacy_profile("0.1.0").replace(PRODUCT_NAME, "OTHER");
        fs::write(&path, text).expect("invalid profile must be written");
        let error = MachineProfile::load(&path).expect_err("wrong product must be rejected");
        let message = error.to_string();
        assert!(message.contains("product name 'OTHER'"));
        assert!(message.contains(&format!("does not match '{PRODUCT_NAME}'")));
        let _ = fs::remove_dir_all(path.parent().expect("profile parent"));
    }

    #[test]
    fn profile_rejects_empty_product_version_with_exact_field() {
        let path = temp_profile_path("empty-version");
        fs::write(&path, legacy_profile("")).expect("invalid profile must be written");
        let error = MachineProfile::load(&path).expect_err("empty version must be rejected");
        assert!(error
            .to_string()
            .contains("product_version cannot be empty"));
        let _ = fs::remove_dir_all(path.parent().expect("profile parent"));
    }
}
