use crate::core::error::{Error, Result};
use std::fs;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SystemSnapshot {
    pub mem_total_kb: u64,
    pub mem_available_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
    pub process_count: usize,
    pub oom_kill: u64,
    pub load_average: String,
}

impl SystemSnapshot {
    pub fn memory_used_percent(&self) -> f32 {
        if self.mem_total_kb == 0 {
            return 0.0;
        }
        let used = self.mem_total_kb.saturating_sub(self.mem_available_kb);
        (used as f32 / self.mem_total_kb as f32) * 100.0
    }
}

fn read_meminfo_value(text: &str, key: &str) -> u64 {
    text.lines()
        .find_map(|line| {
            let (name, rest) = line.split_once(':')?;
            if name.trim() != key {
                return None;
            }
            rest.split_whitespace().next()?.parse::<u64>().ok()
        })
        .unwrap_or(0)
}

pub fn capture_system() -> Result<SystemSnapshot> {
    let meminfo = fs::read_to_string("/proc/meminfo")
        .map_err(|error| Error::io("failed to read /proc/meminfo", error))?;
    let load_average = fs::read_to_string("/proc/loadavg")
        .map(|text| {
            text.split_whitespace()
                .take(3)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_else(|_| "unavailable".to_owned());
    let oom_kill = fs::read_to_string("/proc/vmstat")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let (name, value) = line.split_once(' ')?;
                (name == "oom_kill")
                    .then(|| value.trim().parse::<u64>().ok())
                    .flatten()
            })
        })
        .unwrap_or(0);
    let mut process_count = 0usize;
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .chars()
                .all(|character| character.is_ascii_digit())
            {
                process_count += 1;
            }
        }
    }
    Ok(SystemSnapshot {
        mem_total_kb: read_meminfo_value(&meminfo, "MemTotal"),
        mem_available_kb: read_meminfo_value(&meminfo, "MemAvailable"),
        swap_total_kb: read_meminfo_value(&meminfo, "SwapTotal"),
        swap_free_kb: read_meminfo_value(&meminfo, "SwapFree"),
        process_count,
        oom_kill,
        load_average,
    })
}

pub fn evaluate_system(
    snapshot: &SystemSnapshot,
    memory_warning_percent: f32,
    process_count_threshold: usize,
) -> Vec<(String, String)> {
    let mut findings = Vec::new();
    let used = snapshot.memory_used_percent();
    if used >= memory_warning_percent {
        findings.push((
            "memory_pressure_threshold".to_owned(),
            format!(
                "memory used {:.1}% (threshold {:.0}%); total {} kB, available {} kB",
                used, memory_warning_percent, snapshot.mem_total_kb, snapshot.mem_available_kb
            ),
        ));
    }
    if snapshot.process_count >= process_count_threshold {
        findings.push((
            "process_count_anomaly".to_owned(),
            format!(
                "{} running processes (threshold {})",
                snapshot.process_count, process_count_threshold
            ),
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_snapshot_reports_real_memory_values() {
        let snapshot = capture_system().unwrap();
        assert!(snapshot.mem_total_kb > 0);
        assert!(snapshot.process_count > 0);
        assert!(snapshot.memory_used_percent() >= 0.0 && snapshot.memory_used_percent() <= 100.0);
    }

    #[test]
    fn thresholds_trigger_findings() {
        let snapshot = SystemSnapshot {
            mem_total_kb: 1000,
            mem_available_kb: 50,
            swap_total_kb: 0,
            swap_free_kb: 0,
            process_count: 900,
            oom_kill: 0,
            load_average: "1.0 1.0 1.0".to_owned(),
        };
        let findings = evaluate_system(&snapshot, 90.0, 800);
        assert!(findings
            .iter()
            .any(|(operation, _)| operation == "memory_pressure_threshold"));
        assert!(findings
            .iter()
            .any(|(operation, _)| operation == "process_count_anomaly"));
    }
}
