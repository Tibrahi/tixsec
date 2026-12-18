use crate::core::error::{Error, Result};
use crate::core::observation::NetworkObservation;
use crate::core::storage::StatePaths;
use crate::core::store::{read_integrity_store, write_integrity_store};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

pub const DEVICES_FORMAT: &str = "tixsec-network-devices-v1";
const MAX_DEVICES: usize = 512;
const PORT_SCAN_DISTINCT_THRESHOLD: usize = 10;
const TRAFFIC_VOLUME_BYTES_PER_SECOND: u64 = 10 * 1024 * 1024;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NetworkCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NeighborEntry {
    pub ip: String,
    pub mac: String,
    pub interface: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkDevice {
    pub mac: String,
    pub ip: String,
    pub interface: String,
    pub first_seen: u64,
    pub last_seen: u64,
}

pub fn devices_path(paths: &StatePaths) -> PathBuf {
    paths.root.join("network/network-devices.log")
}

pub fn capture_network_counters() -> NetworkCounters {
    let mut counters = NetworkCounters::default();
    let Ok(text) = fs::read_to_string("/proc/net/dev") else {
        return counters;
    };
    for line in text.lines().skip(2) {
        let Some((interface, rest)) = line.split_once(':') else {
            continue;
        };
        if interface.trim() == "lo" {
            continue;
        }
        let fields = rest.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 10 {
            continue;
        }
        counters.rx_bytes += fields[0].parse::<u64>().unwrap_or(0);
        counters.rx_packets += fields[1].parse::<u64>().unwrap_or(0);
        counters.tx_bytes += fields[8].parse::<u64>().unwrap_or(0);
        counters.tx_packets += fields[9].parse::<u64>().unwrap_or(0);
    }
    counters
}

pub fn detect_traffic_volume(
    previous: &NetworkCounters,
    current: &NetworkCounters,
    elapsed_seconds: u64,
    threshold_bytes_per_second: u64,
) -> Option<String> {
    if elapsed_seconds == 0 {
        return None;
    }
    let rx_delta = current.rx_bytes.saturating_sub(previous.rx_bytes);
    let tx_delta = current.tx_bytes.saturating_sub(previous.tx_bytes);
    let total_rate = (rx_delta.saturating_add(tx_delta)) / elapsed_seconds;
    if total_rate >= threshold_bytes_per_second {
        Some(format!(
            "traffic rate {} bytes/second (rx={} tx={} over {}s)",
            total_rate, rx_delta, tx_delta, elapsed_seconds
        ))
    } else {
        None
    }
}

pub fn capture_neighbors() -> Vec<NeighborEntry> {
    let mut neighbors = Vec::new();
    let Ok(text) = fs::read_to_string("/proc/net/arp") else {
        return neighbors;
    };
    for line in text.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 {
            continue;
        }
        let ip = fields[0];
        let mac = fields[3].to_ascii_lowercase();
        let interface = fields[5];
        if mac == "00:00:00:00:00:00" || mac.is_empty() {
            continue;
        }
        neighbors.push(NeighborEntry {
            ip: ip.to_owned(),
            mac,
            interface: interface.to_owned(),
        });
    }
    neighbors.sort_by(|left, right| {
        left.mac
            .cmp(&right.mac)
            .then_with(|| left.ip.cmp(&right.ip))
    });
    neighbors.dedup_by(|left, right| left.mac == right.mac && left.ip == right.ip);
    neighbors
}

pub fn load_devices(paths: &StatePaths) -> Result<Vec<NetworkDevice>> {
    read_integrity_store(&devices_path(paths), DEVICES_FORMAT)?
        .iter()
        .map(|fields| {
            if fields.len() != 5 {
                return Err(Error::storage(
                    "network device record has an invalid field count",
                ));
            }
            Ok(NetworkDevice {
                mac: fields[0].clone(),
                ip: fields[1].clone(),
                interface: fields[2].clone(),
                first_seen: fields[3]
                    .parse::<u64>()
                    .map_err(|_| Error::storage("network device first-seen time is invalid"))?,
                last_seen: fields[4]
                    .parse::<u64>()
                    .map_err(|_| Error::storage("network device last-seen time is invalid"))?,
            })
        })
        .collect()
}

fn save_devices(paths: &StatePaths, devices: &[NetworkDevice]) -> Result<()> {
    let rows = devices
        .iter()
        .map(|device| {
            vec![
                device.mac.clone(),
                device.ip.clone(),
                device.interface.clone(),
                device.first_seen.to_string(),
                device.last_seen.to_string(),
            ]
        })
        .collect::<Vec<_>>();
    write_integrity_store(&devices_path(paths), DEVICES_FORMAT, &rows)
}

pub fn update_devices(
    paths: &StatePaths,
    neighbors: &[NeighborEntry],
    now: u64,
) -> Result<Vec<(String, String)>> {
    let mut devices = load_devices(paths)?;
    let mut events = Vec::new();
    for neighbor in neighbors {
        if let Some(existing) = devices.iter_mut().find(|device| device.mac == neighbor.mac) {
            if existing.ip != neighbor.ip {
                events.push((
                    "network_device_changed".to_owned(),
                    format!(
                        "mac={} previous_ip={} ip={} interface={}",
                        neighbor.mac, existing.ip, neighbor.ip, neighbor.interface
                    ),
                ));
                existing.ip = neighbor.ip.clone();
            }
            existing.interface = neighbor.interface.clone();
            existing.last_seen = now;
        } else {
            events.push((
                "new_network_device".to_owned(),
                format!(
                    "mac={} ip={} interface={}",
                    neighbor.mac, neighbor.ip, neighbor.interface
                ),
            ));
            devices.push(NetworkDevice {
                mac: neighbor.mac.clone(),
                ip: neighbor.ip.clone(),
                interface: neighbor.interface.clone(),
                first_seen: now,
                last_seen: now,
            });
        }
    }
    if devices.len() > MAX_DEVICES {
        devices.sort_by_key(|device| std::cmp::Reverse(device.last_seen));
        devices.truncate(MAX_DEVICES);
    }
    save_devices(paths, &devices)?;
    Ok(events)
}

pub fn detect_port_scan(observations: &[NetworkObservation]) -> Vec<(String, String)> {
    let mut by_actor: BTreeMap<String, HashSet<(String, u16)>> = BTreeMap::new();
    for observation in observations {
        let actor = if observation.process_associations.is_empty() {
            format!("uid:{}", observation.uid.unwrap_or(0))
        } else {
            observation.process_associations.join(",")
        };
        if observation.remote_port == 0 {
            continue;
        }
        by_actor
            .entry(actor)
            .or_default()
            .insert((observation.remote_address.clone(), observation.remote_port));
    }
    let mut findings = Vec::new();
    for (actor, endpoints) in by_actor {
        if endpoints.len() >= PORT_SCAN_DISTINCT_THRESHOLD {
            findings.push((
                "port_scan_pattern".to_owned(),
                format!(
                    "actor={} distinct_remote_endpoints={}",
                    actor,
                    endpoints.len()
                ),
            ));
        }
    }
    findings
}

pub fn detect_beaconing(
    observations: &[NetworkObservation],
    history: &mut BTreeMap<String, Vec<u64>>,
    now: u64,
) -> Vec<(String, String)> {
    let mut findings = Vec::new();
    for observation in observations {
        if observation.remote_port == 0 || observation.remote_address == "0.0.0.0" {
            continue;
        }
        let key = format!("{}:{}", observation.remote_address, observation.remote_port);
        let times = history.entry(key.clone()).or_default();
        if times.last().copied() != Some(now) {
            times.push(now);
        }
        if times.len() > 12 {
            let excess = times.len() - 12;
            times.drain(0..excess);
        }
        if times.len() >= 4 {
            let intervals = times
                .windows(2)
                .map(|pair| pair[1].saturating_sub(pair[0]))
                .collect::<Vec<_>>();
            let min = intervals.iter().copied().min().unwrap_or(0);
            let max = intervals.iter().copied().max().unwrap_or(0);
            let mean = intervals.iter().sum::<u64>() / intervals.len().max(1) as u64;
            if mean > 0 && min > 0 && max.saturating_sub(min) * 4 <= mean {
                findings.push((
                    "beaconing_pattern".to_owned(),
                    format!(
                        "endpoint={} connections={} interval_seconds~{}",
                        key,
                        times.len(),
                        mean
                    ),
                ));
                times.clear();
            }
        }
    }
    findings
}

pub fn traffic_volume_threshold() -> u64 {
    TRAFFIC_VOLUME_BYTES_PER_SECOND
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(remote: &str, port: u16) -> NetworkObservation {
        NetworkObservation {
            raw: String::new(),
            protocol: "tcp".to_owned(),
            local_address: "127.0.0.1".to_owned(),
            local_port: 50000,
            remote_address: remote.to_owned(),
            remote_port: port,
            state: "01".to_owned(),
            uid: Some(1000),
            inode: Some(1),
            process_associations: vec!["pid:42".to_owned()],
            association_quality: "test".to_owned(),
        }
    }

    #[test]
    fn port_scan_pattern_is_detected() {
        let observations = (1..=12)
            .map(|port| observation("10.0.0.9", 1000 + port))
            .collect::<Vec<_>>();
        let findings = detect_port_scan(&observations);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].0, "port_scan_pattern");
    }

    #[test]
    fn traffic_volume_threshold_is_detected() {
        let previous = NetworkCounters {
            rx_bytes: 0,
            tx_bytes: 0,
            rx_packets: 0,
            tx_packets: 0,
        };
        let current = NetworkCounters {
            rx_bytes: 25 * 1024 * 1024,
            tx_bytes: 0,
            rx_packets: 100,
            tx_packets: 0,
        };
        assert!(detect_traffic_volume(&previous, &current, 1, 10 * 1024 * 1024).is_some());
        assert!(detect_traffic_volume(&previous, &current, 10, 10 * 1024 * 1024).is_none());
    }

    #[test]
    fn beaconing_is_detected_for_regular_intervals() {
        let mut history = BTreeMap::new();
        let observations = vec![observation("203.0.113.5", 443)];
        for tick in 0..5 {
            let findings = detect_beaconing(&observations, &mut history, 1000 + tick * 30);
            if tick < 3 {
                assert!(findings.is_empty());
            } else {
                assert!(findings
                    .iter()
                    .any(|(operation, _)| operation == "beaconing_pattern"));
                break;
            }
        }
    }
}
