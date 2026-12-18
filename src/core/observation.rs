use crate::core::error::{Error, Result};
use crate::core::events::EventInput;
use crate::core::file_monitor::FileCollector;
use crate::core::storage::write_private_atomic;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CollectorState {
    Operational,
    Degraded,
    Unavailable,
}

impl CollectorState {
    pub fn label(self) -> &'static str {
        match self {
            CollectorState::Operational => "operational",
            CollectorState::Degraded => "degraded",
            CollectorState::Unavailable => "unavailable",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "operational" => Some(CollectorState::Operational),
            "degraded" => Some(CollectorState::Degraded),
            "unavailable" => Some(CollectorState::Unavailable),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CollectorStatus {
    pub id: String,
    pub state: CollectorState,
    pub source: String,
    pub observations: u64,
    pub last_success_unix: Option<u64>,
    pub detail: String,
    pub monitoring_gap: Option<String>,
}

impl CollectorStatus {
    pub fn to_health_line(&self) -> String {
        let last_success = self
            .last_success_unix
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned());
        format!(
            "collector.{} = {} | source={} | observations={} | last_success_unix={} | detail={}",
            self.id,
            self.state.label(),
            sanitize(&self.source),
            self.observations,
            last_success,
            sanitize(&self.detail)
        )
    }

    pub fn parse_health_line(line: &str) -> Result<Option<Self>> {
        let Some(rest) = line.strip_prefix("collector.") else {
            return Ok(None);
        };
        let (id, payload) = rest
            .split_once(" = ")
            .ok_or_else(|| Error::lifecycle("collector health line is missing '='"))?;
        let mut sections = payload.split(" | ");
        let state_text = sections
            .next()
            .ok_or_else(|| Error::lifecycle("collector health state is missing"))?;
        let state = CollectorState::parse(state_text.trim()).ok_or_else(|| {
            Error::lifecycle(format!("collector '{id}' has an unsupported health state"))
        })?;
        let mut fields = BTreeMap::new();
        for section in sections {
            if let Some((key, value)) = section.split_once('=') {
                fields.insert(key.trim(), value.trim());
            }
        }
        let source = fields
            .get("source")
            .ok_or_else(|| Error::lifecycle("collector health source is missing"))?
            .to_string();
        let observations = fields
            .get("observations")
            .ok_or_else(|| Error::lifecycle("collector health observation count is missing"))?
            .parse::<u64>()
            .map_err(|_| Error::lifecycle("collector health observation count is invalid"))?;
        let last_success_unix =
            match fields.get("last_success_unix").copied() {
                Some("unavailable") | None => None,
                Some(value) => Some(value.parse::<u64>().map_err(|_| {
                    Error::lifecycle("collector health last-success time is invalid")
                })?),
            };
        let detail = fields
            .get("detail")
            .copied()
            .unwrap_or("no detail")
            .to_string();
        Ok(Some(CollectorStatus {
            id: id.to_owned(),
            state,
            source,
            observations,
            last_success_unix,
            detail,
            monitoring_gap: None,
        }))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessObservation {
    pub raw: String,
    pub pid: u32,
    pub ppid: u32,
    pub effective_uid: Option<u32>,
    pub name: String,
    pub state: char,
    pub start_time_ticks: u64,
    pub executable: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkObservation {
    pub raw: String,
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub uid: Option<u32>,
    pub inode: Option<u64>,
    pub process_associations: Vec<String>,
    pub association_quality: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticationObservation {
    pub service: String,
    pub pid: Option<u32>,
    pub account: String,
    pub source_address: Option<String>,
    pub source_port: Option<u16>,
    pub result: String,
    pub method: Option<String>,
    pub timestamp_label: String,
    pub observed_unix: u64,
    pub raw: String,
    pub collected_unix: u64,
}

pub struct ObservationBatch {
    // Phase 4 will persist these real observations in the unified event store.
    #[allow(dead_code)]
    pub processes: Vec<ProcessObservation>,
    #[allow(dead_code)]
    pub network: Vec<NetworkObservation>,
    pub authentication: Vec<AuthenticationObservation>,
    pub file_events: Vec<EventInput>,
    pub collectors: Vec<CollectorStatus>,
}

impl ObservationBatch {
    pub fn monitoring_gaps(&self) -> Vec<String> {
        self.collectors
            .iter()
            .filter_map(|collector| collector.monitoring_gap.clone())
            .collect()
    }
}

pub struct CollectorSet {
    process: ProcessCollector,
    network: NetworkCollector,
    authentication: AuthenticationSourceProbe,
    file: FileCollector,
}

impl CollectorSet {
    pub fn system_default() -> Self {
        CollectorSet {
            process: ProcessCollector::new(PathBuf::from("/proc")),
            network: NetworkCollector::new(
                PathBuf::from("/proc/net/tcp"),
                PathBuf::from("/proc/net/tcp6"),
            ),
            authentication: AuthenticationSourceProbe::with_sources(
                vec![
                    PathBuf::from("/var/log/auth.log"),
                    PathBuf::from("/var/log/secure"),
                ],
                vec![
                    (PathBuf::from("/var/log/wtmp"), false),
                    (PathBuf::from("/var/log/btmp"), true),
                ],
            ),
            file: FileCollector::new(crate::core::config::Config::default().protected_paths),
        }
    }

    #[cfg(test)]
    pub fn with_paths(
        process_root: PathBuf,
        tcp_path: PathBuf,
        tcp6_path: PathBuf,
        authentication_paths: Vec<PathBuf>,
    ) -> Self {
        CollectorSet {
            process: ProcessCollector::new(process_root),
            network: NetworkCollector::new(tcp_path, tcp6_path),
            authentication: AuthenticationSourceProbe::new(authentication_paths),
            file: FileCollector::new(Vec::new()),
        }
    }

    pub fn collect(&mut self, now: u64) -> ObservationBatch {
        let (processes, process_status) = self.process.collect();
        let (network, network_status) = self.network.collect_with_processes(&processes);
        let (authentication, authentication_status) = self.authentication.collect();
        let (file_events, file_status) = self.file.collect(now);
        ObservationBatch {
            processes,
            network,
            authentication,
            file_events,
            collectors: vec![
                process_status,
                network_status,
                authentication_status,
                file_status,
            ],
        }
    }

    pub fn update_file_targets(&mut self, targets: &[PathBuf]) {
        self.file.update_targets(targets);
    }

    pub fn set_file_access_monitoring(&mut self, enabled: bool) {
        self.file.set_monitor_access(enabled);
    }

    pub fn update_authentication_logs(&mut self, paths: &[PathBuf]) {
        self.authentication.update_log_paths(paths.to_vec());
    }

    pub fn set_authentication_offset_store(&mut self, path: PathBuf) {
        self.authentication.set_offset_store(path);
    }
}

pub struct ProcessCollector {
    root: PathBuf,
}

impl ProcessCollector {
    pub fn new(root: PathBuf) -> Self {
        ProcessCollector { root }
    }

    fn collect(&self) -> (Vec<ProcessObservation>, CollectorStatus) {
        let attempted = unix_now();
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) => {
                return (
                    Vec::new(),
                    CollectorStatus {
                        id: "process".to_owned(),
                        state: CollectorState::Unavailable,
                        source: self.root.to_string_lossy().into_owned(),
                        observations: 0,
                        last_success_unix: None,
                        detail: format!("process source is unavailable: {error}"),
                        monitoring_gap: Some(
                            "process observation source is unavailable; process activity is not visible"
                                .to_owned(),
                        ),
                    },
                )
            }
        };
        let mut observations = Vec::new();
        let mut skipped = 0u64;
        let mut pids: Vec<u32> = Vec::new();
        for entry in entries.flatten() {
            if let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            {
                pids.push(pid);
            }
        }
        pids.sort_unstable();
        for pid in pids {
            match observe_process(&self.root, pid) {
                Ok(observation) => observations.push(observation),
                Err(_) => {
                    // A process that exits between directory listing and reading is
                    // normal snapshot churn, not a collector failure.
                    if self.root.join(pid.to_string()).exists() {
                        skipped += 1;
                    }
                }
            }
        }
        let state = if observations.is_empty() {
            CollectorState::Unavailable
        } else if skipped > 0 {
            CollectorState::Degraded
        } else {
            CollectorState::Operational
        };
        let mut process_gaps = vec![
            "process observation is snapshot-based; short-lived process creation and termination can be missed until event-driven connector ingestion is active"
                .to_owned(),
        ];
        if observations.is_empty() {
            process_gaps.push("no process records could be observed from /proc".to_owned());
        } else if skipped > 0 {
            process_gaps.push(format!(
                "{skipped} process records could not be observed; process visibility is partial"
            ));
        }
        let gap = Some(process_gaps.join("; "));
        let detail = if observations.is_empty() {
            "process source did not yield any readable process records".to_owned()
        } else if skipped > 0 {
            format!(
                "{} process records observed; {skipped} unreadable",
                observations.len()
            )
        } else {
            format!("{} process records observed", observations.len())
        };
        let observation_count = observations.len() as u64;
        (
            observations,
            CollectorStatus {
                id: "process".to_owned(),
                state,
                source: self.root.to_string_lossy().into_owned(),
                observations: observation_count,
                last_success_unix: if observation_count == 0 {
                    None
                } else {
                    Some(attempted)
                },
                detail,
                monitoring_gap: gap,
            },
        )
    }
}

fn observe_process(root: &Path, pid: u32) -> Result<ProcessObservation> {
    let stat = fs::read_to_string(root.join(pid.to_string()).join("stat"))
        .map_err(|error| Error::io("failed to read process stat", error))?;
    let (name, after_comm) = parse_stat_name_and_rest(&stat)?;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let state = fields
        .first()
        .and_then(|value| value.chars().next())
        .ok_or_else(|| Error::lifecycle("process state is missing"))?;
    let ppid = fields
        .get(1)
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| Error::lifecycle("process parent ID is missing"))?;
    let start_time_ticks = fields
        .get(19)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| Error::lifecycle("process start time is missing"))?;
    let status = fs::read_to_string(root.join(pid.to_string()).join("status")).ok();
    let effective_uid = status.as_deref().and_then(parse_effective_uid);
    let executable = fs::read_link(root.join(pid.to_string()).join("exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    let mut raw = String::new();
    raw.push_str("stat=");
    raw.push_str(&stat);
    raw.push_str("\nuid=");
    raw.push_str(
        &effective_uid
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unavailable".to_owned()),
    );
    raw.push_str("\nexe=");
    raw.push_str(executable.as_deref().unwrap_or("unavailable"));
    Ok(ProcessObservation {
        raw,
        pid,
        ppid,
        effective_uid,
        name,
        state,
        start_time_ticks,
        executable,
    })
}

fn parse_stat_name_and_rest(stat: &str) -> Result<(String, &str)> {
    let open = stat
        .find('(')
        .ok_or_else(|| Error::lifecycle("process stat executable name is missing"))?;
    let close = stat
        .rfind(')')
        .ok_or_else(|| Error::lifecycle("process stat executable name is unterminated"))?;
    if close <= open {
        return Err(Error::lifecycle("process stat executable name is invalid"));
    }
    Ok((stat[open + 1..close].to_owned(), &stat[close + 1..]))
}

fn parse_effective_uid(status: &str) -> Option<u32> {
    status.lines().find_map(|line| {
        let rest = line.strip_prefix("Uid:")?;
        let mut fields = rest.split_whitespace();
        let _real = fields.next()?;
        fields.next()?.parse::<u32>().ok()
    })
}

pub struct NetworkCollector {
    tcp_path: PathBuf,
    tcp6_path: PathBuf,
    udp_path: PathBuf,
    udp6_path: PathBuf,
}

impl NetworkCollector {
    pub fn new(tcp_path: PathBuf, tcp6_path: PathBuf) -> Self {
        let udp_path = tcp_path.with_file_name("udp");
        let udp6_path = tcp6_path.with_file_name("udp6");
        NetworkCollector {
            tcp_path,
            tcp6_path,
            udp_path,
            udp6_path,
        }
    }

    fn collect_with_processes(
        &self,
        processes: &[ProcessObservation],
    ) -> (Vec<NetworkObservation>, CollectorStatus) {
        let attempted = unix_now();
        let mut observations = Vec::new();
        let mut readable_sources = 0u64;
        let mut failed_sources = 0u64;
        let mut skipped = 0u64;
        let socket_processes = build_socket_process_map(processes);
        for (path, protocol) in [
            (&self.tcp_path, "tcp"),
            (&self.tcp6_path, "tcp6"),
            (&self.udp_path, "udp"),
            (&self.udp6_path, "udp6"),
        ] {
            match fs::read_to_string(path) {
                Ok(text) => {
                    readable_sources += 1;
                    for line in text.lines().skip(1) {
                        if line.trim().is_empty() {
                            continue;
                        }
                        match parse_network_line(line, protocol) {
                            Ok(mut observation) => {
                                associate_network_process(&mut observation, &socket_processes);
                                observations.push(observation);
                            }
                            Err(_) => skipped += 1,
                        }
                    }
                }
                Err(_) => failed_sources += 1,
            }
        }
        let associated_count = observations
            .iter()
            .filter(|observation| !observation.process_associations.is_empty())
            .count();
        let state = if readable_sources == 0 {
            CollectorState::Unavailable
        } else if failed_sources > 0 || skipped > 0 {
            CollectorState::Degraded
        } else {
            CollectorState::Operational
        };
        let mut gaps = Vec::new();
        if readable_sources == 0 {
            gaps.push(
                "network connection sources are unavailable; network activity is not visible"
                    .to_owned(),
            );
        } else {
            gaps.push(
                "network observation is snapshot-based; short-lived connections can be missed until Phase 8"
                    .to_owned(),
            );
            if failed_sources > 0 {
                gaps.push(format!(
                    "{failed_sources} network source files are unavailable; network visibility is partial"
                ));
            }
        }
        if skipped > 0 {
            gaps.push(format!(
                "{skipped} network records could not be parsed; network visibility is partial"
            ));
        }
        if associated_count < observations.len() {
            gaps.push(format!(
                "{} of {} network observations could not be associated with a process through /proc socket inodes",
                observations.len() - associated_count,
                observations.len()
            ));
        }
        let detail = if readable_sources == 0 {
            "no network source file could be read".to_owned()
        } else if failed_sources > 0 || skipped > 0 {
            format!(
                "{} network records observed; {failed_sources} source files unavailable; {skipped} records unparsed",
                observations.len()
            )
        } else {
            format!(
                "{} network records observed; {} process-associated",
                observations.len(),
                associated_count
            )
        };
        let observation_count = observations.len() as u64;
        (
            observations,
            CollectorStatus {
                id: "network".to_owned(),
                state,
                source: format!(
                    "{},{},{},{}",
                    self.tcp_path.display(),
                    self.tcp6_path.display(),
                    self.udp_path.display(),
                    self.udp6_path.display()
                ),
                observations: observation_count,
                last_success_unix: if readable_sources == 0 {
                    None
                } else {
                    Some(attempted)
                },
                detail,
                monitoring_gap: if gaps.is_empty() {
                    None
                } else {
                    Some(gaps.join("; "))
                },
            },
        )
    }
}

fn associate_network_process(
    observation: &mut NetworkObservation,
    socket_processes: &HashMap<u64, Vec<String>>,
) {
    let Some(inode) = observation.inode else {
        observation.association_quality = "socket_inode_unavailable".to_owned();
        return;
    };
    let mut associations = socket_processes.get(&inode).cloned().unwrap_or_default();
    if associations.is_empty() {
        observation.association_quality = "no_matching_proc_fd_socket_inode".to_owned();
    } else {
        associations.sort();
        associations.dedup();
        observation.association_quality = "proc_fd_socket_inode_direct_observation".to_owned();
        observation.process_associations = associations;
    }
}

fn build_socket_process_map(processes: &[ProcessObservation]) -> HashMap<u64, Vec<String>> {
    let mut socket_processes: HashMap<u64, Vec<String>> = HashMap::new();
    for process in processes {
        let fd_directory = PathBuf::from("/proc")
            .join(process.pid.to_string())
            .join("fd");
        let Ok(entries) = fs::read_dir(&fd_directory) else {
            continue;
        };
        let association = format!(
            "pid:{}/start:{}/exe:{}",
            process.pid,
            process.start_time_ticks,
            process.executable.as_deref().unwrap_or("unavailable")
        );
        for entry in entries.flatten() {
            let Ok(link) = fs::read_link(entry.path()) else {
                continue;
            };
            let link_text = link.to_string_lossy();
            if let Some(socket_inode) = link_text.strip_prefix("socket:[") {
                let Some(socket_inode) = socket_inode.strip_suffix(']') else {
                    continue;
                };
                if let Ok(inode) = socket_inode.parse::<u64>() {
                    socket_processes
                        .entry(inode)
                        .or_default()
                        .push(association.clone());
                }
            }
        }
    }
    socket_processes
}

fn parse_network_line(line: &str, protocol: &str) -> Result<NetworkObservation> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 10 {
        return Err(Error::lifecycle("network record has too few fields"));
    }
    let ipv6 = protocol.ends_with('6');
    let (local_address, local_port) = parse_endpoint(fields[1], ipv6)?;
    let (remote_address, remote_port) = parse_endpoint(fields[2], ipv6)?;
    let state = network_state(fields[3]);
    let uid = fields[7].parse::<u32>().ok();
    let inode = fields[9].parse::<u64>().ok().filter(|value| *value > 0);
    Ok(NetworkObservation {
        raw: line.to_owned(),
        protocol: protocol.to_owned(),
        local_address,
        local_port,
        remote_address,
        remote_port,
        state,
        uid,
        inode,
        process_associations: Vec::new(),
        association_quality: "not_evaluated".to_owned(),
    })
}

fn parse_endpoint(value: &str, ipv6: bool) -> Result<(String, u16)> {
    let (address, port) = value
        .split_once(':')
        .ok_or_else(|| Error::lifecycle("network endpoint is malformed"))?;
    let port = u16::from_str_radix(port, 16)
        .map_err(|_| Error::lifecycle("network endpoint port is malformed"))?;
    let address = if ipv6 {
        parse_ipv6_proc(address)?
    } else {
        parse_ipv4_proc(address)?
    };
    Ok((address, port))
}

fn parse_ipv4_proc(value: &str) -> Result<String> {
    if value.len() != 8 {
        return Err(Error::lifecycle("IPv4 proc address has an invalid length"));
    }
    let numeric = u32::from_str_radix(value, 16)
        .map_err(|_| Error::lifecycle("IPv4 proc address is not hexadecimal"))?;
    let bytes = numeric.to_ne_bytes();
    Ok(format!(
        "{}.{}.{}.{}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    ))
}

fn parse_ipv6_proc(value: &str) -> Result<String> {
    if value.len() != 32 {
        return Err(Error::lifecycle("IPv6 proc address has an invalid length"));
    }
    let mut bytes = [0u8; 16];
    for index in 0..4 {
        let chunk = &value[index * 8..(index + 1) * 8];
        let numeric = u32::from_str_radix(chunk, 16)
            .map_err(|_| Error::lifecycle("IPv6 proc address is not hexadecimal"))?;
        let chunk_bytes = numeric.to_ne_bytes();
        bytes[index * 4..(index + 1) * 4].copy_from_slice(&chunk_bytes);
    }
    let mut groups = Vec::with_capacity(8);
    for index in 0..8 {
        let group = u16::from_be_bytes([bytes[index * 2], bytes[index * 2 + 1]]);
        groups.push(format!("{group:04x}"));
    }
    Ok(groups.join(":"))
}

fn network_state(code: &str) -> String {
    let label = match code {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        "0C" => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    };
    if label == "UNKNOWN" {
        format!("UNKNOWN({code})")
    } else {
        label.to_owned()
    }
}

pub struct AuthenticationSourceProbe {
    paths: Vec<PathBuf>,
    binary_sources: Vec<(PathBuf, bool)>,
    offsets: BTreeMap<PathBuf, u64>,
    offset_store: Option<PathBuf>,
    offset_store_gap: Option<String>,
    offsets_dirty: bool,
}

impl AuthenticationSourceProbe {
    pub fn update_log_paths(&mut self, paths: Vec<PathBuf>) {
        let changed = self.paths != paths;
        self.paths = paths;
        if changed {
            let keep = self
                .paths
                .iter()
                .chain(self.binary_sources.iter().map(|(path, _)| path))
                .cloned()
                .collect::<Vec<_>>();
            let before = self.offsets.len();
            self.offsets
                .retain(|path, _| keep.iter().any(|kept| kept == path));
            if self.offsets.len() != before {
                self.offsets_dirty = true;
            }
        }
    }

    pub fn set_offset_store(&mut self, path: PathBuf) {
        self.offset_store = Some(path);
        self.load_offset_store();
    }

    #[cfg(test)]
    pub fn new(paths: Vec<PathBuf>) -> Self {
        AuthenticationSourceProbe {
            paths,
            binary_sources: Vec::new(),
            offsets: BTreeMap::new(),
            offset_store: None,
            offset_store_gap: None,
            offsets_dirty: false,
        }
    }

    pub fn with_sources(paths: Vec<PathBuf>, binary_sources: Vec<(PathBuf, bool)>) -> Self {
        AuthenticationSourceProbe {
            paths,
            binary_sources,
            offsets: BTreeMap::new(),
            offset_store: None,
            offset_store_gap: None,
            offsets_dirty: false,
        }
    }

    fn load_offset_store(&mut self) {
        self.offset_store_gap = None;
        let Some(store_path) = self.offset_store.clone() else {
            return;
        };
        let text = match fs::read_to_string(&store_path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                self.offset_store_gap = Some(format!(
                    "failed to read authentication offsets from {}: {error}",
                    store_path.display()
                ));
                self.offsets_dirty = true;
                return;
            }
        };
        let mut lines = text.lines();
        if lines.next() != Some("format = tixsec-auth-offsets-v1") {
            self.offset_store_gap = Some(format!(
                "authentication offsets at {} have an unsupported format; re-reading sources",
                store_path.display()
            ));
            self.offsets_dirty = true;
            return;
        }
        let mut loaded = BTreeMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((offset_text, source_text)) = line.split_once('\t') else {
                self.offset_store_gap = Some(format!(
                    "authentication offsets at {} are malformed; re-reading sources",
                    store_path.display()
                ));
                self.offsets_dirty = true;
                return;
            };
            let Ok(offset) = offset_text.parse::<u64>() else {
                self.offset_store_gap = Some(format!(
                    "authentication offsets at {} are malformed; re-reading sources",
                    store_path.display()
                ));
                self.offsets_dirty = true;
                return;
            };
            loaded.insert(PathBuf::from(source_text), offset);
        }
        let tracked = self
            .paths
            .iter()
            .chain(self.binary_sources.iter().map(|(path, _)| path))
            .cloned()
            .collect::<Vec<_>>();
        loaded.retain(|path, _| tracked.iter().any(|kept| kept == path));
        self.offsets = loaded;
        self.offsets_dirty = false;
    }

    fn persist_offsets(&mut self) -> Result<()> {
        let Some(store_path) = self.offset_store.clone() else {
            return Ok(());
        };
        if !self.offsets_dirty {
            return Ok(());
        }
        let mut contents = String::from("format = tixsec-auth-offsets-v1\n");
        for (source, offset) in &self.offsets {
            let source_text = source.to_string_lossy();
            if source_text.contains('\n')
                || source_text.contains('\r')
                || source_text.contains('\t')
            {
                continue;
            }
            contents.push_str(&format!("{offset}\t{source_text}\n"));
        }
        write_private_atomic(&store_path, &contents)?;
        self.offsets_dirty = false;
        Ok(())
    }

    fn collect(&mut self) -> (Vec<AuthenticationObservation>, CollectorStatus) {
        let now = unix_now();
        let mut observations = Vec::new();
        let mut readable_sources = 0u64;
        let mut unparsed_total = 0u64;
        let mut gaps = vec![
            "authentication parser currently supports OpenSSH sshd password/publickey/invalid-user lines; other authentication services are not parsed yet"
                .to_owned(),
        ];
        if let Some(gap) = self.offset_store_gap.clone() {
            gaps.push(gap);
        }
        for path in &self.paths {
            let mut file = match fs::File::open(path) {
                Ok(file) => file,
                Err(_) => continue,
            };
            readable_sources += 1;
            let length = match file.metadata() {
                Ok(metadata) => metadata.len(),
                Err(_) => {
                    gaps.push(format!(
                        "failed to inspect authentication source {}",
                        path.display()
                    ));
                    continue;
                }
            };
            let mut offset = match self.offsets.get(path).copied() {
                Some(offset) if offset <= length => offset,
                Some(_) => {
                    gaps.push(format!(
                        "authentication log rotation or truncation detected at {}; possible missed lines",
                        path.display()
                    ));
                    0
                }
                None => {
                    if length > 1_048_576 {
                        gaps.push(format!(
                            "authentication source {} exceeds the 1 MiB initial tail window; earlier lines were not ingested",
                            path.display()
                        ));
                        length.saturating_sub(1_048_576)
                    } else {
                        0
                    }
                }
            };
            if offset > 0 && !self.offsets.contains_key(path) {
                // Start after the first newline so the first record is complete.
                if file.seek(SeekFrom::Start(offset)).is_ok() {
                    let mut byte = [0u8; 1];
                    while file.read_exact(&mut byte).is_ok() {
                        offset += 1;
                        if byte[0] == b'\n' {
                            break;
                        }
                    }
                }
            }
            if file.seek(SeekFrom::Start(offset)).is_err() {
                gaps.push(format!(
                    "failed to seek authentication source {}",
                    path.display()
                ));
                continue;
            }
            let mut bytes = Vec::new();
            if file.read_to_end(&mut bytes).is_err() {
                gaps.push(format!(
                    "failed to read authentication source {}",
                    path.display()
                ));
                continue;
            }
            let Some(last_newline) = bytes.iter().rposition(|byte| *byte == b'\n') else {
                continue;
            };
            let complete = &bytes[..=last_newline];
            let mut unparsed_sshd = 0u64;
            let mut source_observations = Vec::new();
            for raw in complete.split(|byte| *byte == b'\n') {
                if raw.is_empty() {
                    continue;
                }
                let line = String::from_utf8_lossy(raw);
                if line.contains("sshd") || is_direct_sshd_authentication_line(&line) {
                    match parse_authentication_line(&line, now) {
                        Some(observation) => source_observations.push(observation),
                        None => unparsed_sshd += 1,
                    }
                }
            }
            let failed_password_keys = source_observations
                .iter()
                .filter(|observation| {
                    observation.result == "invalid_user"
                        && observation.method.as_deref() == Some("password")
                })
                .map(authentication_attempt_key)
                .collect::<HashSet<_>>();
            for observation in source_observations {
                if observation.result == "invalid_user"
                    && observation.method.is_none()
                    && failed_password_keys.contains(&authentication_attempt_key(&observation))
                {
                    // OpenSSH commonly logs both "Invalid user" and
                    // "Failed password for invalid user" for one attempt.
                    continue;
                }
                observations.push(observation);
            }
            unparsed_total += unparsed_sshd;
            if unparsed_sshd > 0 {
                gaps.push(format!(
                    "{unparsed_sshd} sshd authentication lines could not be parsed at {}",
                    path.display()
                ));
            }
            offset += complete.len() as u64;
            if self.offsets.insert(path.clone(), offset) != Some(offset) {
                self.offsets_dirty = true;
            }
        }

        for (path, failed_source) in &self.binary_sources {
            let mut file = match fs::File::open(path) {
                Ok(file) => file,
                Err(_) => {
                    gaps.push(format!(
                        "binary authentication source {} is unavailable or inaccessible",
                        path.display()
                    ));
                    continue;
                }
            };
            readable_sources += 1;
            let length = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
            let mut offset = match self.offsets.get(path).copied() {
                Some(offset) if offset <= length => offset,
                Some(_) => {
                    gaps.push(format!(
                        "binary authentication source rotation detected at {}; possible missed records",
                        path.display()
                    ));
                    0
                }
                None => {
                    let window = 16 * 384u64;
                    if length > window {
                        gaps.push(format!(
                            "binary authentication source {} exceeds the initial 16-record window; earlier records were not ingested",
                            path.display()
                        ));
                        (length - window) - ((length - window) % 384)
                    } else {
                        0
                    }
                }
            };
            if file.seek(SeekFrom::Start(offset)).is_err() {
                gaps.push(format!(
                    "failed to seek binary authentication source {}",
                    path.display()
                ));
                continue;
            }
            let mut bytes = Vec::new();
            if file.read_to_end(&mut bytes).is_err() {
                gaps.push(format!(
                    "failed to read binary authentication source {}",
                    path.display()
                ));
                continue;
            }
            let complete_length = bytes.len() - (bytes.len() % 384);
            for record in bytes[..complete_length].chunks_exact(384) {
                if let Some(observation) = parse_utmp_record(record, *failed_source, now) {
                    observations.push(observation);
                }
            }
            offset += complete_length as u64;
            if self.offsets.insert(path.clone(), offset) != Some(offset) {
                self.offsets_dirty = true;
            }
        }

        if let Err(error) = self.persist_offsets() {
            let gap = format!("failed to persist authentication offsets: {error}");
            gaps.push(gap.clone());
            self.offset_store_gap = Some(gap);
        } else {
            self.offset_store_gap = None;
        }

        if readable_sources == 0 {
            let mut gap = "authentication log source is unavailable; login activity is not visible"
                .to_owned();
            if let Some(store_gap) = &self.offset_store_gap {
                gap.push_str("; ");
                gap.push_str(store_gap);
            }
            return (
                observations,
                CollectorStatus {
                    id: "authentication".to_owned(),
                    state: CollectorState::Unavailable,
                    source: self
                        .paths
                        .iter()
                        .chain(self.binary_sources.iter().map(|(path, _)| path))
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    observations: 0,
                    last_success_unix: None,
                    detail: "no readable authentication log source was found".to_owned(),
                    monitoring_gap: Some(gap),
                },
            );
        }
        let observation_count = observations.len() as u64;
        let state = if unparsed_total > 0 {
            CollectorState::Degraded
        } else {
            CollectorState::Operational
        };
        let detail = format!(
            "{observation_count} new authentication observations parsed from readable sources"
        );
        (
            observations,
            CollectorStatus {
                id: "authentication".to_owned(),
                state,
                source: self
                    .paths
                    .iter()
                    .chain(self.binary_sources.iter().map(|(path, _)| path))
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                observations: observation_count,
                last_success_unix: Some(now),
                detail,
                monitoring_gap: Some(gaps.join("; ")),
            },
        )
    }
}

fn parse_authentication_line(line: &str, collected_unix: u64) -> Option<AuthenticationObservation> {
    let (timestamp_label, service, pid, message) =
        if let Some((timestamp, remainder)) = split_syslog_prefix(line) {
            let (_, after_host) = remainder.split_once(' ')?;
            let (process_field, message) = after_host.split_once(": ")?;
            let service = process_field
                .split_once('[')
                .map(|(name, _)| name)
                .unwrap_or(process_field)
                .to_owned();
            let pid = process_field
                .split_once('[')
                .and_then(|(_, rest)| rest.strip_suffix(']'))
                .and_then(|value| value.parse::<u32>().ok());
            (timestamp.to_owned(), service, pid, message)
        } else {
            let message = line.trim();
            if !is_direct_sshd_authentication_line(message) {
                return None;
            }
            ("unavailable".to_owned(), "sshd".to_owned(), None, message)
        };
    if service != "sshd" {
        return None;
    }
    let (result, method, rest) =
        if let Some(rest) = message.strip_prefix("Failed password for invalid user ") {
            ("invalid_user", Some("password".to_owned()), rest)
        } else if let Some(rest) = message.strip_prefix("Failed password for ") {
            ("failed", Some("password".to_owned()), rest)
        } else if let Some(rest) = message.strip_prefix("Accepted password for ") {
            ("success", Some("password".to_owned()), rest)
        } else if let Some(rest) = message.strip_prefix("Accepted publickey for ") {
            ("success", Some("publickey".to_owned()), rest)
        } else if let Some(rest) = message.strip_prefix("Invalid user ") {
            ("invalid_user", None, rest)
        } else {
            return None;
        };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let account = fields.first()?.to_string();
    let source_address = fields
        .iter()
        .position(|value| *value == "from")
        .and_then(|index| fields.get(index + 1))
        .map(|value| (*value).to_owned());
    let source_port = fields
        .iter()
        .position(|value| *value == "port")
        .and_then(|index| fields.get(index + 1))
        .and_then(|value| value.parse::<u16>().ok());
    Some(AuthenticationObservation {
        service,
        pid,
        account,
        source_address,
        source_port,
        result: result.to_owned(),
        method,
        timestamp_label,
        observed_unix: collected_unix,
        raw: line.to_owned(),
        collected_unix,
    })
}

fn is_direct_sshd_authentication_line(line: &str) -> bool {
    let message = line.trim();
    message.starts_with("Failed password for ")
        || message.starts_with("Accepted password for ")
        || message.starts_with("Accepted publickey for ")
}

fn authentication_attempt_key(
    observation: &AuthenticationObservation,
) -> (String, String, Option<u16>) {
    (
        observation.account.clone(),
        observation.source_address.clone().unwrap_or_default(),
        observation.source_port,
    )
}

fn parse_utmp_record(
    record: &[u8],
    failed_source: bool,
    collected_unix: u64,
) -> Option<AuthenticationObservation> {
    if record.len() != 384 {
        return None;
    }
    let record_type = u16::from_ne_bytes([record[0], record[1]]);
    let pid = i32::from_ne_bytes(record[4..8].try_into().ok()?);
    let line = c_string(&record[8..40]);
    let account = c_string(&record[44..76]);
    let host = c_string(&record[76..332]);
    let observed = i32::from_ne_bytes(record[340..344].try_into().ok()?);
    if account.is_empty() || (record_type != 7 && !failed_source) {
        return None;
    }
    let observed_unix = if observed > 0 {
        observed as u64
    } else {
        collected_unix
    };
    Some(AuthenticationObservation {
        service: if failed_source { "btmp" } else { "wtmp" }.to_owned(),
        pid: (pid > 0).then_some(pid as u32),
        account,
        source_address: (!host.is_empty()).then_some(host),
        source_port: None,
        result: if failed_source { "failed" } else { "success" }.to_owned(),
        method: Some(if failed_source { "failed_login_record" } else { "wtmp_login" }.to_owned()),
        timestamp_label: observed_unix.to_string(),
        observed_unix,
        raw: format!(
            "utmp_record type={record_type} pid={pid} line={line} account={} host={} time={observed_unix}",
            c_string(&record[44..76]),
            c_string(&record[76..332])
        ),
        collected_unix,
    })
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_owned()
}

fn split_syslog_prefix(line: &str) -> Option<(&str, &str)> {
    if line.len() < 16 {
        return None;
    }
    let timestamp = line.get(..15)?;
    let mut parts = timestamp.split_whitespace();
    let month = parts.next()?;
    let day = parts.next()?.parse::<u8>().ok()?;
    let time = parts.next()?;
    if !matches!(
        month,
        "Jan"
            | "Feb"
            | "Mar"
            | "Apr"
            | "May"
            | "Jun"
            | "Jul"
            | "Aug"
            | "Sep"
            | "Oct"
            | "Nov"
            | "Dec"
    ) {
        return None;
    }
    if !(1..=31).contains(&day) {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour = time_parts.next()?.parse::<u8>().ok()?;
    let minute = time_parts.next()?.parse::<u8>().ok()?;
    let second = time_parts.next()?.parse::<u8>().ok()?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let remainder = line.get(16..)?.trim_start();
    Some((timestamp, remainder))
}

fn sanitize(value: &str) -> String {
    value
        .replace(['\r', '\n', '|'], " ")
        .chars()
        .take(240)
        .collect()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn ipv4_proc_address_is_decoded_in_host_order() {
        assert_eq!(parse_ipv4_proc("0100007F").unwrap(), "127.0.0.1");
        assert_eq!(parse_ipv4_proc("00000000").unwrap(), "0.0.0.0");
    }

    #[test]
    fn ipv6_proc_address_is_decoded() {
        assert_eq!(
            parse_ipv6_proc("00000000000000000000000001000000").unwrap(),
            "0000:0000:0000:0000:0000:0000:0000:0001"
        );
    }

    #[test]
    fn network_record_is_parsed_without_inventing_process_attribution() {
        let line = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0";
        let observation = parse_network_line(line, "tcp").unwrap();
        assert_eq!(observation.local_address, "127.0.0.1");
        assert_eq!(observation.local_port, 8080);
        assert_eq!(observation.state, "LISTEN");
        assert_eq!(observation.uid, Some(1000));
        assert_eq!(observation.inode, Some(12345));
        assert!(observation.raw.contains("0100007F:1F90"));
        assert!(observation.process_associations.is_empty());
    }

    #[test]
    fn unavailable_process_source_produces_a_monitoring_gap() {
        let collector = ProcessCollector::new(PathBuf::from("/definitely/not/a/proc/source"));
        let (observations, status) = collector.collect();
        assert!(observations.is_empty());
        assert_eq!(status.state, CollectorState::Unavailable);
        assert!(status.monitoring_gap.is_some());
        assert!(status.last_success_unix.is_none());
    }

    #[test]
    fn missing_network_sources_produce_a_monitoring_gap() {
        let collector = NetworkCollector::new(
            PathBuf::from("/definitely/not/a/tcp/source"),
            PathBuf::from("/definitely/not/a/tcp6/source"),
        );
        let (observations, status) = collector.collect_with_processes(&[]);
        assert!(observations.is_empty());
        assert_eq!(status.state, CollectorState::Unavailable);
        assert!(status.monitoring_gap.is_some());
    }

    #[test]
    fn sshd_authentication_lines_are_parsed_from_real_format() {
        let failed = "Dec 17 09:05:01 host sshd[123]: Failed password for alice from 192.0.2.10 port 2222 ssh2";
        let observation = parse_authentication_line(failed, 500).unwrap();
        assert_eq!(observation.account, "alice");
        assert_eq!(observation.result, "failed");
        assert_eq!(observation.source_address.as_deref(), Some("192.0.2.10"));
        assert_eq!(observation.source_port, Some(2222));
        let accepted = "Dec 17 09:06:01 host sshd[124]: Accepted publickey for alice from 192.0.2.10 port 2223 ssh2: RSA SHA256:abc";
        let observation = parse_authentication_line(accepted, 501).unwrap();
        assert_eq!(observation.result, "success");
        assert_eq!(observation.method.as_deref(), Some("publickey"));
    }

    #[test]
    fn native_utmp_records_are_parsed_without_external_tools() {
        let mut record = [0u8; 384];
        record[0..2].copy_from_slice(&7u16.to_ne_bytes());
        record[4..8].copy_from_slice(&123i32.to_ne_bytes());
        record[8..13].copy_from_slice(b"pts/0");
        record[44..49].copy_from_slice(b"alice");
        record[76..86].copy_from_slice(b"192.0.2.10");
        record[340..344].copy_from_slice(&1000i32.to_ne_bytes());
        let observation = parse_utmp_record(&record, false, 2000).unwrap();
        assert_eq!(observation.account, "alice");
        assert_eq!(observation.source_address.as_deref(), Some("192.0.2.10"));
        assert_eq!(observation.observed_unix, 1000);
        assert_eq!(observation.result, "success");
        let failed = parse_utmp_record(&record, true, 2000).unwrap();
        assert_eq!(failed.result, "failed");
        assert_eq!(failed.service, "btmp");
    }

    #[test]
    fn sshd_direct_log_format_without_syslog_prefix_is_parsed() {
        let line = "Failed password for invalid user demo_target from 127.0.0.1 port 51366 ssh2";
        let observation = parse_authentication_line(line, 500).unwrap();
        assert_eq!(observation.account, "demo_target");
        assert_eq!(observation.result, "invalid_user");
        assert_eq!(observation.source_address.as_deref(), Some("127.0.0.1"));
        assert_eq!(observation.timestamp_label, "unavailable");
    }

    #[test]
    fn direct_sshd_log_collector_parses_supported_lines_and_ignores_noise() {
        let root = std::env::temp_dir().join(format!(
            "tixsec-direct-auth-tail-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let path = root.join("auth-demo.log");
        fs::write(
            &path,
            "Server listening on 127.0.0.1 port 2222.\nConnection from 127.0.0.1 port 51366 on 127.0.0.1 port 2222 rdomain \"\"\nFailed password for invalid user demo_target from 127.0.0.1 port 51366 ssh2\n",
        )
        .unwrap();
        let mut collector = AuthenticationSourceProbe::new(vec![path]);
        let (observations, status) = collector.collect();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].account, "demo_target");
        assert_eq!(observations[0].result, "invalid_user");
        assert_eq!(observations[0].source_port, Some(51366));
        assert_eq!(status.state, CollectorState::Operational);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn invalid_user_line_is_not_double_counted_with_failed_password_line() {
        let root =
            std::env::temp_dir().join(format!("tixsec-auth-dedupe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let path = root.join("auth.log");
        fs::write(
            &path,
            "Dec 17 09:05:01 host sshd[1]: Invalid user alice from 192.0.2.10 port 22\nDec 17 09:05:01 host sshd[1]: Failed password for invalid user alice from 192.0.2.10 port 22 ssh2\n",
        )
        .unwrap();
        let mut collector = AuthenticationSourceProbe::new(vec![path.clone()]);
        let (observations, _) = collector.collect();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].account, "alice");
        assert_eq!(observations[0].method.as_deref(), Some("password"));

        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"Dec 17 09:05:02 host sshd[1]: Invalid user bob from 192.0.2.11 port 23\n")
            .unwrap();
        let (next, _) = collector.collect();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].account, "bob");
        assert!(next[0].method.is_none());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn authentication_tailer_reads_only_new_complete_lines() {
        let root =
            std::env::temp_dir().join(format!("tixsec-auth-tail-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let path = root.join("auth.log");
        fs::write(
            &path,
            "Dec 17 09:05:01 host sshd[1]: Failed password for alice from 192.0.2.10 port 22 ssh2\nDec 17 09:05:02 host sshd[1]: Failed password for alice from 192.0.2.10 port 23 ssh2\n",
        )
        .unwrap();
        let mut collector = AuthenticationSourceProbe::new(vec![path.clone()]);
        let (first, status) = collector.collect();
        assert_eq!(first.len(), 2);
        assert_eq!(status.observations, 2);
        assert!(status.monitoring_gap.is_some());
        let (second, _) = collector.collect();
        assert!(
            second.is_empty(),
            "unchanged log must not be ingested twice"
        );
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(
                b"Dec 17 09:05:03 host sshd[1]: Invalid user bob from 192.0.2.11 port 24\npartial",
            )
            .unwrap();
        let (third, _) = collector.collect();
        assert_eq!(third.len(), 1);
        assert_eq!(third[0].account, "bob");
        assert_eq!(third[0].result, "invalid_user");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn authentication_offsets_persist_across_probe_restarts() {
        let root =
            std::env::temp_dir().join(format!("tixsec-auth-offset-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let path = root.join("auth.log");
        let store = root.join("authentication.offsets");
        fs::write(
            &path,
            "Failed password for invalid user alice from 192.0.2.10 port 22 ssh2\n",
        )
        .unwrap();
        let mut first = AuthenticationSourceProbe::new(vec![path.clone()]);
        first.set_offset_store(store.clone());
        let (first_events, _) = first.collect();
        assert_eq!(first_events.len(), 1);
        drop(first);

        let mut second = AuthenticationSourceProbe::new(vec![path.clone()]);
        second.set_offset_store(store.clone());
        let (replayed, status) = second.collect();
        assert!(replayed.is_empty(), "persisted offsets must prevent replay");
        assert_eq!(status.state, CollectorState::Operational);

        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"Failed password for invalid user bob from 192.0.2.11 port 23 ssh2\n")
            .unwrap();
        let (third_events, _) = second.collect();
        assert_eq!(third_events.len(), 1);
        assert_eq!(third_events[0].account, "bob");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn collector_set_combines_real_test_sources_and_reports_partial_gaps() {
        let root =
            std::env::temp_dir().join(format!("tixsec-observation-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let process_dir = root.join("1");
        fs::create_dir_all(&process_dir).expect("test process directory must be created");
        let mut stat_fields = vec![
            "S", "0", "1", "1", "0", "-1", "0", "0", "0", "0", "0", "0", "0", "0", "0", "20", "0",
            "1", "0",
        ];
        stat_fields.push("123");
        fs::write(
            process_dir.join("stat"),
            format!("1 (test-process) {}\n", stat_fields.join(" ")),
        )
        .expect("test process stat must be written");
        fs::write(
            process_dir.join("status"),
            "Name:\ttest-process\nUid:\t1000\t1000\t1000\t1000\n",
        )
        .expect("test process status must be written");
        let tcp_path = root.join("tcp");
        fs::write(
            &tcp_path,
            "  sl  local_address rem_address   st tx_queue rx_queue tr:tm->when retrnsmt uid timeout inode\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345\n",
        )
        .expect("test network source must be written");
        let mut collector_set = CollectorSet::with_paths(
            root.clone(),
            tcp_path,
            root.join("missing-tcp6"),
            vec![root.join("missing-auth.log")],
        );
        let batch = collector_set.collect(100);
        assert_eq!(batch.processes.len(), 1);
        assert_eq!(batch.processes[0].pid, 1);
        assert_eq!(batch.processes[0].effective_uid, Some(1000));
        assert_eq!(batch.processes[0].start_time_ticks, 123);
        assert_eq!(batch.network.len(), 1);
        assert_eq!(batch.network[0].local_address, "127.0.0.1");
        let process = batch
            .collectors
            .iter()
            .find(|collector| collector.id == "process")
            .unwrap();
        assert_eq!(process.state, CollectorState::Operational);
        let network = batch
            .collectors
            .iter()
            .find(|collector| collector.id == "network")
            .unwrap();
        assert_eq!(network.state, CollectorState::Degraded);
        assert!(network.monitoring_gap.is_some());
        let authentication = batch
            .collectors
            .iter()
            .find(|collector| collector.id == "authentication")
            .unwrap();
        assert_eq!(authentication.state, CollectorState::Unavailable);
        assert!(authentication.monitoring_gap.is_some());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn collector_status_round_trips_through_health_line() {
        let status = CollectorStatus {
            id: "process".to_owned(),
            state: CollectorState::Degraded,
            source: "/proc".to_owned(),
            observations: 12,
            last_success_unix: Some(100),
            detail: "partial visibility".to_owned(),
            monitoring_gap: None,
        };
        let line = status.to_health_line();
        let parsed = CollectorStatus::parse_health_line(&line).unwrap().unwrap();
        assert_eq!(parsed.id, status.id);
        assert_eq!(parsed.state, status.state);
        assert_eq!(parsed.observations, status.observations);
        assert_eq!(parsed.last_success_unix, status.last_success_unix);
    }
}
