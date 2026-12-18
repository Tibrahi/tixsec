use crate::core::config::Config;
use crate::core::correlation::CorrelationEngine;
use crate::core::detection::RuleSet;
use crate::core::enforcement::EnforcementPolicy;
use crate::core::error::{Error, Result};
use crate::core::events::{EventInput, EventRecord, EventStore};
use crate::core::evidence::EvidenceChain;
use crate::core::network_policy::NetworkPolicy;
use crate::core::sha256::sha256_hex;
use std::fs;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct SelfTestResult {
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
    pub elapsed_ms: u128,
}

pub fn run_self_tests() -> Result<Vec<SelfTestResult>> {
    let root = temporary_root()?;
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root)
        .map_err(|error| Error::io("failed to create self-test root", error))?;
    let mut results = Vec::new();

    results.push(time_test("sha256-vectors", || {
        let empty = sha256_hex(b"");
        let abc = sha256_hex(b"abc");
        if empty == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            && abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        {
            Ok("official empty and abc vectors match".to_owned())
        } else {
            Err("official SHA-256 vectors did not match".to_owned())
        }
    }));

    results.push(time_test("sha256-throughput", || {
        let data = vec![0u8; 1_048_576];
        let hash = sha256_hex(&data);
        if hash.len() == 64 {
            Ok("1 MiB hashed successfully".to_owned())
        } else {
            Err("unexpected SHA-256 output length".to_owned())
        }
    }));

    results.push(time_test("configuration", || {
        let path = root.join("config/settings.conf");
        let config = Config::initialize(&path).map_err(|error| error.to_string())?;
        let loaded = Config::load(&path).map_err(|error| error.to_string())?;
        if config == loaded && loaded.validate().is_ok() {
            Ok("configuration round-trip and validation passed".to_owned())
        } else {
            Err("configuration round-trip failed".to_owned())
        }
    }));

    results.push(time_test("policy-validation", || {
        let network = NetworkPolicy::initialize(&root.join("config/network-policy.conf"))
            .map_err(|error| error.to_string())?;
        let rules = RuleSet::initialize(&root.join("config/rules.conf"))
            .map_err(|error| error.to_string())?;
        let enforcement = EnforcementPolicy::initialize(&root.join("config/enforcement.conf"))
            .map_err(|error| error.to_string())?;
        Ok(format!(
            "{} network rule(s), {} detection rule(s), enforcement policy version {}",
            network.rules.len(),
            rules.rules.len(),
            enforcement.version
        ))
    }));

    results.push(time_test("event-store-roundtrip", || {
        let path = root.join("events/events.log");
        let mut store = EventStore::open(&path).map_err(|error| error.to_string())?;
        for index in 1..=5 {
            store
                .append(test_input(index))
                .map_err(|error| error.to_string())?;
        }
        drop(store);
        let reopened = EventStore::open(&path).map_err(|error| error.to_string())?;
        let status = reopened.status();
        if status.valid && status.record_count == 5 && status.last_sequence == Some(5) {
            Ok("5 events survived reopen with valid sequence".to_owned())
        } else {
            Err("event store reopen validation failed".to_owned())
        }
    }));

    results.push(time_test("corruption-recovery", || {
        let path = root.join("recovery/events.log");
        let mut store = EventStore::open(&path).map_err(|error| error.to_string())?;
        store
            .append(test_input(1))
            .map_err(|error| error.to_string())?;
        drop(store);
        let original = fs::read_to_string(&path).map_err(|error| error.to_string())?;
        fs::write(&path, format!("{original}interrupted-partial-record"))
            .map_err(|error| error.to_string())?;
        let recovered = EventStore::open(&path).map_err(|error| error.to_string())?;
        if recovered.status().record_count == 1 && root.join("recovery/recovery").is_dir() {
            Ok("interrupted tail was preserved and recovered".to_owned())
        } else {
            Err("interrupted tail recovery failed".to_owned())
        }
    }));

    results.push(time_test("evidence-chain", || {
        let events_path = root.join("chain/events.log");
        let chain_path = root.join("chain/chain.log");
        let mut store = EventStore::open(&events_path).map_err(|error| error.to_string())?;
        for index in 1..=4 {
            store
                .append(test_input(index))
                .map_err(|error| error.to_string())?;
        }
        let records = store.read_all().map_err(|error| error.to_string())?;
        let chain = EvidenceChain::new(chain_path.clone());
        chain.sync(&records).map_err(|error| error.to_string())?;
        let report = chain.verify(&records).map_err(|error| error.to_string())?;
        if !report.valid() {
            return Err("fresh evidence chain did not verify".to_owned());
        }
        let original = fs::read_to_string(&chain_path).map_err(|error| error.to_string())?;
        let tampered = original.replace("sha256:", "sha256:00");
        fs::write(&chain_path, tampered).map_err(|error| error.to_string())?;
        if chain.verify(&records).is_err() {
            Ok("valid chain passed and tampered chain was rejected".to_owned())
        } else {
            Err("tampered evidence chain was not rejected".to_owned())
        }
    }));

    results.push(time_test("deterministic-detection", || {
        let rules = RuleSet::default();
        let records = vec![
            test_event(
                1,
                "authentication",
                "ssh_login_attempt",
                "failed",
                "account:alice",
            ),
            test_event(
                2,
                "authentication",
                "ssh_login_attempt",
                "failed",
                "account:alice",
            ),
            test_event(
                3,
                "authentication",
                "ssh_login_attempt",
                "invalid_user",
                "account:alice",
            ),
        ];
        let first = rules.evaluate(&records);
        let second = rules.evaluate(&records);
        if first == second && !first.is_empty() && first[0].evidence_event_ids.len() == 3 {
            Ok("identical rule inputs produced identical evidence-backed findings".to_owned())
        } else {
            Err("detection determinism or evidence validation failed".to_owned())
        }
    }));

    results.push(time_test("deterministic-correlation", || {
        let records = vec![
            test_event_with_process(
                1,
                "process_lifecycle",
                "process_discovered",
                "boot:b/pid:10/start:20",
                "/usr/bin/test",
            ),
            test_event_with_process(
                2,
                "network_snapshot",
                "connection_observed",
                "pid:10/start:20/exe:/usr/bin/test",
                "127.0.0.1:5000->127.0.0.1:443",
            ),
        ];
        let first = CorrelationEngine::correlate(&records);
        let second = CorrelationEngine::correlate(&records);
        if first == second
            && first
                .findings
                .iter()
                .any(|item| item.relation == "network_connection_to_process")
        {
            Ok("direct process-network correlation is deterministic".to_owned())
        } else {
            Err("correlation determinism validation failed".to_owned())
        }
    }));

    let _ = fs::remove_dir_all(&root);
    Ok(results)
}

fn temporary_root() -> Result<PathBuf> {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    Ok(std::env::temp_dir().join(format!("tixsec-selftest-{}-{unique}", std::process::id())))
}

fn time_test(
    name: &'static str,
    test: impl FnOnce() -> std::result::Result<String, String>,
) -> SelfTestResult {
    let started = Instant::now();
    match test() {
        Ok(detail) => SelfTestResult {
            name,
            passed: true,
            detail,
            elapsed_ms: started.elapsed().as_millis(),
        },
        Err(detail) => SelfTestResult {
            name,
            passed: false,
            detail,
            elapsed_ms: started.elapsed().as_millis(),
        },
    }
}

fn test_input(sequence: u64) -> EventInput {
    EventInput {
        category: "selftest".to_owned(),
        source: "selftest".to_owned(),
        observed_unix: 100 + sequence,
        collected_unix: 100 + sequence,
        quality: "selftest_fixture".to_owned(),
        actor: "selftest".to_owned(),
        process: "selftest".to_owned(),
        resource: "selftest".to_owned(),
        operation: "selftest_record".to_owned(),
        result: "observed".to_owned(),
        original: format!("selftest sequence {sequence}"),
    }
}

fn test_event(
    sequence: u64,
    category: &str,
    operation: &str,
    result: &str,
    actor: &str,
) -> EventRecord {
    EventRecord {
        sequence,
        event_id: format!("tixsec-event-{sequence:020}"),
        category: category.to_owned(),
        source: "selftest".to_owned(),
        observed_unix: 100 + sequence,
        collected_unix: 100 + sequence,
        quality: "selftest".to_owned(),
        actor: actor.to_owned(),
        process: "unavailable".to_owned(),
        resource: "selftest".to_owned(),
        operation: operation.to_owned(),
        result: result.to_owned(),
        original: "selftest".to_owned(),
        integrity: "test".to_owned(),
    }
}

fn test_event_with_process(
    sequence: u64,
    category: &str,
    operation: &str,
    process: &str,
    resource: &str,
) -> EventRecord {
    EventRecord {
        sequence,
        event_id: format!("tixsec-event-{sequence:020}"),
        category: category.to_owned(),
        source: "selftest".to_owned(),
        observed_unix: 100 + sequence,
        collected_unix: 100 + sequence,
        quality: "selftest".to_owned(),
        actor: "unavailable".to_owned(),
        process: process.to_owned(),
        resource: resource.to_owned(),
        operation: operation.to_owned(),
        result: "observed".to_owned(),
        original: "selftest".to_owned(),
        integrity: "test".to_owned(),
    }
}
