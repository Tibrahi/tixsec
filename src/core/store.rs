use crate::core::error::{Error, Result};
use crate::core::sha256::sha256_hex;
use crate::core::storage::write_atomic_with_mode;
use std::fs;
use std::path::Path;

fn escape_field(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '\t' => output.push_str("\\t"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            other => output.push(other),
        }
    }
    output
}

fn unescape_field(value: &str) -> String {
    let mut output = String::new();
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            output.push(character);
            continue;
        }
        match characters.next() {
            Some('t') => output.push('\t'),
            Some('n') => output.push('\n'),
            Some('r') => output.push('\r'),
            Some('\\') => output.push('\\'),
            Some(other) => {
                output.push('\\');
                output.push(other);
            }
            None => output.push('\\'),
        }
    }
    output
}

pub fn render_record_line(format: &str, fields: &[String]) -> String {
    let mut parts = Vec::with_capacity(fields.len() + 2);
    parts.push(format.to_owned());
    parts.extend(fields.iter().map(|field| escape_field(field)));
    let payload = parts.join("\t");
    let integrity = format!("sha256:{}", sha256_hex(payload.as_bytes()));
    format!("{payload}\t{integrity}")
}

pub fn write_integrity_store(path: &Path, format: &str, records: &[Vec<String>]) -> Result<()> {
    let mut output = String::new();
    for fields in records {
        output.push_str(&render_record_line(format, fields));
        output.push('\n');
    }
    write_atomic_with_mode(path, &output, 0o600)
}

pub fn read_integrity_store(path: &Path, format: &str) -> Result<Vec<Vec<String>>> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let mut records = Vec::new();
            for (index, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() < 3 {
                    return Err(Error::storage(format!(
                        "{} line {} is truncated",
                        path.display(),
                        index + 1
                    )));
                }
                if parts[0] != format {
                    return Err(Error::storage(format!(
                        "{} line {} has an unsupported format",
                        path.display(),
                        index + 1
                    )));
                }
                let integrity = parts[parts.len() - 1];
                let payload = parts[..parts.len() - 1].join("\t");
                let expected = format!("sha256:{}", sha256_hex(payload.as_bytes()));
                if integrity != expected {
                    return Err(Error::storage(format!(
                        "{} line {} integrity checksum mismatch",
                        path.display(),
                        index + 1
                    )));
                }
                records.push(
                    parts[1..parts.len() - 1]
                        .iter()
                        .map(|field| unescape_field(field))
                        .collect(),
                );
            }
            Ok(records)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(Error::io("failed to read local integrity store", error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integrity_store_round_trips_and_detects_tampering() {
        let path = std::env::temp_dir().join(format!(
            "tixsec-store-test-{}-{}.log",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let records = vec![
            vec!["alpha".to_owned(), "with\ttab".to_owned()],
            vec!["beta".to_owned(), "value".to_owned()],
        ];
        write_integrity_for_test(&path, &records);
        let loaded = read_integrity_store(&path, "tixsec-test-store-v1").unwrap();
        assert_eq!(loaded, records);
        let text = fs::read_to_string(&path).unwrap();
        let tampered = text.replace("beta", "evil");
        fs::write(&path, tampered).unwrap();
        assert!(read_integrity_store(&path, "tixsec-test-store-v1").is_err());
        let _ = fs::remove_file(&path);
    }

    fn write_integrity_for_test(path: &Path, records: &[Vec<String>]) {
        write_integrity_store(path, "tixsec-test-store-v1", records).unwrap();
    }
}
