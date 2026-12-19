use crate::core::error::{Error, Result};
use crate::core::storage::current_effective_uid;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SYSTEMD_DESTINATION: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_INTERFACE: &str = "org.freedesktop.systemd1.Manager";
const DBUS_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub struct DbusReply {
    pub message_type: u8,
    pub error_name: Option<String>,
    pub signature: Option<String>,
    pub body: Vec<u8>,
}

impl DbusReply {
    pub fn ensure_ok(self, operation: &str) -> Result<()> {
        if self.message_type == 2 {
            return Ok(());
        }
        if self.message_type == 3 {
            let detail = self
                .body_string()
                .unwrap_or_else(|| "no error detail".to_owned());
            return Err(Error::lifecycle(format!(
                "{operation} failed: {} ({detail})",
                self.error_name
                    .unwrap_or_else(|| "unknown D-Bus error".to_owned())
            )));
        }
        Err(Error::lifecycle(format!(
            "{operation} returned an unexpected D-Bus message type {}",
            self.message_type
        )))
    }

    fn body_string(&self) -> Option<String> {
        if self.signature.as_deref() != Some("s") || self.body.len() < 4 {
            return None;
        }
        let length = u32::from_le_bytes(self.body[0..4].try_into().ok()?) as usize;
        let mut end = 4usize.checked_add(length)?;
        if end < self.body.len() && self.body[end] == 0 {
            end += 1;
        }
        if end > self.body.len() {
            return None;
        }
        String::from_utf8(self.body[4..end].to_vec()).ok()
    }
}

pub struct SystemdClient {
    stream: UnixStream,
    serial: u32,
}

impl SystemdClient {
    pub fn connect_private() -> Result<Self> {
        Self::ensure_available()?;
        Self::connect(Path::new("/run/systemd/private"))
    }

    pub fn connect_system() -> Result<Self> {
        Self::ensure_available()?;
        let socket_path = Path::new("/run/dbus/system_bus_socket");
        if !socket_path.exists() {
            return Err(Error::lifecycle(format!(
                "system D-Bus socket is unavailable: {} is missing",
                socket_path.display()
            )));
        }
        let mut client = Self::connect(socket_path)?;
        client.hello()?;
        Ok(client)
    }

    pub fn connect_manager() -> Result<Self> {
        match Self::connect_system() {
            Ok(client) => Ok(client),
            Err(system_error) => match Self::connect_private() {
                Ok(client) => Ok(client),
                Err(private_error) => Err(Error::lifecycle(format!(
                    "failed to connect to systemd manager; system bus error: {system_error}; private socket error: {private_error}"
                ))),
            },
        }
    }

    pub fn ensure_available() -> Result<()> {
        verify_systemd_manager(
            Path::new("/run/systemd/system"),
            Path::new("/run/systemd/private"),
            std::fs::read_to_string("/proc/1/comm").ok().as_deref(),
        )
    }

    fn connect(socket_path: &Path) -> Result<Self> {
        if !socket_path.exists() {
            return Err(Error::lifecycle(format!(
                "D-Bus socket is unavailable: {} is missing",
                socket_path.display()
            )));
        }
        let mut stream = UnixStream::connect(socket_path).map_err(|error| {
            Error::io(
                format!(
                    "failed to connect to D-Bus socket {}",
                    socket_path.display()
                ),
                error,
            )
        })?;
        stream
            .set_read_timeout(Some(DBUS_TIMEOUT))
            .map_err(|error| Error::io("failed to set systemd response timeout", error))?;
        stream
            .set_write_timeout(Some(DBUS_TIMEOUT))
            .map_err(|error| Error::io("failed to set systemd request timeout", error))?;
        authenticate(&mut stream)?;
        Ok(SystemdClient { stream, serial: 1 })
    }

    pub fn hello(&mut self) -> Result<()> {
        self.call_target(
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "org.freedesktop.DBus",
            "Hello",
            "",
            Vec::new(),
        )?
        .ensure_ok("D-Bus Hello")
    }

    #[cfg(test)]
    pub fn list_units(&mut self) -> Result<()> {
        self.call("ListUnits", "", Vec::new())?
            .ensure_ok("systemd ListUnits")
    }

    pub fn reload_no_reply(&mut self) -> Result<()> {
        let serial = self.serial;
        self.serial = self
            .serial
            .checked_add(1)
            .ok_or_else(|| Error::lifecycle("systemd D-Bus serial counter exhausted"))?;
        let message = encode_method_call_with_flags(
            serial,
            SYSTEMD_PATH,
            SYSTEMD_DESTINATION,
            SYSTEMD_INTERFACE,
            "Reload",
            "",
            &[],
            1,
        );
        self.stream
            .write_all(&message)
            .map_err(|error| Error::io("failed to send systemd D-Bus request", error))
    }

    pub fn reload_manager(&mut self) -> Result<()> {
        self.call("Reload", "", Vec::new())?
            .ensure_ok("systemd manager reload")
    }

    pub fn reset_failed_unit(&mut self, unit: &str) -> Result<()> {
        self.call("ResetFailedUnit", "s", encode_strings(&[unit]))?
            .ensure_ok("systemd failed-unit reset")
    }

    pub fn stop_unit(&mut self, unit: &str) -> Result<()> {
        let body = encode_strings(&[unit, "replace"]);
        self.call("StopUnit", "ss", body)?
            .ensure_ok("systemd unit stop")
    }

    #[cfg(test)]
    pub fn start_unit(&mut self, unit: &str) -> Result<()> {
        let body = encode_strings(&[unit, "replace"]);
        self.call("StartUnit", "ss", body)?
            .ensure_ok("systemd unit start")
    }

    pub fn reload_or_restart_unit(&mut self, unit: &str) -> Result<()> {
        let body = encode_strings(&[unit, "replace"]);
        self.call("ReloadOrRestartUnit", "ss", body)?
            .ensure_ok("systemd unit reload-or-restart")
    }

    fn call(&mut self, member: &str, body_signature: &str, body: Vec<u8>) -> Result<DbusReply> {
        self.call_target(
            SYSTEMD_PATH,
            SYSTEMD_DESTINATION,
            SYSTEMD_INTERFACE,
            member,
            body_signature,
            body,
        )
    }

    fn call_target(
        &mut self,
        path: &str,
        destination: &str,
        interface: &str,
        member: &str,
        body_signature: &str,
        body: Vec<u8>,
    ) -> Result<DbusReply> {
        let serial = self.serial;
        self.serial = self
            .serial
            .checked_add(1)
            .ok_or_else(|| Error::lifecycle("systemd D-Bus serial counter exhausted"))?;
        let message = encode_method_call(
            serial,
            path,
            destination,
            interface,
            member,
            body_signature,
            &body,
        );
        self.stream
            .write_all(&message)
            .map_err(|error| Error::io("failed to send systemd D-Bus request", error))?;
        self.read_reply(serial, member)
    }

    fn read_reply(&mut self, expected_serial: u32, operation: &str) -> Result<DbusReply> {
        loop {
            let mut header = [0u8; 16];
            read_exact(&mut self.stream, &mut header, operation)?;
            if header[0] != b'l' {
                return Err(Error::lifecycle(
                    "systemd returned an unsupported D-Bus byte order",
                ));
            }
            if header[3] != 1 {
                return Err(Error::lifecycle(
                    "systemd returned an unsupported D-Bus protocol version",
                ));
            }
            let body_length = u32::from_le_bytes(
                header[4..8]
                    .try_into()
                    .map_err(|_| Error::lifecycle("invalid D-Bus body length"))?,
            ) as usize;
            let fields_length = u32::from_le_bytes(
                header[12..16]
                    .try_into()
                    .map_err(|_| Error::lifecycle("invalid D-Bus header length"))?,
            ) as usize;
            let header_padding_length = padding_to_8(16 + fields_length);
            let mut header_fields = vec![0u8; fields_length];
            read_exact(&mut self.stream, &mut header_fields, operation)?;
            let mut header_padding = vec![0u8; header_padding_length];
            read_exact(&mut self.stream, &mut header_padding, operation)?;
            let mut body = vec![0u8; body_length];
            read_exact(&mut self.stream, &mut body, operation)?;
            let fields = parse_header_fields(&header_fields)?;

            // D-Bus may deliver asynchronous signals (for example NameAcquired)
            // before the matching method reply. Signals do not carry a reply serial.
            if header[1] == 4 {
                continue;
            }
            let reply_serial = fields.reply_serial.ok_or_else(|| {
                Error::lifecycle("systemd D-Bus reply is missing its reply serial")
            })?;
            if reply_serial != expected_serial {
                continue;
            }
            return Ok(DbusReply {
                message_type: header[1],
                error_name: fields.error_name,
                signature: fields.signature,
                body,
            });
        }
    }
}

fn verify_systemd_manager(
    system_dir: &Path,
    socket_path: &Path,
    pid1_comm: Option<&str>,
) -> Result<()> {
    if !system_dir.is_dir() {
        return Err(Error::lifecycle(format!(
            "systemd is not the active service manager: {} is missing",
            system_dir.display()
        )));
    }
    if !socket_path.exists() {
        return Err(Error::lifecycle(format!(
            "systemd private D-Bus socket is unavailable: {} is missing",
            socket_path.display()
        )));
    }
    if let Some(comm) = pid1_comm {
        let comm = comm.trim();
        if !comm.is_empty() && comm != "systemd" {
            return Err(Error::lifecycle(format!(
                "PID 1 is '{comm}', not systemd; native service management requires systemd as PID 1"
            )));
        }
    }
    Ok(())
}

pub(crate) fn authenticate(stream: &mut UnixStream) -> Result<()> {
    let uid = current_effective_uid()?.ok_or_else(|| {
        Error::permission("unable to determine effective UID for systemd authentication")
    })?;
    let mut line = String::from("\0AUTH EXTERNAL ");
    line.push_str(&hex_encode(&uid.to_string().as_bytes()));
    line.push_str("\r\n");
    stream
        .write_all(line.as_bytes())
        .map_err(|error| Error::io("failed to begin systemd authentication", error))?;
    let response = read_line(stream)?;
    if !response.starts_with("OK ") {
        return Err(Error::permission(format!(
            "systemd EXTERNAL authentication failed: {response}"
        )));
    }
    stream
        .write_all(b"BEGIN\r\n")
        .map_err(|error| Error::io("failed to complete systemd authentication", error))?;
    Ok(())
}

fn read_line(stream: &mut UnixStream) -> Result<String> {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .map_err(|error| Error::io("failed to read systemd authentication response", error))?;
        if byte[0] == b'\n' {
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            break;
        }
        bytes.push(byte[0]);
        if bytes.len() > 256 {
            return Err(Error::lifecycle(
                "systemd authentication response is too long",
            ));
        }
    }
    String::from_utf8(bytes)
        .map_err(|_| Error::lifecycle("systemd authentication response is not valid UTF-8"))
}

pub(crate) fn read_exact(
    stream: &mut UnixStream,
    buffer: &mut [u8],
    operation: &str,
) -> Result<()> {
    stream
        .read_exact(buffer)
        .map_err(|error| map_read_error(error, operation))
}

fn map_read_error(error: std::io::Error, operation: &str) -> Error {
    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
        Error::lifecycle(format!(
            "systemd D-Bus response timed out after {} seconds during {operation}",
            DBUS_TIMEOUT.as_secs()
        ))
    } else {
        Error::io("failed to read systemd D-Bus response", error)
    }
}

pub fn encode_method_call(
    serial: u32,
    path: &str,
    destination: &str,
    interface: &str,
    member: &str,
    body_signature: &str,
    body: &[u8],
) -> Vec<u8> {
    encode_method_call_with_flags(
        serial,
        path,
        destination,
        interface,
        member,
        body_signature,
        body,
        0,
    )
}

fn encode_method_call_with_flags(
    serial: u32,
    path: &str,
    destination: &str,
    interface: &str,
    member: &str,
    body_signature: &str,
    body: &[u8],
    flags: u8,
) -> Vec<u8> {
    let mut fields = Vec::new();
    align(&mut fields, 8);
    fields.extend(header_string_field(1, "o", path));
    align(&mut fields, 8);
    fields.extend(header_string_field(2, "s", interface));
    align(&mut fields, 8);
    fields.extend(header_string_field(3, "s", member));
    align(&mut fields, 8);
    fields.extend(header_string_field(6, "s", destination));
    align(&mut fields, 8);
    fields.extend(header_signature_field(8, body_signature));

    let body_length = body.len() as u32;
    let mut message = Vec::new();
    message.extend_from_slice(&[b'l', 1, flags, 1]);
    message.extend_from_slice(&body_length.to_le_bytes());
    message.extend_from_slice(&serial.to_le_bytes());
    message.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    message.extend_from_slice(&fields);
    align(&mut message, 8);
    message.extend_from_slice(body);
    message
}

#[cfg(test)]
fn encode_method_return(reply_serial: u32, body_signature: &str, body: Vec<u8>) -> Vec<u8> {
    let mut fields = Vec::new();
    align(&mut fields, 8);
    fields.extend(header_uint_field(5, reply_serial));
    if !body_signature.is_empty() {
        align(&mut fields, 8);
        fields.extend(header_signature_field(8, body_signature));
    }
    let body_length = body.len() as u32;
    let mut message = Vec::new();
    message.extend_from_slice(&[b'l', 2, 1, 1]);
    message.extend_from_slice(&body_length.to_le_bytes());
    message.extend_from_slice(&1u32.to_le_bytes());
    message.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    message.extend_from_slice(&fields);
    align(&mut message, 8);
    message.extend_from_slice(&body);
    message
}

#[cfg(test)]
fn header_uint_field(code: u8, value: u32) -> Vec<u8> {
    let mut field = Vec::new();
    field.push(code);
    field.extend(encode_signature("u"));
    align(&mut field, 4);
    field.extend_from_slice(&value.to_le_bytes());
    field
}

fn header_string_field(code: u8, signature: &str, value: &str) -> Vec<u8> {
    let mut field = Vec::new();
    field.push(code);
    field.extend(encode_signature(signature));
    align(&mut field, 4);
    field.extend(encode_string(value));
    field
}

fn header_signature_field(code: u8, value: &str) -> Vec<u8> {
    let mut field = Vec::new();
    field.push(code);
    field.extend(encode_signature("g"));
    field.extend(encode_signature(value));
    field
}

fn encode_signature(signature: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(signature.len() + 2);
    bytes.push(signature.len() as u8);
    bytes.extend_from_slice(signature.as_bytes());
    bytes.push(0);
    bytes
}

fn encode_string(value: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(value.len() + 5);
    bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
    bytes
}

pub(crate) fn encode_strings(values: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    for value in values {
        align(&mut body, 4);
        body.extend(encode_string(value));
    }
    body
}

pub(crate) fn parse_header_fields(bytes: &[u8]) -> Result<HeaderFields> {
    let mut fields = HeaderFields::default();
    let mut offset = 0usize;
    while offset < bytes.len() {
        offset = aligned_offset(offset, 8);
        if offset >= bytes.len() {
            break;
        }
        let code = *bytes
            .get(offset)
            .ok_or_else(|| Error::lifecycle("D-Bus header field code is missing"))?;
        offset += 1;
        let signature_length = *bytes
            .get(offset)
            .ok_or_else(|| Error::lifecycle("D-Bus header signature length is missing"))?
            as usize;
        offset += 1;
        let signature_start = offset;
        offset = offset
            .checked_add(signature_length)
            .ok_or_else(|| Error::lifecycle("D-Bus header signature is invalid"))?;
        let signature_bytes = bytes
            .get(signature_start..offset)
            .ok_or_else(|| Error::lifecycle("D-Bus header signature is truncated"))?;
        let signature = std::str::from_utf8(signature_bytes)
            .map_err(|_| Error::lifecycle("D-Bus header signature is not UTF-8"))?;
        if bytes.get(offset).copied() != Some(0) {
            return Err(Error::lifecycle(
                "D-Bus header signature is not null-terminated",
            ));
        }
        offset += 1;
        match signature {
            "s" | "o" => {
                offset = aligned_offset(offset, 4);
                let value = decode_string_at(bytes, offset)?;
                let value_length = value.len();
                match code {
                    1 => fields.path = Some(value),
                    2 => fields.interface = Some(value),
                    3 => fields.member = Some(value),
                    4 => fields.error_name = Some(value),
                    6 => fields.destination = Some(value),
                    7 => fields.sender = Some(value),
                    _ => {}
                }
                offset += 4 + value_length + 1;
                offset = aligned_offset(offset, 4);
            }
            "g" => {
                let value_length = *bytes
                    .get(offset)
                    .ok_or_else(|| Error::lifecycle("D-Bus signature value length is missing"))?
                    as usize;
                offset += 1;
                let start = offset;
                offset = offset
                    .checked_add(value_length)
                    .ok_or_else(|| Error::lifecycle("D-Bus signature value is invalid"))?;
                let value = bytes
                    .get(start..offset)
                    .ok_or_else(|| Error::lifecycle("D-Bus signature value is truncated"))?;
                let signature_value = String::from_utf8(value.to_vec())
                    .map_err(|_| Error::lifecycle("D-Bus signature value is not UTF-8"))?;
                if code == 8 {
                    fields.signature = Some(signature_value);
                }
                if bytes.get(offset).copied() != Some(0) {
                    return Err(Error::lifecycle(
                        "D-Bus signature value is not null-terminated",
                    ));
                }
                offset += 1;
            }
            "u" => {
                offset = aligned_offset(offset, 4);
                let raw = bytes
                    .get(offset..offset + 4)
                    .and_then(|slice| slice.try_into().ok())
                    .ok_or_else(|| Error::lifecycle("D-Bus uint32 value is truncated"))?;
                if code == 5 {
                    fields.reply_serial = Some(u32::from_le_bytes(raw));
                }
                offset += 4;
            }
            _ => {
                return Err(Error::lifecycle(format!(
                    "unsupported D-Bus header signature '{signature}'"
                )))
            }
        }
    }
    Ok(fields)
}

fn decode_string_at(bytes: &[u8], offset: usize) -> Result<String> {
    let raw_length = bytes
        .get(offset..offset + 4)
        .and_then(|slice| slice.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| Error::lifecycle("D-Bus string length is truncated"))?
        as usize;
    let start = offset + 4;
    let end = start
        .checked_add(raw_length)
        .ok_or_else(|| Error::lifecycle("D-Bus string length is invalid"))?;
    if bytes.get(end).copied() != Some(0) {
        return Err(Error::lifecycle("D-Bus string is not null-terminated"));
    }
    let value = bytes
        .get(start..end)
        .ok_or_else(|| Error::lifecycle("D-Bus string is truncated"))?;
    String::from_utf8(value.to_vec())
        .map_err(|_| Error::lifecycle("D-Bus string is not valid UTF-8"))
}

#[derive(Default)]
pub(crate) struct HeaderFields {
    pub(crate) reply_serial: Option<u32>,
    pub(crate) error_name: Option<String>,
    pub(crate) destination: Option<String>,
    pub(crate) signature: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) interface: Option<String>,
    pub(crate) member: Option<String>,
    pub(crate) sender: Option<String>,
}

pub(crate) fn aligned_offset(offset: usize, alignment: usize) -> usize {
    offset.div_ceil(alignment) * alignment
}

pub(crate) fn padding_to_8(length: usize) -> usize {
    (8 - (length % 8)) % 8
}

fn align(bytes: &mut Vec<u8>, alignment: usize) {
    while bytes.len() % alignment != 0 {
        bytes.push(0);
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

#[allow(dead_code)]
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_call_encoding_is_deterministic_and_aligned() {
        let first = encode_method_call(
            7,
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartUnit",
            "ss",
            &encode_strings(&["tixsec-sentinel.service", "replace"]),
        );
        let second = encode_method_call(
            7,
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartUnit",
            "ss",
            &encode_strings(&["tixsec-sentinel.service", "replace"]),
        );
        assert_eq!(first, second);
        assert_eq!(first.len() % 8, 0);
        let hello = encode_method_call(
            1,
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "org.freedesktop.DBus",
            "Hello",
            "",
            &[],
        );
        println!(
            "HELLO_HEX={}",
            hello
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        assert!(first
            .windows(10)
            .any(|window| window == b"StartUnit\0".as_slice()));
        let reset_failed = encode_method_call(
            8,
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1",
            "org.freedesktop.systemd1.Manager",
            "ResetFailedUnit",
            "s",
            &encode_strings(&["tixsec-sentinel.service"]),
        );
        assert!(reset_failed
            .windows(16)
            .any(|window| window == b"ResetFailedUnit\0".as_slice()));
    }

    #[ignore = "this sandbox denies local Unix socket creation; run outside the sandbox to validate the wire protocol"]
    #[test]
    fn client_authenticates_and_receives_a_native_dbus_reply() {
        let path = std::env::temp_dir().join(format!(
            "tixsec-dbus-test-{}-{}.socket",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        let listener =
            std::os::unix::net::UnixListener::bind(&path).expect("test D-Bus socket must bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("test D-Bus client must connect");
            let initial = read_line(&mut stream).expect("test server must read authentication");
            assert!(initial.starts_with("AUTH EXTERNAL ") || initial.starts_with('\u{0}'));
            stream
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .expect("test server must accept authentication");
            let mut begin = [0u8; 7];
            stream
                .read_exact(&mut begin)
                .expect("test server must read BEGIN");
            assert_eq!(&begin, b"BEGIN\r\n");

            let mut header = [0u8; 16];
            stream
                .read_exact(&mut header)
                .expect("test server must read message header");
            assert_eq!(header[0], b'l');
            assert_eq!(header[1], 1);
            let body_length =
                u32::from_le_bytes(header[4..8].try_into().expect("body length")) as usize;
            let fields_length =
                u32::from_le_bytes(header[12..16].try_into().expect("field length")) as usize;
            let padding = (8 - ((16 + fields_length) % 8)) % 8;
            let mut remainder = vec![0u8; fields_length + padding + body_length];
            stream
                .read_exact(&mut remainder)
                .expect("test server must read message remainder");
            let mut complete = header.to_vec();
            complete.extend_from_slice(&remainder);
            assert!(complete
                .windows(10)
                .any(|window| window == b"StartUnit\0".as_slice()));

            let reply = encode_method_return(1, "", Vec::new());
            stream
                .write_all(&reply)
                .expect("test server must send D-Bus reply");
        });
        let mut client =
            SystemdClient::connect(&path).expect("client must connect to test D-Bus socket");
        client
            .start_unit("tixsec-sentinel.service")
            .expect("native D-Bus call must succeed");
        server.join().expect("test D-Bus server must complete");
        let _ = std::fs::remove_file(path);
    }

    #[ignore = "requires a running local systemd/D-Bus environment"]
    #[test]
    fn real_system_bus_can_query_systemd_read_only() {
        let mut client =
            SystemdClient::connect_system().expect("local D-Bus system socket must be available");
        client
            .list_units()
            .expect("read-only systemd ListUnits must succeed");
    }

    #[ignore = "requires a running local systemd/D-Bus environment"]
    #[test]
    fn real_system_bus_reload_or_restart_replies() {
        let mut client =
            SystemdClient::connect_system().expect("local D-Bus system socket must be available");
        let error = client
            .reload_or_restart_unit("tixsec-nonexistent-test.service")
            .expect_err("missing unit must return a D-Bus error reply");
        assert!(error.to_string().contains("reload-or-restart"));
    }

    #[ignore = "requires a running local systemd/D-Bus environment"]
    #[test]
    fn real_manager_connection_reload_or_restart_replies() {
        let mut client =
            SystemdClient::connect_manager().expect("systemd manager connection must succeed");
        let error = client
            .reload_or_restart_unit("tixsec-nonexistent-test.service")
            .expect_err("missing unit must return a D-Bus error reply");
        assert!(error.to_string().contains("reload-or-restart"));
    }

    #[ignore = "requires an accessible user systemd private socket"]
    #[test]
    fn real_user_systemd_private_list_units_returns_reply() {
        let uid = current_effective_uid()
            .expect("uid must be readable")
            .expect("uid must be present");
        let path = Path::new("/run/user")
            .join(uid.to_string())
            .join("systemd/private");
        let mut client =
            SystemdClient::connect(&path).expect("user systemd private socket must connect");
        client
            .list_units()
            .expect("user systemd ListUnits must reply");
    }

    #[ignore = "requires an accessible user systemd private socket"]
    #[test]
    fn real_user_systemd_private_reload_or_restart_replies() {
        let uid = current_effective_uid()
            .expect("uid must be readable")
            .expect("uid must be present");
        let path = Path::new("/run/user")
            .join(uid.to_string())
            .join("systemd/private");
        let mut client =
            SystemdClient::connect(&path).expect("user systemd private socket must connect");
        let error = client
            .reload_or_restart_unit("tixsec-nonexistent-test.service")
            .expect_err("missing unit must return a D-Bus error reply");
        assert!(error.to_string().contains("reload-or-restart"));
    }

    #[ignore = "requires TIXSEC_TEST_RELOAD_UNIT to name a running user unit"]
    #[test]
    fn real_user_systemd_private_reload_or_restart_restarts_running_unit() {
        let unit =
            std::env::var("TIXSEC_TEST_RELOAD_UNIT").expect("TIXSEC_TEST_RELOAD_UNIT must be set");
        let uid = current_effective_uid()
            .expect("uid must be readable")
            .expect("uid must be present");
        let path = Path::new("/run/user")
            .join(uid.to_string())
            .join("systemd/private");
        let mut client =
            SystemdClient::connect(&path).expect("user systemd private socket must connect");
        client
            .reload_or_restart_unit(&unit)
            .expect("running user unit must reload and restart");
    }

    #[test]
    fn systemd_string_body_is_aligned() {
        let body = encode_strings(&["tixsec-sentinel.service", "replace"]);
        assert_eq!(body.len() % 4, 0);
    }

    #[test]
    fn systemd_availability_check_reports_exact_cause() {
        let root = std::env::temp_dir().join(format!(
            "tixsec-systemd-check-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        let system_dir = root.join("system");
        let socket_path = root.join("private");
        assert!(
            verify_systemd_manager(&system_dir, &socket_path, Some("systemd\n"))
                .expect_err("missing system directory must fail")
                .to_string()
                .contains("not the active service manager")
        );
        std::fs::create_dir_all(&system_dir).expect("test system directory must exist");
        assert!(
            verify_systemd_manager(&system_dir, &socket_path, Some("systemd\n"))
                .expect_err("missing private socket must fail")
                .to_string()
                .contains("private D-Bus socket is unavailable")
        );
        std::fs::write(&socket_path, b"").expect("test socket marker must exist");
        assert!(
            verify_systemd_manager(&system_dir, &socket_path, Some("init\n"))
                .expect_err("non-systemd PID 1 must fail")
                .to_string()
                .contains("PID 1 is 'init', not systemd")
        );
        verify_systemd_manager(&system_dir, &socket_path, Some("systemd\n"))
            .expect("valid systemd manager must pass");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[ignore = "requires a running local systemd manager"]
    #[test]
    fn real_systemd_manager_is_available() {
        SystemdClient::ensure_available().expect("live systemd manager must be detected");
    }

    #[test]
    fn dbus_read_timeout_is_reported_with_operation_and_limit() {
        let error = map_read_error(std::io::Error::from(ErrorKind::WouldBlock), "Reload");
        let text = error.to_string();
        assert!(text.contains("timed out after 30 seconds during Reload"));
    }
}
