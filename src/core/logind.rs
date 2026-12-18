use crate::core::dbus::{
    aligned_offset, authenticate, encode_method_call, encode_strings, padding_to_8,
    parse_header_fields,
};
use crate::core::error::{Error, Result};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

const SYSTEM_BUS_SOCKET: &str = "/run/dbus/system_bus_socket";
const DBUS_DESTINATION: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_INTERFACE: &str = "org.freedesktop.DBus";
const LOGIND_MANAGER_INTERFACE: &str = "org.freedesktop.login1.Manager";
const LOGIND_SESSION_INTERFACE: &str = "org.freedesktop.login1.Session";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleSignal {
    SuspendPreparing,
    Resumed,
    SessionLocked,
    SessionUnlocked,
}

pub struct LogindMonitor {
    stream: UnixStream,
    serial: u32,
    buffer: Vec<u8>,
}

impl LogindMonitor {
    pub fn connect() -> Result<Self> {
        let path = Path::new(SYSTEM_BUS_SOCKET);
        if !path.exists() {
            return Err(Error::lifecycle(
                "D-Bus system bus socket is unavailable; logind lifecycle signals are not visible",
            ));
        }
        let mut stream = UnixStream::connect(path)
            .map_err(|error| Error::io("failed to connect to the D-Bus system bus", error))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|error| Error::io("failed to set D-Bus read timeout", error))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .map_err(|error| Error::io("failed to set D-Bus write timeout", error))?;
        authenticate(&mut stream)?;
        let mut monitor = LogindMonitor {
            stream,
            serial: 1,
            buffer: Vec::new(),
        };
        monitor.call_hello()?;
        monitor.add_match(
            "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'",
        )?;
        monitor
            .add_match("type='signal',interface='org.freedesktop.login1.Session',member='Lock'")?;
        monitor.add_match(
            "type='signal',interface='org.freedesktop.login1.Session',member='Unlock'",
        )?;
        monitor
            .stream
            .set_read_timeout(Some(Duration::from_millis(25)))
            .map_err(|error| Error::io("failed to set D-Bus poll timeout", error))?;
        Ok(monitor)
    }

    fn call_hello(&mut self) -> Result<()> {
        let serial = self.next_serial()?;
        let message = encode_method_call(
            serial,
            DBUS_PATH,
            DBUS_DESTINATION,
            DBUS_INTERFACE,
            "Hello",
            "",
            &[],
        );
        self.send(&message)?;
        self.wait_for_reply(serial)
    }

    fn add_match(&mut self, rule: &str) -> Result<()> {
        let serial = self.next_serial()?;
        let body = encode_strings(&[rule]);
        let message = encode_method_call(
            serial,
            DBUS_PATH,
            DBUS_DESTINATION,
            DBUS_INTERFACE,
            "AddMatch",
            "s",
            &body,
        );
        self.send(&message)?;
        self.wait_for_reply(serial)
    }

    fn next_serial(&mut self) -> Result<u32> {
        let serial = self.serial;
        self.serial = self
            .serial
            .checked_add(1)
            .ok_or_else(|| Error::lifecycle("D-Bus serial counter exhausted"))?;
        Ok(serial)
    }

    fn send(&mut self, message: &[u8]) -> Result<()> {
        self.stream
            .write_all(message)
            .map_err(|error| Error::io("failed to send D-Bus request", error))
    }

    fn wait_for_reply(&mut self, expected_serial: u32) -> Result<()> {
        loop {
            let message = self.read_one_message()?;
            if message.message_type == 4 {
                continue;
            }
            if message.reply_serial == Some(expected_serial) {
                if message.message_type == 3 {
                    return Err(Error::permission(
                        "D-Bus system bus rejected the logind signal subscription",
                    ));
                }
                return Ok(());
            }
        }
    }

    fn read_one_message(&mut self) -> Result<ParsedMessage> {
        loop {
            if let Some((message, consumed)) = parse_message(&self.buffer) {
                self.buffer.drain(..consumed);
                return Ok(message);
            }
            let mut chunk = [0u8; 4096];
            let read = self
                .stream
                .read(&mut chunk)
                .map_err(|error| Error::io("failed to read D-Bus system bus reply", error))?;
            if read == 0 {
                return Err(Error::lifecycle("D-Bus system bus connection closed"));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    pub fn poll_signals(&mut self) -> Vec<LifecycleSignal> {
        let mut chunk = [0u8; 4096];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => self.buffer.extend_from_slice(&chunk[..read]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(_) => break,
            }
        }
        let mut signals = Vec::new();
        while let Some((message, consumed)) = parse_message(&self.buffer) {
            self.buffer.drain(..consumed);
            if let Some(signal) = decode_lifecycle_signal(&message) {
                signals.push(signal);
            }
        }
        signals
    }
}

#[derive(Clone, Debug)]
struct ParsedMessage {
    message_type: u8,
    reply_serial: Option<u32>,
    interface: Option<String>,
    member: Option<String>,
    body: Vec<u8>,
}

fn parse_message(buffer: &[u8]) -> Option<(ParsedMessage, usize)> {
    if buffer.len() < 16 {
        return None;
    }
    if buffer[0] != b'l' || buffer[3] != 1 {
        return None;
    }
    let message_type = buffer[1];
    let body_length = u32::from_le_bytes(buffer[4..8].try_into().ok()?) as usize;
    let fields_length = u32::from_le_bytes(buffer[12..16].try_into().ok()?) as usize;
    let fields_end = 16usize.checked_add(fields_length)?;
    let body_start = aligned_offset(fields_end, 8);
    let total = body_start.checked_add(body_length)?;
    if buffer.len() < total {
        return None;
    }
    let fields = parse_header_fields(&buffer[16..fields_end]).ok()?;
    let _ = padding_to_8(fields_end);
    Some((
        ParsedMessage {
            message_type,
            reply_serial: fields.reply_serial,
            interface: fields.interface,
            member: fields.member,
            body: buffer[body_start..total].to_vec(),
        },
        total,
    ))
}

fn decode_lifecycle_signal(message: &ParsedMessage) -> Option<LifecycleSignal> {
    if message.message_type != 4 {
        return None;
    }
    let interface = message.interface.as_deref()?;
    let member = message.member.as_deref()?;
    match (interface, member) {
        (LOGIND_MANAGER_INTERFACE, "PrepareForSleep") => {
            if message.body.len() < 4 {
                return None;
            }
            let preparing = u32::from_le_bytes(message.body[0..4].try_into().ok()?) != 0;
            if preparing {
                Some(LifecycleSignal::SuspendPreparing)
            } else {
                Some(LifecycleSignal::Resumed)
            }
        }
        (LOGIND_SESSION_INTERFACE, "Lock") => Some(LifecycleSignal::SessionLocked),
        (LOGIND_SESSION_INTERFACE, "Unlock") => Some(LifecycleSignal::SessionUnlocked),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_string_field(code: u8, signature: &str, value: &str) -> Vec<u8> {
        let mut field = Vec::new();
        field.push(code);
        field.push(signature.len() as u8);
        field.extend_from_slice(signature.as_bytes());
        field.push(0);
        while field.len() % 4 != 0 {
            field.push(0);
        }
        field.extend_from_slice(&(value.len() as u32).to_le_bytes());
        field.extend_from_slice(value.as_bytes());
        field.push(0);
        while field.len() % 4 != 0 {
            field.push(0);
        }
        field
    }

    fn encode_signal(serial: u32, interface: &str, member: &str, body: &[u8]) -> Vec<u8> {
        let mut fields = Vec::new();
        for (code, signature, value) in [
            (1u8, "o", "/org/freedesktop"),
            (2u8, "s", interface),
            (3u8, "s", member),
        ] {
            while fields.len() % 8 != 0 {
                fields.push(0);
            }
            fields.extend(header_string_field(code, signature, value));
        }
        let mut message = Vec::new();
        message.extend_from_slice(&[b'l', 4, 0, 1]);
        message.extend_from_slice(&(body.len() as u32).to_le_bytes());
        message.extend_from_slice(&serial.to_le_bytes());
        message.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        message.extend_from_slice(&fields);
        while message.len() % 8 != 0 {
            message.push(0);
        }
        message.extend_from_slice(body);
        message
    }

    #[test]
    fn prepare_for_sleep_signal_is_decoded() {
        let message = encode_signal(
            7,
            LOGIND_MANAGER_INTERFACE,
            "PrepareForSleep",
            &1u32.to_le_bytes(),
        );
        let (parsed, consumed) = parse_message(&message).unwrap();
        assert_eq!(consumed, message.len());
        assert_eq!(
            decode_lifecycle_signal(&parsed),
            Some(LifecycleSignal::SuspendPreparing)
        );
        let resume = encode_signal(
            8,
            LOGIND_MANAGER_INTERFACE,
            "PrepareForSleep",
            &0u32.to_le_bytes(),
        );
        let (parsed, _) = parse_message(&resume).unwrap();
        assert_eq!(
            decode_lifecycle_signal(&parsed),
            Some(LifecycleSignal::Resumed)
        );
    }

    #[test]
    fn session_lock_signal_is_decoded() {
        let message = encode_signal(9, LOGIND_SESSION_INTERFACE, "Lock", &[]);
        let (parsed, _) = parse_message(&message).unwrap();
        assert_eq!(
            decode_lifecycle_signal(&parsed),
            Some(LifecycleSignal::SessionLocked)
        );
    }

    #[test]
    fn partial_message_is_not_parsed() {
        let message = encode_signal(10, LOGIND_SESSION_INTERFACE, "Unlock", &[]);
        assert!(parse_message(&message[..message.len() - 1]).is_none());
    }

    #[ignore = "requires a running local D-Bus system bus"]
    #[test]
    fn real_system_bus_logind_monitor_connects() {
        let monitor =
            LogindMonitor::connect().expect("logind monitor must connect to the system bus");
        drop(monitor);
    }
}
