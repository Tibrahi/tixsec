use crate::core::error::{Error, Result};
use crate::core::events::EventStore;
use crate::core::incident::IncidentStore;
use crate::core::lifecycle::Application;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const WIDTH: u16 = 1100;
const HEIGHT: u16 = 720;

pub fn run() -> Result<()> {
    let display = std::env::var("DISPLAY").map_err(|_| {
        Error::lifecycle("DISPLAY is unavailable; use 'tixsec dashboard' for terminal view")
    })?;
    let display_number = parse_display_number(&display)?;
    let cookie = read_xauthority(display_number).unwrap_or_default();
    let connection = X11Connection::connect(display_number, &cookie)?;
    connection.run_dashboard()
}

fn parse_display_number(display: &str) -> Result<u32> {
    let after_colon = display
        .rsplit_once(':')
        .map(|(_, rest)| rest)
        .ok_or_else(|| Error::invalid_argument("DISPLAY must contain ':'"))?;
    let number = after_colon.split('.').next().unwrap_or(after_colon);
    number
        .parse::<u32>()
        .map_err(|_| Error::invalid_argument("DISPLAY number is invalid"))
}

fn read_xauthority(display_number: u32) -> Result<Vec<u8>> {
    let path = std::env::var_os("XAUTHORITY")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".Xauthority")));
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(Vec::new()),
    };
    let mut offset = 0usize;
    while offset + 2 <= bytes.len() {
        let family = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        offset += 2;
        let Some((address, next)) = read_auth_field(&bytes, offset) else {
            break;
        };
        offset = next;
        let Some((display, next)) = read_auth_field(&bytes, offset) else {
            break;
        };
        offset = next;
        let Some((name, next)) = read_auth_field(&bytes, offset) else {
            break;
        };
        offset = next;
        let Some((data, next)) = read_auth_field(&bytes, offset) else {
            break;
        };
        offset = next;
        let display_text = String::from_utf8_lossy(display);
        let name_text = String::from_utf8_lossy(name);
        let display_matches = display_text == format!(":{display_number}")
            || display_text.ends_with(&format!(":{display_number}"));
        if name_text == "MIT-MAGIC-COOKIE-1" && (display_text.is_empty() || display_matches) {
            let _ = (family, address);
            return Ok(data.to_vec());
        }
    }
    Ok(Vec::new())
}

fn read_auth_field(bytes: &[u8], offset: usize) -> Option<(&[u8], usize)> {
    if offset + 2 > bytes.len() {
        return None;
    }
    let length = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
    let start = offset + 2;
    let end = start.checked_add(length)?;
    if end > bytes.len() {
        return None;
    }
    Some((&bytes[start..end], end))
}

struct X11Connection {
    stream: UnixStream,
    root_window: u32,
    colormap: u32,
    black_pixel: u32,
    window: u32,
    gc: u32,
    font: u32,
    colors: HashMap<&'static str, u32>,
}

impl X11Connection {
    fn connect(display_number: u32, cookie: &[u8]) -> Result<Self> {
        let socket_path = format!("/tmp/.X11-unix/X{display_number}");
        let mut stream = UnixStream::connect(&socket_path)
            .map_err(|error| Error::io("failed to connect to native X11 display", error))?;
        let mut setup = Vec::new();
        setup.extend_from_slice(&[b'l', 0]);
        setup.extend_from_slice(&11u16.to_le_bytes());
        setup.extend_from_slice(&0u16.to_le_bytes());
        let auth_name = b"MIT-MAGIC-COOKIE-1";
        setup.extend_from_slice(&(auth_name.len() as u16).to_le_bytes());
        setup.extend_from_slice(&(cookie.len() as u16).to_le_bytes());
        setup.extend_from_slice(&[0, 0]);
        setup.extend_from_slice(auth_name);
        setup.extend_from_slice(cookie);
        while setup.len() % 4 != 0 {
            setup.push(0);
        }
        stream
            .write_all(&setup)
            .map_err(|error| Error::io("failed to send X11 setup request", error))?;
        let mut fixed = [0u8; 8];
        stream
            .read_exact(&mut fixed)
            .map_err(|error| Error::io("failed to read X11 setup response", error))?;
        if fixed[0] != 1 {
            return Err(Error::lifecycle(
                "X11 display rejected the native dashboard connection",
            ));
        }
        let extra_length = u16::from_le_bytes([fixed[6], fixed[7]]) as usize * 4;
        let mut extra = vec![0u8; extra_length];
        stream
            .read_exact(&mut extra)
            .map_err(|error| Error::io("failed to read X11 setup details", error))?;
        let mut response = Vec::with_capacity(8 + extra_length);
        response.extend_from_slice(&fixed);
        response.extend_from_slice(&extra);
        if response.len() < 40 {
            return Err(Error::lifecycle("X11 setup response is truncated"));
        }
        let resource_base = u32::from_le_bytes(response[12..16].try_into().unwrap());
        let vendor_length = u16::from_le_bytes(response[24..26].try_into().unwrap()) as usize;
        let screens_count = response[28] as usize;
        let formats_count = response[29] as usize;
        if screens_count == 0 {
            return Err(Error::lifecycle("X11 display reports no screens"));
        }
        let vendor_padded = (vendor_length + 3) & !3;
        let formats_start = 40 + vendor_padded;
        let screens_start = formats_start + formats_count * 8;
        if response.len() < screens_start + 40 {
            return Err(Error::lifecycle("X11 screen description is truncated"));
        }
        let root_window = u32::from_le_bytes(
            response[screens_start..screens_start + 4]
                .try_into()
                .unwrap(),
        );
        let colormap = u32::from_le_bytes(
            response[screens_start + 4..screens_start + 8]
                .try_into()
                .unwrap(),
        );
        let black_pixel = u32::from_le_bytes(
            response[screens_start + 12..screens_start + 16]
                .try_into()
                .unwrap(),
        );
        let root_visual = u32::from_le_bytes(
            response[screens_start + 32..screens_start + 36]
                .try_into()
                .unwrap(),
        );
        let window = resource_base | 1;
        let gc = resource_base | 2;
        let font = resource_base | 3;
        let mut connection = X11Connection {
            stream,
            root_window,
            colormap,
            black_pixel,
            window,
            gc,
            font,
            colors: HashMap::new(),
        };
        connection.create_window(root_visual, black_pixel)?;
        connection.open_font("fixed")?;
        connection.create_gc(black_pixel)?;
        connection.set_gc_font()?;
        connection.set_window_title("TIXSEC Dashboard")?;
        connection.set_close_protocol()?;
        connection.allocate_colors()?;
        connection.map_window()?;
        Ok(connection)
    }

    fn run_dashboard(mut self) -> Result<()> {
        self.stream
            .set_read_timeout(Some(Duration::from_millis(150)))
            .map_err(|error| Error::io("failed to set dashboard refresh timeout", error))?;
        let mut last_refresh = Instant::now() - Duration::from_secs(2);
        loop {
            if last_refresh.elapsed() >= Duration::from_secs(1) {
                self.draw_dashboard()?;
                last_refresh = Instant::now();
            }
            match self.read_message()? {
                None => continue,
                Some(message) => {
                    let event_type = message[0] & 0x7f;
                    match event_type {
                        12 => {
                            self.draw_dashboard()?;
                            last_refresh = Instant::now();
                        }
                        2 => {
                            let keycode = message[1];
                            if keycode == 9 || keycode == 24 || keycode == 38 {
                                break;
                            }
                        }
                        17 | 33 => break,
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    fn create_window(&mut self, visual: u32, black_pixel: u32) -> Result<()> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.window.to_le_bytes());
        data.extend_from_slice(&self.root_window.to_le_bytes());
        data.extend_from_slice(&0i16.to_le_bytes());
        data.extend_from_slice(&0i16.to_le_bytes());
        data.extend_from_slice(&WIDTH.to_le_bytes());
        data.extend_from_slice(&HEIGHT.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&visual.to_le_bytes());
        data.extend_from_slice(&(2u32 | 2048u32).to_le_bytes());
        data.extend_from_slice(&black_pixel.to_le_bytes());
        data.extend_from_slice(&(1u32 | 0x8000u32 | 0x20000u32).to_le_bytes());
        self.send_request(1, &data)
    }

    fn open_font(&mut self, name: &str) -> Result<()> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.font.to_le_bytes());
        data.extend_from_slice(&(name.len() as u16).to_le_bytes());
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(name.as_bytes());
        while data.len() % 4 != 0 {
            data.push(0);
        }
        self.send_request(45, &data)
    }

    fn create_gc(&mut self, foreground: u32) -> Result<()> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.gc.to_le_bytes());
        data.extend_from_slice(&self.window.to_le_bytes());
        data.extend_from_slice(&(4u32 | 8u32 | 16u32).to_le_bytes());
        data.extend_from_slice(&foreground.to_le_bytes());
        data.extend_from_slice(&self.black_pixel.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        self.send_request(55, &data)
    }

    fn set_gc_font(&mut self) -> Result<()> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.gc.to_le_bytes());
        data.extend_from_slice(&0x4000u32.to_le_bytes());
        data.extend_from_slice(&self.font.to_le_bytes());
        self.send_request(56, &data)
    }

    fn set_window_title(&mut self, title: &str) -> Result<()> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.window.to_le_bytes());
        data.extend_from_slice(&39u32.to_le_bytes());
        data.extend_from_slice(&31u32.to_le_bytes());
        data.push(8);
        data.extend_from_slice(&[0, 0, 0]);
        data.extend_from_slice(&(title.len() as u32).to_le_bytes());
        data.extend_from_slice(title.as_bytes());
        while data.len() % 4 != 0 {
            data.push(0);
        }
        self.send_request(18, &data)
    }

    fn set_close_protocol(&mut self) -> Result<()> {
        let protocols = self.intern_atom("WM_PROTOCOLS")?;
        let delete = self.intern_atom("WM_DELETE_WINDOW")?;
        let mut data = Vec::new();
        data.extend_from_slice(&self.window.to_le_bytes());
        data.extend_from_slice(&protocols.to_le_bytes());
        data.extend_from_slice(&4u32.to_le_bytes());
        data.push(32);
        data.extend_from_slice(&[0, 0, 0]);
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&delete.to_le_bytes());
        self.send_request(18, &data)
    }

    fn intern_atom(&mut self, name: &str) -> Result<u32> {
        let mut data = Vec::new();
        data.extend_from_slice(&(name.len() as u16).to_le_bytes());
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(name.as_bytes());
        while data.len() % 4 != 0 {
            data.push(0);
        }
        self.send_request(16, &data)?;
        let reply = self.read_blocking_message()?;
        if (reply[0] & 0x7f) != 1 {
            return Err(Error::lifecycle(format!(
                "X11 InternAtom did not return a reply (message type {}, error code {}, major {}, minor {})",
                reply[0] & 0x7f,
                reply[1],
                reply[10],
                reply[11]
            )));
        }
        Ok(u32::from_le_bytes(reply[8..12].try_into().unwrap()))
    }

    fn allocate_colors(&mut self) -> Result<()> {
        let colors = [
            ("bg", (11, 18, 32)),
            ("panel", (17, 28, 46)),
            ("panel2", (22, 38, 60)),
            ("cyan", (34, 211, 238)),
            ("white", (226, 248, 255)),
            ("muted", (122, 140, 165)),
            ("red", (239, 68, 68)),
            ("green", (34, 197, 94)),
            ("yellow", (245, 158, 11)),
        ];
        for (name, (red, green, blue)) in colors {
            let pixel = self.alloc_color(red, green, blue)?;
            self.colors.insert(name, pixel);
        }
        Ok(())
    }

    fn alloc_color(&mut self, red: u8, green: u8, blue: u8) -> Result<u32> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.colormap.to_le_bytes());
        data.extend_from_slice(&((red as u16) * 257).to_le_bytes());
        data.extend_from_slice(&((green as u16) * 257).to_le_bytes());
        data.extend_from_slice(&((blue as u16) * 257).to_le_bytes());
        data.extend_from_slice(&[0, 0]);
        self.send_request(84, &data)?;
        let reply = self.read_blocking_message()?;
        if (reply[0] & 0x7f) != 1 {
            return Err(Error::lifecycle("X11 AllocColor did not return a reply"));
        }
        Ok(u32::from_le_bytes(reply[16..20].try_into().unwrap()))
    }

    fn map_window(&mut self) -> Result<()> {
        self.send_request(8, &self.window.to_le_bytes())
    }

    fn send_request(&mut self, opcode: u8, data: &[u8]) -> Result<()> {
        self.send_request_with_detail(opcode, 0, data)
    }

    fn send_request_with_detail(&mut self, opcode: u8, detail: u8, data: &[u8]) -> Result<()> {
        if data.len() % 4 != 0 {
            return Err(Error::lifecycle("internal X11 request is not aligned"));
        }
        let total_words = (4 + data.len()) / 4;
        if total_words > u16::MAX as usize {
            return Err(Error::lifecycle("internal X11 request is too large"));
        }
        let mut request = Vec::with_capacity(4 + data.len());
        request.push(opcode);
        request.push(detail);
        request.extend_from_slice(&(total_words as u16).to_le_bytes());
        request.extend_from_slice(data);
        self.stream
            .write_all(&request)
            .map_err(|error| Error::io("failed to send native X11 request", error))
    }

    fn read_blocking_message(&mut self) -> Result<[u8; 32]> {
        let mut message = [0u8; 32];
        self.stream
            .read_exact(&mut message)
            .map_err(|error| Error::io("failed to read native X11 message", error))?;
        self.discard_reply_payload(&message)?;
        Ok(message)
    }

    fn read_message(&mut self) -> Result<Option<[u8; 32]>> {
        let mut message = [0u8; 32];
        match self.stream.read(&mut message) {
            Ok(0) => Err(Error::lifecycle("X11 display connection closed")),
            Ok(32) => {
                self.discard_reply_payload(&message)?;
                Ok(Some(message))
            }
            Ok(read) => {
                self.stream
                    .read_exact(&mut message[read..])
                    .map_err(|error| Error::io("failed to complete X11 event read", error))?;
                self.discard_reply_payload(&message)?;
                Ok(Some(message))
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            Err(error) => Err(Error::io("failed to read X11 event", error)),
        }
    }

    fn discard_reply_payload(&mut self, message: &[u8; 32]) -> Result<()> {
        if (message[0] & 0x7f) == 1 {
            let extra_words = u32::from_le_bytes(message[4..8].try_into().unwrap()) as usize;
            if extra_words > 0 {
                let mut discard = vec![0u8; extra_words * 4];
                self.stream
                    .read_exact(&mut discard)
                    .map_err(|error| Error::io("failed to read X11 reply payload", error))?;
            }
        }
        Ok(())
    }

    fn color(&self, name: &str) -> u32 {
        self.colors.get(name).copied().unwrap_or(self.black_pixel)
    }

    fn change_gc_foreground(&mut self, color_name: &str) -> Result<()> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.gc.to_le_bytes());
        data.extend_from_slice(&4u32.to_le_bytes());
        data.extend_from_slice(&self.color(color_name).to_le_bytes());
        self.send_request(56, &data)
    }

    fn change_gc_colors(&mut self, foreground: &str, background: &str) -> Result<()> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.gc.to_le_bytes());
        data.extend_from_slice(&(4u32 | 8u32).to_le_bytes());
        data.extend_from_slice(&self.color(foreground).to_le_bytes());
        data.extend_from_slice(&self.color(background).to_le_bytes());
        self.send_request(56, &data)
    }

    fn fill_rect(
        &mut self,
        x: i16,
        y: i16,
        width: u16,
        height: u16,
        color_name: &str,
    ) -> Result<()> {
        self.change_gc_foreground(color_name)?;
        let mut data = Vec::new();
        data.extend_from_slice(&self.window.to_le_bytes());
        data.extend_from_slice(&self.gc.to_le_bytes());
        data.extend_from_slice(&x.to_le_bytes());
        data.extend_from_slice(&y.to_le_bytes());
        data.extend_from_slice(&width.to_le_bytes());
        data.extend_from_slice(&height.to_le_bytes());
        self.send_request(70, &data)
    }

    fn draw_text(&mut self, x: i16, y: i16, color_name: &str, text: &str) -> Result<()> {
        self.draw_text_with_bg(x, y, color_name, "panel", text)
    }

    fn draw_text_with_bg(
        &mut self,
        x: i16,
        y: i16,
        color_name: &str,
        background_name: &str,
        text: &str,
    ) -> Result<()> {
        self.change_gc_colors(color_name, background_name)?;
        let bytes = text.as_bytes();
        let length = bytes.len().min(255);
        let mut data = Vec::new();
        data.extend_from_slice(&self.window.to_le_bytes());
        data.extend_from_slice(&self.gc.to_le_bytes());
        data.extend_from_slice(&x.to_le_bytes());
        data.extend_from_slice(&y.to_le_bytes());
        data.extend_from_slice(&bytes[..length]);
        while data.len() % 4 != 0 {
            data.push(0);
        }
        self.send_request_with_detail(76, length as u8, &data)
    }

    fn draw_dashboard(&mut self) -> Result<()> {
        let snapshot = DashboardSnapshot::load();
        self.fill_rect(0, 0, WIDTH, HEIGHT, "bg")?;
        self.fill_rect(40, 34, 84, 8, "cyan")?;
        self.fill_rect(48, 42, 8, 26, "cyan")?;
        self.fill_rect(64, 42, 8, 20, "cyan")?;
        self.draw_text_with_bg(150, 58, "white", "bg", "TIXSEC")?;
        self.draw_text_with_bg(230, 58, "muted", "bg", "Native Security Console")?;

        self.fill_rect(40, 92, 500, 160, "panel")?;
        self.fill_rect(560, 92, 500, 160, "panel")?;
        self.fill_rect(40, 272, 500, 200, "panel")?;
        self.fill_rect(560, 272, 500, 200, "panel")?;
        self.fill_rect(40, 492, 1020, 176, "panel")?;

        self.draw_text(60, 122, "muted", "PROTECTION")?;
        let (status_color, status_text) = match snapshot.protection.as_str() {
            "ACTIVE" => ("green", "ACTIVE"),
            "DEGRADED" => ("yellow", "DEGRADED"),
            "FAILED" => ("red", "FAILED"),
            other => ("muted", other),
        };
        self.draw_text(60, 158, status_color, status_text)?;
        self.draw_text(
            60,
            194,
            "white",
            &format!("Events recorded: {}", snapshot.event_count),
        )?;
        self.draw_text(
            60,
            222,
            "muted",
            &format!(
                "Incidents: {}   Alerts: {}",
                snapshot.incident_count, snapshot.alert_count
            ),
        )?;

        self.draw_text(580, 122, "muted", "SENTINEL ENGINE")?;
        self.draw_text(
            580,
            158,
            if snapshot.engine_running {
                "green"
            } else {
                "muted"
            },
            if snapshot.engine_running {
                "RUNNING"
            } else {
                "STOPPED"
            },
        )?;
        self.draw_text(580, 194, "white", &snapshot.engine_reason)?;
        self.draw_text(
            580,
            222,
            "muted",
            &format!("State directory: {}", snapshot.state_dir),
        )?;

        self.draw_text(60, 302, "muted", "COLLECTORS")?;
        let mut line_y = 334;
        for collector in snapshot.collectors.iter().take(6) {
            self.draw_text(60, line_y, "white", collector)?;
            line_y += 24;
        }

        self.draw_text(580, 302, "muted", "RECENT ALERTS / INCIDENTS")?;
        let mut alert_y = 334;
        if snapshot.recent_alerts.is_empty() {
            self.draw_text(580, alert_y, "muted", "No detections recorded.")?;
        } else {
            for alert in snapshot.recent_alerts.iter().take(6) {
                self.draw_text(580, alert_y, "white", alert)?;
                alert_y += 24;
            }
        }

        self.draw_text(60, 522, "muted", "MONITORING GAPS")?;
        let mut gap_y = 552;
        if snapshot.gaps.is_empty() {
            self.draw_text(60, gap_y, "muted", "No monitoring gaps reported.")?;
        } else {
            for gap in snapshot.gaps.iter().take(4) {
                self.draw_text(60, gap_y, "muted", gap)?;
                gap_y += 24;
            }
        }

        self.draw_text(
            40,
            702,
            "muted",
            "Read-only dashboard  |  q or Esc to close  |  tixsec dashboard for terminal view",
        )?;
        Ok(())
    }
}

struct DashboardSnapshot {
    protection: String,
    engine_running: bool,
    engine_reason: String,
    event_count: usize,
    alert_count: usize,
    incident_count: usize,
    state_dir: String,
    collectors: Vec<String>,
    recent_alerts: Vec<String>,
    gaps: Vec<String>,
}

impl DashboardSnapshot {
    fn load() -> Self {
        let mut application = match Application::new() {
            Ok(application) => application,
            Err(error) => {
                return DashboardSnapshot {
                    protection: "FAILED".to_owned(),
                    engine_running: false,
                    engine_reason: format!("core error: {error}"),
                    event_count: 0,
                    alert_count: 0,
                    incident_count: 0,
                    state_dir: "unavailable".to_owned(),
                    collectors: Vec::new(),
                    recent_alerts: Vec::new(),
                    gaps: vec![format!("Failed to initialize TIXSEC view: {error}")],
                }
            }
        };
        let status = match application.status() {
            Ok(status) => status,
            Err(error) => {
                return DashboardSnapshot {
                    protection: "FAILED".to_owned(),
                    engine_running: false,
                    engine_reason: format!("status error: {error}"),
                    event_count: 0,
                    alert_count: 0,
                    incident_count: 0,
                    state_dir: "unavailable".to_owned(),
                    collectors: Vec::new(),
                    recent_alerts: Vec::new(),
                    gaps: vec![format!("Failed to read TIXSEC status: {error}")],
                }
            }
        };
        let records = EventStore::open(&application.paths().events)
            .ok()
            .and_then(|store| store.read_all().ok())
            .unwrap_or_default();
        let alerts = records
            .iter()
            .filter(|record| record.category == "detection")
            .collect::<Vec<_>>();
        let incident_count = IncidentStore::new(&application.paths().root)
            .list()
            .map(|items| items.len())
            .unwrap_or(0);
        let collectors = status
            .sentinel
            .collectors
            .iter()
            .map(|collector| {
                format!(
                    "{:<14} {:<13} observations={}",
                    collector.id,
                    collector.state.label(),
                    collector.observations
                )
            })
            .collect();
        let recent_alerts = alerts
            .iter()
            .rev()
            .take(6)
            .map(|record| format!("#{} {} {}", record.sequence, record.resource, record.result))
            .collect();
        let gaps = status
            .sentinel
            .monitoring_gaps
            .iter()
            .map(|gap| gap.chars().take(110).collect())
            .collect();
        DashboardSnapshot {
            protection: status.state.label().to_owned(),
            engine_running: status.sentinel.running,
            engine_reason: status.sentinel.reason.chars().take(90).collect(),
            event_count: records.len(),
            alert_count: alerts.len(),
            incident_count,
            state_dir: application.paths().root.display().to_string(),
            collectors,
            recent_alerts,
            gaps,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_number_is_parsed() {
        assert_eq!(parse_display_number(":0").unwrap(), 0);
        assert_eq!(parse_display_number("localhost:10.0").unwrap(), 10);
        assert!(parse_display_number("invalid").is_err());
    }
}
