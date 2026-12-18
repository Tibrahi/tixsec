mod canvas;
mod dashboard;
mod font;
mod gif;
mod icons;

use crate::core::error::{Error, Result};
use crate::core::lifecycle::Application;
use canvas::Canvas;
use dashboard::{
    data_refresh_interval, history_row_rect, incident_row_rect, load_machine_id_visibility,
    machine_id_toggle_rect, render_dashboard, render_logo_region, save_machine_id_visibility,
    settings_privacy_rect, tab_rects, theme_button_rect, DashboardSnapshot, Page, Theme, HEIGHT,
    LOGO_BADGE_PAD, LOGO_SIZE, LOGO_X, LOGO_Y, WIDTH,
};
use font::FontAtlas;
use gif::{decode_logo, GifAnimation, LOGO_GIF};
use icons::IconAtlas;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub fn run() -> Result<()> {
    let display = std::env::var("DISPLAY").map_err(|_| {
        Error::lifecycle("DISPLAY is unavailable; use 'tixsec dashboard' for terminal view")
    })?;
    let display_number = parse_display_number(&display)?;
    let cookie = read_xauthority(display_number).unwrap_or_default();
    let theme_path = Application::new()
        .ok()
        .map(|application| application.paths().root.join("runtime/gui.theme"));
    let privacy_path = Application::new()
        .ok()
        .map(|application| application.paths().root.join("runtime/gui.privacy"));
    let theme = Theme::load(theme_path.as_deref());
    let show_machine_id = load_machine_id_visibility(privacy_path.as_deref());
    let mut connection = X11Connection::connect(
        display_number,
        &cookie,
        theme,
        theme_path,
        privacy_path,
        show_machine_id,
    )?;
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
    let mut candidates = Vec::new();
    if let Some(path) = std::env::var_os("XAUTHORITY") {
        candidates.push(PathBuf::from(path));
    }
    if let Some(home) = std::env::var_os("HOME") {
        let fallback = PathBuf::from(home).join(".Xauthority");
        if !candidates.iter().any(|candidate| candidate == &fallback) {
            candidates.push(fallback);
        }
    }
    for path in candidates {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let cookie = read_xauthority_bytes(&bytes, display_number);
        if !cookie.is_empty() {
            return Ok(cookie);
        }
    }
    Ok(Vec::new())
}

fn read_xauthority_bytes(bytes: &[u8], display_number: u32) -> Vec<u8> {
    let mut offset = 0usize;
    let mut fallback = None;
    while offset + 2 <= bytes.len() {
        let family = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        offset += 2;
        let Some((_address, next)) = read_auth_field(bytes, offset) else {
            break;
        };
        offset = next;
        let Some((display, next)) = read_auth_field(bytes, offset) else {
            break;
        };
        offset = next;
        let Some((name, next)) = read_auth_field(bytes, offset) else {
            break;
        };
        offset = next;
        let Some((data, next)) = read_auth_field(bytes, offset) else {
            break;
        };
        offset = next;
        let display_text = String::from_utf8_lossy(display);
        let name_text = String::from_utf8_lossy(name);
        if name_text == "MIT-MAGIC-COOKIE-1"
            && (display_text.is_empty() || display_field_matches(&display_text, display_number))
        {
            if family == 256 || family == 65535 {
                return data.to_vec();
            }
            if fallback.is_none() {
                fallback = Some(data.to_vec());
            }
        }
    }
    fallback.unwrap_or_default()
}

fn display_field_matches(display_text: &str, display_number: u32) -> bool {
    let expected = display_number.to_string();
    let without_screen = display_text.split('.').next().unwrap_or(display_text);
    without_screen == expected
        || without_screen == format!(":{expected}")
        || without_screen.ends_with(&format!(":{expected}"))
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

fn build_setup_request(cookie: &[u8]) -> Vec<u8> {
    let auth_name: &[u8] = if cookie.is_empty() {
        b""
    } else {
        b"MIT-MAGIC-COOKIE-1"
    };
    let mut setup = Vec::new();
    setup.extend_from_slice(&[b'l', 0]);
    setup.extend_from_slice(&11u16.to_le_bytes());
    setup.extend_from_slice(&0u16.to_le_bytes());
    setup.extend_from_slice(&(auth_name.len() as u16).to_le_bytes());
    setup.extend_from_slice(&(cookie.len() as u16).to_le_bytes());
    setup.extend_from_slice(&[0, 0]);
    setup.extend_from_slice(auth_name);
    while setup.len() % 4 != 0 {
        setup.push(0);
    }
    setup.extend_from_slice(cookie);
    while setup.len() % 4 != 0 {
        setup.push(0);
    }
    setup
}

struct DisplayInfo {
    resource_base: u32,
    root_window: u32,
    black_pixel: u32,
    root_visual: u32,
    root_depth: u8,
    bits_per_pixel: u8,
    red_mask: u32,
    green_mask: u32,
    blue_mask: u32,
}

fn parse_display_info(response: &[u8]) -> Result<DisplayInfo> {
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
    let mut bits_per_pixel_by_depth = Vec::new();
    for index in 0..formats_count {
        let offset = formats_start + index * 8;
        if offset + 2 <= response.len() {
            bits_per_pixel_by_depth.push((response[offset], response[offset + 1]));
        }
    }
    let root_window = u32::from_le_bytes(
        response[screens_start..screens_start + 4]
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
    let root_depth = response[screens_start + 38];
    let allowed_depths = response[screens_start + 39] as usize;
    let mut red_mask = 0xff0000u32;
    let mut green_mask = 0x00ff00u32;
    let mut blue_mask = 0x0000ffu32;
    let mut depth_offset = screens_start + 40;
    for _ in 0..allowed_depths {
        if depth_offset + 8 > response.len() {
            break;
        }
        let visuals_count =
            u16::from_le_bytes([response[depth_offset + 2], response[depth_offset + 3]]) as usize;
        depth_offset += 8;
        for _ in 0..visuals_count {
            if depth_offset + 24 > response.len() {
                break;
            }
            let visual_id =
                u32::from_le_bytes(response[depth_offset..depth_offset + 4].try_into().unwrap());
            if visual_id == root_visual {
                red_mask = u32::from_le_bytes(
                    response[depth_offset + 8..depth_offset + 12]
                        .try_into()
                        .unwrap(),
                );
                green_mask = u32::from_le_bytes(
                    response[depth_offset + 12..depth_offset + 16]
                        .try_into()
                        .unwrap(),
                );
                blue_mask = u32::from_le_bytes(
                    response[depth_offset + 16..depth_offset + 20]
                        .try_into()
                        .unwrap(),
                );
            }
            depth_offset += 24;
        }
    }
    let bits_per_pixel = bits_per_pixel_by_depth
        .iter()
        .find(|(depth, _)| *depth == root_depth)
        .map(|(_, bits)| *bits)
        .unwrap_or(if root_depth > 24 { 32 } else { root_depth });
    Ok(DisplayInfo {
        resource_base,
        root_window,
        black_pixel,
        root_visual,
        root_depth,
        bits_per_pixel,
        red_mask,
        green_mask,
        blue_mask,
    })
}

struct X11Connection {
    stream: UnixStream,
    root_window: u32,
    window: u32,
    gc: u32,
    root_depth: u8,
    bits_per_pixel: u8,
    red_table: [u32; 256],
    green_table: [u32; 256],
    blue_table: [u32; 256],
    canvas: Canvas,
    atlas: FontAtlas,
    icons: IconAtlas,
    logo: GifAnimation,
    snapshot: DashboardSnapshot,
    theme: Theme,
    theme_path: Option<PathBuf>,
    privacy_path: Option<PathBuf>,
    show_machine_id: bool,
    page: Page,
    selected_event: usize,
    selected_incident: usize,
    logo_started: Instant,
    last_logo_frame: usize,
}

impl X11Connection {
    fn connect(
        display_number: u32,
        cookie: &[u8],
        theme: Theme,
        theme_path: Option<PathBuf>,
        privacy_path: Option<PathBuf>,
        show_machine_id: bool,
    ) -> Result<Self> {
        let socket_path = format!("/tmp/.X11-unix/X{display_number}");
        let mut stream = UnixStream::connect(&socket_path)
            .map_err(|error| Error::io("failed to connect to native X11 display", error))?;
        let setup = build_setup_request(cookie);
        stream
            .write_all(&setup)
            .map_err(|error| Error::io("failed to send X11 setup request", error))?;
        let mut fixed = [0u8; 8];
        stream
            .read_exact(&mut fixed)
            .map_err(|error| Error::io("failed to read X11 setup response", error))?;
        if fixed[0] != 1 {
            let reason_length = fixed[1] as usize;
            let extra_length = u16::from_le_bytes([fixed[6], fixed[7]]) as usize * 4;
            let mut extra = vec![0u8; extra_length];
            let _ = stream.read_exact(&mut extra);
            let reason = String::from_utf8_lossy(&extra[..reason_length.min(extra.len())]);
            return Err(Error::lifecycle(format!(
                "X11 display rejected the native dashboard connection: {reason}"
            )));
        }
        let extra_length = u16::from_le_bytes([fixed[6], fixed[7]]) as usize * 4;
        let mut extra = vec![0u8; extra_length];
        stream
            .read_exact(&mut extra)
            .map_err(|error| Error::io("failed to read X11 setup details", error))?;
        let mut response = Vec::with_capacity(8 + extra_length);
        response.extend_from_slice(&fixed);
        response.extend_from_slice(&extra);
        let display = parse_display_info(&response)?;
        let window = display.resource_base | 1;
        let gc = display.resource_base | 2;
        let atlas = FontAtlas::load()?;
        let icons = IconAtlas::load()?;
        let logo = decode_logo(LOGO_GIF, LOGO_SIZE)?;
        let snapshot = DashboardSnapshot::load();
        let canvas = Canvas::new(WIDTH as usize, HEIGHT as usize);
        let mut connection = X11Connection {
            stream,
            root_window: display.root_window,
            window,
            gc,
            root_depth: display.root_depth,
            bits_per_pixel: display.bits_per_pixel,
            red_table: channel_table(display.red_mask),
            green_table: channel_table(display.green_mask),
            blue_table: channel_table(display.blue_mask),
            canvas,
            atlas,
            icons,
            logo,
            snapshot,
            theme,
            theme_path,
            privacy_path,
            show_machine_id,
            page: Page::Overview,
            selected_event: 0,
            selected_incident: 0,
            logo_started: Instant::now(),
            last_logo_frame: usize::MAX,
        };
        connection.create_window(display.root_visual, display.black_pixel)?;
        connection.create_gc()?;
        connection.set_window_title("TIXSEC Dashboard")?;
        connection.set_close_protocol()?;
        connection.map_window()?;
        connection.set_input_focus()?;
        connection.redraw_all()?;
        Ok(connection)
    }

    fn run_dashboard(&mut self) -> Result<()> {
        self.stream
            .set_read_timeout(Some(Duration::from_millis(30)))
            .map_err(|error| Error::io("failed to set dashboard refresh timeout", error))?;
        let mut last_data_refresh = Instant::now() - Duration::from_secs(10);
        loop {
            if last_data_refresh.elapsed() >= data_refresh_interval() {
                self.snapshot = DashboardSnapshot::refresh(&self.snapshot);
                self.clamp_selection();
                self.redraw_all()?;
                last_data_refresh = Instant::now();
            }
            let frame = self.logo.frame_at(self.logo_started.elapsed().as_millis());
            if frame != self.last_logo_frame {
                self.last_logo_frame = frame;
                render_logo_region(&mut self.canvas, self.theme, &self.logo, frame);
                let badge_size = LOGO_SIZE as i32 + LOGO_BADGE_PAD * 2;
                self.put_image(
                    LOGO_X - LOGO_BADGE_PAD,
                    LOGO_Y - LOGO_BADGE_PAD,
                    badge_size as usize,
                    badge_size as usize,
                )?;
            }
            match self.read_message()? {
                None => continue,
                Some(message) => {
                    let event_type = message[0] & 0x7f;
                    match event_type {
                        12 => self.redraw_all()?,
                        2 => {
                            let keycode = message[1];
                            if keycode == 9 || keycode == 24 {
                                break;
                            }
                            if let Some(page) = Page::from_keycode(keycode) {
                                self.page = page;
                                self.redraw_all()?;
                            } else if keycode == 28 {
                                self.toggle_theme()?;
                            } else if keycode == 26 {
                                self.toggle_machine_id()?;
                            } else if keycode == 27 {
                                self.snapshot = DashboardSnapshot::load();
                                self.clamp_selection();
                                self.redraw_all()?;
                            } else if keycode == 111 {
                                self.move_selection(-1)?;
                            } else if keycode == 116 {
                                self.move_selection(1)?;
                            }
                        }
                        4 => {
                            let x = u16::from_le_bytes([message[24], message[25]]) as i32;
                            let y = u16::from_le_bytes([message[26], message[27]]) as i32;
                            self.handle_click(x, y)?;
                        }
                        17 | 33 => break,
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_click(&mut self, x: i32, y: i32) -> Result<()> {
        if theme_button_rect().contains(x, y) {
            self.toggle_theme()?;
            return Ok(());
        }
        if self.page == Page::Settings && x >= 48 && x < 180 && y >= 342 && y < 376 {
            self.toggle_theme()?;
            return Ok(());
        }
        for (page, rect) in tab_rects() {
            if rect.contains(x, y) {
                self.page = page;
                self.redraw_all()?;
                return Ok(());
            }
        }
        if self.page == Page::Profile && machine_id_toggle_rect().contains(x, y) {
            self.toggle_machine_id()?;
            return Ok(());
        }
        if self.page == Page::Settings && settings_privacy_rect().contains(x, y) {
            self.toggle_machine_id()?;
            return Ok(());
        }
        if self.page == Page::History {
            for index in 0..self.snapshot.recent_events.len().min(10) {
                if history_row_rect(index).contains(x, y) {
                    self.selected_event = index;
                    self.redraw_all()?;
                    return Ok(());
                }
            }
        }
        if self.page == Page::Incidents {
            for index in 0..self.snapshot.incidents.len().min(6) {
                if incident_row_rect(index).contains(x, y) {
                    self.selected_incident = index;
                    self.redraw_all()?;
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn clamp_selection(&mut self) {
        if self.snapshot.recent_events.is_empty() {
            self.selected_event = 0;
        } else {
            self.selected_event = self
                .selected_event
                .min(self.snapshot.recent_events.len() - 1);
        }
        if self.snapshot.incidents.is_empty() {
            self.selected_incident = 0;
        } else {
            self.selected_incident = self
                .selected_incident
                .min(self.snapshot.incidents.len() - 1);
        }
    }

    fn move_selection(&mut self, delta: i32) -> Result<()> {
        match self.page {
            Page::History if !self.snapshot.recent_events.is_empty() => {
                let maximum = self.snapshot.recent_events.len().min(10) - 1;
                self.selected_event =
                    (self.selected_event as i32 + delta).clamp(0, maximum as i32) as usize;
                self.redraw_all()?;
            }
            Page::Incidents if !self.snapshot.incidents.is_empty() => {
                let maximum = self.snapshot.incidents.len().min(6) - 1;
                self.selected_incident =
                    (self.selected_incident as i32 + delta).clamp(0, maximum as i32) as usize;
                self.redraw_all()?;
            }
            _ => {}
        }
        Ok(())
    }

    fn toggle_theme(&mut self) -> Result<()> {
        self.theme = self.theme.toggle();
        if let Some(path) = self.theme_path.as_deref() {
            let _ = self.theme.save(path);
        }
        self.redraw_all()
    }

    fn toggle_machine_id(&mut self) -> Result<()> {
        self.show_machine_id = !self.show_machine_id;
        if let Some(path) = self.privacy_path.as_deref() {
            let _ = save_machine_id_visibility(path, self.show_machine_id);
        }
        self.redraw_all()
    }

    fn redraw_all(&mut self) -> Result<()> {
        let frame = self.logo.frame_at(self.logo_started.elapsed().as_millis());
        self.last_logo_frame = frame;
        render_dashboard(
            &mut self.canvas,
            &self.atlas,
            &self.icons,
            &self.snapshot,
            self.theme,
            self.page,
            &self.logo,
            frame,
            self.show_machine_id,
            self.selected_event,
            self.selected_incident,
        );
        self.put_image(0, 0, WIDTH as usize, HEIGHT as usize)
    }

    fn create_window(&mut self, visual: u32, black_pixel: u32) -> Result<()> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.window.to_le_bytes());
        data.extend_from_slice(&self.root_window.to_le_bytes());
        data.extend_from_slice(&0i16.to_le_bytes());
        data.extend_from_slice(&0i16.to_le_bytes());
        data.extend_from_slice(&(WIDTH as u16).to_le_bytes());
        data.extend_from_slice(&(HEIGHT as u16).to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&visual.to_le_bytes());
        data.extend_from_slice(&(2u32 | 2048u32).to_le_bytes());
        data.extend_from_slice(&black_pixel.to_le_bytes());
        data.extend_from_slice(&(1u32 | 4u32 | 0x8000u32 | 0x20000u32).to_le_bytes());
        self.send_request(1, &data)
    }

    fn create_gc(&mut self) -> Result<()> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.gc.to_le_bytes());
        data.extend_from_slice(&self.window.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        self.send_request(55, &data)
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

    fn map_window(&mut self) -> Result<()> {
        self.send_request(8, &self.window.to_le_bytes())
    }

    fn set_input_focus(&mut self) -> Result<()> {
        let mut request = Vec::with_capacity(12);
        request.push(42);
        request.push(1);
        request.extend_from_slice(&3u16.to_le_bytes());
        request.extend_from_slice(&self.window.to_le_bytes());
        request.extend_from_slice(&0u32.to_le_bytes());
        self.stream
            .write_all(&request)
            .map_err(|error| Error::io("failed to focus native X11 dashboard", error))
    }

    fn put_image(&mut self, x: i32, y: i32, width: usize, height: usize) -> Result<()> {
        if width == 0 || height == 0 {
            return Ok(());
        }
        let canvas_width = self.canvas.width();
        let canvas_height = self.canvas.height();
        if x < 0
            || y < 0
            || x as usize + width > canvas_width
            || y as usize + height > canvas_height
        {
            return Ok(());
        }
        let bytes_per_pixel = ((self.bits_per_pixel as usize) + 7) / 8;
        let row_bytes = width * bytes_per_pixel;
        let rows_per_request = (200_000 / row_bytes.max(1)).clamp(1, height);
        let pixels = self.canvas.pixels();
        let mut row_offset = 0usize;
        while row_offset < height {
            let strip_height = rows_per_request.min(height - row_offset);
            let data_bytes = row_bytes * strip_height;
            let data_words = (data_bytes + 3) / 4;
            let total_words = 6 + data_words;
            let mut request = Vec::with_capacity(total_words * 4);
            request.push(72);
            request.push(2);
            request.extend_from_slice(&(total_words as u16).to_le_bytes());
            request.extend_from_slice(&self.window.to_le_bytes());
            request.extend_from_slice(&self.gc.to_le_bytes());
            request.extend_from_slice(&(width as u16).to_le_bytes());
            request.extend_from_slice(&(strip_height as u16).to_le_bytes());
            request.extend_from_slice(&(x as i16).to_le_bytes());
            request.extend_from_slice(&((y + row_offset as i32) as i16).to_le_bytes());
            request.push(0);
            request.push(self.root_depth);
            request.push(0);
            request.push(0);
            for row in 0..strip_height {
                let source_row = (y as usize + row_offset + row) * canvas_width;
                for column in 0..width {
                    let color = pixels[source_row + x as usize + column];
                    let red = ((color >> 16) & 0xff) as usize;
                    let green = ((color >> 8) & 0xff) as usize;
                    let blue = (color & 0xff) as usize;
                    let value =
                        self.red_table[red] | self.green_table[green] | self.blue_table[blue];
                    match bytes_per_pixel {
                        4 => request.extend_from_slice(&value.to_le_bytes()),
                        3 => {
                            request.push((value & 0xff) as u8);
                            request.push(((value >> 8) & 0xff) as u8);
                            request.push(((value >> 16) & 0xff) as u8);
                        }
                        2 => request.extend_from_slice(&(value as u16).to_le_bytes()),
                        _ => request.push(value as u8),
                    }
                }
            }
            while request.len() % 4 != 0 {
                request.push(0);
            }
            self.stream
                .write_all(&request)
                .map_err(|error| Error::io("failed to send native X11 image", error))?;
            row_offset += strip_height;
        }
        Ok(())
    }

    fn send_request(&mut self, opcode: u8, data: &[u8]) -> Result<()> {
        if data.len() % 4 != 0 {
            return Err(Error::lifecycle("internal X11 request is not aligned"));
        }
        let total_words = (4 + data.len()) / 4;
        if total_words > u16::MAX as usize {
            return Err(Error::lifecycle("internal X11 request is too large"));
        }
        let mut request = Vec::with_capacity(4 + data.len());
        request.push(opcode);
        request.push(0);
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
}

fn channel_table(mask: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let shift = mask.trailing_zeros();
    let max = mask >> shift;
    if max == 0 {
        return table;
    }
    for (value, entry) in table.iter_mut().enumerate() {
        *entry = (((value as u32) * max + 127) / 255) << shift;
    }
    table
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

    fn push_auth_field(output: &mut Vec<u8>, value: &[u8]) {
        output.extend_from_slice(&(value.len() as u16).to_be_bytes());
        output.extend_from_slice(value);
    }

    #[test]
    fn xauthority_display_field_without_colon_is_matched() {
        let cookie = [0x5au8; 16];
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&256u16.to_be_bytes());
        push_auth_field(&mut bytes, b"BLACKMAFIA");
        push_auth_field(&mut bytes, b"0");
        push_auth_field(&mut bytes, b"MIT-MAGIC-COOKIE-1");
        push_auth_field(&mut bytes, &cookie);
        assert_eq!(read_xauthority_bytes(&bytes, 0), cookie);
        assert!(read_xauthority_bytes(&bytes, 1).is_empty());
        assert!(display_field_matches(":0", 0));
        assert!(display_field_matches("0.0", 0));
        assert!(display_field_matches("localhost:0", 0));
    }

    #[test]
    fn setup_request_pads_auth_name_before_cookie() {
        let cookie = [0x11u8; 16];
        let setup = build_setup_request(&cookie);
        assert_eq!(setup.len() % 4, 0);
        assert_eq!(&setup[32..48], &cookie);
        let unauthenticated = build_setup_request(&[]);
        assert_eq!(
            u16::from_le_bytes([unauthenticated[6], unauthenticated[7]]),
            0
        );
        assert_eq!(
            u16::from_le_bytes([unauthenticated[8], unauthenticated[9]]),
            0
        );
    }

    #[test]
    fn channel_tables_pack_standard_truecolor_masks() {
        let red = channel_table(0xff0000);
        let green = channel_table(0x00ff00);
        let blue = channel_table(0x0000ff);
        assert_eq!(red[255], 0xff0000);
        assert_eq!(green[255], 0x00ff00);
        assert_eq!(blue[255], 0x0000ff);
        assert_eq!(red[128] | green[64] | blue[32], 0x804020);
    }
}
