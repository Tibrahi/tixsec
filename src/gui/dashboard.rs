use crate::core::config::Config;
use crate::core::error::Result;
use crate::core::events::{EventRecord, EventStore};
use crate::core::humanize::{
    actor_label, category_label, collector_label, confidence_label, event_description, event_title,
    gap_label, is_activity_feed_event, operation_label, process_label, resource_label,
    result_label, rule_label, rule_reason, source_label,
};
use crate::core::incident::IncidentStore;
use crate::core::lifecycle::Application;
use crate::core::profile::{AdministratorProfile, MachineProfile};
use crate::core::storage::write_private_atomic;
use crate::gui::canvas::Canvas;
use crate::gui::font::FontAtlas;
use crate::gui::gif::GifAnimation;
use crate::gui::icons::{Icon, IconAtlas};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub const WIDTH: i32 = 1200;
pub const HEIGHT: i32 = 720;
pub const LOGO_X: i32 = 28;
pub const LOGO_Y: i32 = 12;
pub const LOGO_SIZE: usize = 64;
pub const LOGO_BADGE_PAD: i32 = 4;
const DATA_REFRESH_MS: u64 = 2_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Theme {
    Dark,
    Light,
}

impl Theme {
    pub fn toggle(self) -> Self {
        match self {
            Theme::Dark => Theme::Light,
            Theme::Light => Theme::Dark,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Theme::Dark => "Dark",
            Theme::Light => "Light",
        }
    }

    pub fn palette(self) -> Palette {
        match self {
            Theme::Dark => Palette {
                bg: 0x0b1220,
                surface: 0x111a2e,
                surface_alt: 0x17233d,
                border: 0x263657,
                text: 0xf3f6fc,
                muted: 0x91a0bd,
                accent: 0x22d3ee,
                accent_bg: 0x0e2a3a,
                success: 0x22c55e,
                warning: 0xf59e0b,
                danger: 0xef4444,
                shadow: 0x000000,
            },
            Theme::Light => Palette {
                bg: 0xf4f7fb,
                surface: 0xffffff,
                surface_alt: 0xeef3fa,
                border: 0xd8e2f0,
                text: 0x0f172a,
                muted: 0x5b6b84,
                accent: 0x0891b2,
                accent_bg: 0xe0f2fe,
                success: 0x16a34a,
                warning: 0xd97706,
                danger: 0xdc2626,
                shadow: 0x64748b,
            },
        }
    }

    pub fn load(path: Option<&Path>) -> Self {
        let Some(path) = path else {
            return Theme::Dark;
        };
        let Ok(text) = std::fs::read_to_string(path) else {
            return Theme::Dark;
        };
        for line in text.lines() {
            if let Some(value) = line.trim().strip_prefix("theme = ") {
                if value == "light" {
                    return Theme::Light;
                }
            }
        }
        Theme::Dark
    }

    pub fn save(self, path: &Path) -> Result<()> {
        write_private_atomic(path, &format!("theme = {}\n", self.as_str()))
    }

    fn as_str(self) -> &'static str {
        match self {
            Theme::Dark => "dark",
            Theme::Light => "light",
        }
    }
}

pub fn load_machine_id_visibility(path: Option<&Path>) -> bool {
    let Some(path) = path else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    text.lines()
        .any(|line| line.trim() == "show_machine_id = true")
}

pub fn save_machine_id_visibility(path: &Path, visible: bool) -> Result<()> {
    write_private_atomic(
        path,
        &format!(
            "show_machine_id = {}\n",
            if visible { "true" } else { "false" }
        ),
    )
}

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub bg: u32,
    pub surface: u32,
    pub surface_alt: u32,
    pub border: u32,
    pub text: u32,
    pub muted: u32,
    pub accent: u32,
    pub accent_bg: u32,
    pub success: u32,
    pub warning: u32,
    pub danger: u32,
    pub shadow: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Page {
    Overview,
    History,
    Incidents,
    Profile,
    Settings,
}

impl Page {
    pub fn label(self) -> &'static str {
        match self {
            Page::Overview => "Overview",
            Page::History => "History",
            Page::Incidents => "Incidents",
            Page::Profile => "Profile",
            Page::Settings => "Settings",
        }
    }

    pub fn icon(self) -> Icon {
        match self {
            Page::Overview => Icon::Dashboard,
            Page::History => Icon::History,
            Page::Incidents => Icon::Warning,
            Page::Profile => Icon::User,
            Page::Settings => Icon::Cog,
        }
    }

    pub fn from_keycode(keycode: u8) -> Option<Self> {
        match keycode {
            10 => Some(Page::Overview),
            11 => Some(Page::History),
            12 => Some(Page::Incidents),
            13 => Some(Page::Profile),
            14 => Some(Page::Settings),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    pub fn contains(self, x: i32, y: i32) -> bool {
        x >= self.x && y >= self.y && x < self.x + self.width && y < self.y + self.height
    }
}

pub fn tab_rects() -> [(Page, Rect); 5] {
    [
        (
            Page::Overview,
            Rect {
                x: 28,
                y: 94,
                width: 126,
                height: 34,
            },
        ),
        (
            Page::History,
            Rect {
                x: 162,
                y: 94,
                width: 126,
                height: 34,
            },
        ),
        (
            Page::Incidents,
            Rect {
                x: 296,
                y: 94,
                width: 126,
                height: 34,
            },
        ),
        (
            Page::Profile,
            Rect {
                x: 430,
                y: 94,
                width: 126,
                height: 34,
            },
        ),
        (
            Page::Settings,
            Rect {
                x: 564,
                y: 94,
                width: 126,
                height: 34,
            },
        ),
    ]
}

pub fn theme_button_rect() -> Rect {
    Rect {
        x: 1058,
        y: 24,
        width: 114,
        height: 36,
    }
}

pub fn history_row_rect(index: usize) -> Rect {
    Rect {
        x: 44,
        y: 188 + index as i32 * 42,
        width: 708,
        height: 40,
    }
}

pub fn incident_row_rect(index: usize) -> Rect {
    Rect {
        x: 44,
        y: 188 + index as i32 * 66,
        width: 568,
        height: 62,
    }
}

pub fn machine_id_toggle_rect() -> Rect {
    Rect {
        x: 532,
        y: 368,
        width: 36,
        height: 36,
    }
}

pub fn settings_privacy_rect() -> Rect {
    Rect {
        x: 1040,
        y: 456,
        width: 108,
        height: 36,
    }
}

pub fn data_refresh_interval() -> std::time::Duration {
    std::time::Duration::from_millis(DATA_REFRESH_MS)
}

#[derive(Clone, Debug)]
pub struct EventSummary {
    pub sequence: u64,
    pub category: String,
    pub title: String,
    pub description: String,
    pub category_label: String,
    pub operation_label: String,
    pub result_label: String,
    pub actor_label: String,
    pub resource_label: String,
    pub process_label: String,
    pub source_label: String,
    pub time_label: String,
}

#[derive(Clone, Debug)]
pub struct AlertSummary {
    pub sequence: u64,
    pub title: String,
    pub severity_label: String,
    pub reason: String,
    pub time_label: String,
}

#[derive(Clone, Debug)]
pub struct IncidentSummary {
    pub id: String,
    pub status_label: String,
    pub severity_label: String,
    pub title: String,
    pub summary: String,
    pub created_label: String,
    pub updated_label: String,
}

#[derive(Clone, Debug)]
pub struct CollectorSummary {
    pub id: String,
    pub label: String,
    pub state_label: String,
    pub observations: u64,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct DashboardSnapshot {
    pub protection: String,
    pub engine_running: bool,
    pub engine_reason: String,
    pub event_count: usize,
    pub incident_count: usize,
    pub state_dir: String,
    pub hostname: String,
    pub account_name: String,
    pub administrator: bool,
    pub collectors: Vec<CollectorSummary>,
    pub recent_alerts: Vec<AlertSummary>,
    pub recent_events: Vec<EventSummary>,
    pub incidents: Vec<IncidentSummary>,
    pub gaps: Vec<String>,
    pub activity_mix: Vec<(String, usize)>,
    pub config: Option<Config>,
    pub machine_profile: Option<MachineProfile>,
    pub administrator_profile: Option<AdministratorProfile>,
    pub error: Option<String>,
}

impl DashboardSnapshot {
    pub fn load() -> Self {
        Self::load_with_previous(None)
    }

    pub fn refresh(previous: &Self) -> Self {
        Self::load_with_previous(Some(previous))
    }

    fn load_with_previous(previous: Option<&Self>) -> Self {
        let mut application = match Application::new() {
            Ok(application) => application,
            Err(error) => return Self::failed(format!("core error: {error}")),
        };
        let state_dir = application.paths().root.display().to_string();
        let config = Config::load(&application.paths().config).ok();
        let machine_profile = MachineProfile::load(&application.paths().profile).ok();
        let administrator_profile = application.administrator_profile().ok();
        let status = match application.status() {
            Ok(status) => status,
            Err(error) => {
                return Self {
                    protection: "FAILED".to_owned(),
                    engine_running: false,
                    engine_reason: format!("status error: {error}"),
                    event_count: 0,
                    incident_count: 0,
                    state_dir,
                    hostname: machine_profile
                        .as_ref()
                        .map(|profile| profile.hostname.clone())
                        .unwrap_or_else(|| "This computer".to_owned()),
                    account_name: administrator_profile
                        .as_ref()
                        .and_then(|profile| profile.account_name.clone())
                        .unwrap_or_else(|| "Local user".to_owned()),
                    administrator: administrator_profile
                        .as_ref()
                        .map(|profile| profile.privileged)
                        .unwrap_or(false),
                    collectors: Vec::new(),
                    recent_alerts: Vec::new(),
                    recent_events: Vec::new(),
                    incidents: Vec::new(),
                    gaps: Vec::new(),
                    activity_mix: Vec::new(),
                    config,
                    machine_profile,
                    administrator_profile,
                    error: Some(error.to_string()),
                }
            }
        };
        let event_path = &application.paths().events;
        let recent_alerts = match previous {
            None => tail_events_matching(event_path, 5, 64 * 1024 * 1024, |event| {
                event.category == "detection"
            })
            .iter()
            .map(alert_summary)
            .collect::<Vec<_>>(),
            Some(previous) => {
                let fresh = tail_events_matching(event_path, 5, 512 * 1024, |event| {
                    event.category == "detection"
                })
                .iter()
                .map(alert_summary)
                .collect::<Vec<_>>();
                merge_alerts(fresh, &previous.recent_alerts, 5)
            }
        };
        let recent_events = match previous {
            None => tail_events_matching(event_path, 12, 64 * 1024 * 1024, |event| {
                is_activity_feed_event(&event.category, &event.operation, &event.result)
            })
            .iter()
            .map(event_summary)
            .collect::<Vec<_>>(),
            Some(previous) => {
                let fresh = tail_events_matching(event_path, 12, 512 * 1024, |event| {
                    is_activity_feed_event(&event.category, &event.operation, &event.result)
                })
                .iter()
                .map(event_summary)
                .collect::<Vec<_>>();
                merge_events(fresh, &previous.recent_events, 12)
            }
        };
        let tail_events = read_tail_events(event_path, 1_048_576);
        let incidents = IncidentStore::new(&application.paths().root)
            .list()
            .unwrap_or_default()
            .into_iter()
            .rev()
            .map(|incident| IncidentSummary {
                id: incident.incident_id,
                status_label: result_label(incident.status.label()),
                severity_label: result_label(&incident.severity),
                title: rule_label(&incident.rule_id),
                summary: rule_reason(&incident.rule_id)
                    .map(str::to_owned)
                    .unwrap_or(incident.summary),
                created_label: format_unix_utc(incident.created_unix),
                updated_label: format_unix_utc(incident.updated_unix),
            })
            .collect::<Vec<_>>();
        let collectors = status
            .sentinel
            .collectors
            .iter()
            .map(|collector| CollectorSummary {
                id: collector.id.clone(),
                label: collector_label(&collector.id),
                state_label: result_label(collector.state.label()),
                observations: collector.observations,
                detail: collector.detail.clone(),
            })
            .collect::<Vec<_>>();
        let event_count = status.sentinel.event_record_count.unwrap_or(0) as usize;
        let mut gaps = status
            .sentinel
            .monitoring_gaps
            .iter()
            .map(|gap| gap_label(gap))
            .collect::<Vec<_>>();
        gaps.dedup();
        let activity_mix = activity_mix(&tail_events);
        let hostname = machine_profile
            .as_ref()
            .map(|profile| profile.hostname.clone())
            .unwrap_or_else(|| "This computer".to_owned());
        let account_name = administrator_profile
            .as_ref()
            .and_then(|profile| profile.account_name.clone())
            .unwrap_or_else(|| "Local user".to_owned());
        let administrator = administrator_profile
            .as_ref()
            .map(|profile| profile.privileged)
            .unwrap_or(false);
        Self {
            protection: status.state.label().to_owned(),
            engine_running: status.sentinel.running,
            engine_reason: status.sentinel.reason.clone(),
            event_count,
            incident_count: incidents.len(),
            state_dir,
            hostname,
            account_name,
            administrator,
            collectors,
            recent_alerts,
            recent_events,
            incidents,
            gaps,
            activity_mix,
            config,
            machine_profile,
            administrator_profile,
            error: if status.issues.is_empty() {
                None
            } else {
                Some(status.issues.join("; "))
            },
        }
    }

    fn failed(message: String) -> Self {
        DashboardSnapshot {
            protection: "FAILED".to_owned(),
            engine_running: false,
            engine_reason: message.clone(),
            event_count: 0,
            incident_count: 0,
            state_dir: "unavailable".to_owned(),
            hostname: "This computer".to_owned(),
            account_name: "Local user".to_owned(),
            administrator: false,
            collectors: Vec::new(),
            recent_alerts: Vec::new(),
            recent_events: Vec::new(),
            incidents: Vec::new(),
            gaps: vec![message.clone()],
            activity_mix: Vec::new(),
            config: None,
            machine_profile: None,
            administrator_profile: None,
            error: Some(message),
        }
    }
}

struct TailEvent {
    sequence: u64,
    category: String,
    source: String,
    collected_unix: u64,
    actor: String,
    process: String,
    resource: String,
    operation: String,
    result: String,
    original: String,
}

fn event_summary(event: &TailEvent) -> EventSummary {
    EventSummary {
        sequence: event.sequence,
        category: event.category.clone(),
        title: event_title(&event.category, &event.operation, &event.result),
        description: event_description(
            &event.category,
            &event.operation,
            &event.result,
            &event.actor,
            &event.resource,
            &event.original,
        ),
        category_label: category_label(&event.category),
        operation_label: operation_label(&event.operation),
        result_label: if event.category == "correlation" {
            confidence_label(&event.result)
        } else {
            result_label(&event.result)
        },
        actor_label: actor_label(&event.actor),
        resource_label: resource_label(&event.category, &event.resource),
        process_label: process_label(&event.process),
        source_label: source_label(&event.source),
        time_label: format_time_utc(event.collected_unix),
    }
}

fn activity_mix(events: &[TailEvent]) -> Vec<(String, usize)> {
    let mut groups: BTreeMap<&'static str, usize> = BTreeMap::new();
    for event in events {
        let group = match event.category.as_str() {
            "authentication" => Some("Sign-ins"),
            "file_integrity" => Some("Files"),
            "network_snapshot" | "network_snapshot_absence" | "network_policy" => Some("Network"),
            "process_lifecycle" => Some("Processes"),
            "detection" => Some("Alerts"),
            "enforcement" => Some("Actions"),
            _ => None,
        };
        if let Some(group) = group {
            *groups.entry(group).or_default() += 1;
        }
    }
    [
        "Sign-ins",
        "Files",
        "Network",
        "Processes",
        "Alerts",
        "Actions",
    ]
    .into_iter()
    .filter_map(|label| {
        groups
            .get(label)
            .copied()
            .filter(|count| *count > 0)
            .map(|count| (label.to_owned(), count))
    })
    .collect()
}

pub fn render_dashboard(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    theme: Theme,
    page: Page,
    logo: &GifAnimation,
    logo_frame: usize,
    show_machine_id: bool,
    selected_event: usize,
    selected_incident: usize,
) {
    let palette = theme.palette();
    canvas.clear(palette.bg);
    render_header(
        canvas, atlas, icons, snapshot, &palette, theme, logo, logo_frame,
    );
    render_navigation(canvas, atlas, icons, &palette, page);
    match page {
        Page::Overview => render_overview(canvas, atlas, icons, snapshot, &palette),
        Page::History => render_history(canvas, atlas, icons, snapshot, &palette, selected_event),
        Page::Incidents => {
            render_incidents(canvas, atlas, icons, snapshot, &palette, selected_incident)
        }
        Page::Profile => render_profile(canvas, atlas, icons, snapshot, &palette, show_machine_id),
        Page::Settings => render_settings(
            canvas,
            atlas,
            icons,
            snapshot,
            &palette,
            theme,
            show_machine_id,
        ),
    }
    render_footer(canvas, atlas, &palette);
}

pub fn render_logo_region(
    canvas: &mut Canvas,
    theme: Theme,
    logo: &GifAnimation,
    logo_frame: usize,
) {
    let palette = theme.palette();
    let x = LOGO_X - LOGO_BADGE_PAD;
    let y = LOGO_Y - LOGO_BADGE_PAD;
    let size = LOGO_SIZE as i32 + LOGO_BADGE_PAD * 2;
    canvas.fill_rect(x, y, size, size, palette.bg);
    if logo.width == LOGO_SIZE && logo.height == LOGO_SIZE {
        if let Some(frame) = logo.frames.get(logo_frame) {
            canvas.draw_rgba(LOGO_X, LOGO_Y, LOGO_SIZE, LOGO_SIZE, frame);
        }
    }
}

fn render_header(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    theme: Theme,
    logo: &GifAnimation,
    logo_frame: usize,
) {
    canvas.fill_rect(0, 0, WIDTH, 88, palette.bg);
    canvas.fill_rect(0, 87, WIDTH, 1, palette.border);
    render_logo_region(canvas, theme, logo, logo_frame);
    canvas.draw_text(atlas, 108, 16, "TIXSEC", 26, true, palette.text);
    let role = if snapshot.administrator {
        "Administrator"
    } else {
        "Standard user"
    };
    canvas.draw_text(
        atlas,
        108,
        50,
        &format!(
            "{}  |  {}  |  {}",
            snapshot.hostname, snapshot.account_name, role
        ),
        12,
        false,
        palette.muted,
    );
    let (protection_color, protection_text, protection_icon) =
        protection_badge(&snapshot.protection, palette);
    draw_pill(
        canvas,
        atlas,
        icons,
        792,
        27,
        protection_text,
        12,
        true,
        protection_color,
        palette.surface_alt,
        Some(protection_icon),
    );
    let (engine_color, engine_text) = if snapshot.engine_running {
        (palette.success, "RUNNING")
    } else {
        (palette.muted, "STOPPED")
    };
    draw_pill(
        canvas,
        atlas,
        icons,
        924,
        27,
        engine_text,
        12,
        true,
        engine_color,
        palette.surface_alt,
        Some(Icon::Bolt),
    );
    let theme_rect = theme_button_rect();
    canvas.stroke_rounded_rect(
        theme_rect.x,
        theme_rect.y,
        theme_rect.width,
        theme_rect.height,
        10,
        palette.border,
        palette.surface_alt,
    );
    let theme_icon = if theme == Theme::Dark {
        Icon::Sun
    } else {
        Icon::Moon
    };
    icons.draw(
        canvas,
        theme_rect.x + 12,
        theme_rect.y + 10,
        16,
        theme_icon,
        palette.accent,
    );
    canvas.draw_text(
        atlas,
        theme_rect.x + 34,
        theme_rect.y + 10,
        &format!("{} mode", theme.label()),
        12,
        true,
        palette.accent,
    );
}

fn render_navigation(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    palette: &Palette,
    page: Page,
) {
    canvas.fill_rect(0, 88, WIDTH, 48, palette.surface);
    canvas.fill_rect(0, 135, WIDTH, 1, palette.border);
    for (tab_page, rect) in tab_rects() {
        let active = tab_page == page;
        if active {
            canvas.fill_rounded_rect(
                rect.x,
                rect.y,
                rect.width,
                rect.height,
                10,
                palette.accent_bg,
            );
        }
        let color = if active {
            palette.accent
        } else {
            palette.muted
        };
        icons.draw(canvas, rect.x + 14, rect.y + 9, 16, tab_page.icon(), color);
        canvas.draw_text(
            atlas,
            rect.x + 38,
            rect.y + 9,
            tab_page.label(),
            14,
            true,
            color,
        );
    }
}

fn render_footer(canvas: &mut Canvas, atlas: &FontAtlas, palette: &Palette) {
    canvas.fill_rect(0, 680, WIDTH, 1, palette.border);
    canvas.fill_rect(0, 681, WIDTH, 39, palette.surface);
    canvas.draw_text(
        atlas,
        28,
        695,
        "TIXSEC keeps protecting this computer when this window is closed.",
        12,
        false,
        palette.muted,
    );
    canvas.draw_text_right(
        atlas,
        WIDTH - 28,
        695,
        "1-5 Sections  |  T Theme  |  E Device ID  |  R Refresh  |  Q Close",
        12,
        false,
        palette.muted,
    );
}

fn render_overview(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
) {
    let card_width = 274;
    let card_height = 104;
    let gap = 16;
    let top = 148;
    draw_protection_card(
        canvas,
        atlas,
        icons,
        28,
        top,
        card_width,
        card_height,
        snapshot,
        palette,
    );
    let engine_subtitle = if snapshot.engine_running {
        "Background protection".to_owned()
    } else {
        truncate(&snapshot.engine_reason, 30)
    };
    draw_stat_card(
        canvas,
        atlas,
        icons,
        28 + (card_width + gap),
        top,
        card_width,
        card_height,
        "ENGINE",
        if snapshot.engine_running {
            "RUNNING"
        } else {
            "STOPPED"
        },
        if snapshot.engine_running {
            palette.success
        } else {
            palette.muted
        },
        &engine_subtitle,
        Icon::Bolt,
        palette,
    );
    draw_stat_card(
        canvas,
        atlas,
        icons,
        28 + (card_width + gap) * 2,
        top,
        card_width,
        card_height,
        "ACTIVITY",
        &format_count(snapshot.event_count),
        palette.text,
        "Recorded security events",
        Icon::List,
        palette,
    );
    draw_stat_card(
        canvas,
        atlas,
        icons,
        28 + (card_width + gap) * 3,
        top,
        card_width,
        card_height,
        "INCIDENTS",
        &format_count(snapshot.incident_count),
        palette.accent,
        &match snapshot.recent_alerts.len() {
            1 => "1 recent alert".to_owned(),
            count => format!("{count} recent alerts"),
        },
        Icon::Warning,
        palette,
    );

    draw_card(
        canvas,
        atlas,
        icons,
        28,
        268,
        600,
        220,
        "MONITORING HEALTH",
        Icon::Activity,
        palette,
    );
    if snapshot.collectors.is_empty() {
        canvas.draw_text(
            atlas,
            48,
            312,
            "Monitoring details are not available yet.",
            14,
            false,
            palette.muted,
        );
    } else {
        let mut row_y = 306;
        for collector in snapshot.collectors.iter().take(4) {
            let color = state_color(&collector.state_label, palette);
            icons.draw(
                canvas,
                48,
                row_y + 2,
                20,
                collector_icon(&collector.id),
                color,
            );
            canvas.draw_text(atlas, 78, row_y, &collector.label, 14, true, palette.text);
            draw_pill(
                canvas,
                atlas,
                icons,
                246,
                row_y - 3,
                &collector.state_label,
                12,
                true,
                color,
                palette.surface_alt,
                None,
            );
            canvas.draw_text_right(
                atlas,
                608,
                row_y,
                &format!("{} records", format_count(collector.observations as usize)),
                12,
                false,
                palette.muted,
            );
            canvas.draw_text(
                atlas,
                78,
                row_y + 17,
                &truncate(&collector.detail, 68),
                12,
                false,
                palette.muted,
            );
            canvas.fill_rect(48, row_y + 35, 560, 1, palette.border);
            row_y += 46;
        }
    }

    draw_card(
        canvas,
        atlas,
        icons,
        644,
        268,
        528,
        220,
        "RECENT ALERTS",
        Icon::Warning,
        palette,
    );
    if snapshot.recent_alerts.is_empty() {
        icons.draw(canvas, 664, 310, 24, Icon::Check, palette.success);
        canvas.draw_text(
            atlas,
            700,
            312,
            "No security alerts have been raised.",
            14,
            false,
            palette.muted,
        );
    } else {
        let mut row_y = 306;
        for alert in snapshot.recent_alerts.iter().take(3) {
            let severity_color = severity_color(&alert.severity_label, palette);
            draw_pill(
                canvas,
                atlas,
                icons,
                664,
                row_y - 3,
                &alert.severity_label,
                12,
                true,
                severity_color,
                palette.surface_alt,
                None,
            );
            canvas.draw_text_right(
                atlas,
                1152,
                row_y,
                &alert.time_label,
                12,
                false,
                palette.muted,
            );
            canvas.draw_text(
                atlas,
                664,
                row_y + 20,
                &truncate(&alert.title, 46),
                14,
                true,
                palette.text,
            );
            canvas.draw_text(
                atlas,
                664,
                row_y + 38,
                &truncate(&alert.reason, 72),
                12,
                false,
                palette.muted,
            );
            row_y += 56;
        }
    }

    draw_card(
        canvas,
        atlas,
        icons,
        28,
        504,
        600,
        160,
        "RECENT ACTIVITY MIX",
        Icon::Chart,
        palette,
    );
    if snapshot.activity_mix.is_empty() {
        canvas.draw_text(
            atlas,
            48,
            548,
            "No recent activity to summarize.",
            14,
            false,
            palette.muted,
        );
    } else {
        let max_count = snapshot
            .activity_mix
            .iter()
            .map(|(_, count)| *count)
            .max()
            .unwrap_or(1);
        let mut row_y = 542;
        for (label, count) in snapshot.activity_mix.iter().take(4) {
            let color = activity_color(label, palette);
            canvas.draw_text(atlas, 48, row_y, label, 12, true, palette.text);
            canvas.fill_rounded_rect(150, row_y + 1, 380, 12, 6, palette.surface_alt);
            let width = ((*count as f32 / max_count as f32) * 380.0).round() as i32;
            canvas.fill_rounded_rect(150, row_y + 1, width.max(4), 12, 6, color);
            canvas.draw_text_right(
                atlas,
                608,
                row_y,
                &format_count(*count),
                12,
                false,
                palette.muted,
            );
            row_y += 26;
        }
    }

    draw_card(
        canvas,
        atlas,
        icons,
        644,
        504,
        528,
        160,
        "MONITORING LIMITS",
        Icon::Info,
        palette,
    );
    if snapshot.gaps.is_empty() {
        canvas.draw_text(
            atlas,
            664,
            548,
            "No monitoring limits reported.",
            14,
            false,
            palette.muted,
        );
    } else {
        let mut row_y = 544;
        for gap in snapshot.gaps.iter().take(4) {
            let line = truncate(gap, 76);
            canvas.draw_text(atlas, 664, row_y, &line, 12, false, palette.muted);
            row_y += 22;
        }
    }
}

fn draw_protection_card(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
) {
    draw_card(
        canvas,
        atlas,
        icons,
        x,
        y,
        width,
        height,
        "PROTECTION",
        Icon::Shield,
        palette,
    );
    let (color, text, icon) = protection_badge(&snapshot.protection, palette);
    canvas.draw_text(atlas, x + 20, y + 42, text, 26, true, color);
    canvas.draw_text(
        atlas,
        x + 20,
        y + 76,
        match snapshot.protection.as_str() {
            "ACTIVE" => "All protections are active",
            "DEGRADED" => "Some protection features are limited",
            "STOPPED" => "Protection is stopped",
            "FAILED" => "Protection failed to start",
            _ => "Protection state is unknown",
        },
        12,
        false,
        palette.muted,
    );
    canvas.draw_ring(x + width - 52, y + 54, 27, 6, color);
    canvas.draw_circle(x + width - 52, y + 54, 18, palette.surface_alt);
    icons.draw(canvas, x + width - 64, y + 42, 24, icon, color);
}

fn render_history(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    selected_event: usize,
) {
    draw_card(
        canvas,
        atlas,
        icons,
        28,
        148,
        740,
        516,
        "HISTORY",
        Icon::History,
        palette,
    );
    if snapshot.recent_events.is_empty() {
        icons.draw(canvas, 48, 196, 24, Icon::Info, palette.muted);
        canvas.draw_text(
            atlas,
            82,
            198,
            "Nothing has been recorded yet.",
            14,
            false,
            palette.muted,
        );
    } else {
        for (index, event) in snapshot.recent_events.iter().take(10).enumerate() {
            let rect = history_row_rect(index);
            if index == selected_event {
                canvas.fill_rounded_rect(
                    rect.x,
                    rect.y,
                    rect.width,
                    rect.height,
                    8,
                    palette.accent_bg,
                );
            }
            let color = result_color(&event.result_label, palette);
            let icon = event_icon(&event.category, &event.result_label);
            icons.draw(canvas, rect.x + 8, rect.y + 10, 20, icon, color);
            canvas.draw_text(
                atlas,
                rect.x + 38,
                rect.y + 11,
                &event.time_label,
                12,
                false,
                palette.muted,
            );
            canvas.draw_text(
                atlas,
                rect.x + 110,
                rect.y + 10,
                &truncate(&event.title, 42),
                14,
                true,
                palette.text,
            );
            canvas.draw_text_right(
                atlas,
                rect.x + rect.width - 12,
                rect.y + 11,
                &event.result_label,
                12,
                false,
                color,
            );
            canvas.fill_rect(rect.x, rect.y + 40, rect.width, 1, palette.border);
        }
    }

    draw_card(
        canvas,
        atlas,
        icons,
        784,
        148,
        388,
        516,
        "EVENT DETAILS",
        Icon::Info,
        palette,
    );
    if let Some(event) = snapshot.recent_events.get(selected_event) {
        let mut y = 198;
        for line in wrap_text(atlas, &event.title, 20, true, 348) {
            canvas.draw_text(atlas, 804, y, &line, 20, true, palette.text);
            y += 26;
        }
        canvas.draw_text(atlas, 804, y, &event.time_label, 12, false, palette.muted);
        y += 24;
        let color = result_color(&event.result_label, palette);
        draw_pill(
            canvas,
            atlas,
            icons,
            804,
            y,
            &event.result_label,
            12,
            true,
            color,
            palette.surface_alt,
            None,
        );
        y += 36;
        for line in wrap_text(atlas, &event.description, 14, false, 348) {
            canvas.draw_text(atlas, 804, y, &line, 14, false, palette.text);
            y += 20;
        }
        y += 12;
        let details = [
            ("Who or what", event.actor_label.clone()),
            ("Where", event.resource_label.clone()),
            ("Process", event.process_label.clone()),
            ("Source", event.source_label.clone()),
            ("Type", event.category_label.clone()),
            ("Action", event.operation_label.clone()),
            ("Reference", format!("Record #{}", event.sequence)),
        ];
        for (label, value) in details {
            if y + 30 > 654 {
                break;
            }
            canvas.draw_text(atlas, 804, y, label, 12, true, palette.muted);
            canvas.draw_text(
                atlas,
                804,
                y + 15,
                &truncate(&value, 48),
                14,
                false,
                palette.text,
            );
            canvas.fill_rect(804, y + 30, 348, 1, palette.border);
            y += 36;
        }
    } else {
        canvas.draw_text(
            atlas,
            804,
            198,
            "Choose an item from the list to see what happened.",
            14,
            false,
            palette.muted,
        );
    }
}

fn render_incidents(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    selected_incident: usize,
) {
    draw_card(
        canvas,
        atlas,
        icons,
        28,
        148,
        600,
        516,
        "INCIDENTS",
        Icon::Warning,
        palette,
    );
    if snapshot.incidents.is_empty() {
        icons.draw(canvas, 48, 196, 24, Icon::Check, palette.success);
        canvas.draw_text(
            atlas,
            82,
            198,
            "No incidents recorded. TIXSEC opens one when a rule matches activity.",
            14,
            false,
            palette.muted,
        );
    } else {
        for (index, incident) in snapshot.incidents.iter().take(6).enumerate() {
            let rect = incident_row_rect(index);
            if index == selected_incident {
                canvas.fill_rounded_rect(
                    rect.x,
                    rect.y,
                    rect.width,
                    rect.height,
                    8,
                    palette.accent_bg,
                );
            }
            let color = severity_color(&incident.severity_label, palette);
            icons.draw(canvas, rect.x + 8, rect.y + 14, 20, Icon::Warning, color);
            canvas.draw_text(
                atlas,
                rect.x + 38,
                rect.y + 10,
                &truncate(&incident.title, 40),
                14,
                true,
                palette.text,
            );
            draw_pill(
                canvas,
                atlas,
                icons,
                rect.x + 38,
                rect.y + 30,
                &incident.status_label,
                12,
                true,
                state_color(&incident.status_label, palette),
                palette.surface_alt,
                None,
            );
            draw_pill(
                canvas,
                atlas,
                icons,
                rect.x + 166,
                rect.y + 30,
                &incident.severity_label,
                12,
                true,
                color,
                palette.surface_alt,
                None,
            );
            canvas.draw_text_right(
                atlas,
                rect.x + rect.width - 12,
                rect.y + 12,
                &incident.created_label,
                12,
                false,
                palette.muted,
            );
            canvas.draw_text(
                atlas,
                rect.x + 38,
                rect.y + 48,
                &truncate(&incident.summary, 62),
                12,
                false,
                palette.muted,
            );
            canvas.fill_rect(rect.x, rect.y + 62, rect.width, 1, palette.border);
        }
    }

    draw_card(
        canvas,
        atlas,
        icons,
        644,
        148,
        528,
        516,
        "INCIDENT DETAILS",
        Icon::Warning,
        palette,
    );
    if let Some(incident) = snapshot.incidents.get(selected_incident) {
        let mut y = 198;
        for line in wrap_text(atlas, &incident.title, 20, true, 488) {
            canvas.draw_text(atlas, 664, y, &line, 20, true, palette.text);
            y += 26;
        }
        draw_pill(
            canvas,
            atlas,
            icons,
            664,
            y + 4,
            &incident.status_label,
            12,
            true,
            state_color(&incident.status_label, palette),
            palette.surface_alt,
            None,
        );
        draw_pill(
            canvas,
            atlas,
            icons,
            804,
            y + 4,
            &incident.severity_label,
            12,
            true,
            severity_color(&incident.severity_label, palette),
            palette.surface_alt,
            None,
        );
        y += 44;
        canvas.draw_text(
            atlas,
            664,
            y,
            &format!("Incident {}", incident.id),
            12,
            false,
            palette.muted,
        );
        y += 24;
        canvas.draw_text(
            atlas,
            664,
            y,
            &format!("Opened: {}", incident.created_label),
            12,
            false,
            palette.muted,
        );
        y += 20;
        canvas.draw_text(
            atlas,
            664,
            y,
            &format!("Updated: {}", incident.updated_label),
            12,
            false,
            palette.muted,
        );
        y += 32;
        canvas.draw_text(atlas, 664, y, "What happened", 12, true, palette.muted);
        y += 22;
        for line in wrap_text(atlas, &incident.summary, 14, false, 488) {
            canvas.draw_text(atlas, 664, y, &line, 14, false, palette.text);
            y += 20;
        }
        y += 24;
        canvas.draw_text(atlas, 664, y, "Next step", 12, true, palette.muted);
        y += 22;
        for line in wrap_text(
            atlas,
            "Use the terminal to investigate, resolve, or close this incident.",
            14,
            false,
            488,
        ) {
            canvas.draw_text(atlas, 664, y, &line, 14, false, palette.text);
            y += 20;
        }
    } else if snapshot.incidents.is_empty() {
        canvas.draw_text(
            atlas,
            664,
            198,
            "No incident details to show.",
            14,
            false,
            palette.muted,
        );
    } else {
        canvas.draw_text(
            atlas,
            664,
            198,
            "Choose an incident from the list to see what happened.",
            14,
            false,
            palette.muted,
        );
    }
}

fn render_profile(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    show_machine_id: bool,
) {
    draw_card(
        canvas,
        atlas,
        icons,
        28,
        148,
        556,
        516,
        "DEVICE PROFILE",
        Icon::Desktop,
        palette,
    );
    let profile = snapshot.machine_profile.as_ref();
    let machine_id = profile
        .and_then(|profile| profile.machine_id.clone())
        .unwrap_or_else(|| "unavailable".to_owned());
    let machine_id_value = if machine_id == "unavailable" {
        "Unavailable".to_owned()
    } else if show_machine_id {
        machine_id.clone()
    } else {
        mask_machine_id(&machine_id)
    };
    let rows = [
        (
            "Computer name",
            profile
                .map(|profile| profile.hostname.clone())
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        (
            "Operating system",
            profile
                .map(|profile| profile.operating_system.clone())
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        (
            "System version",
            profile
                .map(|profile| profile.operating_system_version.clone())
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        (
            "Kernel version",
            profile
                .map(|profile| profile.kernel_version.clone())
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        (
            "Processor type",
            profile
                .map(|profile| profile.architecture.to_owned())
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        ("Device ID", machine_id_value),
        (
            "Profile created",
            profile
                .map(|profile| format_unix_utc(profile.profile_created_unix))
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        (
            "Profile ready",
            profile
                .map(|profile| if profile.installed { "Yes" } else { "No" }.to_owned())
                .unwrap_or_else(|| "No".to_owned()),
        ),
    ];
    let mut row_y = 196;
    for (index, (label, value)) in rows.iter().enumerate() {
        canvas.draw_text(atlas, 48, row_y, label, 12, true, palette.muted);
        canvas.draw_text(
            atlas,
            196,
            row_y,
            &truncate(value, 40),
            14,
            false,
            palette.text,
        );
        if index == 5 {
            let rect = machine_id_toggle_rect();
            icons.draw(
                canvas,
                rect.x + 6,
                rect.y + 6,
                20,
                if show_machine_id {
                    Icon::EyeOff
                } else {
                    Icon::Eye
                },
                palette.accent,
            );
        }
        canvas.fill_rect(48, row_y + 27, 512, 1, palette.border);
        row_y += 38;
    }
    icons.draw(canvas, 48, 620, 16, Icon::Info, palette.muted);
    canvas.draw_text(
        atlas,
        72,
        621,
        "Read directly from this computer.",
        12,
        false,
        palette.muted,
    );

    draw_card(
        canvas,
        atlas,
        icons,
        600,
        148,
        572,
        250,
        "ADMINISTRATOR PROFILE",
        Icon::User,
        palette,
    );
    let admin = snapshot.administrator_profile.as_ref();
    let admin_rows = [
        (
            "Signed-in account",
            admin
                .and_then(|profile| profile.account_name.clone())
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        (
            "Account number",
            admin
                .and_then(|profile| profile.uid)
                .map(|uid| uid.to_string())
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        (
            "Active account number",
            admin
                .and_then(|profile| profile.effective_uid)
                .map(|uid| uid.to_string())
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        (
            "Administrator access",
            admin
                .map(|profile| if profile.privileged { "Yes" } else { "No" }.to_owned())
                .unwrap_or_else(|| "No".to_owned()),
        ),
        (
            "Personal folder",
            admin
                .and_then(|profile| profile.home.clone())
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        (
            "Command shell",
            admin
                .and_then(|profile| profile.shell.clone())
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
    ];
    let mut row_y = 190;
    for (label, value) in admin_rows {
        canvas.draw_text(atlas, 620, row_y, label, 12, true, palette.muted);
        canvas.draw_text(
            atlas,
            760,
            row_y,
            &truncate(&value, 38),
            14,
            false,
            palette.text,
        );
        row_y += 30;
    }

    draw_card(
        canvas,
        atlas,
        icons,
        600,
        414,
        572,
        250,
        "PROFILE STATUS",
        Icon::Refresh,
        palette,
    );
    let (monitoring_available, monitoring_total) = profile
        .map(|profile| {
            (
                profile
                    .monitoring_capabilities
                    .iter()
                    .filter(|capability| capability.implemented)
                    .count(),
                profile.monitoring_capabilities.len(),
            )
        })
        .unwrap_or((0, 0));
    let (actions_available, actions_total) = profile
        .map(|profile| {
            (
                profile
                    .enforcement_capabilities
                    .iter()
                    .filter(|capability| capability.implemented)
                    .count(),
                profile.enforcement_capabilities.len(),
            )
        })
        .unwrap_or((0, 0));
    let lines = [
        format!("Updates every {} seconds.", DATA_REFRESH_MS / 1000),
        "Read from this computer.".to_owned(),
        format!("Monitoring features available: {monitoring_available} of {monitoring_total}."),
        format!("Protection actions available: {actions_available} of {actions_total}."),
        "No sample data is used.".to_owned(),
    ];
    let mut row_y = 460;
    for line in lines {
        canvas.draw_text(atlas, 620, row_y, &line, 14, false, palette.muted);
        row_y += 32;
    }
}

fn render_settings(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    theme: Theme,
    show_machine_id: bool,
) {
    draw_card(
        canvas,
        atlas,
        icons,
        28,
        148,
        556,
        250,
        "APPEARANCE",
        Icon::Sun,
        palette,
    );
    let appearance = [
        ("Theme", format!("{} mode", theme.label())),
        ("Font", "Roboto".to_owned()),
        ("Logo", "Original animated TIXSEC GIF".to_owned()),
        (
            "Theme control",
            "Press T or click the button below".to_owned(),
        ),
    ];
    let mut row_y = 192;
    for (label, value) in appearance {
        canvas.draw_text(atlas, 48, row_y, label, 12, true, palette.muted);
        canvas.draw_text(atlas, 176, row_y, &value, 14, false, palette.text);
        row_y += 38;
    }
    let theme_rect = Rect {
        x: 48,
        y: 342,
        width: 160,
        height: 34,
    };
    canvas.stroke_rounded_rect(
        theme_rect.x,
        theme_rect.y,
        theme_rect.width,
        theme_rect.height,
        10,
        palette.border,
        palette.surface_alt,
    );
    let theme_icon = if theme == Theme::Dark {
        Icon::Sun
    } else {
        Icon::Moon
    };
    icons.draw(
        canvas,
        theme_rect.x + 10,
        theme_rect.y + 9,
        16,
        theme_icon,
        palette.accent,
    );
    canvas.draw_text(
        atlas,
        theme_rect.x + 34,
        theme_rect.y + 9,
        &format!("Switch to {}", theme.toggle().label()),
        12,
        true,
        palette.accent,
    );

    draw_card(
        canvas,
        atlas,
        icons,
        600,
        148,
        572,
        250,
        "SYSTEM SETTINGS",
        Icon::Sliders,
        palette,
    );
    let config_rows = if let Some(config) = snapshot.config.as_ref() {
        vec![
            ("Data folder", truncate(&snapshot.state_dir, 42)),
            (
                "Check interval",
                format!("{} ms", config.health_check_interval_ms),
            ),
            (
                "Protection enabled",
                if config.protection_enabled {
                    "Yes".to_owned()
                } else {
                    "No".to_owned()
                },
            ),
            (
                "Protected locations",
                config.protected_paths.len().to_string(),
            ),
            (
                "Sign-in records",
                config.authentication_logs.len().to_string(),
            ),
            (
                "History kept for",
                format!("{} days", config.evidence_retention_days),
            ),
            ("Activity buffer", config.event_queue_capacity.to_string()),
        ]
    } else {
        vec![("Configuration", "Unavailable".to_owned())]
    };
    let mut row_y = 190;
    for (label, value) in config_rows {
        canvas.draw_text(atlas, 620, row_y, label, 12, true, palette.muted);
        canvas.draw_text(atlas, 790, row_y, &value, 14, false, palette.text);
        row_y += 28;
    }

    draw_card(
        canvas,
        atlas,
        icons,
        28,
        414,
        1144,
        250,
        "PRIVACY AND CONTROLS",
        Icon::Lock,
        palette,
    );
    canvas.draw_text(
        atlas,
        48,
        462,
        &format!(
            "Device ID visibility: {}",
            if show_machine_id { "Visible" } else { "Hidden" }
        ),
        14,
        false,
        palette.text,
    );
    let privacy_rect = settings_privacy_rect();
    canvas.stroke_rounded_rect(
        privacy_rect.x,
        privacy_rect.y,
        privacy_rect.width,
        privacy_rect.height,
        10,
        palette.border,
        palette.surface_alt,
    );
    icons.draw(
        canvas,
        privacy_rect.x + 12,
        privacy_rect.y + 10,
        16,
        if show_machine_id {
            Icon::EyeOff
        } else {
            Icon::Eye
        },
        palette.accent,
    );
    canvas.draw_text(
        atlas,
        privacy_rect.x + 36,
        privacy_rect.y + 10,
        if show_machine_id { "Hide" } else { "Show" },
        12,
        true,
        palette.accent,
    );
    let lines = [
        "Profile sources: this computer's system information and local account list.",
        "Controls: 1-5 Sections  |  T Theme  |  E Device ID  |  R Refresh  |  Q Close",
        "This window shows security information. Use the terminal for changes.",
    ];
    let mut row_y = 506;
    for line in lines {
        canvas.draw_text(
            atlas,
            48,
            row_y,
            &truncate(line, 124),
            14,
            false,
            palette.muted,
        );
        row_y += 34;
    }
    if let Some(error) = &snapshot.error {
        icons.draw(canvas, 48, 626, 16, Icon::Warning, palette.danger);
        canvas.draw_text(
            atlas,
            72,
            627,
            &truncate(&format!("Attention: {error}"), 118),
            12,
            false,
            palette.danger,
        );
    }
}

fn draw_card(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    title: &str,
    icon: Icon,
    palette: &Palette,
) {
    canvas.blend_rounded_rect(x, y + 4, width, height, 14, palette.shadow, 28);
    canvas.stroke_rounded_rect(x, y, width, height, 14, palette.border, palette.surface);
    if !title.is_empty() {
        canvas.draw_text(atlas, x + 20, y + 16, title, 12, true, palette.muted);
        icons.draw(canvas, x + width - 42, y + 12, 20, icon, palette.muted);
    }
}

fn draw_stat_card(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    title: &str,
    value: &str,
    value_color: u32,
    subtitle: &str,
    icon: Icon,
    palette: &Palette,
) {
    draw_card(
        canvas, atlas, icons, x, y, width, height, title, icon, palette,
    );
    canvas.draw_text(atlas, x + 20, y + 42, value, 26, true, value_color);
    canvas.draw_text(atlas, x + 20, y + 76, subtitle, 12, false, palette.muted);
}

fn draw_pill(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    x: i32,
    y: i32,
    text: &str,
    size: u8,
    bold: bool,
    foreground: u32,
    background: u32,
    icon: Option<Icon>,
) -> i32 {
    let text_width = atlas.text_width(text, size, bold) as i32;
    let height = atlas
        .face(size, bold)
        .map(|face| face.line_height as i32)
        .unwrap_or(size as i32 + 4)
        + 8;
    let icon_space = if icon.is_some() { 22 } else { 0 };
    let width = text_width + icon_space + 20;
    canvas.fill_rounded_rect(x, y, width, height, height / 2, background);
    if let Some(icon) = icon {
        icons.draw(canvas, x + 10, y + (height - 16) / 2, 16, icon, foreground);
    }
    canvas.draw_text(
        atlas,
        x + 10 + icon_space,
        y + 4,
        text,
        size,
        bold,
        foreground,
    );
    width
}

fn protection_badge(protection: &str, palette: &Palette) -> (u32, &'static str, Icon) {
    match protection {
        "ACTIVE" => (palette.success, "ACTIVE", Icon::ShieldCheck),
        "DEGRADED" => (palette.warning, "DEGRADED", Icon::Shield),
        "FAILED" => (palette.danger, "FAILED", Icon::Warning),
        "STOPPED" => (palette.muted, "STOPPED", Icon::Shield),
        _ => (palette.muted, "UNKNOWN", Icon::Shield),
    }
}

fn state_color(state: &str, palette: &Palette) -> u32 {
    match state {
        "Working normally" | "Open" => palette.success,
        "Limited" | "Under review" => palette.warning,
        "Unavailable" | "Failed" | "Closed" => palette.danger,
        "Contained" | "Resolved" => palette.accent,
        _ => palette.muted,
    }
}

fn severity_color(severity: &str, palette: &Palette) -> u32 {
    match severity {
        "Critical priority" | "High priority" => palette.danger,
        "Medium priority" => palette.warning,
        "Low priority" => palette.accent,
        _ => palette.muted,
    }
}

fn result_color(result: &str, palette: &Palette) -> u32 {
    match result {
        "Succeeded" | "Recorded" | "Reversed" => palette.success,
        "Failed" | "Unknown account" | "Denied by policy" => palette.danger,
        "Limited" => palette.warning,
        "Open" => palette.success,
        "Under review" => palette.warning,
        "Closed" => palette.danger,
        _ => palette.muted,
    }
}

fn activity_color(label: &str, palette: &Palette) -> u32 {
    match label {
        "Sign-ins" => palette.accent,
        "Files" => palette.success,
        "Network" => palette.warning,
        "Processes" => palette.muted,
        "Alerts" => palette.danger,
        "Actions" => palette.accent,
        _ => palette.accent,
    }
}

fn collector_icon(id: &str) -> Icon {
    match id {
        "process" => Icon::Cog,
        "network" => Icon::Network,
        "authentication" => Icon::Key,
        "file" => Icon::File,
        _ => Icon::Activity,
    }
}

fn event_icon(category: &str, result: &str) -> Icon {
    match category {
        "authentication" => Icon::Key,
        "file_integrity" => Icon::File,
        "network_snapshot" | "network_snapshot_absence" | "network_policy" => Icon::Network,
        "process_lifecycle" => Icon::Activity,
        "detection" => Icon::Warning,
        "enforcement" => Icon::Lock,
        "correlation" => Icon::Search,
        "collector_health" => Icon::Info,
        _ if result == "Failed" => Icon::Warning,
        _ => Icon::List,
    }
}

fn mask_machine_id(value: &str) -> String {
    let characters = value.chars().collect::<Vec<_>>();
    if characters.len() <= 8 {
        return "Hidden".to_owned();
    }
    let first = characters[..4].iter().collect::<String>();
    let last = characters[characters.len() - 4..]
        .iter()
        .collect::<String>();
    format!("{first}{}{last}", "*".repeat(characters.len() - 8))
}

fn wrap_text(atlas: &FontAtlas, text: &str, size: u8, bold: bool, max_width: i32) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if !current.is_empty() {
            let candidate = format!("{current} {word}");
            if atlas.text_width(&candidate, size, bold) as i32 <= max_width {
                current = candidate;
                continue;
            }
            lines.push(std::mem::take(&mut current));
        }
        if atlas.text_width(word, size, bold) as i32 <= max_width {
            current = word.to_owned();
        } else {
            let mut chunk = String::new();
            for character in word.chars() {
                let candidate = format!("{chunk}{character}");
                if !chunk.is_empty() && atlas.text_width(&candidate, size, bold) as i32 > max_width
                {
                    lines.push(std::mem::take(&mut chunk));
                }
                chunk.push(character);
            }
            current = chunk;
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn truncate(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut result = text.chars().take(max_chars - 3).collect::<String>();
    result.push_str("...");
    result
}

fn format_count(value: usize) -> String {
    let digits = value.to_string();
    let mut output = String::new();
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            output.push(',');
        }
        output.push(ch);
    }
    output
}

fn format_unix_utc(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let remainder = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        remainder / 3600,
        (remainder % 3600) / 60,
        remainder % 60
    )
}

fn format_time_utc(seconds: u64) -> String {
    let remainder = seconds % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        remainder / 3600,
        (remainder % 3600) / 60,
        remainder % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn alert_summary(event: &TailEvent) -> AlertSummary {
    AlertSummary {
        sequence: event.sequence,
        title: rule_label(&event.resource),
        severity_label: result_label(&event.result),
        reason: event
            .original
            .split_once("reason=")
            .and_then(|(_, rest)| rest.split(';').next())
            .map(str::trim)
            .unwrap_or("Recent activity matched a TIXSEC security rule.")
            .to_owned(),
        time_label: format_time_utc(event.collected_unix),
    }
}

fn merge_events(
    fresh: Vec<EventSummary>,
    previous: &[EventSummary],
    limit: usize,
) -> Vec<EventSummary> {
    let mut combined = fresh;
    for event in previous {
        if !combined
            .iter()
            .any(|existing| existing.sequence == event.sequence)
        {
            combined.push(event.clone());
        }
    }
    combined.sort_by(|left, right| right.sequence.cmp(&left.sequence));
    combined.truncate(limit);
    combined
}

fn merge_alerts(
    fresh: Vec<AlertSummary>,
    previous: &[AlertSummary],
    limit: usize,
) -> Vec<AlertSummary> {
    let mut combined = fresh;
    for alert in previous {
        if !combined
            .iter()
            .any(|existing| existing.sequence == alert.sequence)
        {
            combined.push(alert.clone());
        }
    }
    combined.sort_by(|left, right| right.sequence.cmp(&left.sequence));
    combined.truncate(limit);
    combined
}

fn tail_events_matching<F>(
    path: &Path,
    limit: usize,
    max_bytes: u64,
    predicate: F,
) -> Vec<TailEvent>
where
    F: Fn(&EventRecord) -> bool,
{
    let store = EventStore::open_query(path);
    let Ok(records) = store.tail_matching(limit, max_bytes, predicate) else {
        return Vec::new();
    };
    records
        .into_iter()
        .rev()
        .map(|record| TailEvent {
            sequence: record.sequence,
            category: record.category,
            source: record.source,
            collected_unix: record.collected_unix,
            actor: record.actor,
            process: record.process,
            resource: record.resource,
            operation: record.operation,
            result: record.result,
            original: record.original,
        })
        .collect()
}

fn read_tail_events(path: &Path, max_bytes: u64) -> Vec<TailEvent> {
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let length = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
    let start = length.saturating_sub(max_bytes);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines();
    if start > 0 {
        lines.next();
    }
    let mut events = Vec::new();
    for line in lines {
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 15 || fields[0] != "tixsec-event-v1" {
            continue;
        }
        let Ok(sequence) = fields[1].parse::<u64>() else {
            continue;
        };
        events.push(TailEvent {
            sequence,
            category: fields[3].to_owned(),
            source: fields[4].to_owned(),
            collected_unix: fields[6].parse::<u64>().unwrap_or(0),
            actor: fields[8].to_owned(),
            process: fields[9].to_owned(),
            resource: fields[10].to_owned(),
            operation: fields[11].to_owned(),
            result: fields[12].to_owned(),
            original: fields[13].to_owned(),
        });
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_and_date_formatting_are_stable() {
        assert_eq!(format_count(32_263), "32,263");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_unix_utc(1_797_557_214), "2026-12-18 01:26:54 UTC");
    }

    #[test]
    fn theme_toggle_round_trips() {
        assert_eq!(Theme::Dark.toggle(), Theme::Light);
        assert_eq!(Theme::Light.toggle(), Theme::Dark);
    }

    #[test]
    fn tab_and_theme_rectangles_are_inside_window() {
        for (_, rect) in tab_rects() {
            assert!(rect.x >= 0 && rect.y >= 0);
            assert!(rect.x + rect.width <= WIDTH);
            assert!(rect.y + rect.height <= HEIGHT);
        }
        let theme = theme_button_rect();
        assert!(theme.x + theme.width <= WIDTH);
    }

    #[test]
    fn machine_id_mask_keeps_edges_and_hides_middle() {
        let masked = mask_machine_id("36d9e2dca2f14ee79ae8af9ff5089a47");
        assert!(masked.starts_with("36d9"));
        assert!(masked.ends_with("9a47"));
        assert!(masked.contains('*'));
        assert!(!masked.contains("e2dca2f14"));
    }
}
