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
use crate::core::protected_workspace;
use crate::core::storage::write_private_atomic;
use crate::gui::canvas::Canvas;
use crate::gui::font::FontAtlas;
use crate::gui::gif::GifAnimation;
use crate::gui::icons::{Icon, IconAtlas};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MIN_WIDTH: i32 = 640;
pub const MIN_HEIGHT: i32 = 480;
pub const DEFAULT_WIDTH: i32 = 1200;
pub const DEFAULT_HEIGHT: i32 = 720;
const DATA_REFRESH_MS: u64 = 2_000;
const FONT_SIZES: [i32; 6] = [12, 14, 16, 20, 26, 34];
const ICON_SIZES: [i32; 3] = [16, 20, 24];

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
                bg: 0x0a1020,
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

    pub fn short_label(self) -> &'static str {
        match self {
            Page::Overview => "Home",
            Page::History => "History",
            Page::Incidents => "Alerts",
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

    pub fn right(self) -> i32 {
        self.x + self.width
    }

    pub fn bottom(self) -> i32 {
        self.y + self.height
    }

    pub fn inset(self, horizontal: i32, vertical: i32) -> Rect {
        Rect {
            x: self.x + horizontal,
            y: self.y + vertical,
            width: (self.width - horizontal * 2).max(0),
            height: (self.height - vertical * 2).max(0),
        }
    }

    pub fn inner(self, box_model: BoxModel) -> Rect {
        self.inset(box_model.padding_x, box_model.padding_y)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BoxModel {
    pub margin: i32,
    pub padding_x: i32,
    pub padding_y: i32,
    pub radius: i32,
    pub shadow_offset: i32,
}

#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub width: i32,
    pub height: i32,
    pub scale: f32,
    pub compact: bool,
    pub medium: bool,
    pub pad: i32,
    pub header_h: i32,
    pub nav_h: i32,
    pub footer_h: i32,
    pub logo_size: i32,
    pub box_model: BoxModel,
}

impl Layout {
    pub fn new(width: i32, height: i32, scale: f32) -> Self {
        let width = width.max(MIN_WIDTH);
        let height = height.max(MIN_HEIGHT);
        let compact = width < 760;
        let medium = !compact && width < 980;
        let pad = if compact {
            14
        } else if medium {
            20
        } else {
            28
        };
        let header_h = if compact {
            60
        } else if medium {
            72
        } else {
            84
        };
        let nav_h = if compact { 40 } else { 46 };
        let footer_h = if compact { 26 } else { 30 };
        let logo_size = if compact {
            42
        } else if medium {
            50
        } else {
            58
        };
        let box_model = BoxModel {
            margin: if compact {
                10
            } else if medium {
                12
            } else {
                14
            },
            padding_x: if compact {
                14
            } else if medium {
                18
            } else {
                20
            },
            padding_y: if compact {
                12
            } else if medium {
                14
            } else {
                16
            },
            radius: if compact { 12 } else { 16 },
            shadow_offset: if compact { 3 } else { 4 },
        };
        Layout {
            width,
            height,
            scale: scale.clamp(0.85, 1.6),
            compact,
            medium,
            pad,
            header_h,
            nav_h,
            footer_h,
            logo_size,
            box_model,
        }
    }

    pub fn wide(&self) -> bool {
        !self.compact && !self.medium
    }

    pub fn font(&self, base: u8) -> u8 {
        nearest_size(base as f32 * self.scale, &FONT_SIZES)
    }

    pub fn icon(&self, base: u8) -> u8 {
        nearest_size(base as f32 * self.scale, &ICON_SIZES)
    }

    pub fn content_rect(&self) -> Rect {
        let top = self.header_h + self.nav_h + 10;
        let bottom = self.height - self.footer_h - 8;
        Rect {
            x: self.pad,
            y: top,
            width: self.width - 2 * self.pad,
            height: (bottom - top).max(120),
        }
    }

    pub fn logo_rect(&self) -> Rect {
        let size = self.logo_size;
        Rect {
            x: self.pad,
            y: (self.header_h - size) / 2,
            width: size,
            height: size,
        }
    }

    pub fn theme_button_rect(&self) -> Rect {
        let width = if self.compact { 36 } else { 112 };
        let height = 32;
        Rect {
            x: self.width - self.pad - width,
            y: (self.header_h - height) / 2,
            width,
            height,
        }
    }

    pub fn tab_labels(&self) -> bool {
        self.width >= 560
    }

    pub fn nav_tabs(&self) -> [(Page, Rect); 5] {
        let gap = 6;
        let height = self.nav_h - 10;
        let y = self.header_h + 5;
        let available = self.width - 2 * self.pad;
        let tab_w = ((available - gap * 4) / 5).clamp(48, 140);
        let total = tab_w * 5 + gap * 4;
        let start = self.pad + ((available - total) / 2).max(0);
        let pages = [
            Page::Overview,
            Page::History,
            Page::Incidents,
            Page::Profile,
            Page::Settings,
        ];
        let mut tabs = [(
            Page::Overview,
            Rect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            },
        ); 5];
        for (index, page) in pages.iter().enumerate() {
            tabs[index] = (
                *page,
                Rect {
                    x: start + index as i32 * (tab_w + gap),
                    y,
                    width: tab_w,
                    height,
                },
            );
        }
        tabs
    }

    pub fn stat_cards(&self) -> [Rect; 4] {
        let content = self.content_rect();
        let gap = self.box_model.margin;
        let value_h = self.font(26) as i32;
        let sub_h = self.font(12) as i32;
        let card_h = (38 + value_h + 4 + sub_h + 8).max(if self.compact { 76 } else { 88 });
        if self.wide() {
            let card_w = (content.width - gap * 3) / 4;
            [
                Rect {
                    x: content.x,
                    y: content.y,
                    width: card_w,
                    height: card_h,
                },
                Rect {
                    x: content.x + card_w + gap,
                    y: content.y,
                    width: card_w,
                    height: card_h,
                },
                Rect {
                    x: content.x + (card_w + gap) * 2,
                    y: content.y,
                    width: card_w,
                    height: card_h,
                },
                Rect {
                    x: content.x + (card_w + gap) * 3,
                    y: content.y,
                    width: card_w,
                    height: card_h,
                },
            ]
        } else {
            let card_w = (content.width - gap) / 2;
            [
                Rect {
                    x: content.x,
                    y: content.y,
                    width: card_w,
                    height: card_h,
                },
                Rect {
                    x: content.x + card_w + gap,
                    y: content.y,
                    width: card_w,
                    height: card_h,
                },
                Rect {
                    x: content.x,
                    y: content.y + card_h + gap,
                    width: card_w,
                    height: card_h,
                },
                Rect {
                    x: content.x + card_w + gap,
                    y: content.y + card_h + gap,
                    width: card_w,
                    height: card_h,
                },
            ]
        }
    }

    fn overview_heights(&self) -> (i32, i32, i32, i32) {
        let collector_row = if self.compact { 32 } else { 34 };
        let alert_row = if self.compact { 46 } else { 48 };
        let top = self.box_model.padding_y + 30;
        let bottom = self.box_model.padding_y;
        let monitoring_h = top + 4 * collector_row + bottom;
        let alerts_h = top + 3 * alert_row + bottom;
        let activity_h = if self.compact { 206 } else { 216 };
        let limits_h = if self.compact { 198 } else { 216 };
        (monitoring_h, alerts_h, activity_h, limits_h)
    }

    pub fn overview_layout(&self, scroll: i32) -> OverviewLayout {
        let viewport = self.content_rect();
        let gap = self.box_model.margin;
        let cards = self.stat_cards();
        let cards_bottom = cards
            .iter()
            .map(|rect| rect.bottom())
            .max()
            .unwrap_or(viewport.y);
        let (monitoring_h, alerts_h, activity_h, limits_h) = self.overview_heights();
        let row_one_h = monitoring_h.max(alerts_h);
        let row_two_h = activity_h.max(limits_h);
        let mut panels = [
            (
                OverviewPanel::Monitoring,
                Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
            ),
            (
                OverviewPanel::Alerts,
                Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
            ),
            (
                OverviewPanel::Activity,
                Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
            ),
            (
                OverviewPanel::Limits,
                Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
            ),
        ];
        let total_height;
        if self.wide() {
            let left_w = (viewport.width * 56) / 100;
            let right_w = viewport.width - left_w - gap;
            let row_one = cards_bottom + gap;
            let row_two = row_one + row_one_h + gap;
            panels[0].1 = Rect {
                x: viewport.x,
                y: row_one,
                width: left_w,
                height: row_one_h,
            };
            panels[1].1 = Rect {
                x: viewport.x + left_w + gap,
                y: row_one,
                width: right_w,
                height: row_one_h,
            };
            panels[2].1 = Rect {
                x: viewport.x,
                y: row_two,
                width: left_w,
                height: row_two_h,
            };
            panels[3].1 = Rect {
                x: viewport.x + left_w + gap,
                y: row_two,
                width: right_w,
                height: row_two_h,
            };
            total_height = row_two + row_two_h - viewport.y + 8;
        } else {
            let mut y = cards_bottom + gap;
            panels[0].1 = Rect {
                x: viewport.x,
                y,
                width: viewport.width,
                height: monitoring_h,
            };
            y += monitoring_h + gap;
            panels[1].1 = Rect {
                x: viewport.x,
                y,
                width: viewport.width,
                height: alerts_h,
            };
            y += alerts_h + gap;
            panels[2].1 = Rect {
                x: viewport.x,
                y,
                width: viewport.width,
                height: activity_h,
            };
            y += activity_h + gap;
            panels[3].1 = Rect {
                x: viewport.x,
                y,
                width: viewport.width,
                height: limits_h,
            };
            y += limits_h;
            total_height = y - viewport.y + 8;
        }
        let mut shifted_cards = cards;
        for rect in shifted_cards.iter_mut() {
            rect.y -= scroll;
        }
        for (_, rect) in panels.iter_mut() {
            rect.y -= scroll;
        }
        OverviewLayout {
            viewport,
            cards: shifted_cards,
            panels,
            total_height,
        }
    }

    pub fn history_layout(&self, scroll: i32, count: usize) -> ListLayout {
        let content = self.content_rect();
        let gap = self.box_model.margin;
        let (list, detail) = if self.width >= 820 {
            let list_w = (content.width * 58) / 100;
            let detail_w = content.width - list_w - gap;
            (
                Rect {
                    x: content.x,
                    y: content.y,
                    width: list_w,
                    height: content.height,
                },
                Rect {
                    x: content.x + list_w + gap,
                    y: content.y,
                    width: detail_w,
                    height: content.height,
                },
            )
        } else {
            let list_h = ((content.height as f32) * 0.54) as i32;
            let detail_h = content.height - list_h - gap;
            (
                Rect {
                    x: content.x,
                    y: content.y,
                    width: content.width,
                    height: list_h,
                },
                Rect {
                    x: content.x,
                    y: content.y + list_h + gap,
                    width: content.width,
                    height: detail_h,
                },
            )
        };
        let row_h = if self.compact { 42 } else { 46 };
        let header_h = 40;
        let visible_rows = (((list.height - header_h).max(0)) / row_h).max(1) as usize;
        let total_height = header_h + count as i32 * row_h + 8;
        ListLayout {
            viewport: content,
            list,
            detail,
            row_h,
            header_h,
            visible_rows,
            total_height,
            scroll,
            count,
        }
    }

    pub fn incident_layout(&self, scroll: i32, count: usize) -> ListLayout {
        let content = self.content_rect();
        let gap = self.box_model.margin;
        let (list, detail) = if self.width >= 820 {
            let list_w = (content.width * 52) / 100;
            let detail_w = content.width - list_w - gap;
            (
                Rect {
                    x: content.x,
                    y: content.y,
                    width: list_w,
                    height: content.height,
                },
                Rect {
                    x: content.x + list_w + gap,
                    y: content.y,
                    width: detail_w,
                    height: content.height,
                },
            )
        } else {
            let list_h = ((content.height as f32) * 0.54) as i32;
            let detail_h = content.height - list_h - gap;
            (
                Rect {
                    x: content.x,
                    y: content.y,
                    width: content.width,
                    height: list_h,
                },
                Rect {
                    x: content.x,
                    y: content.y + list_h + gap,
                    width: content.width,
                    height: detail_h,
                },
            )
        };
        let row_h = 72;
        let header_h = 40;
        let visible_rows = (((list.height - header_h).max(0)) / row_h).max(1) as usize;
        let total_height = header_h + count as i32 * row_h + 8;
        ListLayout {
            viewport: content,
            list,
            detail,
            row_h,
            header_h,
            visible_rows,
            total_height,
            scroll,
            count,
        }
    }

    pub fn profile_layout(&self, scroll: i32) -> ProfileLayout {
        let content = self.content_rect();
        let gap = self.box_model.margin;
        let device_row_h = if self.compact { 32 } else { 36 };
        let admin_row_h = if self.compact { 30 } else { 34 };
        let device_needed = 56 + 8 * device_row_h + 28;
        let admin_needed = 48 + 6 * admin_row_h + 12;
        let status_needed = 176;
        let (mut device, mut admin, mut status) = if self.wide() {
            let left_w = (content.width * 48) / 100;
            let right_w = content.width - left_w - gap;
            let left_h = content.height.max(device_needed);
            (
                Rect {
                    x: content.x,
                    y: content.y,
                    width: left_w,
                    height: left_h,
                },
                Rect {
                    x: content.x + left_w + gap,
                    y: content.y,
                    width: right_w,
                    height: admin_needed,
                },
                Rect {
                    x: content.x + left_w + gap,
                    y: content.y + admin_needed + gap,
                    width: right_w,
                    height: status_needed,
                },
            )
        } else {
            let device_h = device_needed;
            let admin_h = admin_needed;
            let status_h = status_needed;
            (
                Rect {
                    x: content.x,
                    y: content.y,
                    width: content.width,
                    height: device_h,
                },
                Rect {
                    x: content.x,
                    y: content.y + device_h + gap,
                    width: content.width,
                    height: admin_h,
                },
                Rect {
                    x: content.x,
                    y: content.y + device_h + admin_h + gap * 2,
                    width: content.width,
                    height: status_h,
                },
            )
        };
        let total_height = if self.wide() {
            device.height.max(admin.height + gap + status.height)
        } else {
            status.bottom() - content.y + 8
        };
        device.y -= scroll;
        admin.y -= scroll;
        status.y -= scroll;
        let toggle_y = device.y + 56 + 5 * device_row_h + (device_row_h - 28) / 2;
        let toggle = Rect {
            x: device.right() - 44,
            y: toggle_y,
            width: 28,
            height: 28,
        };
        ProfileLayout {
            viewport: content,
            device,
            admin,
            status,
            device_row_h,
            machine_id_toggle: toggle,
            total_height,
        }
    }

    pub fn settings_layout(&self, scroll: i32) -> SettingsLayout {
        let content = self.content_rect();
        let gap = self.box_model.margin;
        let appearance_h = 212;
        let system_h = 242;
        let privacy_min = 200;
        let top_h = appearance_h.max(system_h);
        let (mut appearance, mut system, mut privacy) = if self.wide() {
            let half = (content.width - gap) / 2;
            let privacy_h = (content.height - top_h - gap).max(privacy_min);
            (
                Rect {
                    x: content.x,
                    y: content.y,
                    width: half,
                    height: top_h,
                },
                Rect {
                    x: content.x + half + gap,
                    y: content.y,
                    width: content.width - half - gap,
                    height: top_h,
                },
                Rect {
                    x: content.x,
                    y: content.y + top_h + gap,
                    width: content.width,
                    height: privacy_h,
                },
            )
        } else {
            (
                Rect {
                    x: content.x,
                    y: content.y,
                    width: content.width,
                    height: appearance_h,
                },
                Rect {
                    x: content.x,
                    y: content.y + appearance_h + gap,
                    width: content.width,
                    height: system_h,
                },
                Rect {
                    x: content.x,
                    y: content.y + appearance_h + system_h + gap * 2,
                    width: content.width,
                    height: privacy_min,
                },
            )
        };
        let total_height = if self.wide() {
            (top_h + gap + privacy.height).max(content.height)
        } else {
            privacy.bottom() - content.y + 8
        };
        appearance.y -= scroll;
        system.y -= scroll;
        privacy.y -= scroll;
        let theme_button = Rect {
            x: appearance.x + 20,
            y: appearance.y + 46 + 4 * 26 + 12,
            width: 168,
            height: 34,
        };
        let privacy_toggle = Rect {
            x: privacy.right() - 20 - 108,
            y: privacy.y + 50,
            width: 108,
            height: 32,
        };
        SettingsLayout {
            viewport: content,
            appearance,
            system,
            privacy,
            theme_button,
            privacy_toggle,
            total_height,
        }
    }

    pub fn max_scroll(&self, page: Page, snapshot: &DashboardSnapshot) -> i32 {
        let content = self.content_rect();
        match page {
            Page::Overview => (self.overview_layout(0).total_height - content.height).max(0),
            Page::History => {
                let layout = self.history_layout(0, snapshot.recent_events.len());
                (layout.total_height - layout.list.height).max(0)
            }
            Page::Incidents => {
                let layout = self.incident_layout(0, snapshot.incidents.len());
                (layout.total_height - layout.list.height).max(0)
            }
            Page::Profile => (self.profile_layout(0).total_height - content.height).max(0),
            Page::Settings => (self.settings_layout(0).total_height - content.height).max(0),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OverviewPanel {
    Monitoring,
    Alerts,
    Activity,
    Limits,
}

#[derive(Clone, Copy, Debug)]
pub struct OverviewLayout {
    pub viewport: Rect,
    pub cards: [Rect; 4],
    pub panels: [(OverviewPanel, Rect); 4],
    pub total_height: i32,
}

#[derive(Clone, Copy, Debug)]
pub struct ListLayout {
    pub viewport: Rect,
    pub list: Rect,
    pub detail: Rect,
    pub row_h: i32,
    pub header_h: i32,
    #[allow(dead_code)]
    pub visible_rows: usize,
    pub total_height: i32,
    pub scroll: i32,
    pub count: usize,
}

impl ListLayout {
    pub fn row_rect(&self, index: usize) -> Rect {
        Rect {
            x: self.list.x + 8,
            y: self.list.y + self.header_h - self.scroll + index as i32 * self.row_h,
            width: (self.list.width - 16).max(0),
            height: self.row_h - 4,
        }
    }

    pub fn row_at(&self, x: i32, y: i32) -> Option<usize> {
        if !self.viewport.contains(x, y) || !self.list.contains(x, y) {
            return None;
        }
        let list_top = self.list.y + self.header_h;
        if y < list_top {
            return None;
        }
        let relative = y - list_top + self.scroll;
        if relative < 0 {
            return None;
        }
        let index = (relative / self.row_h) as usize;
        if index < self.count {
            Some(index)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProfileLayout {
    pub viewport: Rect,
    pub device: Rect,
    pub admin: Rect,
    pub status: Rect,
    pub device_row_h: i32,
    pub machine_id_toggle: Rect,
    pub total_height: i32,
}

#[derive(Clone, Copy, Debug)]
pub struct SettingsLayout {
    pub viewport: Rect,
    pub appearance: Rect,
    pub system: Rect,
    pub privacy: Rect,
    pub theme_button: Rect,
    pub privacy_toggle: Rect,
    pub total_height: i32,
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
    #[allow(dead_code)]
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct FolderLockSummary {
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct DashboardSnapshot {
    pub protection: String,
    pub gate_summary: Option<String>,
    pub engine_running: bool,
    pub engine_reason: String,
    pub event_count: usize,
    pub last_event_sequence: Option<u64>,
    pub incident_count: usize,
    pub open_incident_count: usize,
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
    pub activity_timeline: Vec<usize>,
    pub test_session_active: bool,
    pub config: Option<Config>,
    pub machine_profile: Option<MachineProfile>,
    pub administrator_profile: Option<AdministratorProfile>,
    pub folder_locks: Vec<FolderLockSummary>,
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
        let root = application.paths().root.clone();
        let state_dir = root.display().to_string();
        let config = Config::load(&application.paths().config).ok();
        let machine_profile = MachineProfile::load(&application.paths().profile).ok();
        let administrator_profile = application.administrator_profile().ok();
        let folder_locks = protected_workspace::list_protected_folder_locks(application.paths())
            .unwrap_or_default()
            .into_iter()
            .map(|(path, reason)| FolderLockSummary {
                path: path.display().to_string(),
                reason,
            })
            .collect::<Vec<_>>();
        let test_paths = active_test_paths(application.paths());
        let test_session_active = test_paths.is_some();
        let status = match application.status() {
            Ok(status) => status,
            Err(error) => {
                return Self {
                    protection: "FAILED".to_owned(),
                    gate_summary: None,
                    engine_running: false,
                    engine_reason: format!("status error: {error}"),
                    event_count: 0,
                    last_event_sequence: None,
                    incident_count: 0,
                    open_incident_count: 0,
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
                    activity_timeline: vec![0; 24],
                    test_session_active,
                    config,
                    machine_profile,
                    administrator_profile,
                    folder_locks,
                    error: Some(error.to_string()),
                };
            }
        };
        let event_path = dashboard_event_path(application.paths(), test_paths.as_ref());
        let test_event_status = test_session_active
            .then(|| EventStore::verify_read_only(&event_path).ok())
            .flatten();
        let current_last_sequence = status.sentinel.event_last_sequence;
        let previous = match previous {
            Some(previous)
                if !test_session_active
                    && previous.last_event_sequence.is_some()
                    && current_last_sequence
                        .map(|current| current >= previous.last_event_sequence.unwrap_or(0))
                        .unwrap_or(false) =>
            {
                Some(previous)
            }
            _ => None,
        };
        let previous_sequence = previous
            .and_then(|snapshot| snapshot.last_event_sequence)
            .unwrap_or(0);
        let recent_alerts = match previous {
            None => tail_events_matching(&event_path, 5, 64 * 1024 * 1024, |event| {
                event.category == "detection"
            })
            .iter()
            .map(alert_summary)
            .collect::<Vec<_>>(),
            Some(previous) => {
                let fresh = tail_events_matching(&event_path, 5, 512 * 1024, |event| {
                    event.category == "detection" && event.sequence > previous_sequence
                })
                .iter()
                .map(alert_summary)
                .collect::<Vec<_>>();
                merge_alerts(fresh, &previous.recent_alerts, 5)
            }
        };
        let recent_events = match previous {
            None => tail_events_matching(&event_path, 12, 64 * 1024 * 1024, |event| {
                is_activity_feed_event(&event.category, &event.operation, &event.result)
            })
            .iter()
            .map(event_summary)
            .collect::<Vec<_>>(),
            Some(previous) => {
                let fresh = tail_events_matching(&event_path, 12, 512 * 1024, |event| {
                    event.sequence > previous_sequence
                        && is_activity_feed_event(&event.category, &event.operation, &event.result)
                })
                .iter()
                .map(event_summary)
                .collect::<Vec<_>>();
                merge_events(fresh, &previous.recent_events, 12)
            }
        };
        let tail_events = read_tail_events(&event_path, 1_048_576);
        let incident_root = test_paths
            .as_ref()
            .map(crate::core::test_session::session_dir)
            .unwrap_or_else(|| root.clone());
        let incident_records = IncidentStore::new(&incident_root)
            .list()
            .unwrap_or_default();
        let open_incident_count = incident_records
            .iter()
            .filter(|incident| {
                incident.status.label() == "open" || incident.status.label() == "investigating"
            })
            .count();
        let incidents = incident_records
            .into_iter()
            .rev()
            .map(|incident| IncidentSummary {
                id: incident.incident_id,
                status_label: result_label(incident.status.label()),
                severity_label: result_label(&incident.severity),
                title: if test_session_active {
                    format!("SIMULATION · {}", rule_label(&incident.rule_id))
                } else {
                    rule_label(&incident.rule_id)
                },
                summary: rule_reason(&incident.rule_id)
                    .map(str::to_owned)
                    .unwrap_or(incident.summary),
                created_label: crate::core::time::format_local_datetime(incident.created_unix),
                updated_label: crate::core::time::format_local_datetime(incident.updated_unix),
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
        let activity_timeline = activity_timeline(&tail_events);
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
        let mandatory_gates = status
            .gates
            .iter()
            .filter(|gate| gate.mandatory)
            .collect::<Vec<_>>();
        let passed_gates = mandatory_gates.iter().filter(|gate| gate.passed).count();
        let gate_summary = if mandatory_gates.is_empty() {
            None
        } else {
            Some(format!(
                "{} of {} protection gates passing",
                passed_gates,
                mandatory_gates.len()
            ))
        };
        Self {
            protection: status.state.label().to_owned(),
            gate_summary,
            engine_running: status.sentinel.running,
            engine_reason: status.sentinel.reason.clone(),
            event_count: if test_session_active {
                test_event_status
                    .as_ref()
                    .map(|status| status.record_count as usize)
                    .unwrap_or(0)
            } else {
                event_count
            },
            last_event_sequence: if test_session_active {
                test_event_status
                    .as_ref()
                    .and_then(|status| status.last_sequence)
            } else {
                status.sentinel.event_last_sequence
            },
            incident_count: incidents.len(),
            open_incident_count,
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
            activity_timeline,
            test_session_active,
            config,
            machine_profile,
            administrator_profile,
            folder_locks,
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
            gate_summary: None,
            engine_running: false,
            engine_reason: message.clone(),
            event_count: 0,
            last_event_sequence: None,
            incident_count: 0,
            open_incident_count: 0,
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
            activity_timeline: vec![0; 24],
            test_session_active: false,
            config: None,
            machine_profile: None,
            administrator_profile: None,
            folder_locks: Vec::new(),
            error: Some(message),
        }
    }
}

fn active_test_paths(
    paths: &crate::core::storage::StatePaths,
) -> Option<crate::core::storage::StatePaths> {
    let isolated = if paths.root == Path::new(crate::core::storage::SYSTEM_STATE_ROOT) {
        crate::core::storage::current_effective_uid()
            .ok()
            .flatten()
            .map(crate::core::test_session::isolated_user_paths)
    } else {
        None
    };
    active_test_paths_from(paths, isolated.as_ref())
}

fn active_test_paths_from(
    paths: &crate::core::storage::StatePaths,
    isolated: Option<&crate::core::storage::StatePaths>,
) -> Option<crate::core::storage::StatePaths> {
    if crate::core::test_session::is_active(paths) {
        return Some(paths.clone());
    }
    if paths.root != Path::new(crate::core::storage::SYSTEM_STATE_ROOT) {
        return None;
    }
    isolated
        .filter(|isolated| crate::core::test_session::is_active(isolated))
        .cloned()
}

fn dashboard_event_path(
    production: &crate::core::storage::StatePaths,
    test_paths: Option<&crate::core::storage::StatePaths>,
) -> std::path::PathBuf {
    test_paths
        .map(crate::core::test_session::events_path)
        .unwrap_or_else(|| production.events.clone())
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
    let title = event_title(&event.category, &event.operation, &event.result);
    EventSummary {
        sequence: event.sequence,
        category: event.category.clone(),
        title: if event.source == "test-session" {
            format!("SIMULATION · {title}")
        } else {
            title
        },
        description: {
            let description = event_description(
                &event.category,
                &event.operation,
                &event.result,
                &event.actor,
                &event.resource,
                &event.original,
            );
            if event.source == "test-session" {
                format!("{description} Simulation only; not production evidence.")
            } else {
                description
            }
        },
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
        time_label: crate::core::time::format_local_time(event.collected_unix),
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

fn activity_timeline(events: &[TailEvent]) -> Vec<usize> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let mut buckets = vec![0usize; 24];
    for event in events {
        if event.collected_unix == 0 || event.collected_unix > now {
            continue;
        }
        let age_hours = (now - event.collected_unix) / 3600;
        if age_hours < 24 {
            let index = 23 - age_hours as usize;
            buckets[index] += 1;
        }
    }
    buckets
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
    scroll: i32,
    folder_lock: Option<&FolderLockSummary>,
    layout: &Layout,
) {
    let palette = theme.palette();
    canvas.clear(palette.bg);
    canvas.clear_clip();
    render_header(
        canvas, atlas, icons, snapshot, &palette, theme, logo, logo_frame, layout,
    );
    render_navigation(canvas, atlas, icons, &palette, page, layout);
    match page {
        Page::Overview => render_overview(canvas, atlas, icons, snapshot, &palette, scroll, layout),
        Page::History => render_history(
            canvas,
            atlas,
            icons,
            snapshot,
            &palette,
            selected_event,
            scroll,
            layout,
        ),
        Page::Incidents => render_incidents(
            canvas,
            atlas,
            icons,
            snapshot,
            &palette,
            selected_incident,
            scroll,
            layout,
        ),
        Page::Profile => render_profile(
            canvas,
            atlas,
            icons,
            snapshot,
            &palette,
            show_machine_id,
            scroll,
            layout,
        ),
        Page::Settings => render_settings(
            canvas,
            atlas,
            icons,
            snapshot,
            &palette,
            theme,
            show_machine_id,
            scroll,
            layout,
        ),
    }
    canvas.clear_clip();
    render_footer(canvas, atlas, snapshot, &palette, layout);
    if let Some(lock) = folder_lock {
        render_folder_lock_popup(canvas, atlas, icons, lock, &palette, layout);
    }
}

fn render_folder_lock_popup(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    lock: &FolderLockSummary,
    palette: &Palette,
    layout: &Layout,
) {
    canvas.fill_rect_alpha(0, 0, layout.width, layout.height, palette.bg, 188);
    let popup_width = (layout.width - layout.pad * 4).clamp(360, 680);
    let popup_height = 282;
    let x = (layout.width - popup_width) / 2;
    let y = (layout.height - popup_height) / 2;
    canvas.blend_rounded_rect(x, y + 8, popup_width, popup_height, 18, palette.shadow, 72);
    canvas.stroke_rounded_rect(
        x,
        y,
        popup_width,
        popup_height,
        18,
        palette.danger,
        palette.surface,
    );
    let inner_x = x + 26;
    let inner_w = popup_width - 52;
    icons.draw(canvas, inner_x, y + 24, 24, Icon::Warning, palette.danger);
    canvas.draw_text(
        atlas,
        inner_x + 34,
        y + 22,
        "Protected folder locked",
        layout.font(20),
        true,
        palette.text,
    );
    canvas.draw_text(
        atlas,
        inner_x,
        y + 66,
        &truncate_to_width(atlas, &lock.path, layout.font(14), true, inner_w),
        layout.font(14),
        true,
        palette.text,
    );
    let mut line_y = y + 96;
    let body = format!(
        "Deletion did not complete, so TIXSEC restored the folder and its protection state. Cause: {}",
        lock.reason
    );
    for line in wrap_text(atlas, &body, layout.font(14), false, inner_w) {
        canvas.draw_text(
            atlas,
            inner_x,
            line_y,
            &line,
            layout.font(14),
            false,
            palette.muted,
        );
        line_y += 20;
    }
    let folder_name = Path::new(&lock.path)
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or(&lock.path);
    let command = format!(
        "Close applications using it, then run: sudo /usr/local/bin/tixsec unlock dir {folder_name}"
    );
    for line in wrap_text(atlas, &command, layout.font(14), true, inner_w) {
        canvas.draw_text(
            atlas,
            inner_x,
            line_y + 6,
            &line,
            layout.font(14),
            true,
            palette.text,
        );
        line_y += 20;
    }
    canvas.draw_text(
        atlas,
        inner_x,
        line_y + 6,
        "SENTINEL keeps the folder monitored while it is locked.",
        layout.font(14),
        false,
        palette.muted,
    );
    canvas.draw_text(
        atlas,
        inner_x,
        y + popup_height - 36,
        "Click or press any key to dismiss",
        layout.font(12),
        false,
        palette.muted,
    );
}

pub fn render_logo_region(
    canvas: &mut Canvas,
    theme: Theme,
    logo: &GifAnimation,
    logo_frame: usize,
    layout: &Layout,
) {
    let palette = theme.palette();
    let rect = layout.logo_rect();
    canvas.fill_rounded_rect(
        rect.x - 4,
        rect.y - 4,
        rect.width + 8,
        rect.height + 8,
        14,
        palette.surface_alt,
    );
    if let Some(frame) = logo.frames.get(logo_frame) {
        if logo.width > 0 && logo.height > 0 {
            canvas.draw_rgba_scaled(
                rect.x,
                rect.y,
                rect.width as usize,
                rect.height as usize,
                logo.width,
                logo.height,
                frame,
            );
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
    layout: &Layout,
) {
    canvas.fill_vertical_gradient(
        0,
        0,
        layout.width,
        layout.header_h,
        palette.surface,
        palette.bg,
    );
    canvas.fill_rect(0, layout.header_h - 1, layout.width, 1, palette.border);
    render_logo_region(canvas, theme, logo, logo_frame, layout);
    let logo_rect = layout.logo_rect();
    let title_size = layout.font(26);
    let subtitle_size = layout.font(12);
    let title_x = logo_rect.right() + 12;
    canvas.draw_text(
        atlas,
        title_x,
        logo_rect.y + 4,
        "TIXSEC",
        title_size,
        true,
        palette.text,
    );
    let role = if snapshot.administrator {
        "Administrator"
    } else {
        "Standard user"
    };
    let subtitle = format!(
        "{}  |  {}  |  {}",
        snapshot.hostname, snapshot.account_name, role
    );

    let theme_rect = layout.theme_button_rect();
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
    let icon_size = layout.icon(16);
    if layout.compact {
        icons.draw(
            canvas,
            theme_rect.x + (theme_rect.width - icon_size as i32) / 2,
            theme_rect.y + (theme_rect.height - icon_size as i32) / 2,
            icon_size,
            theme_icon,
            palette.accent,
        );
    } else {
        icons.draw(
            canvas,
            theme_rect.x + 12,
            theme_rect.y + (theme_rect.height - icon_size as i32) / 2,
            icon_size,
            theme_icon,
            palette.accent,
        );
        canvas.draw_text(
            atlas,
            theme_rect.x + 34,
            theme_rect.y + 9,
            &format!("{} mode", theme.label()),
            layout.font(12),
            true,
            palette.accent,
        );
    }

    let pill_size = layout.font(12);
    let mut right = theme_rect.x - 10;
    if !layout.compact {
        let engine_text = if snapshot.test_session_active {
            "SIMULATION"
        } else if snapshot.engine_running {
            "RUNNING"
        } else {
            "STOPPED"
        };
        let engine_color = if snapshot.test_session_active {
            palette.warning
        } else if snapshot.engine_running {
            palette.success
        } else {
            palette.muted
        };
        let pill_w = atlas.text_width(engine_text, pill_size, true) as i32 + 30;
        let pill_x = right - pill_w;
        draw_pill(
            canvas,
            atlas,
            icons,
            pill_x,
            (layout.header_h - 26) / 2,
            engine_text,
            pill_size,
            true,
            engine_color,
            palette.surface_alt,
            Some(Icon::Bolt),
        );
        right = pill_x - 8;
    }
    let (protection_color, protection_text, protection_icon) =
        protection_badge(&snapshot.protection, palette);
    let protection_w = atlas.text_width(protection_text, pill_size, true) as i32 + 30;
    if right - protection_w >= title_x + 120 {
        draw_pill(
            canvas,
            atlas,
            icons,
            right - protection_w,
            (layout.header_h - 26) / 2,
            protection_text,
            pill_size,
            true,
            protection_color,
            palette.surface_alt,
            Some(protection_icon),
        );
        right -= protection_w + 8;
    }

    let subtitle_y = logo_rect.y + 4 + title_size as i32 + 4;
    let max_subtitle_width = (right - 8 - title_x).max(80);
    canvas.draw_text(
        atlas,
        title_x,
        subtitle_y,
        &truncate_to_width(atlas, &subtitle, subtitle_size, false, max_subtitle_width),
        subtitle_size,
        false,
        palette.muted,
    );
}

fn render_navigation(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    palette: &Palette,
    page: Page,
    layout: &Layout,
) {
    canvas.fill_rect(
        0,
        layout.header_h,
        layout.width,
        layout.nav_h,
        palette.surface,
    );
    canvas.fill_rect(
        0,
        layout.header_h + layout.nav_h - 1,
        layout.width,
        1,
        palette.border,
    );
    let label_size = layout.font(14);
    let icon_size = layout.icon(16);
    for (tab_page, rect) in layout.nav_tabs() {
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
            canvas.fill_rounded_rect(
                rect.x + 8,
                rect.y + rect.height - 3,
                rect.width - 16,
                2,
                1,
                palette.accent,
            );
        }
        let color = if active {
            palette.accent
        } else {
            palette.muted
        };
        let label = if layout.width < 760 {
            tab_page.short_label()
        } else {
            tab_page.label()
        };
        if layout.tab_labels() {
            let label_w = atlas.text_width(label, label_size, true) as i32;
            let total_w = icon_size as i32 + 8 + label_w;
            let start_x = rect.x + ((rect.width - total_w) / 2).max(6);
            icons.draw(
                canvas,
                start_x,
                rect.y + (rect.height - icon_size as i32) / 2,
                icon_size,
                tab_page.icon(),
                color,
            );
            canvas.draw_text(
                atlas,
                start_x + icon_size as i32 + 8,
                rect.y + (rect.height - label_size as i32) / 2 - 1,
                label,
                label_size,
                true,
                color,
            );
        } else {
            icons.draw(
                canvas,
                rect.x + (rect.width - icon_size as i32) / 2,
                rect.y + (rect.height - icon_size as i32) / 2,
                icon_size,
                tab_page.icon(),
                color,
            );
        }
    }
}

fn render_footer(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    layout: &Layout,
) {
    let y = layout.height - layout.footer_h;
    canvas.fill_rect(0, y, layout.width, 1, palette.border);
    canvas.fill_rect(0, y + 1, layout.width, layout.footer_h - 1, palette.surface);
    let size = layout.font(12);
    let text_y = y + (layout.footer_h - size as i32) / 2;
    let left = if snapshot.test_session_active {
        "SIMULATION data only; production records stay separate."
    } else {
        "Dashboard closes independently; check the protection state shown above."
    };
    let shortcuts = if layout.width >= 1000 {
        "1-5 Sections  |  T Theme  |  E Device ID  |  R Refresh  |  Q Close"
    } else if layout.width >= 760 {
        "1-5  |  T  |  E  |  R  |  Q"
    } else {
        "1-5 T E R Q"
    };
    let shortcuts_w = atlas.text_width(shortcuts, size, false) as i32;
    let max_left = layout.width - layout.pad * 2 - shortcuts_w - 24;
    canvas.draw_text(
        atlas,
        layout.pad,
        text_y,
        &truncate_to_width(atlas, left, size, false, max_left.max(60)),
        size,
        false,
        palette.muted,
    );
    canvas.draw_text_right(
        atlas,
        layout.width - layout.pad,
        text_y,
        shortcuts,
        size,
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
    scroll: i32,
    layout: &Layout,
) {
    let overview = layout.overview_layout(scroll);
    let viewport = overview.viewport;
    canvas.set_clip(viewport.x, viewport.y, viewport.width, viewport.height);
    let cards = overview.cards;
    draw_protection_card(canvas, atlas, icons, cards[0], snapshot, palette, layout);
    let engine_subtitle = if snapshot.test_session_active {
        "Production engine; test data is separate".to_owned()
    } else if snapshot.engine_running
        && !snapshot
            .config
            .as_ref()
            .map(|config| config.protection_enabled)
            .unwrap_or(false)
    {
        "Monitoring only; protection disabled".to_owned()
    } else if snapshot.engine_running {
        "Collectors running; see protection gates".to_owned()
    } else {
        truncate_to_width(
            atlas,
            &snapshot.engine_reason,
            layout.font(12),
            false,
            cards[1].width - 40,
        )
    };
    draw_stat_card(
        canvas,
        atlas,
        icons,
        cards[1],
        if snapshot.test_session_active {
            "LIVE ENGINE"
        } else {
            "ENGINE"
        },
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
        layout,
    );
    draw_activity_card(canvas, atlas, icons, cards[2], snapshot, palette, layout);
    let incident_subtitle = format!(
        "{} open  |  {} total{}",
        snapshot.open_incident_count,
        snapshot.incident_count,
        if snapshot.test_session_active {
            " (simulation)"
        } else {
            ""
        }
    );
    draw_stat_card(
        canvas,
        atlas,
        icons,
        cards[3],
        if snapshot.test_session_active {
            "SIMULATED INCIDENTS"
        } else {
            "INCIDENTS"
        },
        &format_count(snapshot.incident_count),
        if snapshot.open_incident_count > 0 {
            palette.warning
        } else {
            palette.accent
        },
        &incident_subtitle,
        Icon::Warning,
        palette,
        layout,
    );

    for (panel, rect) in overview.panels {
        if rect.bottom() < viewport.y || rect.y > viewport.bottom() {
            continue;
        }
        match panel {
            OverviewPanel::Monitoring => {
                render_monitoring_panel(canvas, atlas, icons, rect, snapshot, palette, layout)
            }
            OverviewPanel::Alerts => {
                render_alerts_panel(canvas, atlas, icons, rect, snapshot, palette, layout)
            }
            OverviewPanel::Activity => {
                render_activity_panel(canvas, atlas, icons, rect, snapshot, palette, layout)
            }
            OverviewPanel::Limits => {
                render_limits_panel(canvas, atlas, icons, rect, snapshot, palette, layout)
            }
        }
    }
    canvas.clear_clip();
    draw_scrollbar(
        canvas,
        Rect {
            x: layout.width - layout.pad + 4,
            y: viewport.y,
            width: 4,
            height: viewport.height,
        },
        scroll,
        layout.max_scroll(Page::Overview, snapshot),
        palette,
    );
}

fn draw_protection_card(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    rect: Rect,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    layout: &Layout,
) {
    draw_card(
        canvas,
        atlas,
        icons,
        rect,
        if snapshot.test_session_active {
            "LIVE PROTECTION"
        } else {
            "PROTECTION"
        },
        Icon::Shield,
        palette,
        layout,
    );
    let box_model = layout.box_model;
    let inner = rect.inner(box_model);
    let (color, text, icon) = protection_badge(&snapshot.protection, palette);
    let ring_radius = ((inner.height - 4) / 2).clamp(14, 26);
    let ring_center_x = inner.right() - ring_radius;
    let ring_center_y = rect.y + rect.height / 2 + 2;
    canvas.draw_ring(
        ring_center_x,
        ring_center_y,
        ring_radius,
        5,
        palette.surface_alt,
    );
    let fraction = match snapshot.protection.as_str() {
        "ACTIVE" => 1.0,
        "DEGRADED" => 0.62,
        "STOPPED" => 0.25,
        "FAILED" => 0.1,
        _ => 0.0,
    };
    canvas.draw_arc(
        ring_center_x,
        ring_center_y,
        ring_radius,
        5,
        -90.0,
        -90.0 + 360.0 * fraction,
        color,
    );
    let icon_size = layout.icon(18);
    icons.draw(
        canvas,
        ring_center_x - icon_size as i32 / 2,
        ring_center_y - icon_size as i32 / 2,
        icon_size,
        icon,
        color,
    );
    let value_size = layout.font(26);
    let value_y = inner.y + 18;
    let max_w = (inner.width - ring_radius * 2 - 12).max(60);
    canvas.draw_text(
        atlas,
        inner.x,
        value_y,
        &truncate_to_width(atlas, text, value_size, true, max_w),
        value_size,
        true,
        color,
    );
    let description = match snapshot.protection.as_str() {
        "ACTIVE" => {
            if snapshot.test_session_active {
                "Production protection is active"
            } else {
                "All protections are active"
            }
        }
        "DEGRADED" => snapshot
            .gate_summary
            .as_deref()
            .unwrap_or("Some features are limited"),
        "STOPPED" => "Protection is stopped",
        "FAILED" => "Protection failed to start",
        _ => "Protection state is unknown",
    };
    canvas.draw_text(
        atlas,
        inner.x,
        value_y + value_size as i32 + 6,
        &truncate_to_width(atlas, description, layout.font(12), false, max_w),
        layout.font(12),
        false,
        palette.muted,
    );
}

fn draw_stat_card(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    rect: Rect,
    title: &str,
    value: &str,
    value_color: u32,
    subtitle: &str,
    icon: Icon,
    palette: &Palette,
    layout: &Layout,
) {
    draw_card(canvas, atlas, icons, rect, title, icon, palette, layout);
    let inner = rect.inner(layout.box_model);
    let value_size = layout.font(26);
    let value_y = inner.y + 18;
    canvas.draw_text(
        atlas,
        inner.x,
        value_y,
        &truncate_to_width(atlas, value, value_size, true, inner.width),
        value_size,
        true,
        value_color,
    );
    canvas.draw_text(
        atlas,
        inner.x,
        value_y + value_size as i32 + 4,
        &truncate_to_width(atlas, subtitle, layout.font(12), false, inner.width),
        layout.font(12),
        false,
        palette.muted,
    );
}

fn draw_activity_card(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    rect: Rect,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    layout: &Layout,
) {
    draw_card(
        canvas,
        atlas,
        icons,
        rect,
        if snapshot.test_session_active {
            "SIMULATED ACTIVITY"
        } else {
            "ACTIVITY"
        },
        Icon::Chart,
        palette,
        layout,
    );
    let inner = rect.inner(layout.box_model);
    let value_size = layout.font(26);
    let value_y = inner.y + 18;
    let spark_w = if inner.width >= 210 { 84 } else { 0 };
    let value_max = (inner.width - if spark_w > 0 { spark_w + 12 } else { 0 }).max(60);
    canvas.draw_text(
        atlas,
        inner.x,
        value_y,
        &truncate_to_width(
            atlas,
            &format_count(snapshot.event_count),
            value_size,
            true,
            value_max,
        ),
        value_size,
        true,
        palette.text,
    );
    if spark_w > 0 {
        draw_bar_chart(
            canvas,
            Rect {
                x: inner.right() - spark_w,
                y: value_y + 4,
                width: spark_w,
                height: (value_size as i32 - 8).max(12),
            },
            &snapshot.activity_timeline,
            palette.accent,
            palette.border,
        );
    }
    let subtitle = if snapshot.test_session_active {
        "Simulated security events"
    } else {
        "Recorded security events"
    };
    canvas.draw_text(
        atlas,
        inner.x,
        value_y + value_size as i32 + 4,
        &truncate_to_width(atlas, subtitle, layout.font(12), false, inner.width),
        layout.font(12),
        false,
        palette.muted,
    );
}

fn render_monitoring_panel(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    rect: Rect,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    layout: &Layout,
) {
    let working = snapshot
        .collectors
        .iter()
        .filter(|collector| collector.state_label == "Working normally")
        .count();
    let summary = format!("{working}/{} working", snapshot.collectors.len());
    draw_card_with_badge(
        canvas,
        atlas,
        icons,
        rect,
        if snapshot.test_session_active {
            "LIVE MONITORING HEALTH"
        } else {
            "MONITORING HEALTH"
        },
        Icon::Activity,
        &summary,
        palette,
        layout,
    );
    let inner = rect.inner(layout.box_model);
    if snapshot.collectors.is_empty() {
        draw_empty_state(
            canvas,
            atlas,
            icons,
            rect,
            Icon::Info,
            palette.muted,
            "Monitoring details are not available yet.",
            palette,
            layout,
        );
        return;
    }
    let row_h = if layout.compact { 32 } else { 34 };
    let tile_h = row_h - 2;
    let mut row_y = inner.y + 30;
    let label_size = layout.font(14);
    let count_size = layout.font(12);
    for collector in snapshot.collectors.iter() {
        if row_y + tile_h > inner.bottom() {
            break;
        }
        let color = state_color(&collector.state_label, palette);
        canvas.fill_rounded_rect(inner.x, row_y, inner.width, tile_h, 8, palette.surface_alt);
        let icon_size = layout.icon(18);
        icons.draw(
            canvas,
            inner.x + 10,
            row_y + (tile_h - icon_size as i32) / 2,
            icon_size,
            collector_icon(&collector.id),
            color,
        );
        let label_x = inner.x + 10 + icon_size as i32 + 8;
        let text_y = row_y + (tile_h - label_size as i32 - 6) / 2;
        let count_text = format!("{} records", format_count(collector.observations as usize));
        let count_w = atlas.text_width(&count_text, count_size, false) as i32;
        canvas.draw_text(
            atlas,
            label_x,
            text_y,
            &truncate_to_width(
                atlas,
                &collector.label,
                label_size,
                true,
                (inner.right() - 10 - count_w - 10 - label_x).max(60),
            ),
            label_size,
            true,
            palette.text,
        );
        canvas.draw_text_right(
            atlas,
            inner.right() - 10,
            text_y + 1,
            &count_text,
            count_size,
            false,
            palette.muted,
        );
        let dot_size = 8;
        let dot_x = inner.right() - 10 - count_w - dot_size - 8;
        canvas.fill_rounded_rect(
            dot_x,
            row_y + (tile_h - dot_size) / 2,
            dot_size,
            dot_size,
            dot_size / 2,
            color,
        );
        row_y += row_h;
    }
}

fn render_alerts_panel(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    rect: Rect,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    layout: &Layout,
) {
    draw_card(
        canvas,
        atlas,
        icons,
        rect,
        if snapshot.test_session_active {
            "SIMULATED ALERTS"
        } else {
            "RECENT ALERTS"
        },
        Icon::Warning,
        palette,
        layout,
    );
    let inner = rect.inner(layout.box_model);
    if snapshot.recent_alerts.is_empty() {
        draw_empty_state(
            canvas,
            atlas,
            icons,
            rect,
            Icon::Check,
            palette.success,
            "No security alerts have been raised.",
            palette,
            layout,
        );
        return;
    }
    let row_h = if layout.compact { 46 } else { 48 };
    let mut row_y = inner.y + 28;
    let pill_size = layout.font(12);
    let title_size = layout.font(14);
    let body_size = layout.font(12);
    for alert in snapshot.recent_alerts.iter().take(3) {
        if row_y + row_h > inner.bottom() + 4 {
            break;
        }
        let severity_color = severity_color(&alert.severity_label, palette);
        let pill_w = atlas.text_width(&alert.severity_label, pill_size, true) as i32 + 20;
        draw_pill(
            canvas,
            atlas,
            icons,
            inner.x,
            row_y - 2,
            &alert.severity_label,
            pill_size,
            true,
            severity_color,
            palette.surface_alt,
            None,
        );
        canvas.draw_text_right(
            atlas,
            inner.right(),
            row_y,
            &alert.time_label,
            body_size,
            false,
            palette.muted,
        );
        let title_x = inner.x + pill_w + 8;
        let title_w = (inner.right() - title_x).max(60);
        canvas.draw_text(
            atlas,
            title_x,
            row_y,
            &truncate_to_width(atlas, &alert.title, title_size, true, title_w),
            title_size,
            true,
            palette.text,
        );
        canvas.draw_text(
            atlas,
            inner.x,
            row_y + 22,
            &truncate_to_width(atlas, &alert.reason, body_size, false, inner.width),
            body_size,
            false,
            palette.muted,
        );
        row_y += row_h;
    }
}

fn render_activity_panel(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    rect: Rect,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    layout: &Layout,
) {
    draw_card(
        canvas,
        atlas,
        icons,
        rect,
        if snapshot.test_session_active {
            "SIMULATED ACTIVITY INSIGHTS"
        } else {
            "ACTIVITY INSIGHTS"
        },
        Icon::Chart,
        palette,
        layout,
    );
    let inner = rect.inner(layout.box_model);
    if snapshot.activity_mix.is_empty() {
        draw_empty_state(
            canvas,
            atlas,
            icons,
            rect,
            Icon::Chart,
            palette.muted,
            "No recent activity to summarize.",
            palette,
            layout,
        );
        return;
    }
    let total: usize = snapshot.activity_mix.iter().map(|(_, count)| *count).sum();
    let radius = if rect.height >= 212 { 30 } else { 28 };
    let donut_x = inner.x + radius + 4;
    let donut_y = inner.y + 30 + radius;
    canvas.draw_ring(donut_x, donut_y, radius, 11, palette.surface_alt);
    let mut angle = -90.0f32;
    let gap = if snapshot.activity_mix.len() > 1 {
        3.0
    } else {
        0.0
    };
    for (label, count) in &snapshot.activity_mix {
        let sweep = (*count as f32 / total.max(1) as f32) * 360.0;
        let color = activity_color(label, palette);
        if sweep > gap {
            canvas.draw_arc(
                donut_x,
                donut_y,
                radius,
                11,
                angle + gap / 2.0,
                angle + sweep - gap / 2.0,
                color,
            );
        }
        angle += sweep;
    }
    let center_size = layout.font(16);
    let total_text = format_count(total);
    let total_w = atlas.text_width(&total_text, center_size, true) as i32;
    canvas.draw_text(
        atlas,
        donut_x - total_w / 2,
        donut_y - center_size as i32 / 2 - 2,
        &total_text,
        center_size,
        true,
        palette.text,
    );
    let caption = "events";
    let cap_size = layout.font(12);
    let cap_w = atlas.text_width(caption, cap_size, false) as i32;
    canvas.draw_text(
        atlas,
        donut_x - cap_w / 2,
        donut_y + center_size as i32 / 2,
        caption,
        cap_size,
        false,
        palette.muted,
    );

    let legend_x = donut_x + radius + 22;
    let legend_w = (inner.right() - legend_x).max(80);
    let legend_row_h = 22;
    let legend_rows = snapshot.activity_mix.len().min(5);
    let mut legend_y = inner.y + 32;
    let label_size = layout.font(12);
    for (label, count) in snapshot.activity_mix.iter().take(5) {
        let color = activity_color(label, palette);
        canvas.fill_rounded_rect(legend_x, legend_y + 5, 8, 8, 3, color);
        let percent = (*count as f32 / total.max(1) as f32 * 100.0).round() as i32;
        let count_text = format!("{}  ({}%)", format_count(*count), percent);
        let count_w = atlas.text_width(&count_text, label_size, false) as i32;
        canvas.draw_text(
            atlas,
            legend_x + 14,
            legend_y,
            &truncate_to_width(atlas, label, label_size, true, legend_w - 14 - count_w - 6),
            label_size,
            true,
            palette.text,
        );
        canvas.draw_text_right(
            atlas,
            inner.right(),
            legend_y,
            &count_text,
            label_size,
            false,
            palette.muted,
        );
        legend_y += legend_row_h;
    }

    let top_bottom = (donut_y + radius + 8).max(inner.y + 32 + legend_rows as i32 * legend_row_h);
    let chart_top = top_bottom + 8;
    let chart_label_y = chart_top;
    let bars_top = chart_label_y + label_size as i32 + 6;
    let bars_h = (inner.bottom() - bars_top).max(0);
    if bars_h >= 14 {
        canvas.draw_text(
            atlas,
            inner.x,
            chart_label_y,
            "Last 24 hours",
            label_size,
            true,
            palette.muted,
        );
        draw_bar_chart(
            canvas,
            Rect {
                x: inner.x,
                y: bars_top,
                width: inner.width,
                height: bars_h,
            },
            &snapshot.activity_timeline,
            palette.accent,
            palette.border,
        );
    }
}

fn render_limits_panel(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    rect: Rect,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    layout: &Layout,
) {
    draw_card(
        canvas,
        atlas,
        icons,
        rect,
        if snapshot.test_session_active {
            "LIVE MONITORING LIMITS"
        } else {
            "MONITORING LIMITS"
        },
        Icon::Info,
        palette,
        layout,
    );
    let inner = rect.inner(layout.box_model);
    if snapshot.gaps.is_empty() {
        draw_empty_state(
            canvas,
            atlas,
            icons,
            rect,
            Icon::Check,
            palette.success,
            "No monitoring limits reported.",
            palette,
            layout,
        );
        return;
    }
    let size = layout.font(12);
    let line_step = size as i32 + 7;
    let mut row_y = inner.y + 30;
    let max_lines = ((inner.bottom() - row_y) / line_step).max(1) as usize;
    let mut drawn = 0usize;
    let mut hidden = 0usize;
    for (index, gap) in snapshot.gaps.iter().enumerate() {
        let lines = wrap_text(atlas, gap, size, false, inner.width - 12);
        let remaining = snapshot.gaps.len() - index - 1;
        let reserve = if remaining > 0 { 1 } else { 0 };
        if drawn + lines.len() + reserve > max_lines {
            hidden = snapshot.gaps.len() - index;
            break;
        }
        for (line_index, line) in lines.iter().enumerate() {
            if line_index == 0 {
                canvas.fill_rounded_rect(inner.x, row_y + 5, 4, 4, 2, palette.warning);
            }
            canvas.draw_text(atlas, inner.x + 12, row_y, line, size, false, palette.muted);
            row_y += line_step;
            drawn += 1;
        }
    }
    if hidden > 0 && drawn < max_lines && row_y + line_step <= inner.bottom() {
        canvas.draw_text(
            atlas,
            inner.x + 12,
            row_y,
            &format!("+{hidden} more monitoring limit(s) in the terminal view"),
            size,
            false,
            palette.warning,
        );
    }
}

fn render_history(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    selected_event: usize,
    scroll: i32,
    layout: &Layout,
) {
    let list = layout.history_layout(scroll, snapshot.recent_events.len());
    canvas.set_clip(
        list.viewport.x,
        list.viewport.y,
        list.viewport.width,
        list.viewport.height,
    );
    draw_card(
        canvas,
        atlas,
        icons,
        list.list,
        if snapshot.test_session_active {
            "SIMULATED HISTORY"
        } else {
            "HISTORY"
        },
        Icon::History,
        palette,
        layout,
    );
    if snapshot.recent_events.is_empty() {
        let message = if snapshot.test_session_active {
            "Simulation session active. No simulated events recorded yet. Production history is hidden; run 'tixsec test stop' to return to production."
        } else {
            "Nothing has been recorded yet."
        };
        draw_empty_state(
            canvas,
            atlas,
            icons,
            list.list,
            Icon::Info,
            palette.muted,
            message,
            palette,
            layout,
        );
    } else {
        let time_size = layout.font(12);
        let title_size = layout.font(14);
        let subtitle_size = layout.font(12);
        let line_gap = 2;
        let block_h = title_size as i32 + subtitle_size as i32 + line_gap;
        let text_width = (list.list.width - 190).max(60);
        for (index, event) in snapshot.recent_events.iter().enumerate() {
            let rect = list.row_rect(index);
            if rect.bottom() < list.list.y + list.header_h || rect.y > list.list.bottom() {
                continue;
            }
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
            let icon_size = layout.icon(20);
            icons.draw(
                canvas,
                rect.x + 8,
                rect.y + (rect.height - icon_size as i32) / 2,
                icon_size,
                event_icon(&event.category, &event.result_label),
                color,
            );
            canvas.fill_rect(rect.x + 2, rect.y + 6, 3, rect.height - 12, color);
            let title_y = rect.y + ((rect.height - block_h) / 2).max(4);
            let subtitle_y = title_y + title_size as i32 + line_gap;
            let subtitle = if event.resource_label == "Not identified" {
                event.description.as_str()
            } else {
                event.resource_label.as_str()
            };
            canvas.draw_text(
                atlas,
                rect.x + 38,
                title_y,
                &truncate_to_width(atlas, &event.title, title_size, true, text_width),
                title_size,
                true,
                palette.text,
            );
            canvas.draw_text(
                atlas,
                rect.x + 38,
                subtitle_y,
                &truncate_to_width(atlas, subtitle, subtitle_size, false, text_width),
                subtitle_size,
                false,
                palette.muted,
            );
            canvas.draw_text_right(
                atlas,
                rect.x + rect.width - 96,
                rect.y + (rect.height - time_size as i32) / 2 - 1,
                &event.time_label,
                time_size,
                false,
                palette.muted,
            );
            let result_w = atlas.text_width(&event.result_label, time_size, true) as i32 + 20;
            let pill_x = rect.x + rect.width - result_w - 8;
            draw_pill(
                canvas,
                atlas,
                icons,
                pill_x,
                rect.y + (rect.height - 22) / 2,
                &event.result_label,
                time_size,
                true,
                color,
                palette.surface_alt,
                None,
            );
            canvas.fill_rect(rect.x, rect.bottom(), rect.width, 1, palette.border);
        }
    }
    draw_scrollbar(
        canvas,
        Rect {
            x: list.list.right() - 4,
            y: list.list.y + list.header_h,
            width: 4,
            height: list.list.height - list.header_h - 4,
        },
        scroll,
        (list.total_height - list.list.height).max(0),
        palette,
    );
    canvas.clear_clip();

    draw_card(
        canvas,
        atlas,
        icons,
        list.detail,
        if snapshot.test_session_active {
            "SIMULATED EVENT DETAILS"
        } else {
            "EVENT DETAILS"
        },
        Icon::Info,
        palette,
        layout,
    );
    canvas.set_clip(
        list.detail.x,
        list.detail.y,
        list.detail.width,
        list.detail.height,
    );
    if let Some(event) = snapshot.recent_events.get(selected_event) {
        let title_size = layout.font(20);
        let body_size = layout.font(14);
        let label_size = layout.font(12);
        let inner_x = list.detail.x + 20;
        let inner_w = list.detail.width - 40;
        let mut y = list.detail.y + 46;
        for line in wrap_text(atlas, &event.title, title_size, true, inner_w) {
            canvas.draw_text(atlas, inner_x, y, &line, title_size, true, palette.text);
            y += title_size as i32 + 4;
        }
        y += 2;
        canvas.draw_text(
            atlas,
            inner_x,
            y,
            &event.time_label,
            label_size,
            false,
            palette.muted,
        );
        y += label_size as i32 + 10;
        let color = result_color(&event.result_label, palette);
        draw_pill(
            canvas,
            atlas,
            icons,
            inner_x,
            y,
            &event.result_label,
            label_size,
            true,
            color,
            palette.surface_alt,
            None,
        );
        y += label_size as i32 + 14;
        for line in wrap_text(atlas, &event.description, body_size, false, inner_w) {
            canvas.draw_text(atlas, inner_x, y, &line, body_size, false, palette.text);
            y += body_size as i32 + 5;
        }
        y += 8;
        canvas.fill_rect(inner_x, y, inner_w, 1, palette.border);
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
        let label_w = if layout.compact { 96 } else { 120 };
        let value_x = inner_x + label_w;
        let value_w = (inner_w - label_w).max(60);
        let row_h = body_size.max(label_size) as i32 + 10;
        for (label, value) in details {
            if y + row_h > list.detail.bottom() - 6 {
                break;
            }
            canvas.draw_text(
                atlas,
                inner_x,
                y + 1,
                label,
                label_size,
                true,
                palette.muted,
            );
            canvas.draw_text(
                atlas,
                value_x,
                y,
                &truncate_to_width(atlas, &value, body_size, false, value_w),
                body_size,
                false,
                palette.text,
            );
            canvas.fill_rect(inner_x, y + row_h - 4, inner_w, 1, palette.border);
            y += row_h;
        }
    } else {
        canvas.draw_text(
            atlas,
            list.detail.x + 20,
            list.detail.y + 52,
            "Choose an item from the list to see what happened.",
            layout.font(14),
            false,
            palette.muted,
        );
    }
    canvas.clear_clip();
}

fn render_incidents(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    selected_incident: usize,
    scroll: i32,
    layout: &Layout,
) {
    let list = layout.incident_layout(scroll, snapshot.incidents.len());
    canvas.set_clip(
        list.viewport.x,
        list.viewport.y,
        list.viewport.width,
        list.viewport.height,
    );
    draw_card(
        canvas,
        atlas,
        icons,
        list.list,
        if snapshot.test_session_active {
            "SIMULATED INCIDENTS"
        } else {
            "INCIDENTS"
        },
        Icon::Warning,
        palette,
        layout,
    );
    if snapshot.incidents.is_empty() {
        let message = if snapshot.test_session_active {
            "No simulated incidents recorded. Production incidents are hidden while simulation is active; run 'tixsec test stop' to return to production."
        } else {
            "No incidents recorded. TIXSEC opens one when a rule matches activity."
        };
        draw_empty_state(
            canvas,
            atlas,
            icons,
            list.list,
            Icon::Check,
            palette.success,
            message,
            palette,
            layout,
        );
    } else {
        let title_size = layout.font(14);
        let small_size = layout.font(12);
        for (index, incident) in snapshot.incidents.iter().enumerate() {
            let rect = list.row_rect(index);
            if rect.bottom() < list.list.y + list.header_h || rect.y > list.list.bottom() {
                continue;
            }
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
            let icon_size = layout.icon(20);
            icons.draw(
                canvas,
                rect.x + 8,
                rect.y + 10,
                icon_size,
                Icon::Warning,
                color,
            );
            canvas.fill_rect(rect.x + 2, rect.y + 6, 3, rect.height - 12, color);
            canvas.draw_text(
                atlas,
                rect.x + 38,
                rect.y + 8,
                &truncate_to_width(atlas, &incident.title, title_size, true, rect.width - 160),
                title_size,
                true,
                palette.text,
            );
            canvas.draw_text_right(
                atlas,
                rect.x + rect.width - 10,
                rect.y + 10,
                &incident.created_label,
                small_size,
                false,
                palette.muted,
            );
            let pill_y = rect.y + 28;
            let status_w = draw_pill(
                canvas,
                atlas,
                icons,
                rect.x + 38,
                pill_y,
                &incident.status_label,
                small_size,
                true,
                state_color(&incident.status_label, palette),
                palette.surface_alt,
                None,
            );
            draw_pill(
                canvas,
                atlas,
                icons,
                rect.x + 38 + status_w + 6,
                pill_y,
                &incident.severity_label,
                small_size,
                true,
                color,
                palette.surface_alt,
                None,
            );
            if rect.height >= 62 {
                canvas.draw_text(
                    atlas,
                    rect.x + 38,
                    rect.y + 54,
                    &truncate_to_width(
                        atlas,
                        &incident.summary,
                        small_size,
                        false,
                        rect.width - 52,
                    ),
                    small_size,
                    false,
                    palette.muted,
                );
            }
            canvas.fill_rect(rect.x, rect.bottom(), rect.width, 1, palette.border);
        }
    }
    draw_scrollbar(
        canvas,
        Rect {
            x: list.list.right() - 4,
            y: list.list.y + list.header_h,
            width: 4,
            height: list.list.height - list.header_h - 4,
        },
        scroll,
        (list.total_height - list.list.height).max(0),
        palette,
    );
    canvas.clear_clip();

    draw_card(
        canvas,
        atlas,
        icons,
        list.detail,
        if snapshot.test_session_active {
            "SIMULATED INCIDENT DETAILS"
        } else {
            "INCIDENT DETAILS"
        },
        Icon::Warning,
        palette,
        layout,
    );
    canvas.set_clip(
        list.detail.x,
        list.detail.y,
        list.detail.width,
        list.detail.height,
    );
    if let Some(incident) = snapshot.incidents.get(selected_incident) {
        let title_size = layout.font(20);
        let body_size = layout.font(14);
        let small_size = layout.font(12);
        let inner_x = list.detail.x + 20;
        let inner_w = list.detail.width - 40;
        let mut y = list.detail.y + 48;
        for line in wrap_text(atlas, &incident.title, title_size, true, inner_w) {
            canvas.draw_text(atlas, inner_x, y, &line, title_size, true, palette.text);
            y += title_size as i32 + 6;
        }
        let status_w = draw_pill(
            canvas,
            atlas,
            icons,
            inner_x,
            y + 4,
            &incident.status_label,
            small_size,
            true,
            state_color(&incident.status_label, palette),
            palette.surface_alt,
            None,
        );
        draw_pill(
            canvas,
            atlas,
            icons,
            inner_x + status_w + 6,
            y + 4,
            &incident.severity_label,
            small_size,
            true,
            severity_color(&incident.severity_label, palette),
            palette.surface_alt,
            None,
        );
        y += small_size as i32 + 18;
        let meta_label_w = 76;
        for (label, value) in [
            ("Incident", incident.id.clone()),
            ("Opened", incident.created_label.clone()),
            ("Updated", incident.updated_label.clone()),
        ] {
            canvas.draw_text(atlas, inner_x, y, label, small_size, true, palette.muted);
            canvas.draw_text(
                atlas,
                inner_x + meta_label_w,
                y,
                &truncate_to_width(
                    atlas,
                    &value,
                    small_size,
                    false,
                    (inner_w - meta_label_w).max(60),
                ),
                small_size,
                false,
                palette.text,
            );
            y += small_size as i32 + 8;
        }
        y += 8;
        canvas.fill_rect(inner_x, y, inner_w, 1, palette.border);
        y += 12;
        canvas.draw_text(
            atlas,
            inner_x,
            y,
            "WHAT HAPPENED",
            small_size,
            true,
            palette.muted,
        );
        y += small_size as i32 + 10;
        for line in wrap_text(atlas, &incident.summary, body_size, false, inner_w) {
            if y + body_size as i32 > list.detail.bottom() - 6 {
                break;
            }
            canvas.draw_text(atlas, inner_x, y, &line, body_size, false, palette.text);
            y += body_size as i32 + 6;
        }
        y += 16;
        if y + small_size as i32 + 10 < list.detail.bottom() {
            canvas.draw_text(
                atlas,
                inner_x,
                y,
                "NEXT STEP",
                small_size,
                true,
                palette.muted,
            );
            y += small_size as i32 + 10;
            for line in wrap_text(
                atlas,
                "Use the terminal to investigate, resolve, or close this incident.",
                body_size,
                false,
                inner_w,
            ) {
                if y + body_size as i32 > list.detail.bottom() - 6 {
                    break;
                }
                canvas.draw_text(atlas, inner_x, y, &line, body_size, false, palette.text);
                y += body_size as i32 + 6;
            }
        }
    } else if snapshot.incidents.is_empty() {
        canvas.draw_text(
            atlas,
            list.detail.x + 20,
            list.detail.y + 52,
            "No incident details to show.",
            layout.font(14),
            false,
            palette.muted,
        );
    } else {
        canvas.draw_text(
            atlas,
            list.detail.x + 20,
            list.detail.y + 52,
            "Choose an incident from the list to see what happened.",
            layout.font(14),
            false,
            palette.muted,
        );
    }
    canvas.clear_clip();
}

fn render_profile(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    show_machine_id: bool,
    scroll: i32,
    layout: &Layout,
) {
    let profile_layout = layout.profile_layout(scroll);
    canvas.set_clip(
        profile_layout.viewport.x,
        profile_layout.viewport.y,
        profile_layout.viewport.width,
        profile_layout.viewport.height,
    );
    let device = profile_layout.device;
    draw_card(
        canvas,
        atlas,
        icons,
        device,
        "DEVICE PROFILE",
        Icon::Desktop,
        palette,
        layout,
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
                .map(|profile| {
                    crate::core::time::format_local_datetime(profile.profile_created_unix)
                })
                .unwrap_or_else(|| "Unavailable".to_owned()),
        ),
        (
            "Profile ready",
            profile
                .map(|profile| if profile.installed { "Yes" } else { "No" }.to_owned())
                .unwrap_or_else(|| "No".to_owned()),
        ),
    ];
    let label_size = layout.font(12);
    let value_size = layout.font(14);
    let label_w = if layout.compact { 118 } else { 148 };
    let mut row_y = device.y + 56;
    for (index, (label, value)) in rows.iter().enumerate() {
        if row_y + profile_layout.device_row_h > device.bottom() - 8 {
            break;
        }
        canvas.draw_text(
            atlas,
            device.x + 20,
            row_y,
            label,
            label_size,
            true,
            palette.muted,
        );
        let value_x = device.x + 20 + label_w;
        let value_w = (device.right() - 20 - value_x - if index == 5 { 34 } else { 0 }).max(60);
        canvas.draw_text(
            atlas,
            value_x,
            row_y - 2,
            &truncate_to_width(atlas, value, value_size, false, value_w),
            value_size,
            false,
            palette.text,
        );
        if index == 5 {
            let rect = profile_layout.machine_id_toggle;
            icons.draw(
                canvas,
                rect.x + 4,
                rect.y + 4,
                20,
                if show_machine_id {
                    Icon::EyeOff
                } else {
                    Icon::Eye
                },
                palette.accent,
            );
        }
        canvas.fill_rect(
            device.x + 20,
            row_y + profile_layout.device_row_h - 8,
            device.width - 40,
            1,
            palette.border,
        );
        row_y += profile_layout.device_row_h;
    }
    if device.bottom() - row_y > 24 {
        icons.draw(
            canvas,
            device.x + 20,
            row_y + 6,
            16,
            Icon::Info,
            palette.muted,
        );
        canvas.draw_text(
            atlas,
            device.x + 44,
            row_y + 6,
            "Read directly from this computer.",
            label_size,
            false,
            palette.muted,
        );
    }

    let admin_rect = profile_layout.admin;
    draw_card(
        canvas,
        atlas,
        icons,
        admin_rect,
        "ADMINISTRATOR PROFILE",
        Icon::User,
        palette,
        layout,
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
    let admin_row_h = if layout.compact { 30 } else { 34 };
    let mut row_y = admin_rect.y + 48;
    for (label, value) in admin_rows {
        if row_y + admin_row_h > admin_rect.bottom() - 4 {
            break;
        }
        canvas.draw_text(
            atlas,
            admin_rect.x + 20,
            row_y,
            label,
            label_size,
            true,
            palette.muted,
        );
        let value_x = admin_rect.x + 20 + if layout.compact { 150 } else { 190 };
        canvas.draw_text(
            atlas,
            value_x,
            row_y - 2,
            &truncate_to_width(
                atlas,
                &value,
                value_size,
                false,
                (admin_rect.right() - 20 - value_x).max(60),
            ),
            value_size,
            false,
            palette.text,
        );
        row_y += admin_row_h;
    }

    let status_rect = profile_layout.status;
    draw_card(
        canvas,
        atlas,
        icons,
        status_rect,
        "PROFILE STATUS",
        Icon::Refresh,
        palette,
        layout,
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
    let gauges = [
        (
            "Monitoring features",
            monitoring_available,
            monitoring_total,
        ),
        ("Protection actions", actions_available, actions_total),
    ];
    let gauge_radius = 30;
    let gauge_top = status_rect.y + 48;
    let usable_width = (status_rect.width - 40).max(120);
    let column_width = usable_width / gauges.len() as i32;
    for (index, (label, available, total)) in gauges.iter().enumerate() {
        let fraction = if *total > 0 {
            *available as f32 / *total as f32
        } else {
            0.0
        };
        let color = if *total > 0 && available == total {
            palette.success
        } else if *available > 0 {
            palette.warning
        } else {
            palette.muted
        };
        let center_x = status_rect.x + 20 + column_width * index as i32 + column_width / 2;
        let center_y = gauge_top + gauge_radius + 4;
        canvas.draw_ring(center_x, center_y, gauge_radius, 9, palette.surface_alt);
        if fraction > 0.0 {
            canvas.draw_arc(
                center_x,
                center_y,
                gauge_radius,
                9,
                -90.0,
                -90.0 + 360.0 * fraction,
                color,
            );
        }
        let value_text = format!("{available}/{total}");
        let value_size = layout.font(14);
        let value_w = atlas.text_width(&value_text, value_size, true) as i32;
        canvas.draw_text(
            atlas,
            center_x - value_w / 2,
            center_y - value_size as i32 / 2,
            &value_text,
            value_size,
            true,
            palette.text,
        );
        let label_w = atlas.text_width(label, label_size, true) as i32;
        canvas.draw_text(
            atlas,
            center_x - label_w / 2,
            center_y + gauge_radius + 8,
            label,
            label_size,
            true,
            palette.muted,
        );
    }
    let y = gauge_top + gauge_radius * 2 + 38;
    if y + 20 < status_rect.bottom() {
        canvas.draw_text(
            atlas,
            status_rect.x + 20,
            y,
            &format!(
                "Updates every {} seconds. No sample data is used.",
                DATA_REFRESH_MS / 1000
            ),
            label_size,
            false,
            palette.muted,
        );
    }
    canvas.clear_clip();
    draw_scrollbar(
        canvas,
        Rect {
            x: layout.width - layout.pad + 4,
            y: profile_layout.viewport.y,
            width: 4,
            height: profile_layout.viewport.height,
        },
        scroll,
        layout.max_scroll(Page::Profile, snapshot),
        palette,
    );
}

fn render_settings(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    snapshot: &DashboardSnapshot,
    palette: &Palette,
    theme: Theme,
    show_machine_id: bool,
    scroll: i32,
    layout: &Layout,
) {
    let settings = layout.settings_layout(scroll);
    canvas.set_clip(
        settings.viewport.x,
        settings.viewport.y,
        settings.viewport.width,
        settings.viewport.height,
    );
    let appearance = settings.appearance;
    draw_card(
        canvas,
        atlas,
        icons,
        appearance,
        "APPEARANCE",
        Icon::Sun,
        palette,
        layout,
    );
    let label_size = layout.font(12);
    let value_size = layout.font(14);
    let appearance_rows = [
        ("Theme", format!("{} mode", theme.label())),
        ("Font", "Roboto".to_owned()),
        ("Logo", "Original animated TIXSEC GIF".to_owned()),
        ("Theme control", "Press T or click below".to_owned()),
    ];
    let mut row_y = appearance.y + 46;
    for (label, value) in appearance_rows {
        canvas.draw_text(
            atlas,
            appearance.x + 20,
            row_y,
            label,
            label_size,
            true,
            palette.muted,
        );
        let value_x = appearance.x + 20 + if layout.compact { 140 } else { 170 };
        canvas.draw_text(
            atlas,
            value_x,
            row_y - 2,
            &truncate_to_width(
                atlas,
                &value,
                value_size,
                false,
                (appearance.right() - 20 - value_x).max(60),
            ),
            value_size,
            false,
            palette.text,
        );
        row_y += 26;
    }
    let theme_rect = settings.theme_button;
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
        theme_rect.y + (theme_rect.height - 16) / 2,
        16,
        theme_icon,
        palette.accent,
    );
    canvas.draw_text(
        atlas,
        theme_rect.x + 34,
        theme_rect.y + 9,
        &format!("Switch to {}", theme.toggle().label()),
        label_size,
        true,
        palette.accent,
    );

    let system = settings.system;
    draw_card(
        canvas,
        atlas,
        icons,
        system,
        "SYSTEM SETTINGS",
        Icon::Sliders,
        palette,
        layout,
    );
    let config_rows = if let Some(config) = snapshot.config.as_ref() {
        vec![
            ("Data folder", truncate(&snapshot.state_dir, 44)),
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
    let mut row_y = system.y + 46;
    for (label, value) in config_rows {
        if row_y + 24 > system.bottom() - 4 {
            break;
        }
        canvas.draw_text(
            atlas,
            system.x + 20,
            row_y,
            label,
            label_size,
            true,
            palette.muted,
        );
        let value_x = system.x + 20 + if layout.compact { 150 } else { 180 };
        canvas.draw_text(
            atlas,
            value_x,
            row_y - 2,
            &truncate_to_width(
                atlas,
                &value,
                value_size,
                false,
                (system.right() - 20 - value_x).max(60),
            ),
            value_size,
            false,
            palette.text,
        );
        row_y += 26;
    }

    let privacy = settings.privacy;
    draw_card(
        canvas,
        atlas,
        icons,
        privacy,
        "PRIVACY AND CONTROLS",
        Icon::Lock,
        palette,
        layout,
    );
    canvas.draw_text(
        atlas,
        privacy.x + 20,
        privacy.y + 50,
        &format!(
            "Device ID visibility: {}",
            if show_machine_id { "Visible" } else { "Hidden" }
        ),
        value_size,
        false,
        palette.text,
    );
    let privacy_rect = settings.privacy_toggle;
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
        privacy_rect.y + (privacy_rect.height - 16) / 2,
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
        privacy_rect.y + 8,
        if show_machine_id { "Hide" } else { "Show" },
        label_size,
        true,
        palette.accent,
    );
    let lines = [
        "Profile sources: this computer's system information and local account list.",
        "Controls: 1-5 Sections  |  T Theme  |  E Device ID  |  R Refresh  |  Q Close",
        "This window shows security information. Use the terminal for changes.",
    ];
    let mut row_y = privacy.y + 96;
    for line in lines {
        if row_y + 20 > privacy.bottom() - 4 {
            break;
        }
        canvas.draw_text(
            atlas,
            privacy.x + 20,
            row_y,
            &truncate_to_width(atlas, line, value_size, false, privacy.width - 40),
            value_size,
            false,
            palette.muted,
        );
        row_y += 28;
    }
    if let Some(error) = &snapshot.error {
        if row_y + 20 < privacy.bottom() {
            icons.draw(
                canvas,
                privacy.x + 20,
                row_y + 2,
                16,
                Icon::Warning,
                palette.danger,
            );
            canvas.draw_text(
                atlas,
                privacy.x + 44,
                row_y,
                &truncate_to_width(
                    atlas,
                    &format!("Attention: {error}"),
                    label_size,
                    false,
                    privacy.width - 70,
                ),
                label_size,
                false,
                palette.danger,
            );
        }
    }
    canvas.clear_clip();
    draw_scrollbar(
        canvas,
        Rect {
            x: layout.width - layout.pad + 4,
            y: settings.viewport.y,
            width: 4,
            height: settings.viewport.height,
        },
        scroll,
        layout.max_scroll(Page::Settings, snapshot),
        palette,
    );
}

fn draw_card(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    rect: Rect,
    title: &str,
    icon: Icon,
    palette: &Palette,
    layout: &Layout,
) {
    let box_model = layout.box_model;
    canvas.blend_rounded_rect(
        rect.x,
        rect.y + box_model.shadow_offset,
        rect.width,
        rect.height,
        box_model.radius,
        palette.shadow,
        28,
    );
    canvas.stroke_rounded_rect(
        rect.x,
        rect.y,
        rect.width,
        rect.height,
        box_model.radius,
        palette.border,
        palette.surface,
    );
    if !title.is_empty() {
        let inner = rect.inner(box_model);
        let title_size = layout.font(12);
        canvas.draw_text(
            atlas,
            inner.x,
            inner.y,
            title,
            title_size,
            true,
            palette.muted,
        );
        let icon_size = layout.icon(20);
        icons.draw(
            canvas,
            inner.right() - icon_size as i32,
            inner.y - 4,
            icon_size,
            icon,
            palette.muted,
        );
    }
}

fn draw_card_with_badge(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    rect: Rect,
    title: &str,
    icon: Icon,
    badge: &str,
    palette: &Palette,
    layout: &Layout,
) {
    draw_card(canvas, atlas, icons, rect, title, icon, palette, layout);
    let inner = rect.inner(layout.box_model);
    let size = layout.font(12);
    let badge_w = atlas.text_width(badge, size, true) as i32 + 20;
    let badge_x = inner.right() - 24 - badge_w;
    if badge_x > inner.x + 120 {
        draw_pill(
            canvas,
            atlas,
            icons,
            badge_x,
            inner.y - 4,
            badge,
            size,
            true,
            palette.accent,
            palette.surface_alt,
            None,
        );
    }
}

fn draw_empty_state(
    canvas: &mut Canvas,
    atlas: &FontAtlas,
    icons: &IconAtlas,
    rect: Rect,
    icon: Icon,
    color: u32,
    message: &str,
    palette: &Palette,
    layout: &Layout,
) {
    let inner = rect.inner(layout.box_model);
    let icon_size = layout.icon(24);
    let text_size = layout.font(14);
    let max_w = (inner.width - 36).max(80);
    let lines = wrap_text(atlas, message, text_size, false, max_w.max(80));
    let total_h = (icon_size as i32).max(lines.len() as i32 * (text_size as i32 + 6));
    let mut y = inner.y + 30 + ((inner.height - 30 - total_h) / 2).max(0);
    let icon_x = inner.x;
    icons.draw(canvas, icon_x, y + 2, icon_size, icon, color);
    let text_x = icon_x + icon_size as i32 + 12;
    for line in lines {
        canvas.draw_text(atlas, text_x, y, &line, text_size, false, palette.muted);
        y += text_size as i32 + 6;
    }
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

fn draw_scrollbar(
    canvas: &mut Canvas,
    rect: Rect,
    scroll: i32,
    max_scroll: i32,
    palette: &Palette,
) {
    if max_scroll <= 0 || rect.height <= 8 {
        return;
    }
    canvas.fill_rounded_rect(
        rect.x,
        rect.y,
        rect.width,
        rect.height,
        2,
        palette.surface_alt,
    );
    let fraction = (rect.height as f32 / (rect.height + max_scroll) as f32).clamp(0.15, 1.0);
    let thumb_h = ((rect.height as f32) * fraction).round() as i32;
    let travel = (rect.height - thumb_h).max(0);
    let offset = ((scroll as f32 / max_scroll as f32) * travel as f32).round() as i32;
    canvas.fill_rounded_rect(
        rect.x,
        rect.y + offset,
        rect.width,
        thumb_h.max(8),
        2,
        palette.accent,
    );
}

fn draw_bar_chart(canvas: &mut Canvas, rect: Rect, values: &[usize], color: u32, baseline: u32) {
    if values.is_empty() || rect.width < 8 || rect.height < 4 {
        return;
    }
    let max_value = values.iter().copied().max().unwrap_or(0).max(1);
    let count = values.len();
    let gap = if rect.width / count as i32 >= 6 { 2 } else { 1 };
    let bar_w = ((rect.width - gap * (count as i32 - 1)) / count as i32).max(1);
    let baseline_y = rect.bottom() - 1;
    canvas.fill_rect(rect.x, baseline_y, rect.width, 1, baseline);
    let chart_height = (rect.height - 2).max(1);
    for (index, value) in values.iter().enumerate() {
        let x = rect.x + index as i32 * (bar_w + gap);
        if *value > 0 {
            let bar_h = ((*value as f32 / max_value as f32) * chart_height as f32)
                .round()
                .max(2.0) as i32;
            canvas.fill_rounded_rect(x, baseline_y - bar_h, bar_w, bar_h, 1, color);
        }
    }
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
        "Actions" => 0x8b5cf6,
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

fn nearest_size(target: f32, sizes: &[i32]) -> u8 {
    let rounded = target.round() as i32;
    sizes
        .iter()
        .min_by_key(|size| (**size - rounded).abs())
        .copied()
        .unwrap_or(sizes[0]) as u8
}

fn truncate_to_width(
    atlas: &FontAtlas,
    text: &str,
    size: u8,
    bold: bool,
    max_width: i32,
) -> String {
    if max_width <= 0 {
        return String::new();
    }
    if atlas.text_width(text, size, bold) as i32 <= max_width {
        return text.to_owned();
    }
    let ellipsis = "...";
    let ellipsis_w = atlas.text_width(ellipsis, size, bold) as i32;
    if max_width <= ellipsis_w {
        return String::new();
    }
    let mut result = String::new();
    let mut width = 0i32;
    let budget = max_width - ellipsis_w;
    for ch in text.chars() {
        let mut buffer = [0u8; 4];
        let piece = ch.encode_utf8(&mut buffer);
        let piece_w = atlas.text_width(piece, size, bold) as i32;
        if width + piece_w > budget {
            break;
        }
        result.push(ch);
        width += piece_w;
    }
    result.push_str(ellipsis);
    result
}

fn wrap_text(atlas: &FontAtlas, text: &str, size: u8, bold: bool, max_width: i32) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    if max_width <= 8 {
        return vec![text.to_owned()];
    }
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

fn alert_summary(event: &TailEvent) -> AlertSummary {
    AlertSummary {
        sequence: event.sequence,
        title: if event.source == "test-session" {
            format!("SIMULATION · {}", rule_label(&event.resource))
        } else {
            rule_label(&event.resource)
        },
        severity_label: result_label(&event.result),
        reason: event
            .original
            .split_once("reason=")
            .and_then(|(_, rest)| rest.split(';').next())
            .map(str::trim)
            .unwrap_or("Recent activity matched a TIXSEC security rule.")
            .to_owned(),
        time_label: crate::core::time::format_local_time(event.collected_unix),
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
    fn dashboard_discovers_isolated_user_test_session() {
        let root = std::env::temp_dir().join(format!(
            "tixsec-dashboard-test-session-{}-{}",
            std::process::id(),
            crate::core::time::local_time(0)
                .map(|time| time.second)
                .unwrap_or_default()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let system_paths = crate::core::storage::from_explicit_root(std::path::PathBuf::from(
            crate::core::storage::SYSTEM_STATE_ROOT,
        ));
        let isolated = crate::core::storage::from_explicit_root(root.clone());
        crate::core::test_session::start(&isolated, "file")
            .expect("isolated test session must start");

        let discovered = active_test_paths_from(&system_paths, Some(&isolated))
            .expect("dashboard must discover isolated test session");
        assert_eq!(discovered.root, root);

        let _ = std::fs::remove_dir_all(discovered.root);
    }

    #[test]
    fn dashboard_reads_events_from_the_active_test_session_store() {
        let root = std::env::temp_dir().join(format!(
            "tixsec-dashboard-test-events-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let production = crate::core::storage::from_explicit_root(std::path::PathBuf::from(
            crate::core::storage::SYSTEM_STATE_ROOT,
        ));
        let isolated = crate::core::storage::from_explicit_root(root.clone());
        crate::core::test_session::start(&isolated, "login")
            .expect("isolated test session must start");
        crate::core::test_session::append_event(
            &isolated,
            crate::core::events::EventInput {
                category: "authentication".to_owned(),
                source: "test-session".to_owned(),
                observed_unix: 1,
                collected_unix: 1,
                quality: "simulated".to_owned(),
                actor: "ibrahim".to_owned(),
                process: "unavailable".to_owned(),
                resource: "test/login".to_owned(),
                operation: "ssh_login_attempt".to_owned(),
                result: "accepted".to_owned(),
                original: "simulated=true".to_owned(),
            },
        )
        .expect("simulated event must be stored");
        let event_path = dashboard_event_path(&production, Some(&isolated));
        assert_eq!(
            event_path,
            crate::core::test_session::events_path(&isolated)
        );
        let events = tail_events_matching(&event_path, 5, 64 * 1024, |_| true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].source, "test-session");
        assert_eq!(events[0].operation, "ssh_login_attempt");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn simulated_dashboard_events_are_explicitly_labeled() {
        let event = TailEvent {
            sequence: 1,
            category: "file_integrity".to_owned(),
            source: "test-session".to_owned(),
            collected_unix: 0,
            actor: "test-session".to_owned(),
            process: "unavailable".to_owned(),
            resource: "test/example.txt".to_owned(),
            operation: "file_content_changed".to_owned(),
            result: "observed".to_owned(),
            original: "simulated=true".to_owned(),
        };
        let summary = event_summary(&event);
        assert!(summary.title.starts_with("SIMULATION ·"));
        assert!(summary.description.contains("not production evidence"));
    }

    #[test]
    fn count_and_date_formatting_are_stable() {
        assert_eq!(format_count(32_263), "32,263");
        assert_eq!(format_count(999), "999");
        assert_eq!(
            crate::core::time::format_utc_datetime(0),
            "1970-01-01 00:00:00 UTC"
        );
        assert_eq!(
            crate::core::time::format_utc_datetime(1_797_557_214),
            "2026-12-18 01:26:54 UTC"
        );
        assert_eq!(crate::core::time::format_local_time(0).len(), 8);
    }

    #[test]
    fn theme_toggle_round_trips() {
        assert_eq!(Theme::Dark.toggle(), Theme::Light);
        assert_eq!(Theme::Light.toggle(), Theme::Dark);
    }

    #[test]
    fn layout_rectangles_stay_inside_viewport_at_all_sizes() {
        for (width, height, scale) in [
            (640, 480, 1.0f32),
            (800, 560, 1.0),
            (1024, 768, 1.0),
            (1280, 720, 1.0),
            (1366, 768, 1.25),
            (1920, 1080, 1.25),
            (2560, 1440, 1.5),
        ] {
            let layout = Layout::new(width, height, scale);
            assert!(layout.width >= MIN_WIDTH && layout.height >= MIN_HEIGHT);
            let content = layout.content_rect();
            assert!(content.x >= 0 && content.y >= 0);
            assert!(content.right() <= width && content.bottom() <= height);
            for (_, rect) in layout.nav_tabs() {
                assert!(rect.x >= 0 && rect.right() <= width);
                assert!(rect.y >= layout.header_h);
                assert!(rect.bottom() <= layout.header_h + layout.nav_h);
            }
            let tabs = layout.nav_tabs();
            for pair in tabs.windows(2) {
                assert!(pair[0].1.right() <= pair[1].1.x);
            }
            let theme = layout.theme_button_rect();
            assert!(theme.right() <= width && theme.x >= 0);
            let logo = layout.logo_rect();
            assert!(logo.right() <= width && logo.bottom() <= layout.header_h);
            let cards = layout.stat_cards();
            for card in cards {
                assert!(card.x >= content.x && card.right() <= content.right());
                assert!(card.y >= content.y && card.bottom() <= content.bottom() + 200);
            }
            let overview = layout.overview_layout(0);
            for (_, rect) in overview.panels {
                assert!(rect.width > 0 && rect.height > 0);
                assert!(rect.x >= content.x && rect.right() <= content.right());
            }
            if layout.wide() {
                let horizontal_gap = overview.panels[1].1.x - overview.panels[0].1.right();
                let vertical_gap = overview.panels[2].1.y - overview.panels[0].1.bottom();
                assert_eq!(horizontal_gap, layout.box_model.margin);
                assert_eq!(vertical_gap, layout.box_model.margin);
            }
            let history = layout.history_layout(0, 12);
            assert!(history.list.x >= content.x && history.list.right() <= content.right());
            assert!(history.detail.x >= content.x && history.detail.right() <= content.right());
            assert!(history.visible_rows >= 1);
            let profile = layout.profile_layout(0);
            assert!(profile.device.x >= content.x && profile.device.right() <= content.right());
            assert!(profile.machine_id_toggle.right() <= profile.device.right());
            let settings = layout.settings_layout(0);
            assert!(settings.theme_button.right() <= settings.appearance.right());
            assert!(settings.privacy_toggle.right() <= settings.privacy.right());
        }
    }

    #[test]
    fn layout_breakpoints_switch_between_wide_medium_and_compact() {
        let wide = Layout::new(1400, 900, 1.0);
        assert!(wide.wide() && !wide.compact && !wide.medium);
        let medium = Layout::new(900, 700, 1.0);
        assert!(medium.medium && !medium.wide() && !medium.compact);
        let compact = Layout::new(700, 520, 1.0);
        assert!(compact.compact && !compact.wide());
    }

    #[test]
    fn box_model_applies_consistent_padding_and_margins() {
        let layout = Layout::new(1366, 768, 1.0);
        assert!(layout.box_model.margin > 0);
        assert!(layout.box_model.padding_x > 0);
        assert!(layout.box_model.padding_y > 0);
        let rect = Rect {
            x: 10,
            y: 20,
            width: 240,
            height: 120,
        };
        let inner = rect.inner(layout.box_model);
        assert_eq!(inner.x, rect.x + layout.box_model.padding_x);
        assert_eq!(inner.y, rect.y + layout.box_model.padding_y);
        assert_eq!(inner.width, rect.width - layout.box_model.padding_x * 2);
        assert_eq!(inner.height, rect.height - layout.box_model.padding_y * 2);
    }

    #[test]
    fn overview_monitoring_panel_fits_all_four_collectors_with_padding() {
        for (width, height) in [(800, 600), (1024, 768), (1366, 768), (1920, 1080)] {
            let layout = Layout::new(width, height, 1.0);
            let (monitoring_h, alerts_h, _, _) = layout.overview_heights();
            let row_one_h = monitoring_h.max(alerts_h);
            let row_h = if layout.compact { 32 } else { 34 };
            let content_h = row_one_h - layout.box_model.padding_y * 2 - 30;
            assert!(content_h >= row_h * 4);
        }
    }

    #[test]
    fn history_row_hit_testing_matches_scrolled_rows() {
        let layout = Layout::new(1280, 720, 1.0);
        let list = layout.history_layout(0, 12);
        let row = list.row_rect(2);
        assert_eq!(list.row_at(row.x + 4, row.y + 4), Some(2));
        let scrolled = layout.history_layout(46, 12);
        let row = scrolled.row_rect(2);
        assert_eq!(scrolled.row_at(row.x + 4, row.y + 4), Some(2));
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
