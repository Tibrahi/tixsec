#[path = "gui/canvas.rs"]
mod canvas;
#[path = "gui/dashboard.rs"]
mod dashboard;
#[path = "gui/font.rs"]
mod font;
#[path = "gui/gif.rs"]
mod gif;
#[path = "gui/icons.rs"]
mod icons;

use crate::core::error::{Error, Result};
use crate::core::lifecycle::Application;
use canvas::Canvas;
use dashboard::{
    data_refresh_interval, load_machine_id_visibility, render_dashboard,
    save_machine_id_visibility, DashboardSnapshot, Layout, Page, Theme, MIN_HEIGHT, MIN_WIDTH,
};
use font::FontAtlas;
use gif::{decode_logo, GifAnimation, LOGO_GIF};
use icons::IconAtlas;
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

type Handle = *mut c_void;
type Hwnd = *mut c_void;
type Hdc = *mut c_void;
type Hinstance = *mut c_void;
type LResult = isize;
type Wparam = usize;
type Lparam = isize;
type Bool = i32;
type Uint = u32;

const WS_OVERLAPPEDWINDOW: Uint = 0x00CF0000;
const WS_VISIBLE: Uint = 0x10000000;
const CW_USEDEFAULT: i32 = -2147483648;
const SW_SHOW: i32 = 5;
const WM_DESTROY: Uint = 0x0002;
const WM_SIZE: Uint = 0x0005;
const WM_PAINT: Uint = 0x000F;
const WM_CLOSE: Uint = 0x0010;
const WM_KEYDOWN: Uint = 0x0100;
const WM_TIMER: Uint = 0x0113;
const WM_LBUTTONDOWN: Uint = 0x0201;
const WM_MOUSEWHEEL: Uint = 0x020A;
const PM_REMOVE: Uint = 0x0001;
const DIB_RGB_COLORS: Uint = 0;
const SRCCOPY: Uint = 0x00CC0020;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const VK_ESCAPE: usize = 0x1B;
const VK_PRIOR: usize = 0x21;
const VK_NEXT: usize = 0x22;
const VK_UP: usize = 0x26;
const VK_DOWN: usize = 0x28;

#[repr(C)]
struct WndClassExW {
    cb_size: Uint,
    style: Uint,
    lpfn_wnd_proc: Option<unsafe extern "system" fn(Hwnd, Uint, Wparam, Lparam) -> LResult>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: Hinstance,
    h_icon: Handle,
    h_cursor: Handle,
    hbr_background: Handle,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: Handle,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: Uint,
    wparam: Wparam,
    lparam: Lparam,
    time: Uint,
    pt: Point,
}

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PaintStruct {
    hdc: Hdc,
    f_erase: Bool,
    rc_paint: Rect,
    f_restore: Bool,
    f_inc_update: Bool,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct BitmapInfoHeader {
    bi_size: Uint,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: Uint,
    bi_size_image: Uint,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: Uint,
    bi_clr_important: Uint,
}

#[repr(C)]
struct BitmapInfo {
    header: BitmapInfoHeader,
    colors: [Uint; 1],
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExW(class: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        ex_style: Uint,
        class_name: *const u16,
        window_name: *const u16,
        style: Uint,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Hwnd,
        menu: Handle,
        instance: Hinstance,
        param: *mut c_void,
    ) -> Hwnd;
    fn ShowWindow(hwnd: Hwnd, command: i32) -> Bool;
    fn UpdateWindow(hwnd: Hwnd) -> Bool;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: Uint, max: Uint) -> Bool;
    fn TranslateMessage(msg: *const Msg) -> Bool;
    fn DispatchMessageW(msg: *const Msg) -> LResult;
    fn DefWindowProcW(hwnd: Hwnd, msg: Uint, wparam: Wparam, lparam: Lparam) -> LResult;
    fn BeginPaint(hwnd: Hwnd, paint: *mut PaintStruct) -> Hdc;
    fn EndPaint(hwnd: Hwnd, paint: *const PaintStruct) -> Bool;
    fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: Bool) -> Bool;
    fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> Bool;
    fn GetSystemMetrics(index: i32) -> i32;
    fn SetTimer(
        hwnd: Hwnd,
        id: usize,
        elapse: Uint,
        proc: Option<unsafe extern "system" fn(Hwnd, Uint, Wparam, Lparam)>,
    ) -> usize;
    fn PostQuitMessage(code: i32);
    fn DestroyWindow(hwnd: Hwnd) -> Bool;
    fn GetDpiForWindow(hwnd: Hwnd) -> Uint;
    fn LoadCursorW(instance: Hinstance, name: *const u16) -> Handle;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateCompatibleDC(hdc: Hdc) -> Hdc;
    fn CreateDIBSection(
        hdc: Hdc,
        info: *const BitmapInfo,
        usage: Uint,
        bits: *mut *mut c_void,
        section: Handle,
        offset: Uint,
    ) -> Handle;
    fn SelectObject(hdc: Hdc, object: Handle) -> Handle;
    fn DeleteObject(object: Handle) -> Bool;
    fn DeleteDC(hdc: Hdc) -> Bool;
    fn BitBlt(
        dest: Hdc,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        src: Hdc,
        sx: i32,
        sy: i32,
        rop: Uint,
    ) -> Bool;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Hinstance;
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

struct GuiState {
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
    scroll: i32,
    layout: Layout,
    logo_started: Instant,
    last_frame: usize,
    last_refresh: Instant,
    dirty: bool,
}

static STATE: OnceLock<Mutex<GuiState>> = OnceLock::new();

fn scale_for_dpi(hwnd: Hwnd) -> f32 {
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    if dpi == 0 {
        1.0
    } else {
        (dpi as f32 / 96.0).clamp(0.85, 1.6)
    }
}

fn refresh_snapshot(state: &mut GuiState) {
    state.snapshot = DashboardSnapshot::refresh(&state.snapshot);
    state.selected_event = state
        .selected_event
        .min(state.snapshot.recent_events.len().saturating_sub(1));
    state.selected_incident = state
        .selected_incident
        .min(state.snapshot.incidents.len().saturating_sub(1));
    let maximum = state.layout.max_scroll(state.page, &state.snapshot);
    state.scroll = state.scroll.clamp(0, maximum);
}

fn handle_click(state: &mut GuiState, x: i32, y: i32) {
    if state.layout.theme_button_rect().contains(x, y) {
        toggle_theme(state);
        return;
    }
    for (page, rect) in state.layout.nav_tabs() {
        if rect.contains(x, y) {
            state.page = page;
            state.scroll = 0;
            state.dirty = true;
            return;
        }
    }
    match state.page {
        Page::Profile => {
            let profile = state.layout.profile_layout(state.scroll);
            if profile.machine_id_toggle.contains(x, y) {
                toggle_machine_id(state);
            }
        }
        Page::Settings => {
            let settings = state.layout.settings_layout(state.scroll);
            if settings.theme_button.contains(x, y) {
                toggle_theme(state);
            } else if settings.privacy_toggle.contains(x, y) {
                toggle_machine_id(state);
            }
        }
        Page::History => {
            let list = state
                .layout
                .history_layout(state.scroll, state.snapshot.recent_events.len());
            if let Some(index) = list.row_at(x, y) {
                state.selected_event = index;
                state.dirty = true;
            }
        }
        Page::Incidents => {
            let list = state
                .layout
                .incident_layout(state.scroll, state.snapshot.incidents.len());
            if let Some(index) = list.row_at(x, y) {
                state.selected_incident = index;
                state.dirty = true;
            }
        }
        _ => {}
    }
}

fn toggle_theme(state: &mut GuiState) {
    state.theme = state.theme.toggle();
    if let Some(path) = state.theme_path.as_deref() {
        let _ = state.theme.save(path);
    }
    state.dirty = true;
}

fn toggle_machine_id(state: &mut GuiState) {
    state.show_machine_id = !state.show_machine_id;
    if let Some(path) = state.privacy_path.as_deref() {
        let _ = save_machine_id_visibility(path, state.show_machine_id);
    }
    state.dirty = true;
}

fn scroll_by(state: &mut GuiState, delta: i32) {
    let maximum = state.layout.max_scroll(state.page, &state.snapshot);
    let next = (state.scroll + delta).clamp(0, maximum);
    if next != state.scroll {
        state.scroll = next;
        state.dirty = true;
    }
}

fn resize(state: &mut GuiState, hwnd: Hwnd, width: i32, height: i32) {
    let width = width.max(MIN_WIDTH);
    let height = height.max(MIN_HEIGHT);
    let scale = scale_for_dpi(hwnd);
    state.layout = Layout::new(width, height, scale);
    state.canvas = Canvas::new(width as usize, height as usize);
    let maximum = state.layout.max_scroll(state.page, &state.snapshot);
    state.scroll = state.scroll.clamp(0, maximum);
    state.dirty = true;
}

fn paint(hwnd: Hwnd, state: &mut GuiState) {
    if state.dirty || state.snapshot.protection.is_empty() {
        let frame = state
            .logo
            .frame_at(state.logo_started.elapsed().as_millis());
        state.last_frame = frame;
        render_dashboard(
            &mut state.canvas,
            &state.atlas,
            &state.icons,
            &state.snapshot,
            state.theme,
            state.page,
            &state.logo,
            frame,
            state.show_machine_id,
            state.selected_event,
            state.selected_incident,
            state.scroll,
            state.snapshot.folder_locks.first(),
            &state.layout,
        );
        state.dirty = false;
    }
    let width = state.canvas.width() as i32;
    let height = state.canvas.height() as i32;
    let mut paint_struct = std::mem::MaybeUninit::<PaintStruct>::uninit();
    let hdc = unsafe { BeginPaint(hwnd, paint_struct.as_mut_ptr()) };
    let paint_struct = unsafe { paint_struct.assume_init() };
    if !hdc.is_null() {
        let info = BitmapInfo {
            header: BitmapInfoHeader {
                bi_size: std::mem::size_of::<BitmapInfoHeader>() as Uint,
                bi_width: width,
                bi_height: -height,
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: 0,
                bi_size_image: 0,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            colors: [0],
        };
        let mut bits: *mut c_void = ptr::null_mut();
        let bitmap =
            unsafe { CreateDIBSection(hdc, &info, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0) };
        if !bitmap.is_null() && !bits.is_null() {
            let pixel_count = state.canvas.pixels().len();
            unsafe {
                ptr::copy_nonoverlapping(
                    state.canvas.pixels().as_ptr(),
                    bits as *mut u32,
                    pixel_count,
                );
            }
            let memory_dc = unsafe { CreateCompatibleDC(hdc) };
            let old = unsafe { SelectObject(memory_dc, bitmap) };
            unsafe {
                BitBlt(hdc, 0, 0, width, height, memory_dc, 0, 0, SRCCOPY);
                SelectObject(memory_dc, old);
                DeleteDC(memory_dc);
                DeleteObject(bitmap);
            }
        }
        unsafe {
            EndPaint(hwnd, &paint_struct);
        }
    }
}

unsafe extern "system" fn window_proc(
    hwnd: Hwnd,
    message: Uint,
    wparam: Wparam,
    lparam: Lparam,
) -> LResult {
    let Some(state_lock) = STATE.get() else {
        return DefWindowProcW(hwnd, message, wparam, lparam);
    };
    let mut state = match state_lock.lock() {
        Ok(guard) => guard,
        Err(_) => return DefWindowProcW(hwnd, message, wparam, lparam),
    };
    match message {
        WM_SIZE => {
            let width = (lparam & 0xFFFF) as i32;
            let height = ((lparam >> 16) & 0xFFFF) as i32;
            if width > 0 && height > 0 {
                resize(&mut state, hwnd, width, height);
                InvalidateRect(hwnd, ptr::null(), 1);
            }
            0
        }
        WM_PAINT => {
            paint(hwnd, &mut state);
            0
        }
        WM_TIMER => {
            let now = Instant::now();
            if now.duration_since(state.last_refresh) >= data_refresh_interval() {
                refresh_snapshot(&mut state);
                state.last_refresh = now;
                state.dirty = true;
            }
            let frame = state
                .logo
                .frame_at(state.logo_started.elapsed().as_millis());
            if frame != state.last_frame {
                state.dirty = true;
            }
            if state.dirty {
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            handle_click(&mut state, x, y);
            InvalidateRect(hwnd, ptr::null(), 0);
            0
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam >> 16) & 0xFFFF) as i16 as i32;
            scroll_by(&mut state, if delta > 0 { -64 } else { 64 });
            InvalidateRect(hwnd, ptr::null(), 0);
            0
        }
        WM_KEYDOWN => {
            match wparam {
                0x31 => state.page = Page::Overview,
                0x32 => state.page = Page::History,
                0x33 => state.page = Page::Incidents,
                0x34 => state.page = Page::Profile,
                0x35 => state.page = Page::Settings,
                0x54 => toggle_theme(&mut state),
                0x45 => toggle_machine_id(&mut state),
                0x52 => {
                    state.snapshot = DashboardSnapshot::load();
                    state.dirty = true;
                }
                0x51 => {
                    DestroyWindow(hwnd);
                }
                VK_ESCAPE => {
                    DestroyWindow(hwnd);
                }
                VK_UP => scroll_by(&mut state, -42),
                VK_DOWN => scroll_by(&mut state, 42),
                VK_PRIOR => scroll_by(&mut state, -120),
                VK_NEXT => scroll_by(&mut state, 120),
                _ => {}
            }
            if matches!(wparam, 0x31..=0x35) {
                state.scroll = 0;
                state.dirty = true;
            }
            InvalidateRect(hwnd, ptr::null(), 0);
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, message, wparam, lparam),
    }
}

pub fn run() -> Result<()> {
    let theme_path = Application::new()
        .ok()
        .map(|application| application.paths().root.join("runtime/gui.theme"));
    let privacy_path = Application::new()
        .ok()
        .map(|application| application.paths().root.join("runtime/gui.privacy"));
    let theme = Theme::load(theme_path.as_deref());
    let show_machine_id = load_machine_id_visibility(privacy_path.as_deref());
    let atlas = FontAtlas::load()?;
    let icons = IconAtlas::load()?;
    let logo = decode_logo(LOGO_GIF, 64)?;
    let snapshot = DashboardSnapshot::load();
    let screen_width = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(800);
    let screen_height = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(600);
    let width = ((screen_width * 85) / 100).max(MIN_WIDTH).min(1440);
    let height = ((screen_height * 85) / 100).max(MIN_HEIGHT).min(900);
    let x = (screen_width - width) / 2;
    let y = (screen_height - height) / 2;
    let state = GuiState {
        canvas: Canvas::new(width as usize, height as usize),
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
        scroll: 0,
        layout: Layout::new(width, height, 1.0),
        logo_started: Instant::now(),
        last_frame: usize::MAX,
        last_refresh: Instant::now(),
        dirty: true,
    };
    let _ = STATE.set(Mutex::new(state));
    let class_name = wide("TixsecDashboardWindow");
    let title = wide("TIXSEC Dashboard");
    let instance = unsafe { GetModuleHandleW(ptr::null()) };
    let class = WndClassExW {
        cb_size: std::mem::size_of::<WndClassExW>() as Uint,
        style: 0,
        lpfn_wnd_proc: Some(window_proc),
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: instance,
        h_icon: ptr::null_mut(),
        h_cursor: unsafe { LoadCursorW(ptr::null_mut(), 32512 as *const u16) },
        hbr_background: ptr::null_mut(),
        lpsz_menu_name: ptr::null(),
        lpsz_class_name: class_name.as_ptr(),
        h_icon_sm: ptr::null_mut(),
    };
    unsafe {
        RegisterClassExW(&class);
    }
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            x,
            y,
            width,
            height,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null_mut(),
        )
    };
    if hwnd.is_null() {
        return Err(Error::lifecycle(
            "failed to create the native Windows dashboard window",
        ));
    }
    if let Some(state_lock) = STATE.get() {
        if let Ok(mut state) = state_lock.lock() {
            let scale = scale_for_dpi(hwnd);
            state.layout = Layout::new(width, height, scale);
        }
    }
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        SetTimer(hwnd, 1, 33, None);
        loop {
            let mut msg = std::mem::MaybeUninit::<Msg>::uninit();
            if GetMessageW(msg.as_mut_ptr(), ptr::null_mut(), 0, 0) <= 0 {
                break;
            }
            let msg = msg.assume_init();
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}
