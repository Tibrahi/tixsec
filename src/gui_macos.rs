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
use std::ffi::{c_char, c_void};
use std::path::PathBuf;
use std::ptr;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

type Object = c_void;
type Sel = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy)]
struct NsPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NsSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NsRect {
    origin: NsPoint,
    size: NsSize,
}

fn rect(x: f64, y: f64, width: f64, height: f64) -> NsRect {
    NsRect {
        origin: NsPoint { x, y },
        size: NsSize { width, height },
    }
}

#[link(name = "objc")]
extern "C" {
    #[link_name = "objc_getClass"]
    fn objc_getClass_raw(name: *const c_char) -> *mut Object;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
    fn objc_allocateClassPair(
        superclass: *mut Object,
        name: *const c_char,
        extra: usize,
    ) -> *mut Object;
    fn objc_registerClassPair(class: *mut Object);
    fn class_addMethod(
        class: *mut Object,
        name: Sel,
        imp: *const c_void,
        types: *const c_char,
    ) -> i8;
}

#[link(name = "CoreGraphics")]
extern "C" {
    fn CGColorSpaceCreateDeviceRGB() -> *mut Object;
    fn CGDataProviderCreateWithCFData(data: *mut Object) -> *mut Object;
    fn CGImageCreate(
        width: usize,
        height: usize,
        bits_per_component: usize,
        bits_per_pixel: usize,
        bytes_per_row: usize,
        space: *mut Object,
        bitmap_info: u32,
        provider: *mut Object,
        decode: *const c_void,
        should_interpolate: i8,
        intent: i32,
    ) -> *mut Object;
}

#[link(name = "CoreFoundation")]
extern "C" {
    fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize) -> *mut Object;
}

fn cstr(value: &str) -> Vec<c_char> {
    value
        .bytes()
        .chain(std::iter::once(0))
        .map(|byte| byte as c_char)
        .collect()
}

unsafe fn msg0<T>(object: *mut Object, selector: Sel) -> T {
    let function: extern "C" fn(*mut Object, Sel) -> T =
        std::mem::transmute(objc_msgSend as *const ());
    function(object, selector)
}

struct MacState {
    window: *mut Object,
    image_view: *mut Object,
    driver: *mut Object,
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
    last_mouse_down: bool,
    dirty: bool,
}

unsafe impl Send for MacState {}

static STATE: OnceLock<Mutex<MacState>> = OnceLock::new();

unsafe fn toggle_theme(state: &mut MacState) {
    state.theme = state.theme.toggle();
    if let Some(path) = state.theme_path.as_deref() {
        let _ = state.theme.save(path);
    }
    state.dirty = true;
}

unsafe fn toggle_machine_id(state: &mut MacState) {
    state.show_machine_id = !state.show_machine_id;
    if let Some(path) = state.privacy_path.as_deref() {
        let _ = save_machine_id_visibility(path, state.show_machine_id);
    }
    state.dirty = true;
}

unsafe fn scroll_by(state: &mut MacState, delta: i32) {
    let maximum = state.layout.max_scroll(state.page, &state.snapshot);
    let next = (state.scroll + delta).clamp(0, maximum);
    if next != state.scroll {
        state.scroll = next;
        state.dirty = true;
    }
}

unsafe fn handle_click(state: &mut MacState, x: i32, y: i32) {
    if state.layout.theme_button_rect().contains(x, y) {
        toggle_theme(state);
        return;
    }
    for (page, tab) in state.layout.nav_tabs() {
        if tab.contains(x, y) {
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

unsafe fn present(state: &mut MacState) {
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
    let width = state.canvas.width();
    let height = state.canvas.height();
    let pixels = state.canvas.pixels();
    let bytes =
        unsafe { std::slice::from_raw_parts(pixels.as_ptr() as *const u8, pixels.len() * 4) };
    let data = CFDataCreate(ptr::null(), bytes.as_ptr(), bytes.len() as isize);
    if data.is_null() {
        return;
    }
    let provider = CGDataProviderCreateWithCFData(data);
    let space = CGColorSpaceCreateDeviceRGB();
    let bitmap_info: u32 = (2 << 12) | 1;
    let image = CGImageCreate(
        width,
        height,
        8,
        32,
        width * 4,
        space,
        bitmap_info,
        provider,
        ptr::null(),
        0,
        0,
    );
    if image.is_null() {
        return;
    }
    let ns_image_class = objc_getClass("NSImage");
    let alloc: extern "C" fn(*mut Object, Sel) -> *mut Object =
        std::mem::transmute(objc_msgSend as *const ());
    let ns_image = alloc(ns_image_class, sel_registerName(cstr("alloc").as_ptr()));
    let init: extern "C" fn(*mut Object, Sel, *mut Object, NsSize) -> *mut Object =
        std::mem::transmute(objc_msgSend as *const ());
    let ns_image = init(
        ns_image,
        sel_registerName(cstr("initWithCGImage:size:").as_ptr()),
        image,
        NsSize {
            width: width as f64,
            height: height as f64,
        },
    );
    let set_image: extern "C" fn(*mut Object, Sel, *mut Object) =
        std::mem::transmute(objc_msgSend as *const ());
    set_image(
        state.image_view,
        sel_registerName(cstr("setImage:").as_ptr()),
        ns_image,
    );
    state.dirty = false;
}

unsafe extern "C" fn tick_imp(_this: *mut Object, _cmd: Sel, _timer: *mut Object) {
    let Some(lock) = STATE.get() else {
        return;
    };
    let Ok(mut state) = lock.lock() else {
        return;
    };
    let frame: NsRect = msg0(state.image_view, sel_registerName(cstr("frame").as_ptr()));
    let width = frame.size.width.round() as i32;
    let height = frame.size.height.round() as i32;
    if width >= MIN_WIDTH && height >= MIN_HEIGHT {
        let current_width = state.canvas.width() as i32;
        let current_height = state.canvas.height() as i32;
        if width != current_width || height != current_height {
            state.layout = Layout::new(width, height, state.layout.scale);
            state.canvas = Canvas::new(width as usize, height as usize);
            let maximum = state.layout.max_scroll(state.page, &state.snapshot);
            state.scroll = state.scroll.clamp(0, maximum);
            state.dirty = true;
        }
    }
    let now = Instant::now();
    if now.duration_since(state.last_refresh) >= data_refresh_interval() {
        state.snapshot = DashboardSnapshot::refresh(&state.snapshot);
        state.last_refresh = now;
        state.dirty = true;
    }
    let frame_index = state
        .logo
        .frame_at(state.logo_started.elapsed().as_millis());
    if frame_index != state.last_frame {
        state.dirty = true;
    }
    let pressed_buttons: usize = msg0(
        objc_getClass("NSEvent"),
        sel_registerName(cstr("pressedMouseButtons").as_ptr()),
    );
    let down = pressed_buttons & 1 != 0;
    if down && !state.last_mouse_down {
        let location: NsPoint = msg0(
            objc_getClass("NSEvent"),
            sel_registerName(cstr("mouseLocation").as_ptr()),
        );
        let convert: extern "C" fn(*mut Object, Sel, NsPoint) -> NsPoint =
            std::mem::transmute(objc_msgSend as *const ());
        let point = convert(
            state.window,
            sel_registerName(cstr("convertPointFromScreen:").as_ptr()),
            location,
        );
        let y = state.canvas.height() as i32 - point.y.round() as i32;
        handle_click(&mut state, point.x.round() as i32, y);
    }
    state.last_mouse_down = down;
    let visible: i8 = msg0(state.window, sel_registerName(cstr("isVisible").as_ptr()));
    if visible == 0 {
        let app = msg0::<*mut Object>(
            objc_getClass("NSApplication"),
            sel_registerName(cstr("sharedApplication").as_ptr()),
        );
        let terminate: extern "C" fn(*mut Object, Sel, *mut Object) =
            std::mem::transmute(objc_msgSend as *const ());
        terminate(
            app,
            sel_registerName(cstr("terminate:").as_ptr()),
            ptr::null_mut(),
        );
        return;
    }
    if state.dirty {
        present(&mut state);
    }
}

pub fn run() -> Result<()> {
    unsafe {
        let app_class = objc_getClass("NSApplication");
        let app = msg0::<*mut Object>(
            app_class,
            sel_registerName(cstr("sharedApplication").as_ptr()),
        );
        if app.is_null() {
            return Err(Error::lifecycle(
                "failed to access the native macOS application",
            ));
        }
        let set_policy: extern "C" fn(*mut Object, Sel, i64) =
            std::mem::transmute(objc_msgSend as *const ());
        set_policy(
            app,
            sel_registerName(cstr("setActivationPolicy:").as_ptr()),
            0,
        );

        let screen_class = objc_getClass("NSScreen");
        let screen: *mut Object = msg0(screen_class, sel_registerName(cstr("mainScreen").as_ptr()));
        let screen_frame: NsRect = msg0(screen, sel_registerName(cstr("visibleFrame").as_ptr()));
        let width = ((screen_frame.size.width * 0.85).round() as i32)
            .max(MIN_WIDTH)
            .min(1440);
        let height = ((screen_frame.size.height * 0.85).round() as i32)
            .max(MIN_HEIGHT)
            .min(900);
        let x = screen_frame.origin.x + (screen_frame.size.width - width as f64) / 2.0;
        let y = screen_frame.origin.y + (screen_frame.size.height - height as f64) / 2.0;

        let theme_path = Application::new()
            .ok()
            .map(|application| application.paths().root.join("runtime/gui.theme"));
        let privacy_path = Application::new()
            .ok()
            .map(|application| application.paths().root.join("runtime/gui.privacy"));
        let theme = Theme::load(theme_path.as_deref());
        let show_machine_id = load_machine_id_visibility(privacy_path.as_deref());

        let window_class = objc_getClass("NSWindow");
        let alloc: extern "C" fn(*mut Object, Sel) -> *mut Object =
            std::mem::transmute(objc_msgSend as *const ());
        let window_alloc = alloc(window_class, sel_registerName(cstr("alloc").as_ptr()));
        let init_window: extern "C" fn(*mut Object, Sel, NsRect, u64, u64, i8) -> *mut Object =
            std::mem::transmute(objc_msgSend as *const ());
        let window = init_window(
            window_alloc,
            sel_registerName(cstr("initWithContentRect:styleMask:backing:defer:").as_ptr()),
            rect(x, y, width as f64, height as f64),
            15,
            2,
            0,
        );
        let set_title: extern "C" fn(*mut Object, Sel, *mut Object) =
            std::mem::transmute(objc_msgSend as *const ());
        let title_class = objc_getClass("NSString");
        let title_alloc = alloc(title_class, sel_registerName(cstr("alloc").as_ptr()));
        let title_init: extern "C" fn(*mut Object, Sel, *const c_char) -> *mut Object =
            std::mem::transmute(objc_msgSend as *const ());
        let title = title_init(
            title_alloc,
            sel_registerName(cstr("initWithUTF8String:").as_ptr()),
            cstr("TIXSEC Dashboard").as_ptr(),
        );
        set_title(window, sel_registerName(cstr("setTitle:").as_ptr()), title);

        let image_view_class = objc_getClass("NSImageView");
        let image_view_alloc = alloc(image_view_class, sel_registerName(cstr("alloc").as_ptr()));
        let init_view: extern "C" fn(*mut Object, Sel, NsRect) -> *mut Object =
            std::mem::transmute(objc_msgSend as *const ());
        let image_view = init_view(
            image_view_alloc,
            sel_registerName(cstr("initWithFrame:").as_ptr()),
            rect(0.0, 0.0, width as f64, height as f64),
        );
        let set_autoresizing: extern "C" fn(*mut Object, Sel, u64) =
            std::mem::transmute(objc_msgSend as *const ());
        set_autoresizing(
            image_view,
            sel_registerName(cstr("setAutoresizingMask:").as_ptr()),
            18,
        );
        let set_content_view: extern "C" fn(*mut Object, Sel, *mut Object) =
            std::mem::transmute(objc_msgSend as *const ());
        set_content_view(
            window,
            sel_registerName(cstr("setContentView:").as_ptr()),
            image_view,
        );

        let superclass = objc_getClass("NSObject");
        let driver_class = objc_allocateClassPair(superclass, cstr("TixsecDriver").as_ptr(), 0);
        class_addMethod(
            driver_class,
            sel_registerName(cstr("tick:").as_ptr()),
            tick_imp as *const c_void,
            cstr("v@:@").as_ptr(),
        );
        objc_registerClassPair(driver_class);
        let driver_alloc = alloc(driver_class, sel_registerName(cstr("alloc").as_ptr()));
        let init_driver: extern "C" fn(*mut Object, Sel) -> *mut Object =
            std::mem::transmute(objc_msgSend as *const ());
        let driver = init_driver(driver_alloc, sel_registerName(cstr("init").as_ptr()));

        let atlas = FontAtlas::load()?;
        let icons = IconAtlas::load()?;
        let logo = decode_logo(LOGO_GIF, 64)?;
        let snapshot = DashboardSnapshot::load();
        let state = MacState {
            window,
            image_view,
            driver,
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
            last_mouse_down: false,
            dirty: true,
        };
        let _ = STATE.set(Mutex::new(state));
        if let Some(lock) = STATE.get() {
            if let Ok(mut state) = lock.lock() {
                present(&mut state);
            }
        }

        let timer_class = objc_getClass("NSTimer");
        let schedule: extern "C" fn(
            *mut Object,
            Sel,
            f64,
            *mut Object,
            Sel,
            *mut Object,
            i8,
        ) -> *mut Object = std::mem::transmute(objc_msgSend as *const ());
        schedule(
            timer_class,
            sel_registerName(
                cstr("scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:").as_ptr(),
            ),
            0.033,
            driver,
            sel_registerName(cstr("tick:").as_ptr()),
            ptr::null_mut(),
            1,
        );
        let make_key: extern "C" fn(*mut Object, Sel, *mut Object) =
            std::mem::transmute(objc_msgSend as *const ());
        make_key(
            window,
            sel_registerName(cstr("makeKeyAndOrderFront:").as_ptr()),
            ptr::null_mut(),
        );
        let activate: extern "C" fn(*mut Object, Sel, i8) =
            std::mem::transmute(objc_msgSend as *const ());
        activate(
            app,
            sel_registerName(cstr("activateIgnoringOtherApps:").as_ptr()),
            1,
        );
        let run_app: extern "C" fn(*mut Object, Sel) =
            std::mem::transmute(objc_msgSend as *const ());
        run_app(app, sel_registerName(cstr("run").as_ptr()));
    }
    Ok(())
}

unsafe fn objc_getClass(name: &str) -> *mut Object {
    let c_name = cstr(name);
    objc_getClass_raw(c_name.as_ptr())
}
