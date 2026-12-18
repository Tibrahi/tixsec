mod core;
#[cfg(all(unix, not(target_os = "macos")))]
mod gui;
#[cfg(windows)]
#[path = "gui_win32.rs"]
mod gui;
#[cfg(target_os = "macos")]
#[path = "gui_macos.rs"]
mod gui;
#[cfg(not(any(unix, windows)))]
mod gui {
    pub fn run() -> crate::core::error::Result<()> {
        Err(crate::core::error::Error::lifecycle(
            "native graphical dashboard is not implemented on this platform; use 'tixsec dashboard'",
        ))
    }
}
mod platform;
mod terminal;

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn use_default_broken_pipe_behavior() {
    extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }
    const SIGPIPE: i32 = 13;
    const SIG_DFL: usize = 0;
    unsafe {
        signal(SIGPIPE, SIG_DFL);
    }
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    use_default_broken_pipe_behavior();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let exit_status = terminal::run(&arguments).unwrap_or_else(|error| {
        eprintln!("TIXSEC error: {error}");
        1
    });
    ExitCode::from(u8::try_from(exit_status).unwrap_or(1))
}
