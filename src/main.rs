mod core;
mod gui;
mod terminal;

use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let exit_status = terminal::run(&arguments).unwrap_or_else(|error| {
        eprintln!("TIXSEC error: {error}");
        1
    });
    ExitCode::from(u8::try_from(exit_status).unwrap_or(1))
}
