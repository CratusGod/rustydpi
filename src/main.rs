#![cfg_attr(not(test), windows_subsystem = "windows")]
//! RustyDPI 4 - unblocks websites and Steam where they're blocked.
//!
//! One small exe with four roles:
//!   --service  the Windows service (LocalSystem) / the systemd service (root) that does the work
//!   --tray     the tray icon (tiny, runs at logon)
//!   (no args)  the window, only while it's open
//!   --other    command line (see cli.rs)

mod bypass;
mod cli;
mod config;
mod diag;
mod dns;
mod engine;
mod hosts;
#[cfg(windows)]
mod installer;
#[cfg(target_os = "linux")]
#[path = "linux/installer.rs"]
mod installer;
mod iputil;
mod ipc;
mod net;
mod paths;
mod pinlogic;
mod probe;
mod relay;
mod service;
mod state;
mod tray;
mod update;
mod ui;
#[cfg(windows)]
mod win;
/// The Linux twin of win.rs, under the same name so shared code calls `crate::win::...` on both.
#[cfg(target_os = "linux")]
#[path = "linux/os.rs"]
mod win;

#[cfg(test)]
mod engine_tests;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).map(|a| if a.starts_with("--") { a.to_ascii_lowercase() } else { a }).collect();
    let code = match args.first().map(String::as_str) {
        #[cfg(windows)]
        Some("--service") => { let _ = service::run_dispatcher(); 0 }
        #[cfg(not(windows))]
        Some("--service") => match service::run_dispatcher() { Ok(()) => 0, Err(e) => { eprintln!("RustyDPI: {e}"); 1 } },
        Some("--tray") => tray::run(),
        None | Some("--window") => ui::run(),
        Some(_) => {
            win::attach_console();
            println!();
            cli::run(&args)
        }
    };
    std::process::exit(code);
}
