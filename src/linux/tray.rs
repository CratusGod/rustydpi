//! The Linux tray: a StatusNotifierItem (ksni) with the same menu as the Windows tray. Balloons become
//! desktop notifications. The shared watch loop in tray.rs calls `set_tip` and `balloon`.

use ksni::blocking::{Handle, TrayMethods};
use std::sync::OnceLock;
use std::time::Duration;

struct Tray { tip: String, broken: bool }

static HANDLE: OnceLock<Handle<Tray>> = OnceLock::new();

impl ksni::Tray for Tray {
    fn id(&self) -> String { "rustydpi".into() }
    fn title(&self) -> String { "RustyDPI".into() }
    // Installed into the hicolor theme by the installer; the fallback is a stock icon every theme has.
    fn icon_name(&self) -> String {
        let themed = std::path::Path::new("/usr/share/icons/hicolor/256x256/apps/rustydpi.png").exists();
        if themed { "rustydpi".into() } else { "network-wireless".into() }
    }
    fn status(&self) -> ksni::Status { if self.broken { ksni::Status::NeedsAttention } else { ksni::Status::Active } }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip { title: "RustyDPI".into(), description: self.tip.clone(), ..Default::default() }
    }
    /// Left click opens the window (Windows: double click).
    fn activate(&mut self, _x: i32, _y: i32) { super::open_window(); }
    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        vec![
            StandardItem { label: "Open RustyDPI".into(), activate: Box::new(|_| super::open_window()), ..Default::default() }.into(),
            StandardItem { label: "Fix now".into(), activate: Box::new(|_| { std::thread::spawn(|| { crate::ipc::send("fix", None, Duration::from_secs(5)); }); }), ..Default::default() }.into(),
            StandardItem { label: "Restart Steam".into(), activate: Box::new(|_| { std::thread::spawn(super::restart_steam_from_menu); }), ..Default::default() }.into(),
            MenuItem::Separator,
            StandardItem { label: "Hide tray icon (RustyDPI keeps working)".into(), icon_name: "window-close".into(), activate: Box::new(|_| std::process::exit(0)), ..Default::default() }.into(),
        ]
    }
}

pub fn set_tip(text: &str) {
    if let Some(h) = HANDLE.get() {
        let text = text.to_string();
        h.update(move |t| { t.broken = text.contains("isn't") || text.contains("not running"); t.tip = text; });
    }
}

pub fn balloon(title: &str, text: &str, warn: bool) { crate::win::notify(title, text, warn); }

/// An update replaced the installed program under this tray: start the new one in its place.
/// exec keeps the process (and its place in the session); the lock and D-Bus connection are
/// close-on-exec, so the new tray takes them over cleanly.
fn restart_when_replaced() {
    use std::os::unix::process::CommandExt;
    let installed = crate::paths::Paths::default_paths().exe();
    let me = std::process::id();
    loop {
        std::thread::sleep(Duration::from_secs(10));
        let Some(p) = crate::win::process_path(me) else { continue };
        let Some(old) = p.strip_suffix(" (deleted)") else { continue };
        if std::path::Path::new(old) != installed || !installed.exists() { continue; }
        // Let the installer finish writing the rest before the new version looks at it.
        std::thread::sleep(Duration::from_secs(5));
        let e = std::process::Command::new(&installed).arg("--tray").exec();
        eprintln!("RustyDPI tray: couldn't restart after the update: {e}");
        return;
    }
}

pub fn run() -> i32 {
    let Some(_lock) = crate::win::single_instance("tray") else { return 0 };
    let tray = Tray { tip: "RustyDPI".into(), broken: false };
    // No tray host yet (bar still starting at sign-in): ksni waits for one to appear.
    let handle = match tray.assume_sni_available(true).spawn() {
        Ok(h) => h,
        Err(e) => { eprintln!("RustyDPI tray: {e}"); return 1; }
    };
    let _ = HANDLE.set(handle);
    std::thread::spawn(restart_when_replaced);
    super::watch();
    0
}
