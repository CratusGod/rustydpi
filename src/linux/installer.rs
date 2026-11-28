//! Linux installer: copies the program and the zapret files to /opt/rustydpi, registers the systemd
//! service (root), links /usr/local/bin/rustydpi, and adds the app-menu entry and the tray at sign-in.
//! The same steps as the Windows installer, in the same order; `rustydpi --install` runs it as root.

use crate::paths::Paths;
use crate::win::{self, run_hidden};
use std::path::Path;

pub const UNIT_PATH: &str = "/etc/systemd/system/rustydpi.service";
/// Where a distribution package (the AUR's rustydpi-bin) puts the unit.
const PKG_UNIT_PATH: &str = "/usr/lib/systemd/system/rustydpi.service";
const UNIT: &str = "rustydpi.service";
const BIN_LINK: &str = "/usr/local/bin/rustydpi";
const DESKTOP: &str = "/usr/share/applications/rustydpi.desktop";
const AUTOSTART: &str = "/etc/xdg/autostart/rustydpi-tray.desktop";
const ICON: &str = "/usr/share/icons/hicolor/256x256/apps/rustydpi.png";
const ICON_PNG: &[u8] = include_bytes!("../../assets/rustydpi.png");

fn unit_text(exe: &Path) -> String {
    format!("[Unit]
Description=RustyDPI: unblocks Steam and the websites you add
Documentation=https://github.com/CratusGod/rustydpi
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={} --service
Restart=on-failure
RestartSec=5
# The socket the window and tray talk to: /run/rustydpi/rustydpi.sock
RuntimeDirectory=rustydpi
RuntimeDirectoryMode=0755
StateDirectory=rustydpi
StateDirectoryMode=0755
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
", exe.display())
}

fn desktop_entry(exe: &Path, tray: bool) -> String {
    let (name, args, extra) = if tray { ("RustyDPI tray", " --tray", "NoDisplay=true\nX-GNOME-Autostart-enabled=true\n") } else { ("RustyDPI", "", "") };
    format!("[Desktop Entry]
Type=Application
Name={name}
GenericName=DPI bypass
Comment=Unblocks the websites you choose, and keeps Steam working, on networks that block them
Exec={}{args}
Icon=rustydpi
Terminal=false
Categories=Network;Utility;
Keywords=steam;dpi;unblock;zapret;hosts;
StartupWMClass=rustydpi
{extra}", exe.display())
}

pub fn service_exists() -> bool { Path::new(UNIT_PATH).exists() || Path::new(PKG_UNIT_PATH).exists() }

/// Installed by the package manager: it owns the files, so updates and removal go through it.
pub fn from_package() -> bool {
    run_hidden("pacman", &["-Qqo", &Paths::default_paths().exe().display().to_string()]) == 0
}

pub fn is_installed() -> bool { Paths::default_paths().exe().exists() && service_exists() }

pub fn running_from_install_dir() -> bool {
    std::env::current_exe().ok().zip(std::fs::canonicalize(Paths::default_paths().exe()).ok()).map(|(a, b)| a == b).unwrap_or(false)
}

fn systemctl(args: &[&str]) -> i32 { run_hidden("systemctl", args) }

fn stop_service() {
    if service_exists() { systemctl(&["stop", UNIT]); }
}

/// Closes other RustyDPI processes running from the install folder (tray, window).
fn kill_installed_instances(exe: &Path) {
    let me = std::process::id();
    let exe = exe.display().to_string();
    for p in win::processes() {
        if p.pid != me && p.path.as_deref().map(|x| x.trim_end_matches(" (deleted)") == exe).unwrap_or(false) { win::kill(p.pid); }
    }
}

fn write(path: &str, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(d) = Path::new(path).parent() { std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?; }
    std::fs::write(path, bytes).map_err(|e| format!("{path}: {e}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| format!("{path}: {e}"))
}

pub fn install(say: &dyn Fn(&str)) -> i32 {
    if !win::is_admin() { say("Installing needs root: run it with sudo, or from the window (it asks for your password)."); return 5; }
    if !win::which("nft") { say("nftables (the nft command) is missing. Install it first: sudo pacman -S nftables (or your distribution's package)."); return 1; }
    let paths = Paths::default_paths();
    let exe = paths.exe();
    let me = std::env::current_exe().unwrap_or_default();

    // From the in-app updater (as root): leave the user's tray and window running. Root can't start them
    // again in the user's session; the tray notices its program was replaced and restarts itself.
    let after_update = std::env::args().any(|a| a == "--after-update");
    say("Stopping the old version...");
    stop_service();
    if !after_update { kill_installed_instances(&exe); }

    say("Copying files...");
    let _ = std::fs::create_dir_all(&paths.install_dir);
    if std::fs::canonicalize(&exe).ok() != Some(me.clone()) {
        // Copy next to the target and rename, so a running copy (the tray) keeps its old file.
        let tmp = paths.install_dir.join(".rustydpi.new");
        if let Err(e) = std::fs::copy(&me, &tmp).and_then(|_| std::fs::rename(&tmp, &exe)) { say(&format!("could not copy the program: {e}")); return 1; }
    }
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)); }
    if let Err(e) = crate::bypass::extract(&paths.zapret_dir()) { say(&format!("warning: {e}")); }
    let bad = crate::bypass::bad_files(&paths.zapret_dir());
    if !bad.is_empty() {
        say(&format!("warning: {} could not be written or don't match the official zapret release. Pinning still works; the DPI bypass won't until this is fixed.", bad.join(", ")));
    }
    let _ = std::fs::create_dir_all(&paths.data_dir);

    let _ = std::fs::remove_file(BIN_LINK);
    if let Err(e) = std::os::unix::fs::symlink(&exe, BIN_LINK) { say(&format!("warning: {BIN_LINK}: {e}")); }
    for (path, bytes, mode) in [
        (DESKTOP, desktop_entry(&exe, false).into_bytes(), 0o644),
        (AUTOSTART, desktop_entry(&exe, true).into_bytes(), 0o644),
        (ICON, ICON_PNG.to_vec(), 0o644),
    ] {
        if let Err(e) = write(path, &bytes, mode) { say(&format!("warning: {e}")); }
    }
    run_hidden("gtk-update-icon-cache", &["-q", "-t", "/usr/share/icons/hicolor"]);
    run_hidden("update-desktop-database", &["-q", "/usr/share/applications"]);

    say("Registering the service...");
    if let Err(e) = write(UNIT_PATH, unit_text(&exe).as_bytes(), 0o644) { say(&e); return 1; }
    systemctl(&["daemon-reload"]);
    if systemctl(&["enable", "--now", UNIT]) != 0 { say("The service didn't start: see journalctl -u rustydpi"); return 1; }
    // Started with sudo from a terminal: the tray can't be started as you from here; it comes at sign-in.
    if !after_update && !win::start_as_desktop_user(&exe, "--tray") { say("The tray icon appears the next time you sign in (or run: rustydpi --tray &)."); }
    say("RustyDPI is installed. The first check takes about a minute: rustydpi --status");
    0
}

pub fn uninstall(say: &dyn Fn(&str)) -> i32 {
    if !win::is_admin() { say("Uninstalling needs root."); return 5; }
    if from_package() { say("RustyDPI was installed with your package manager: remove it there (sudo pacman -R rustydpi-bin)."); return 1; }
    let paths = Paths::default_paths();
    if service_exists() { systemctl(&["disable", "--now", UNIT]); }
    kill_installed_instances(&paths.exe());
    crate::bypass::nft::remove();
    say("Removing RustyDPI's entries from the hosts file...");
    let cfg = crate::config::Config::default_config();
    let net = crate::net::RealNet { cfg: &cfg, flush: true };
    let prober = crate::probe::HttpsProber { connect_timeout: std::time::Duration::from_secs(3), total_timeout: std::time::Duration::from_secs(6) };
    let runner = crate::bypass::BypassRunner::new(paths.bypass());
    let log = crate::paths::Log::new(None, false);
    if let Err(e) = crate::engine::Engine::new(&cfg, &paths, &net, &prober, &runner, &log).unpin() { say(&format!("warning: {e}")); }

    for f in [UNIT_PATH, BIN_LINK, DESKTOP, AUTOSTART, ICON] { let _ = std::fs::remove_file(f); }
    systemctl(&["daemon-reload"]);
    let _ = std::fs::remove_dir_all(&paths.data_dir);
    // The running program is in install_dir; Linux lets us delete it while it runs.
    let _ = std::fs::remove_dir_all(&paths.install_dir);
    say("RustyDPI was removed.");
    0
}

/// Writes the installed files under `root` for a distribution package (`rustydpi --stage "$pkgdir"`),
/// with packaging paths: the unit in /usr/lib/systemd/system and the command in /usr/bin. Nothing is
/// started or enabled; the package's install script tells the user how.
pub fn stage(root: &Path, say: &dyn Fn(&str)) -> i32 {
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    let paths = Paths::default_paths();
    let exe = paths.exe();
    let me = std::env::current_exe().unwrap_or_default();
    let dest = at(&exe.display().to_string());
    let mut ok = true;
    let mut put = |path: &Path, bytes: &[u8], mode: u32| {
        if let Err(e) = write(&path.display().to_string(), bytes, mode) { say(&e); ok = false; }
    };
    match std::fs::read(&me) { Ok(b) => put(&dest, &b, 0o755), Err(e) => { say(&format!("{}: {e}", me.display())); return 1; } }
    put(&at(PKG_UNIT_PATH), unit_text(&exe).as_bytes(), 0o644);
    put(&at(DESKTOP), desktop_entry(&exe, false).as_bytes(), 0o644);
    put(&at(AUTOSTART), desktop_entry(&exe, true).as_bytes(), 0o644);
    put(&at(ICON), ICON_PNG, 0o644);
    if let Err(e) = crate::bypass::extract(&at(&paths.zapret_dir().display().to_string())) { say(&e); ok = false; }
    let bin = at("/usr/bin/rustydpi");
    let _ = std::fs::create_dir_all(bin.parent().unwrap());
    if let Err(e) = std::os::unix::fs::symlink(&exe, &bin) { say(&format!("{}: {e}", bin.display())); ok = false; }
    if ok { 0 } else { 1 }
}

/// Restores the zapret files.
pub fn repair(say: &dyn Fn(&str)) -> i32 {
    if !win::is_admin() { return win::run_elevated("--repair"); }
    let paths = Paths::default_paths();
    stop_service();
    let r = crate::bypass::extract(&paths.zapret_dir());
    if service_exists() { systemctl(&["start", UNIT]); }
    let bad = crate::bypass::bad_files(&paths.zapret_dir());
    if bad.is_empty() && r.is_ok() { say("Files repaired."); 0 } else { say(&format!("Still missing: {}.", bad.join(", "))); 1 }
}

/// Lifts the immutable flag (chattr +i), the Linux way of locking /etc/hosts.
pub fn hosts_writable() -> i32 {
    if !win::is_admin() { return win::run_elevated("--hosts-writable"); }
    run_hidden("chattr", &["-i", &crate::hosts::system_path().display().to_string()]);
    0
}

pub fn stop_other_bypass(say: &dyn Fn(&str)) -> i32 {
    if !win::is_admin() { return win::run_elevated("--stop-other-bypass"); }
    for p in crate::diag::other_bypass_tools(&Paths::default_paths().zapret_dir()) {
        if win::kill(p.pid) { say(&format!("closed {}", p.name)); }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_runs_the_service_as_root_with_its_socket_dir() {
        let u = unit_text(Path::new("/opt/rustydpi/rustydpi"));
        assert!(u.contains("ExecStart=/opt/rustydpi/rustydpi --service"));
        assert!(u.contains("RuntimeDirectory=rustydpi"));
        assert!(!u.contains("User="), "nft and /etc/hosts need root");
        assert!(crate::ipc::socket_path().starts_with("/run/rustydpi") || std::env::var_os("RUSTYDPI_SOCKET").is_some());
    }

    #[test]
    fn stage_lays_out_a_package() {
        let d = std::env::temp_dir().join(format!("rdpi-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(stage(&d, &|m| eprintln!("{m}")), 0);
        for f in ["opt/rustydpi/rustydpi", "opt/rustydpi/zapret/nfqws", "usr/lib/systemd/system/rustydpi.service",
                  "usr/share/applications/rustydpi.desktop", "etc/xdg/autostart/rustydpi-tray.desktop", "usr/share/icons/hicolor/256x256/apps/rustydpi.png"] {
            assert!(d.join(f).is_file(), "{f}");
        }
        assert!(crate::bypass::bad_files(&d.join("opt/rustydpi/zapret")).is_empty());
        assert_eq!(std::fs::read_link(d.join("usr/bin/rustydpi")).unwrap(), Path::new("/opt/rustydpi/rustydpi"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn desktop_entries() {
        let e = desktop_entry(Path::new("/opt/rustydpi/rustydpi"), true);
        assert!(e.contains("Exec=/opt/rustydpi/rustydpi --tray") && e.contains("NoDisplay=true"));
        assert!(desktop_entry(Path::new("/x"), false).contains("Exec=/x\n"));
    }
}
