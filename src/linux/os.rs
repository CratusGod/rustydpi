//! Linux twin of win.rs: the same helpers (processes, elevation, dialogs, file replace), so the
//! platform-neutral code calls `crate::win::...` on both systems. Mounted as `crate::win` on Linux.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Not used on Linux (no console windows); kept so shared code that names it still builds.
#[allow(dead_code)]
pub const CREATE_NO_WINDOW: u32 = 0;

// Message box flags and answers, with the Windows values, so callers pass the same constants.
pub const MB_OKCANCEL: u32 = 0x1;
pub const MB_YESNO: u32 = 0x4;
pub const MB_ICONWARNING: u32 = 0x30;
pub const IDOK: i32 = 1;
pub const IDCANCEL: i32 = 2;
pub const IDYES: i32 = 6;
pub const IDNO: i32 = 7;

/// Linux text is UTF-8: there's no ANSI code page.
#[allow(dead_code)]
pub fn ansi_code_page() -> u32 { 65001 }
pub fn ansi_to_string(b: &[u8]) -> String { String::from_utf8_lossy(b).into_owned() }
pub fn string_to_ansi(s: &str) -> Vec<u8> { s.as_bytes().to_vec() }

/// Replaces `target` with `src` atomically (rename), keeping the target's mode and owner.
pub fn replace_file(src: &Path, target: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    // A linked hosts file (some distributions, NixOS) must be written through, not replaced by a file;
    // the caller falls back to an in-place write.
    if std::fs::symlink_metadata(target).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(format!("{} is a link", target.display()));
    }
    if let Ok(m) = std::fs::metadata(target) {
        let _ = std::fs::set_permissions(src, m.permissions());
        let _ = std::os::unix::fs::chown(src, Some(m.uid()), Some(m.gid()));
    }
    std::fs::rename(src, target).map_err(|e| e.to_string())
}

pub fn is_admin() -> bool { unsafe { libc::geteuid() == 0 } }

/// Runs this program as root through polkit (pkexec) with `args` and waits.
/// Returns the exit code, or -1 if the prompt was declined or pkexec is missing.
pub fn run_elevated(args: &str) -> i32 {
    let exe = std::env::current_exe().unwrap_or_default();
    match Command::new("pkexec").arg(&exe).args(args.split_whitespace()).status() {
        // 126: the user dismissed the prompt; 127: not authorised / pkexec failed.
        Ok(s) => match s.code() { Some(126) | Some(127) | None => -1, Some(c) => c },
        Err(_) => -1,
    }
}

/// Starts `exe args` as the signed-in user. From root (the service or an elevated installer) there's no
/// safe way to borrow the user's graphical session, so that case says no and the caller tells the user.
pub fn start_as_desktop_user(exe: &Path, args: &str) -> bool {
    if is_admin() { return false; }
    Command::new(exe).args(args.split_whitespace()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().is_ok()
}

/// Runs a program quietly; returns its exit code (or -1).
pub fn run_hidden(exe: &str, args: &[&str]) -> i32 {
    Command::new(exe).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1)
}

#[allow(dead_code)]
pub fn run_hidden_output(exe: &str, args: &[&str]) -> Option<String> {
    Command::new(exe).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

#[derive(Clone, Debug)]
pub struct Proc { pub pid: u32, pub name: String, pub path: Option<String> }

/// All processes from /proc (name from `comm`, and the exe path where readable).
pub fn processes() -> Vec<Proc> {
    let Ok(dir) = std::fs::read_dir("/proc") else { return vec![] };
    dir.flatten().filter_map(|e| {
        let pid: u32 = e.file_name().to_str()?.parse().ok()?;
        let name = std::fs::read_to_string(e.path().join("comm")).ok()?.trim_end().to_string();
        Some(Proc { pid, path: process_path(pid), name })
    }).collect()
}

pub fn process_path(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.display().to_string())
}

/// When the process started, as local time: boot time (/proc/stat btime) plus its start in clock ticks.
pub fn process_start(pid: u32) -> Option<crate::state::Time> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the ")" that ends the command name; starttime is field 22 overall, 20th after it.
    let after = &stat[stat.rfind(')')? + 2..];
    let ticks: u64 = after.split_whitespace().nth(19)?.parse().ok()?;
    let btime: i64 = std::fs::read_to_string("/proc/stat").ok()?
        .lines().find_map(|l| l.strip_prefix("btime ").and_then(|v| v.trim().parse().ok()))?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    let unix = btime + (ticks / hz) as i64;
    chrono::DateTime::from_timestamp(unix, 0).map(|d| d.with_timezone(&chrono::Local).naive_local())
}

/// Asks the process to stop (SIGTERM), waits up to 5 s, then kills it.
pub fn kill(pid: u32) -> bool {
    let p = pid as libc::pid_t;
    if unsafe { libc::kill(p, libc::SIGTERM) } != 0 { return false; }
    let alive = || unsafe { libc::kill(p, 0) } == 0 && !is_zombie(pid);
    for _ in 0..50 { if !alive() { return true; } std::thread::sleep(Duration::from_millis(100)); }
    unsafe { libc::kill(p, libc::SIGKILL) == 0 }
}

fn is_zombie(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()
        .and_then(|s| s.rfind(')').map(|i| s[i + 2..].starts_with('Z'))).unwrap_or(true)
}

/// A dialog through zenity (or kdialog). Same flags and answers as the Windows MessageBox.
/// Without a dialog tool, questions are answered "no"/"cancel" so nothing happens unasked.
pub fn message_box(text: &str, title: &str, flags: u32) -> i32 {
    let kind = flags & 0xF;
    let question = kind == MB_OKCANCEL || kind == MB_YESNO;
    let (yes, no) = if kind == MB_YESNO { (IDYES, IDNO) } else { (IDOK, IDCANCEL) };
    let warn = flags & 0xF0 == MB_ICONWARNING;
    let mut cmd = if which("zenity") {
        let mut c = Command::new("zenity");
        c.arg(if question { "--question" } else if warn { "--warning" } else { "--info" })
            .arg(format!("--title={title}")).arg(format!("--text={text}")).arg("--no-markup");
        if question && kind == MB_OKCANCEL { c.args(["--ok-label=OK", "--cancel-label=Cancel"]); }
        c
    } else if which("kdialog") {
        let mut c = Command::new("kdialog");
        c.arg("--title").arg(title).arg(if question { "--yesno" } else if warn { "--sorry" } else { "--msgbox" }).arg(text);
        c
    } else {
        eprintln!("{title}: {text}");
        return if question { no } else { yes };
    };
    match cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status() {
        Ok(s) if s.success() => yes,
        _ => if question { no } else { yes },
    }
}

pub fn open_url(url: &str) {
    let _ = Command::new("xdg-open").arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

/// A desktop notification (the Linux stand-in for the tray balloon).
pub fn notify(title: &str, text: &str, warn: bool) {
    let _ = Command::new("notify-send").args(["-a", "RustyDPI", "-i", "network-wireless", "-u", if warn { "critical" } else { "normal" }, title, text])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

/// On Linux the program always has the terminal it was started from.
pub fn attach_console() {}

pub fn which(prog: &str) -> bool {
    std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| d.join(prog).is_file())).unwrap_or(false)
}

/// Single instance per user (the window or the tray): a lock file in the runtime dir, held until exit.
/// Returns None when another instance holds it.
pub fn single_instance(name: &str) -> Option<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(format!("rustydpi-{name}.lock"))).ok()?;
    (unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0).then_some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_is_listed_with_a_start_time() {
        let me = std::process::id();
        assert!(processes().iter().any(|p| p.pid == me));
        let started = process_start(me).expect("start time");
        let age = crate::state::now() - started;
        assert!(age.num_seconds() >= -5 && age.num_hours() < 24, "{age:?}");
    }

    #[test]
    fn replace_keeps_mode() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("rdpi-os-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (t, s) = (d.join("hosts"), d.join("tmp"));
        std::fs::write(&t, "old").unwrap();
        std::fs::set_permissions(&t, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(&s, "new").unwrap();
        replace_file(&s, &t).unwrap();
        assert_eq!(std::fs::read_to_string(&t).unwrap(), "new");
        assert_eq!(std::fs::metadata(&t).unwrap().permissions().mode() & 0o777, 0o640);
        let _ = std::fs::remove_dir_all(&d);
    }
}
