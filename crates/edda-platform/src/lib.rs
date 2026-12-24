//! Cross-platform OS abstractions (Linux, macOS, Windows) for paths, shells, process inspection,
//! URL launching, and desktop notifications.

mod build_info;
pub mod gpu;
pub mod wsl;

pub use build_info::{AppBuild, is_newer_version};

use std::path::{Path, PathBuf};

/// Returns the current user's home directory across Unix (`$HOME`) and Windows (`%USERPROFILE%`).
pub fn home_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home));
    }
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(profile));
        }
        if let (Some(drive), Some(path)) = (
            std::env::var_os("HOMEDRIVE").filter(|v| !v.is_empty()),
            std::env::var_os("HOMEPATH").filter(|v| !v.is_empty()),
        ) {
            let mut full = drive;
            full.push(path);
            return Some(PathBuf::from(full));
        }
    }
    None
}

/// Returns the Edda configuration directory:
/// - Unix/macOS: `$XDG_CONFIG_HOME/edda` or `$HOME/.config/edda`
/// - Windows: `%APPDATA%\edda` or `%USERPROFILE%\.config\edda`
pub fn config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("edda"));
    }
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(appdata).join("edda"));
    }
    home_dir().map(|h| h.join(".config").join("edda"))
}

/// Returns the Edda cache directory:
/// - Unix/macOS: `$XDG_CACHE_HOME/edda` or `$HOME/.cache/edda`
/// - Windows: `%LOCALAPPDATA%\edda\cache` or `%USERPROFILE%\.cache\edda`
pub fn cache_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("edda"));
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(local).join("edda").join("cache"));
    }
    home_dir().map(|h| h.join(".cache").join("edda"))
}

/// Returns the default interactive shell executable for the current OS.
pub fn default_shell() -> String {
    #[cfg(unix)]
    {
        if let Ok(shell) = std::env::var("SHELL")
            && !shell.is_empty()
        {
            return shell;
        }
        for candidate in ["/bin/zsh", "/bin/bash", "/bin/sh"] {
            if Path::new(candidate).exists() {
                return candidate.to_owned();
            }
        }
        "/bin/sh".to_owned()
    }
    #[cfg(windows)]
    {
        if command_in_path("pwsh.exe") {
            return "pwsh.exe".to_owned();
        }
        if command_in_path("powershell.exe") {
            return "powershell.exe".to_owned();
        }
        std::env::var("COMSPEC")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "cmd.exe".to_owned())
    }
}

#[cfg(windows)]
fn command_in_path(exe: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(exe).is_file())
}

/// Resolves the local machine's hostname across Unix and Windows.
pub fn local_hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
        if rc != 0 {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let host = std::str::from_utf8(&buf[..end]).ok()?.trim();
        (!host.is_empty()).then(|| host.to_owned())
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

fn editor_basename(program: &str) -> String {
    let trimmed = program.trim_end_matches(['/', '\\']);
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    base.strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .unwrap_or(&base)
        .to_owned()
}

fn split_editor_command(raw: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch == '\\' => {
                if cfg!(windows) || looks_like_windows_path(&cur) {
                    cur.push(ch);
                } else if matches!(chars.peek(), Some(' ' | '\t' | '\'' | '"' | '\\')) {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else {
                    cur.push(ch);
                }
            }
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    parts.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

fn looks_like_windows_path(prefix: &str) -> bool {
    let b = prefix.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') || prefix.starts_with("\\\\")
}

/// Returns `true` if `program` is a standalone GUI editor that should be spawned detached.
pub fn is_gui_editor(program: &str) -> bool {
    matches!(
        editor_basename(program).as_str(),
        "code"
            | "code-insiders"
            | "codium"
            | "cursor"
            | "zed"
            | "subl"
            | "atom"
            | "kate"
            | "gedit"
            | "gvim"
            | "notepad++"
    )
}

/// Builds `(program, args)` to open `file` at `line` (and optional `col`) in `$EDITOR`/`$VISUAL`.
pub fn build_editor_command(
    editor_env: Option<&str>,
    visual_env: Option<&str>,
    file: &Path,
    line: usize,
    col: Option<usize>,
) -> (String, Vec<String>) {
    let fallback = if cfg!(windows) { "code" } else { "nvim" };
    let raw = editor_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| visual_env.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or(fallback);

    let mut words = split_editor_command(raw);
    let program = if words.is_empty() {
        fallback.to_owned()
    } else {
        words.remove(0)
    };
    let mut args = words;

    let line = line.max(1);
    let col = col.map(|c| c.max(1));
    let file_str = file.to_string_lossy().into_owned();
    let loc_str = match col {
        Some(c) => format!("{file_str}:{line}:{c}"),
        None => format!("{file_str}:{line}"),
    };

    match editor_basename(&program).as_str() {
        "nvim" | "vim" | "vi" => {
            args.push(format!("+call cursor({line}, {})", col.unwrap_or(1)));
            args.push(file_str);
        }
        "code" | "code-insiders" | "codium" | "cursor" | "zed" => {
            args.push("--goto".to_owned());
            args.push(loc_str);
        }
        "hx" | "helix" | "subl" => {
            args.push(loc_str);
        }
        "emacs" | "emacsclient" | "nano" => {
            if let Some(c) = col {
                args.push(format!("+{line},{c}"));
            } else {
                args.push(format!("+{line}"));
            }
            args.push(file_str);
        }
        _ => {
            args.push(format!("+{line}"));
            args.push(file_str);
        }
    }

    (program, args)
}

/// Atomically writes `content` to `path` via a unique sibling `.tmp.<pid>.<seq>` file + rename,
/// handling Windows' existing-destination rename semantics safely and cleaning up on error.
pub fn atomic_write(path: &Path, content: &[u8]) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_name = match path.file_name().and_then(|n| n.to_str()) {
        Some(name) => format!("{name}.tmp.{pid}.{seq}"),
        None => format!("edda.tmp.{pid}.{seq}"),
    };
    let tmp = path.with_file_name(tmp_name);
    if let Err(err) = std::fs::write(&tmp, content) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write tmp: {err}"));
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        #[cfg(windows)]
        {
            let mut last_err = err;
            for delay_ms in [5u64, 10, 20, 40, 80] {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                match std::fs::rename(&tmp, path) {
                    Ok(()) => return Ok(()),
                    Err(retry_err) => last_err = retry_err,
                }
            }
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("rename file: {last_err}"));
        }
        #[cfg(not(windows))]
        {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("rename file: {err}"));
        }
    }
    Ok(())
}

/// Spawns a detached external command with working directory `cwd`.
pub fn spawn_command(program: &str, args: &[String], cwd: &Path) -> Result<(), String> {
    use std::process::Stdio;
    let mut child = std::process::Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn {program}: {e}"))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn linux_notify_args<'a>(title: &'a str, body: &'a str) -> [&'a str; 5] {
    [
        "--app-name=Edda",
        "--icon=utilities-terminal",
        "--",
        title,
        body,
    ]
}

#[cfg(any(target_os = "macos", test))]
fn macos_osascript_args<'a>(title: &'a str, body: &'a str) -> [&'a str; 5] {
    [
        "-e",
        "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run",
        "--",
        title,
        body,
    ]
}

#[cfg(any(target_os = "windows", test))]
const WINDOWS_TOAST_SCRIPT: &str = "\
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null; \
$t = [System.Security.SecurityElement]::Escape($env:EDDA_NOTIFY_TITLE); \
$b = [System.Security.SecurityElement]::Escape($env:EDDA_NOTIFY_BODY); \
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; \
$xml.LoadXml(\"<toast><visual><binding template='ToastText02'><text id='1'>$t</text><text id='2'>$b</text></binding></visual></toast>\"); \
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); \
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe').Show($toast)";

#[cfg(any(target_os = "windows", test))]
fn windows_powershell_toast_args() -> [&'static str; 6] {
    [
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-ExecutionPolicy",
        "Bypass",
    ]
}

/// Sends a best-effort native desktop notification without blocking the UI thread.
pub fn send_desktop_notification(title: &str, body: &str) {
    let title = title.to_owned();
    let body = body.to_owned();
    std::thread::spawn(move || {
        #[cfg(target_os = "linux")]
        let _ = std::process::Command::new("notify-send")
            .args(linux_notify_args(&title, &body))
            .status();

        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("osascript")
            .args(macos_osascript_args(&title, &body))
            .status();

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let _ = std::process::Command::new("powershell.exe")
                .args(windows_powershell_toast_args())
                .arg("-Command")
                .arg(WINDOWS_TOAST_SCRIPT)
                .env("EDDA_NOTIFY_TITLE", &title)
                .env("EDDA_NOTIFY_BODY", &body)
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    });
}

mod process;
pub use process::*;

/// Formats a byte count into a compact human-readable memory badge (e.g. `"42 MB"`, `"1.4 GB"`).
pub fn format_memory_bytes(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GB", b / GIB)
    } else if b >= MIB {
        format!("{} MB", (b / MIB).round() as u64)
    } else {
        format!("{} KB", (bytes / 1024).max(1))
    }
}

#[cfg(test)]
mod tests;
