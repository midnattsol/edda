//! Cross-platform OS abstractions (Linux, macOS, Windows) for paths, shells, process inspection,
//! URL launching, and desktop notifications.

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

/// Resolves a human-readable process name for a PID with a short-TTL cache (5s) and O(1) Linux
/// `/proc/{pid}/comm` fast path so repeated IPC `resolve_peer_name` lookups avoid `sysinfo` churn.
pub fn process_name(pid: u32) -> Option<String> {
    type PeerCache = std::collections::HashMap<u32, (std::time::Instant, Option<String>)>;
    static CACHE: std::sync::Mutex<Option<PeerCache>> = std::sync::Mutex::new(None);
    let now = std::time::Instant::now();
    if let Ok(guard) = CACHE.lock()
        && let Some(map) = guard.as_ref()
        && let Some((at, cached)) = map.get(&pid)
        && now.duration_since(*at).as_secs() < 5
    {
        return cached.clone();
    }

    #[cfg(target_os = "linux")]
    let resolved = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    #[cfg(not(target_os = "linux"))]
    let resolved = {
        let mut sys = sysinfo::System::new();
        let target = sysinfo::Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[target]),
            true,
            sysinfo::ProcessRefreshKind::nothing(),
        );
        sys.process(target)
            .map(|p| p.name().to_string_lossy().trim().to_owned())
            .filter(|name| !name.is_empty())
    };

    if let Ok(mut guard) = CACHE.lock() {
        let map = guard.get_or_insert_with(std::collections::HashMap::new);
        if map.len() >= 128 {
            map.retain(|_, (at, _)| now.duration_since(*at).as_secs() < 5);
            if map.len() >= 128 {
                map.clear();
            }
        }
        map.insert(pid, (now, resolved.clone()));
    }
    resolved
}

/// Returns the live current working directory of process `pid` (Linux fast path, macOS/Windows via `sysinfo`).
pub fn process_cwd(pid: u32) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut sys = sysinfo::System::new();
        let target = sysinfo::Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[target]),
            true,
            sysinfo::ProcessRefreshKind::nothing().with_cwd(sysinfo::UpdateKind::Always),
        );
        sys.process(target)?.cwd().map(Path::to_path_buf)
    }
}

#[cfg(not(target_os = "linux"))]
fn parent_pids() -> std::collections::HashSet<u32> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    sys.processes()
        .values()
        .filter_map(|p| p.parent().map(sysinfo::Pid::as_u32))
        .collect()
}

/// Close decisions must see jobs started since the last cached activity check.
/// Share one fresh process list across all panes involved in this close.
pub(crate) fn close_child_check() -> impl FnMut(u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        has_child_process
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut parents = None;
        move |pid| parents.get_or_insert_with(parent_pids).contains(&pid)
    }
}

#[cfg(target_os = "linux")]
fn has_child_process_in(proc_root: &Path, pid: u32) -> bool {
    let pid_dir = proc_root.join(pid.to_string());
    let task_dir = pid_dir.join("task");
    let pid_str = pid.to_string();
    let mut saw_children_file = false;
    if let Ok(children) = std::fs::read_to_string(task_dir.join(&pid_str).join("children")) {
        saw_children_file = true;
        if !children.trim().is_empty() {
            return true;
        }
    }
    if let Ok(tasks) = std::fs::read_dir(&task_dir) {
        for entry in tasks.flatten() {
            if entry.file_name().to_string_lossy() == pid_str {
                continue;
            }
            if let Ok(children) = std::fs::read_to_string(entry.path().join("children")) {
                saw_children_file = true;
                if !children.trim().is_empty() {
                    return true;
                }
            }
        }
    }
    if saw_children_file {
        return false;
    }
    if pid_dir.exists()
        && let Ok(entries) = std::fs::read_dir(proc_root)
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Ok(stat) = std::fs::read_to_string(entry.path().join("stat"))
                && let Some(ppid) = stat
                    .rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().nth(1))
                    .and_then(|s| s.parse::<u32>().ok())
                && ppid == pid
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if process `pid` currently has at least one direct child process.
pub fn has_child_process(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        has_child_process_in(Path::new("/proc"), pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        static CACHE: std::sync::Mutex<
            Option<(std::time::Instant, std::collections::HashSet<u32>)>,
        > = std::sync::Mutex::new(None);
        let now = std::time::Instant::now();
        if let Ok(mut guard) = CACHE.lock() {
            let stale = guard
                .as_ref()
                .is_none_or(|(at, _)| now.duration_since(*at).as_millis() >= 500);
            if stale {
                *guard = Some((now, parent_pids()));
            }
            return guard
                .as_ref()
                .is_some_and(|(_, parents)| parents.contains(&pid));
        }
        false
    }
}

/// One-shot cross-platform snapshot of the OS process tree (built via `sysinfo`) for walking
/// descendant processes, active child names, and subtree memory of multiple panes in one pass.
#[derive(Clone)]
pub struct ProcessTreeSnapshot {
    children: std::collections::HashMap<u32, Vec<u32>>,
    names: std::collections::HashMap<u32, String>,
    commands: std::collections::HashMap<u32, String>,
    memory_bytes: std::collections::HashMap<u32, u64>,
}

struct CachedProcessTree {
    sys: sysinfo::System,
    snapshot: Option<(std::time::Instant, ProcessTreeSnapshot)>,
}

impl ProcessTreeSnapshot {
    pub fn capture() -> Self {
        Self::capture_with_ttl(std::time::Duration::from_millis(500))
    }

    fn capture_with_ttl(ttl: std::time::Duration) -> Self {
        // Reuse a persistent `sysinfo::System` across captures, caching results for a short TTL
        // to avoid global mutex contention across simultaneous readers.
        static SYS: std::sync::Mutex<Option<CachedProcessTree>> = std::sync::Mutex::new(None);
        Self::capture_in(&SYS, ttl)
    }

    fn capture_in(
        cache_mutex: &std::sync::Mutex<Option<CachedProcessTree>>,
        ttl: std::time::Duration,
    ) -> Self {
        let now = std::time::Instant::now();
        let mut guard = cache_mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cache = guard.get_or_insert_with(|| CachedProcessTree {
            sys: sysinfo::System::new(),
            snapshot: None,
        });
        if !ttl.is_zero()
            && let Some((at, ref snap)) = cache.snapshot
            && now.saturating_duration_since(at) < ttl
        {
            return snap.clone();
        }
        let snap = Self::build_from_sys(&mut cache.sys);
        cache.snapshot = Some((now, snap.clone()));
        snap
    }

    fn build_from_sys(sys: &mut sysinfo::System) -> Self {
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::All,
            true,
            sysinfo::ProcessRefreshKind::nothing()
                .without_tasks()
                .with_cmd(sysinfo::UpdateKind::Always)
                .with_memory(),
        );
        let proc_count = sys.processes().len();
        let mut children: std::collections::HashMap<u32, Vec<u32>> =
            std::collections::HashMap::with_capacity(proc_count / 4);
        let mut names: std::collections::HashMap<u32, String> =
            std::collections::HashMap::with_capacity(proc_count);
        let mut commands: std::collections::HashMap<u32, String> =
            std::collections::HashMap::with_capacity(proc_count);
        let mut memory_bytes: std::collections::HashMap<u32, u64> =
            std::collections::HashMap::with_capacity(proc_count);
        for (&pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if let Some(parent) = proc_.parent() {
                children.entry(parent.as_u32()).or_default().push(pid_u32);
            }
            let name = proc_.name().to_string_lossy().into_owned();
            let mut label = name.clone();
            for arg in proc_.cmd() {
                if label.len() >= 256 {
                    break;
                }
                label.push(' ');
                label.push_str(&arg.to_string_lossy());
            }
            names.insert(pid_u32, name);
            commands.insert(pid_u32, label);
            memory_bytes.insert(pid_u32, proc_.memory());
        }
        Self {
            children,
            names,
            commands,
            memory_bytes,
        }
    }

    fn descendant_pids(&self, root_pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut queue = std::collections::VecDeque::from([(root_pid, 0u8)]);
        while let Some((pid, depth)) = queue.pop_front() {
            if depth >= 6 || out.len() >= 64 {
                break;
            }
            if let Some(kids) = self.children.get(&pid) {
                for &kid in kids {
                    out.push(kid);
                    queue.push_back((kid, depth + 1));
                    if out.len() >= 64 {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Returns `"<name> <cmdline>"` for all descendant processes of `root_pid` (BFS, depth <= 6).
    pub fn descendant_commands(&self, root_pid: u32) -> Vec<&str> {
        self.descendant_pids(root_pid)
            .into_iter()
            .filter_map(|p| self.commands.get(&p).map(String::as_str))
            .collect()
    }

    #[cfg(unix)]
    pub fn process_name(&self, pid: u32) -> Option<&str> {
        self.names
            .get(&pid)
            .map(String::as_str)
            .filter(|name| !name.is_empty())
    }

    /// Returns deduplicated executable names of direct child processes of `root_pid`.
    pub fn direct_child_names(&self, root_pid: u32) -> Vec<&str> {
        let mut out = Vec::new();
        for &kid in self.children.get(&root_pid).into_iter().flatten() {
            if let Some(name) = self.names.get(&kid)
                && !name.is_empty()
                && !out.contains(&name.as_str())
            {
                out.push(name.as_str());
            }
        }
        out
    }

    /// Sums RSS memory (bytes) of `root_pid` and all its descendants (bounded BFS).
    pub fn subtree_memory_bytes(&self, root_pid: u32) -> u64 {
        let root_mem = self.memory_bytes.get(&root_pid).copied().unwrap_or(0);
        self.descendant_pids(root_pid)
            .into_iter()
            .fold(root_mem, |acc, p| {
                acc.saturating_add(self.memory_bytes.get(&p).copied().unwrap_or(0))
            })
    }
}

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
mod tests {
    use super::*;

    #[test]
    fn resolves_platform_dirs_and_shell() {
        assert!(!default_shell().is_empty());
        assert_eq!(
            linux_notify_args("--urgency=critical", "-body"),
            [
                "--app-name=Edda",
                "--icon=utilities-terminal",
                "--",
                "--urgency=critical",
                "-body",
            ]
        );
        assert_eq!(
            macos_osascript_args("title \"quoted\"\nline2", "body \\slash"),
            [
                "-e",
                "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run",
                "--",
                "title \"quoted\"\nline2",
                "body \\slash",
            ]
        );
        if home_dir().is_some() {
            assert!(config_dir().is_some());
            assert!(cache_dir().is_some());
        }
        #[cfg(unix)]
        assert!(local_hostname().is_some_and(|h| !h.is_empty()));
    }

    #[test]
    fn build_editor_command_handles_variants_and_flags() {
        let file = Path::new("src/main.rs");

        assert_eq!(
            build_editor_command(Some("nvim"), None, file, 42, Some(10)),
            (
                "nvim".to_owned(),
                vec!["+call cursor(42, 10)".to_owned(), "src/main.rs".to_owned()]
            )
        );
        assert_eq!(
            build_editor_command(None, Some("vim"), file, 7, None),
            (
                "vim".to_owned(),
                vec!["+call cursor(7, 1)".to_owned(), "src/main.rs".to_owned()]
            )
        );
        assert_eq!(
            build_editor_command(Some("code --wait"), None, file, 42, Some(10)),
            (
                "code".to_owned(),
                vec![
                    "--wait".to_owned(),
                    "--goto".to_owned(),
                    "src/main.rs:42:10".to_owned()
                ]
            )
        );
        assert_eq!(
            build_editor_command(Some("zed"), None, file, 15, None),
            (
                "zed".to_owned(),
                vec!["--goto".to_owned(), "src/main.rs:15".to_owned()]
            )
        );
        assert_eq!(
            build_editor_command(Some("hx"), None, file, 42, Some(3)),
            ("hx".to_owned(), vec!["src/main.rs:42:3".to_owned()])
        );
        assert_eq!(
            build_editor_command(Some("nano"), None, file, 12, Some(5)),
            (
                "nano".to_owned(),
                vec!["+12,5".to_owned(), "src/main.rs".to_owned()]
            )
        );
        assert_eq!(
            build_editor_command(Some("myedit"), None, file, 9, Some(2)),
            (
                "myedit".to_owned(),
                vec!["+9".to_owned(), "src/main.rs".to_owned()]
            )
        );
        assert_eq!(
            build_editor_command(Some(r"C:\nvim\nvim.exe"), None, file, 14, Some(3)),
            (
                r"C:\nvim\nvim.exe".to_owned(),
                vec!["+call cursor(14, 3)".to_owned(), "src/main.rs".to_owned()]
            )
        );
        assert_eq!(
            build_editor_command(
                Some(r#""C:\Program Files\Neovim\bin\nvim.exe" --wait"#),
                None,
                file,
                21,
                None
            ),
            (
                r"C:\Program Files\Neovim\bin\nvim.exe".to_owned(),
                vec![
                    "--wait".to_owned(),
                    "+call cursor(21, 1)".to_owned(),
                    "src/main.rs".to_owned()
                ]
            )
        );
    }

    #[test]
    fn is_gui_editor_classifies_gui_vs_terminal_editors() {
        assert!(is_gui_editor("code"));
        assert!(is_gui_editor("/usr/bin/cursor"));
        assert!(is_gui_editor("Zed.exe"));
        assert!(!is_gui_editor("nvim"));
        assert!(!is_gui_editor("hx"));
        assert!(!is_gui_editor("nano"));
    }

    #[test]
    fn concurrent_atomic_write_leaves_valid_content_and_no_temp_files() {
        let dir = std::env::temp_dir().join(format!(
            "edda_atomic_write_stress_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        let target = dir.join("config.toml");

        let threads = 8usize;
        let iters = 30usize;
        let mut expected = std::collections::HashSet::new();
        for t in 0..threads {
            for i in 0..iters {
                expected.insert(format!("thread={t};iter={i};payload={}", "a".repeat(256)));
            }
        }

        std::thread::scope(|s| {
            for t in 0..threads {
                let target = &target;
                s.spawn(move || {
                    for i in 0..iters {
                        let body = format!("thread={t};iter={i};payload={}", "a".repeat(256));
                        atomic_write(target, body.as_bytes()).expect("atomic_write succeeds");
                    }
                });
            }
        });

        let final_content = std::fs::read_to_string(&target).expect("read final file");
        assert!(
            expected.contains(&final_content),
            "final content must match a complete write, got len={}",
            final_content.len()
        );

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn process_tree_snapshot_refreshes_exec_updated_cmdline() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};

        let mut child = Command::new("sh")
            .args([
                "-c",
                "echo PRE_EXEC; read go; exec sh -c 'echo POST_EXEC; read stop'",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn sh");

        let pid = child.id();
        let mut stdin = child.stdin.take().expect("stdin");
        let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));

        let mut line = String::new();
        stdout.read_line(&mut line).expect("read pre-exec marker");
        assert_eq!(line.trim(), "PRE_EXEC");

        let snap_before = ProcessTreeSnapshot::capture_with_ttl(std::time::Duration::ZERO);
        let cmd_before = snap_before
            .commands
            .get(&pid)
            .expect("child present before exec");
        assert!(
            cmd_before.contains("PRE_EXEC"),
            "expected PRE_EXEC in cmdline, got {cmd_before:?}"
        );

        writeln!(stdin, "go").expect("trigger exec");
        stdin.flush().expect("flush go");

        line.clear();
        stdout.read_line(&mut line).expect("read post-exec marker");
        assert_eq!(line.trim(), "POST_EXEC");

        let snap_after = ProcessTreeSnapshot::capture_with_ttl(std::time::Duration::ZERO);
        let cmd_after = snap_after
            .commands
            .get(&pid)
            .expect("child present after exec");
        assert!(
            cmd_after.contains("POST_EXEC") && !cmd_after.contains("PRE_EXEC"),
            "expected refreshed POST_EXEC cmdline, got {cmd_after:?}"
        );

        let _ = writeln!(stdin, "stop");
        drop(stdin);
        let _ = child.wait();
    }

    #[test]
    fn process_tree_snapshot_caches_within_ttl_window() {
        let cache_mutex = std::sync::Mutex::new(None);
        let mut child = std::process::Command::new(if cfg!(windows) { "cmd" } else { "sleep" })
            .args(if cfg!(windows) {
                ["/C", "ping -n 5 127.0.0.1 > nul"].as_slice()
            } else {
                ["5"].as_slice()
            })
            .spawn()
            .expect("spawn child");
        let pid = child.id();
        assert!(matches!(child.try_wait(), Ok(None)));

        let fresh =
            ProcessTreeSnapshot::capture_in(&cache_mutex, std::time::Duration::from_millis(500));
        assert!(fresh.names.contains_key(&pid));

        let _ = child.kill();
        let _ = child.wait();

        let cached =
            ProcessTreeSnapshot::capture_in(&cache_mutex, std::time::Duration::from_millis(500));
        assert!(
            cached.names.contains_key(&pid),
            "capture within 500 ms TTL must return cached snapshot"
        );

        let refreshed = ProcessTreeSnapshot::capture_in(&cache_mutex, std::time::Duration::ZERO);
        assert!(!refreshed.names.contains_key(&pid));
    }

    #[test]
    fn windows_toast_args_and_script_use_env_vars_and_hidden_window() {
        let args = windows_powershell_toast_args();
        assert!(args.contains(&"-NonInteractive"));
        assert!(args.contains(&"Hidden"));
        assert!(WINDOWS_TOAST_SCRIPT.contains("EDDA_NOTIFY_TITLE"));
        assert!(WINDOWS_TOAST_SCRIPT.contains("EDDA_NOTIFY_BODY"));
        assert!(WINDOWS_TOAST_SCRIPT.contains("SecurityElement]::Escape"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_has_child_process_detects_secondary_thread_children() {
        // 1. Deterministic /proc task-children fallback check.
        let dir = std::env::temp_dir().join(format!("edda-proc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("100/task/100")).unwrap();
        std::fs::create_dir_all(dir.join("100/task/101")).unwrap();
        std::fs::write(dir.join("100/task/100/children"), "").unwrap();
        assert!(!has_child_process_in(&dir, 100));
        std::fs::write(dir.join("100/task/101/children"), "200\n").unwrap();
        assert!(has_child_process_in(&dir, 100));
        let _ = std::fs::remove_dir_all(&dir);

        // 2. Real Linux kernel check when python3 spawns a child from a secondary thread.
        let py_script = [
            "import threading, subprocess, time",
            "def worker():",
            "    p = subprocess.Popen(['sleep', '5'])",
            "    print('READY', flush=True)",
            "    time.sleep(5)",
            "t = threading.Thread(target=worker, daemon=True)",
            "t.start()",
            "t.join()",
        ]
        .join("\n");
        if let Ok(mut py) = std::process::Command::new("python3")
            .args(["-c", &py_script])
            .stdout(std::process::Stdio::piped())
            .spawn()
        {
            use std::io::{BufRead, BufReader};
            let mut reader = BufReader::new(py.stdout.take().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "READY");
            assert!(
                has_child_process(py.id()),
                "has_child_process must detect child forked from secondary thread"
            );
            let _ = py.kill();
            let _ = py.wait();
        }
    }
}
