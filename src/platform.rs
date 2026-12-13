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

/// Opens an external URL in the system default browser.
pub fn open_url(url: &str) {
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}

/// Sends a best-effort native desktop notification without blocking the UI thread.
pub fn send_desktop_notification(title: &str, body: &str) {
    let title = title.to_owned();
    let body = body.to_owned();
    std::thread::spawn(move || {
        #[cfg(target_os = "linux")]
        let _ = std::process::Command::new("notify-send")
            .args([
                "--app-name=Edda",
                "--icon=utilities-terminal",
                &title,
                &body,
            ])
            .status();

        #[cfg(target_os = "macos")]
        {
            let script = format!(
                "display notification \"{}\" with title \"{}\"",
                escape_applescript(&body),
                escape_applescript(&title),
            );
            let _ = std::process::Command::new("osascript")
                .args(["-e", &script])
                .status();
        }

        #[cfg(target_os = "windows")]
        {
            let _ = (title, body);
        }
    });
}

#[cfg(any(target_os = "macos", test))]
fn escape_applescript(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Resolves a human-readable process name for a kernel-verified peer PID.
pub fn process_name(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
    #[cfg(target_os = "macos")]
    {
        macos_proc::process_name(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

/// Returns the live current working directory of process `pid` when supported by the OS.
pub fn process_cwd(pid: u32) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
    }
    #[cfg(target_os = "macos")]
    {
        macos_proc::process_cwd(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

/// Returns `true` if process `pid` currently has at least one direct child process.
pub fn has_child_process(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
            .ok()
            .is_some_and(|children| !children.trim().is_empty())
    }
    #[cfg(target_os = "macos")]
    {
        macos_proc::has_child_process(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        false
    }
}

#[cfg(target_os = "macos")]
mod macos_proc {
    use std::ffi::CStr;
    use std::path::PathBuf;

    const PROC_PIDVNODEPATHINFO: libc::c_int = 9;
    const MAXPATHLEN: usize = 1024;

    #[repr(C)]
    struct VnodeInfoPath {
        _vip_vi: [u8; 152],
        vip_path: [libc::c_char; MAXPATHLEN],
    }

    #[repr(C)]
    struct ProcVnodePathInfo {
        pvi_cdir: VnodeInfoPath,
        pvi_rdir: VnodeInfoPath,
    }

    unsafe extern "C" {
        fn proc_name(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_listchildpids(
            ppid: libc::pid_t,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    pub fn process_name(pid: u32) -> Option<String> {
        let mut buf = [0u8; 256];
        let len = unsafe { proc_name(pid as libc::c_int, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if len <= 0 {
            return None;
        }
        let s = String::from_utf8_lossy(&buf[..len as usize]).trim().to_owned();
        (!s.is_empty()).then_some(s)
    }

    pub fn process_cwd(pid: u32) -> Option<PathBuf> {
        let mut info: ProcVnodePathInfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<ProcVnodePathInfo>() as libc::c_int;
        let ret = unsafe {
            proc_pidinfo(
                pid as libc::c_int,
                PROC_PIDVNODEPATHINFO,
                0,
                (&mut info as *mut ProcVnodePathInfo).cast(),
                size,
            )
        };
        if ret <= 0 {
            return None;
        }
        let cstr = unsafe { CStr::from_ptr(info.pvi_cdir.vip_path.as_ptr()) };
        let path_str = cstr.to_str().ok()?;
        (!path_str.is_empty()).then(|| PathBuf::from(path_str))
    }

    pub fn has_child_process(pid: u32) -> bool {
        let count = unsafe { proc_listchildpids(pid as libc::pid_t, std::ptr::null_mut(), 0) };
        count > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_platform_dirs_and_shell() {
        assert!(!default_shell().is_empty());
        assert_eq!(escape_applescript(r#"a "b" \c"#), r#"a \"b\" \\c"#);
        if home_dir().is_some() {
            assert!(config_dir().is_some());
            assert!(cache_dir().is_some());
        }
    }
}
