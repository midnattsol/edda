//! Smart SSH drag-and-drop (`scp` with automatic `-r` for directories, `ControlMaster` reuse,
//! and live `sysinfo` detection of manual `ssh` sessions) plus SSH pane reconnect metadata.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Stored SSH launch parameters for a pane so it can upload via `scp` and reconnect in 1 click.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPaneInfo {
    pub target: String,
    pub auto_tmux: bool,
}

/// Parsed SSH destination (`host` + optional port/identity flags) suitable for `scp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScpTarget {
    pub destination: String,
    pub port: Option<String>,
    pub identity: Option<String>,
}

/// Extracts `ScpTarget` from an SSH target string (e.g. `"user@host -p 2222 -i ~/.ssh/key"`).
pub fn parse_ssh_target(raw: &str) -> Option<ScpTarget> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    parse_ssh_tokens(&tokens)
}

/// Detects an active foreground `ssh` child process under `shell_pid` via `sysinfo` and extracts
/// its destination so drag-and-drop `scp` works even when the user typed `ssh user@host` manually.
pub fn detect_active_ssh_target(shell_pid: u32) -> Option<ScpTarget> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);

    let root = Pid::from_u32(shell_pid);
    // BFS descendants of `shell_pid` looking for `ssh`
    let mut stack = vec![root];
    let mut visited = 0usize;
    while let Some(parent) = stack.pop() {
        visited += 1;
        if visited > 64 {
            break;
        }
        for (&pid, proc_) in sys.processes() {
            if proc_.parent() != Some(parent) {
                continue;
            }
            let name = proc_.name().to_string_lossy();
            let base = name.rsplit(['/', '\\']).next().unwrap_or(&name);
            if base.eq_ignore_ascii_case("ssh") || base.eq_ignore_ascii_case("ssh.exe") {
                let args: Vec<String> = proc_
                    .cmd()
                    .iter()
                    .skip(1)
                    .map(|s| s.to_string_lossy().into_owned())
                    .collect();
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                if let Some(target) = parse_ssh_tokens(&refs) {
                    return Some(target);
                }
            }
            stack.push(pid);
        }
    }
    None
}

fn parse_ssh_tokens(tokens: &[&str]) -> Option<ScpTarget> {
    // OpenSSH flags that consume the next argument token.
    const TAKES_ARG: &[&str] = &[
        "-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o",
        "-p", "-Q", "-R", "-S", "-W", "-w",
    ];
    let mut port: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut user_opt: Option<String> = None;
    let mut dest: Option<String> = None;

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--" {
            if let Some(next) = tokens.get(i + 1) {
                dest = Some((*next).to_owned());
            }
            break;
        }
        if let Some(val) = tok.strip_prefix("-p")
            && !val.is_empty()
        {
            port = Some(val.to_owned());
            i += 1;
            continue;
        }
        if tok == "-p" {
            if let Some(next) = tokens.get(i + 1) {
                port = Some((*next).to_owned());
            }
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix("-i")
            && !val.is_empty()
        {
            identity = Some(val.to_owned());
            i += 1;
            continue;
        }
        if tok == "-i" {
            if let Some(next) = tokens.get(i + 1) {
                identity = Some((*next).to_owned());
            }
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix("-l")
            && !val.is_empty()
        {
            user_opt = Some(val.to_owned());
            i += 1;
            continue;
        }
        if tok == "-l" {
            if let Some(next) = tokens.get(i + 1) {
                user_opt = Some((*next).to_owned());
            }
            i += 2;
            continue;
        }
        if TAKES_ARG.contains(&tok) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        if dest.is_none() {
            dest = Some(tok.to_owned());
            i += 1;
            continue;
        }
        // Remaining positional tokens belong to the remote command.
        break;
    }

    let mut destination = dest?;
    if !destination.contains('@')
        && let Some(user) = user_opt
    {
        destination = format!("{user}@{destination}");
    }
    Some(ScpTarget {
        destination,
        port,
        identity,
    })
}

/// Builds the `scp` argument vector:
/// - Automatically adds `-r` ONLY when at least one dropped path is a directory.
/// - Reuses Edda's OpenSSH `ControlMaster` socket on Unix (no extra password/2FA prompt).
/// - Uses `-o BatchMode=yes` so it never hangs silently waiting for interactive input.
pub fn build_scp_args(target: &ScpTarget, local_paths: &[PathBuf], remote_dir: &str) -> Vec<String> {
    let mut args = vec![
        "-p".to_owned(),
        "-o".to_owned(),
        "BatchMode=yes".to_owned(),
    ];
    if local_paths.iter().any(|p| p.is_dir()) {
        args.push("-r".to_owned());
    }
    if let Some(port) = &target.port {
        args.push("-P".to_owned());
        args.push(port.clone());
    }
    if let Some(id) = &target.identity {
        args.push("-i".to_owned());
        args.push(id.clone());
    }
    #[cfg(unix)]
    if let Some(dir) = crate::ui::ssh::ssh_control_dir() {
        let cp = dir.join("cm-%r@%h:%p");
        args.push("-o".to_owned());
        args.push("ControlMaster=auto".to_owned());
        args.push("-o".to_owned());
        args.push(format!("ControlPath={}", cp.display()));
    }
    args.push("--".to_owned());
    for path in local_paths {
        args.push(path.to_string_lossy().into_owned());
    }
    let clean_dir = if remote_dir.trim().is_empty() {
        "."
    } else {
        remote_dir.trim()
    };
    let remote_spec = format!("{}:{}", target.destination, escape_remote_path(clean_dir));
    args.push(remote_spec);
    args
}

fn escape_remote_path(path: &str) -> String {
    if path.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~' | b'+')
    }) {
        return path.to_owned();
    }
    format!("'{}'", path.replace('\'', r"'\''"))
}

/// Executes `scp` synchronously (intended to run on a background worker thread).
pub fn run_scp_upload(
    target: &ScpTarget,
    local_paths: &[PathBuf],
    remote_dir: &str,
) -> Result<(), String> {
    if local_paths.is_empty() {
        return Err("no files to upload".to_owned());
    }
    let args = build_scp_args(target, local_paths, remote_dir);
    let output = Command::new("scp")
        .args(&args)
        .output()
        .map_err(|e| format!("scp failed to start: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first_line = stderr
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("transfer failed")
            .trim();
        Err(first_line.to_owned())
    }
}

/// Human-friendly label for a batch of dropped files/directories.
pub fn summarize_drop_label(paths: &[PathBuf]) -> String {
    if paths.len() == 1 {
        paths[0]
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_owned)
            .unwrap_or_else(|| paths[0].to_string_lossy().into_owned())
    } else {
        let dirs = paths.iter().filter(|p| Path::is_dir(p)).count();
        if dirs > 0 {
            format!("{} items ({dirs} dir)", paths.len())
        } else {
            format!("{} files", paths.len())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_targets_with_ports_users_and_keys() {
        let t = parse_ssh_target("ubuntu@10.0.0.5 -p 2222 -i ~/.ssh/prod").unwrap();
        assert_eq!(t.destination, "ubuntu@10.0.0.5");
        assert_eq!(t.port.as_deref(), Some("2222"));
        assert_eq!(t.identity.as_deref(), Some("~/.ssh/prod"));

        let t2 = parse_ssh_target("-lroot -p2200 -i~/.ssh/alt prod.example.com").unwrap();
        assert_eq!(t2.destination, "root@prod.example.com");
        assert_eq!(t2.port.as_deref(), Some("2200"));
        assert_eq!(t2.identity.as_deref(), Some("~/.ssh/alt"));
    }

    #[test]
    fn build_scp_args_adds_recursive_only_for_directories() {
        let target = ScpTarget {
            destination: "dev@srv".to_owned(),
            port: Some("2222".to_owned()),
            identity: None,
        };
        let file_only = vec![PathBuf::from("/tmp/nonexistent-edda-file.txt")];
        let args_file = build_scp_args(&target, &file_only, "/var/www");
        assert!(!args_file.contains(&"-r".to_owned()));
        assert!(args_file.windows(2).any(|w| w == ["-P", "2222"]));
        assert_eq!(args_file.last().map(String::as_str), Some("dev@srv:/var/www"));

        let with_dir = vec![std::env::temp_dir()];
        let args_dir = build_scp_args(&target, &with_dir, "/var/www/my app");
        assert!(args_dir.contains(&"-r".to_owned()));
        assert_eq!(
            args_dir.last().map(String::as_str),
            Some("dev@srv:'/var/www/my app'")
        );
    }
}
