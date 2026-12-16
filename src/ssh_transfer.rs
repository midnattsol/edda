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

/// Resolves the remote working directory for an SSH `scp` upload using three layers:
/// 1. Explicit remote `OSC 7` (`is_remote == true`), if the remote shell emits it.
/// 2. Terminal window title (`OSC 0`/`OSC 2`), e.g. `ubuntu@prod: /tmp` or `root@srv:~/app`.
/// 3. Last visible shell prompt line, e.g. `ubuntu@prod:/tmp$ ` or `[user@host /var/www]# `.
///
/// Falls back to `"~"` when none of the above expose a valid remote path.
pub fn resolve_remote_cwd(
    osc7_remote_path: Option<&str>,
    window_title: &str,
    visible_lines: &[String],
) -> String {
    if let Some(p) = osc7_remote_path
        .map(str::trim)
        .filter(|p| p.starts_with('/'))
    {
        return p.to_owned();
    }
    if let Some(p) = extract_path_from_title(window_title) {
        return p;
    }
    let mut non_empty = visible_lines
        .iter()
        .rev()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty());
    if let Some(last) = non_empty.next() {
        if let Some(p) = extract_path_from_prompt(last) {
            return p;
        }
        // Two-line prompts (Starship / Powerlevel10k): line N is just `❯` / `$`, path is on line N-1.
        let is_sigil_only = matches!(last, "❯" | "➜" | "$" | "#" | "%" | ">")
            || last.starts_with("❯ ")
            || last.starts_with("➜ ")
            || last.starts_with("$ ")
            || last.starts_with("# ");
        if is_sigil_only
            && let Some(prev) = non_empty.next()
            && let Some(p) = extract_path_from_prompt(prev)
        {
            return p;
        }
    }
    "~".to_owned()
}

fn extract_path_from_title(title: &str) -> Option<String> {
    // Typical SSH titles: `user@host: /tmp`, `user@host:/var/www`, `user@host: ~/app`
    let after_at = title.split_once('@').map_or(title, |(_, rest)| rest);
    let (_, rhs) = after_at.split_once(':')?;
    let candidate = rhs.trim();
    is_valid_remote_path(candidate).then(|| candidate.to_owned())
}

fn extract_path_from_prompt(line: &str) -> Option<String> {
    // Strip trailing prompt sigil and any typed text after it (e.g. `user@host:/tmp$ ls` -> `user@host:/tmp`)
    let before_sigil = ["$ ", "# ", "% ", "❯ ", "➜ "]
        .iter()
        .filter_map(|sig| line.find(sig).map(|idx| &line[..idx]))
        .min_by_key(|s| s.len())
        .or_else(|| {
            let t = line.trim_end();
            t.strip_suffix('$')
                .or_else(|| t.strip_suffix('#'))
                .or_else(|| t.strip_suffix('%'))
                .or_else(|| t.strip_suffix('❯'))
        })
        .unwrap_or(line)
        .trim_end();

    // Case 1: `user@host:/tmp` or `user@host:~/app`
    if let Some((_, after_at)) = before_sigil.rsplit_once('@')
        && let Some((_, path_part)) = after_at.split_once(':')
    {
        let candidate = path_part.trim().trim_end_matches([']', ')']);
        if is_valid_remote_path(candidate) {
            return Some(candidate.to_owned());
        }
    }

    // Case 2: whitespace-separated path token right before prompt sigil (e.g. `[user@host /tmp]`, `~/app`)
    for token in before_sigil.split_whitespace().rev() {
        let candidate = token.trim_matches(|c| matches!(c, '[' | ']' | '(' | ')'));
        if is_valid_remote_path(candidate) {
            return Some(candidate.to_owned());
        }
    }
    None
}

fn is_valid_remote_path(s: &str) -> bool {
    !s.is_empty()
        && !s.contains('\0')
        && (s == "~" || s.starts_with("~/") || s.starts_with('/'))
        && !s.contains("://")
}

// Probe the actual scp executable without operands. No connection is opened.
// Transitional OpenSSH versions accept -s to select SFTP. Modern versions
// accept it as a no-op. Older clients reject it and use a remote shell.
fn legacy_scp_diagnostic(stderr: &str) -> bool {
    let first = stderr.lines().next().unwrap_or_default();
    first.contains("illegal option")
        || first.contains("invalid option")
        || first.contains("unknown option")
}

fn needs_shell_quoting(path: &str) -> bool {
    !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        || path.starts_with('-')
}

fn scp_wire_dir(path: &str) -> &str {
    match path {
        "" | "~" | "~/" => ".",
        _ => path.strip_prefix("~/").unwrap_or(path),
    }
}

fn expand_identity_path(id: &str, home: Option<&Path>) -> String {
    if let Some(rest) = id.strip_prefix("~/").or_else(|| id.strip_prefix("~\\"))
        && let Some(home) = home
    {
        return home.join(rest).to_string_lossy().into_owned();
    }
    id.to_owned()
}

fn scp_command() -> Command {
    let cmd = Command::new("scp");
    #[cfg(windows)]
    let mut cmd = cmd;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Builds the `scp` argument vector:
/// - Automatically adds `-r` ONLY when at least one dropped path is a directory.
/// - Reuses Edda's OpenSSH `ControlMaster` socket on Unix (no extra password/2FA prompt).
/// - Uses `-o BatchMode=yes` and `-o ConnectTimeout=10` so it never hangs silently.
fn build_scp_args(
    target: &ScpTarget,
    local_paths: &[PathBuf],
    remote_dir: &str,
    legacy: bool,
) -> Vec<String> {
    let mut args = vec![
        "-p".to_owned(),
        "-o".to_owned(),
        "BatchMode=yes".to_owned(),
        "-o".to_owned(),
        "ConnectTimeout=10".to_owned(),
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
        args.push(expand_identity_path(
            id,
            crate::platform::home_dir().as_deref(),
        ));
    }
    #[cfg(unix)]
    if let Some(dir) = crate::ui::ssh::ssh_control_dir() {
        let cp = dir.join("cm-%r@%h:%p");
        args.push("-o".to_owned());
        args.push("ControlMaster=auto".to_owned());
        args.push("-o".to_owned());
        args.push(format!("ControlPath={}", cp.display()));
    }
    let wire_dir = scp_wire_dir(remote_dir);
    if !legacy && needs_shell_quoting(wire_dir) {
        args.push("-s".to_owned());
    }
    args.push("--".to_owned());
    for path in local_paths {
        args.push(path.to_string_lossy().into_owned());
    }
    let remote_spec = if legacy {
        let prefix = if wire_dir.starts_with('-') { "./" } else { "" };
        let quoted = wire_dir.replace('\'', "'\\''");
        format!("{}:'{prefix}{quoted}'", target.destination)
    } else {
        format!("{}:{wire_dir}", target.destination)
    };
    args.push(remote_spec);
    args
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
    let legacy = if needs_shell_quoting(scp_wire_dir(remote_dir)) {
        let probe = scp_command()
            .env("LC_ALL", "C")
            .arg("-s")
            .output()
            .map_err(|e| format!("scp capability check failed: {e}"))?;
        legacy_scp_diagnostic(&String::from_utf8_lossy(&probe.stderr))
    } else {
        false
    };
    let args = build_scp_args(target, local_paths, remote_dir, legacy);
    let output = scp_command()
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
        let args_file = build_scp_args(&target, &file_only, "/var/www", false);
        assert!(!args_file.contains(&"-r".to_owned()));
        assert!(args_file.windows(2).any(|w| w == ["-P", "2222"]));
        assert_eq!(
            args_file.last().map(String::as_str),
            Some("dev@srv:/var/www")
        );

        let with_dir = vec![std::env::temp_dir()];
        let args_dir = build_scp_args(&target, &with_dir, "/var/www/my app", false);
        assert!(args_dir.contains(&"-r".to_owned()));
        assert!(args_dir.contains(&"-s".to_owned()));
        let legacy = build_scp_args(&target, &file_only, "~/it's here ", true);
        assert!(!legacy.contains(&"-s".to_owned()));
        assert_eq!(legacy.last().unwrap(), "dev@srv:'it'\\''s here '");
        assert!(legacy_scp_diagnostic("scp: illegal option -- s"));
        assert!(!legacy_scp_diagnostic("usage: scp ..."));
        assert_eq!(
            args_dir.last().map(String::as_str),
            Some("dev@srv:/var/www/my app")
        );

        let args_home = build_scp_args(&target, &file_only, "~/deploy", false);
        assert_eq!(args_home.last().map(String::as_str), Some("dev@srv:deploy"));
        assert!(
            args_file
                .windows(2)
                .any(|w| w == ["-o", "ConnectTimeout=10"])
        );
    }

    #[test]
    fn expands_tilde_in_identity_path() {
        let home = Path::new("/home/alice");
        assert_eq!(
            expand_identity_path("~/.ssh/prod", Some(home)),
            Path::new("/home/alice/.ssh/prod").to_string_lossy()
        );
        assert_eq!(expand_identity_path("/abs/key", Some(home)), "/abs/key");
        assert_eq!(expand_identity_path("~/.ssh/prod", None), "~/.ssh/prod");

        let target = ScpTarget {
            destination: "dev@srv".to_owned(),
            port: None,
            identity: Some("~/.ssh/prod".to_owned()),
        };
        let args = build_scp_args(&target, &[PathBuf::from("/tmp/f.txt")], "/tmp", false);
        if let Some(h) = crate::platform::home_dir() {
            let expected = h.join(".ssh/prod").to_string_lossy().into_owned();
            assert!(args.windows(2).any(|w| w == ["-i", expected.as_str()]));
        }
    }

    #[test]
    fn resolves_remote_cwd_from_osc7_title_or_prompt() {
        assert_eq!(
            resolve_remote_cwd(Some("/opt/app"), "ubuntu@srv: /tmp", &[]),
            "/opt/app"
        );
        assert_eq!(
            resolve_remote_cwd(None, "ubuntu@prod: /tmp", &["ubuntu@prod:~$ ".to_owned()]),
            "/tmp"
        );
        assert_eq!(
            resolve_remote_cwd(None, "ssh:prod", &["root@prod:/var/log/nginx# ".to_owned()]),
            "/var/log/nginx"
        );
        assert_eq!(
            resolve_remote_cwd(None, "ssh:prod", &["[centos@web /tmp]$ ls".to_owned()]),
            "/tmp"
        );
        assert_eq!(
            resolve_remote_cwd(None, "ssh:prod", &["~/projects ❯ ".to_owned()]),
            "~/projects"
        );
        assert_eq!(
            resolve_remote_cwd(
                None,
                "ssh:prod",
                &["/tmp on main".to_owned(), "❯ ".to_owned()]
            ),
            "/tmp"
        );
        assert_eq!(resolve_remote_cwd(None, "ssh:prod", &[]), "~");
    }
}
