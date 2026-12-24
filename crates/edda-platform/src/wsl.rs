//! First-class Windows Subsystem for Linux (WSL) integration:
//! - Distro discovery (`wsl.exe --list --quiet`) with UTF-16LE & UTF-8 decoding
//! - Shell spec parsing (`wsl:<distro>`, `wsl.exe -d Ubuntu`, quoted Windows paths)
//! - Automatic `--cd <linux_cwd>` injection for WSL splits/tabs
//! - Bidirectional path translation (`\\wsl.localhost\<distro>\...` <-> `/...`)

use std::path::{Path, PathBuf};

/// Returns the cached list of installed WSL distributions (Windows only; empty on Linux/macOS).
pub fn wsl_distros() -> &'static [String] {
    #[cfg(windows)]
    {
        use std::sync::OnceLock;
        static DISTROS: OnceLock<Vec<String>> = OnceLock::new();
        DISTROS.get_or_init(discover_wsl_distros).as_slice()
    }
    #[cfg(not(windows))]
    {
        &[]
    }
}

#[cfg(windows)]
fn discover_wsl_distros() -> Vec<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(out) = std::process::Command::new("wsl.exe")
        .args(["--list", "--quiet"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_wsl_list_output(&out.stdout)
}

/// Decodes raw bytes from `wsl.exe --list --quiet` (UTF-16LE by default on Windows, or UTF-8 when
/// `WSL_UTF8=1`), filtering out empty lines and internal Docker Desktop helper distros.
#[cfg(any(windows, test))]
pub fn parse_wsl_list_output(raw: &[u8]) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    let decoded = if raw.starts_with(&[0xFF, 0xFE]) || looks_like_utf16le(raw) {
        let bytes = raw.strip_prefix(&[0xFF, 0xFE]).unwrap_or(raw);
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        let bytes = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
        String::from_utf8_lossy(bytes).into_owned()
    };

    decoded
        .lines()
        .map(|l| l.trim().trim_matches('\0').trim())
        .filter(|l| !l.is_empty())
        .filter(|l| {
            !l.eq_ignore_ascii_case("docker-desktop")
                && !l.eq_ignore_ascii_case("docker-desktop-data")
        })
        .map(str::to_owned)
        .collect()
}

#[cfg(any(windows, test))]
fn looks_like_utf16le(raw: &[u8]) -> bool {
    raw.len() >= 4
        && raw.len().is_multiple_of(2)
        && raw.iter().skip(1).step_by(2).take(16).any(|&b| b == 0)
}

/// Returns `true` if `program` refers to `wsl` or `wsl.exe`.
pub fn is_wsl_executable(program: &str) -> bool {
    let trimmed = program.trim_end_matches(['/', '\\']);
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    matches!(base.as_str(), "wsl" | "wsl.exe")
}

/// Parses a `terminal.shell` specification into `(program, args)`.
///
/// Supports:
/// - `wsl:<distro>` shorthand -> `("wsl.exe", ["-d", "<distro>"])`
/// - `wsl.exe -d Ubuntu` -> `("wsl.exe", ["-d", "Ubuntu"])`
/// - Quoted paths with spaces -> `("C:\\Program Files\\PowerShell\\7\\pwsh.exe", [])`
/// - Plain paths without arguments -> `(raw, [])`
pub fn parse_shell_spec(raw: &str) -> (String, Vec<String>) {
    let trimmed = raw.trim();
    if let Some(distro) = trimmed
        .strip_prefix("wsl:")
        .or_else(|| trimmed.strip_prefix("WSL:"))
    {
        let d = distro.trim();
        if d.is_empty() {
            return ("wsl.exe".to_owned(), Vec::new());
        }
        return ("wsl.exe".to_owned(), vec!["-d".to_owned(), d.to_owned()]);
    }

    // If the entire string is an existing file path (e.g. unquoted path with spaces), keep it intact.
    if Path::new(trimmed).is_file() {
        return (trimmed.to_owned(), Vec::new());
    }

    let mut parts = split_shell_words(trimmed);
    if parts.is_empty() {
        return (String::new(), Vec::new());
    }
    let program = parts.remove(0);
    (program, parts)
}

fn split_shell_words(raw: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in raw.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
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

fn is_wsl_value_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-d" | "--distribution" | "-u" | "--user" | "--cd" | "--shell-type"
    )
}

fn is_wsl_exec_boundary(arg: &str) -> bool {
    matches!(arg, "--" | "-e" | "--exec")
}

/// Extracts the target WSL distro name from `(program, args)` if `-d` / `--distribution` is present
/// before any command-boundary flag (`--`, `-e`, `--exec`).
pub fn extract_wsl_distro(program: &str, args: &[String]) -> Option<String> {
    if !is_wsl_executable(program) {
        return None;
    }
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if is_wsl_exec_boundary(arg) {
            break;
        }
        if arg == "-d" || arg == "--distribution" {
            return args.get(i + 1).filter(|s| !s.is_empty()).cloned();
        }
        if let Some(rest) = arg.strip_prefix("--distribution=")
            && !rest.is_empty()
        {
            return Some(rest.to_owned());
        }
        if is_wsl_value_flag(arg) {
            i += 2;
        } else {
            i += 1;
        }
    }
    None
}

/// Inserts `--cd <linux_cwd>` (before any `--`, `-e`, or `--exec` boundary) when launching
/// `wsl.exe` from an existing WSL pane's Linux directory.
pub fn append_wsl_cd_arg(program: &str, args: &mut Vec<String>, linux_cwd: Option<&str>) {
    if !is_wsl_executable(program) {
        return;
    }
    let Some(dir) = linux_cwd.filter(|d| d.starts_with('/') || *d == "~" || d.starts_with("~/"))
    else {
        return;
    };

    let mut insert_idx = args.len();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if is_wsl_exec_boundary(arg) {
            insert_idx = i;
            break;
        }
        if is_wsl_value_flag(arg) {
            i += 2;
        } else {
            i += 1;
        }
    }

    let mut has_cd = false;
    let mut j = 0;
    while j < insert_idx {
        let arg = args[j].as_str();
        if arg == "--cd" || arg.starts_with("--cd=") {
            has_cd = true;
            break;
        }
        if is_wsl_value_flag(arg) {
            j += 2;
        } else {
            j += 1;
        }
    }

    if !has_cd {
        args.splice(insert_idx..insert_idx, ["--cd".to_owned(), dir.to_owned()]);
    }
}

/// Converts a Linux path inside a WSL distro into a Windows UNC path (`\\wsl.localhost\<distro>\...`).
pub fn wsl_linux_to_windows_unc(distro: &str, linux_path: &str) -> PathBuf {
    let trimmed = linux_path.trim_start_matches('/');
    let mut out = format!("\\\\wsl.localhost\\{distro}");
    if !trimmed.is_empty() {
        out.push('\\');
        out.push_str(&trimmed.replace('/', "\\"));
    }
    PathBuf::from(out)
}

/// Parses a Windows WSL UNC path (`\\wsl.localhost\<distro>\...` or `\\wsl$\<distro>\...`) into
/// `(distro, linux_path)`.
pub fn windows_unc_to_wsl_linux(path: &str) -> Option<(String, String)> {
    let rest = path
        .strip_prefix("\\\\wsl.localhost\\")
        .or_else(|| path.strip_prefix("\\\\wsl$\\"))?;
    let (distro, tail) = match rest.find('\\') {
        Some(idx) => (&rest[..idx], &rest[idx + 1..]),
        None => (rest, ""),
    };
    if distro.is_empty() {
        return None;
    }
    let linux = if tail.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", tail.replace('\\', "/"))
    };
    Some((distro.to_owned(), linux))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utf16le_and_utf8_wsl_distro_lists() {
        // UTF-16LE with BOM + CRLF + docker-desktop filtered out
        let text = "Ubuntu-24.04\r\ndocker-desktop\r\nDebian\r\ndocker-desktop-data\r\n\r\n";
        let mut raw = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            raw.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(parse_wsl_list_output(&raw), vec!["Ubuntu-24.04", "Debian"]);

        // UTF-8 with BOM
        let utf8 = b"\xEF\xBB\xBFArch\nUbuntu\ndocker-desktop\n";
        assert_eq!(parse_wsl_list_output(utf8), vec!["Arch", "Ubuntu"]);
    }

    #[test]
    fn parses_shell_specs_and_injects_wsl_cd() {
        assert_eq!(
            parse_shell_spec("wsl:Ubuntu-24.04"),
            (
                "wsl.exe".to_owned(),
                vec!["-d".to_owned(), "Ubuntu-24.04".to_owned()]
            )
        );
        assert_eq!(
            parse_shell_spec("wsl.exe -d Debian --user alice"),
            (
                "wsl.exe".to_owned(),
                vec![
                    "-d".to_owned(),
                    "Debian".to_owned(),
                    "--user".to_owned(),
                    "alice".to_owned()
                ]
            )
        );
        assert_eq!(
            parse_shell_spec("\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -NoLogo"),
            (
                "C:\\Program Files\\PowerShell\\7\\pwsh.exe".to_owned(),
                vec!["-NoLogo".to_owned()]
            )
        );

        let (prog, mut args) = parse_shell_spec("wsl:Ubuntu");
        assert_eq!(extract_wsl_distro(&prog, &args).as_deref(), Some("Ubuntu"));
        append_wsl_cd_arg(&prog, &mut args, Some("/home/dev/edda"));
        assert_eq!(args, vec!["-d", "Ubuntu", "--cd", "/home/dev/edda"]);
        // Does not duplicate --cd if already specified
        append_wsl_cd_arg(&prog, &mut args, Some("/tmp"));
        assert_eq!(args, vec!["-d", "Ubuntu", "--cd", "/home/dev/edda"]);
    }

    #[test]
    fn translates_wsl_linux_and_windows_unc_paths() {
        let unc = wsl_linux_to_windows_unc("Ubuntu", "/home/alice/code/src/main.rs");
        assert_eq!(
            unc.to_string_lossy(),
            "\\\\wsl.localhost\\Ubuntu\\home\\alice\\code\\src\\main.rs"
        );
        assert_eq!(
            windows_unc_to_wsl_linux("\\\\wsl.localhost\\Ubuntu\\home\\alice\\code"),
            Some(("Ubuntu".to_owned(), "/home/alice/code".to_owned()))
        );
        assert_eq!(
            windows_unc_to_wsl_linux("\\\\wsl$\\Debian\\"),
            Some(("Debian".to_owned(), "/".to_owned()))
        );
    }

    #[test]
    fn stops_wsl_scanning_at_exec_boundaries_and_inserts_cd_before_them() {
        for boundary in ["--", "-e", "--exec"] {
            let (prog, mut args) = parse_shell_spec(&format!(
                "wsl.exe -d Ubuntu -u alice {boundary} mycmd --cd /ignored -d FakeDistro"
            ));
            assert_eq!(extract_wsl_distro(&prog, &args).as_deref(), Some("Ubuntu"));

            append_wsl_cd_arg(&prog, &mut args, Some("/home/alice/proj"));
            assert_eq!(
                args,
                vec![
                    "-d",
                    "Ubuntu",
                    "-u",
                    "alice",
                    "--cd",
                    "/home/alice/proj",
                    boundary,
                    "mycmd",
                    "--cd",
                    "/ignored",
                    "-d",
                    "FakeDistro",
                ]
            );

            // Does not match `-d` past boundary when no `-d` precedes it.
            let (_, after_only) =
                parse_shell_spec(&format!("wsl.exe {boundary} wsl -d InnerDistro"));
            assert_eq!(extract_wsl_distro(&prog, &after_only), None);
        }

        // Value of `-u` equal to `--` does not prematurely terminate WSL option scanning.
        let (prog, mut args) = parse_shell_spec("wsl.exe -u -- -d Ubuntu -- bash");
        assert_eq!(extract_wsl_distro(&prog, &args).as_deref(), Some("Ubuntu"));
        append_wsl_cd_arg(&prog, &mut args, Some("/work"));
        assert_eq!(
            args,
            vec!["-u", "--", "-d", "Ubuntu", "--cd", "/work", "--", "bash"]
        );

        // Existing `--cd` before boundary suppresses insertion.
        let mut with_cd = vec![
            "--cd".to_owned(),
            "/existing".to_owned(),
            "--".to_owned(),
            "bash".to_owned(),
        ];
        append_wsl_cd_arg("wsl.exe", &mut with_cd, Some("/other"));
        assert_eq!(with_cd, vec!["--cd", "/existing", "--", "bash"]);

        // `~` and `~/...` paths are supported and placed before exec boundaries.
        let mut tilde_args = vec![
            "-d".to_owned(),
            "Ubuntu".to_owned(),
            "--exec".to_owned(),
            "bash".to_owned(),
        ];
        append_wsl_cd_arg("wsl.exe", &mut tilde_args, Some("~"));
        assert_eq!(
            tilde_args,
            vec!["-d", "Ubuntu", "--cd", "~", "--exec", "bash"]
        );

        let mut tilde_sub = vec![
            "-d".to_owned(),
            "Ubuntu".to_owned(),
            "--".to_owned(),
            "zsh".to_owned(),
        ];
        append_wsl_cd_arg("wsl.exe", &mut tilde_sub, Some("~/code/edda"));
        assert_eq!(
            tilde_sub,
            vec!["-d", "Ubuntu", "--cd", "~/code/edda", "--", "zsh"]
        );

        // Relative or Windows paths are not injected as `--cd`.
        let mut win_args = vec!["-d".to_owned(), "Ubuntu".to_owned()];
        append_wsl_cd_arg("wsl.exe", &mut win_args, Some("C:\\work"));
        append_wsl_cd_arg("wsl.exe", &mut win_args, Some("~otheruser"));
        assert_eq!(win_args, vec!["-d", "Ubuntu"]);
    }
}
