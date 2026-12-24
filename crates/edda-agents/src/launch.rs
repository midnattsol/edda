use std::path::{Path, PathBuf};

/// A startup script must never inherit an adapter token. Only promote a literal
/// invocation to a direct PTY command. Shell expressions stay in the shell.
pub fn agent_command(code: &str) -> Option<(&str, Vec<String>)> {
    if !code
        .chars()
        .all(|c| c.is_alphanumeric() || " ./_:-=+@~".contains(c))
    {
        return None;
    }
    let mut words = code.split_ascii_whitespace();
    let program = words.next()?;
    let program = if program == "exec" {
        words.next()?
    } else {
        program
    };
    let path = Path::new(program);
    let name = path.file_name()?.to_str()?;
    if !(program == name || path.is_absolute() || program.starts_with("~/"))
        || !crate::catalog::bridges()
            .any(|b| b.launch.as_deref() == Some(name.strip_suffix(".exe").unwrap_or(name)))
    {
        return None;
    }
    let args = words.map(str::to_owned).collect::<Vec<_>>();
    if args.iter().any(|arg| arg.starts_with('~')) {
        return None;
    }
    Some((program, args))
}

/// Resolve a literal launch after the caller has checked its profile and consent.
pub fn resolve_agent(program: &str) -> Result<String, String> {
    let path = if let Some(rel) = program.strip_prefix("~/") {
        edda_platform::home_dir().map(|dir| dir.join(rel))
    } else if Path::new(program).is_absolute() {
        Some(PathBuf::from(program))
    } else {
        let executable = format!(
            "{}{}",
            program.strip_suffix(".exe").unwrap_or(program),
            std::env::consts::EXE_SUFFIX
        );
        let bin = executable.as_str();
        crate::paths::find_executable(bin, std::iter::empty()).or_else(|| {
            let home = edda_platform::home_dir()?;
            [
                home.join(".local/bin"),
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/usr/local/bin"),
            ]
            .into_iter()
            .map(|dir| dir.join(bin))
            .find(|path| path.is_file())
        })
    };
    path.and_then(|p| p.into_os_string().into_string().ok())
        .ok_or_else(|| format!("{program} not found. Use its absolute path in the profile."))
}

#[test]
fn only_literal_agent_startup_is_promoted() {
    assert_eq!(
        agent_command("exec ~/.local/bin/claude --resume"),
        Some(("~/.local/bin/claude", vec!["--resume".into()]))
    );
    assert_eq!(agent_command("claude"), Some(("claude", vec![])));
    for program in ["agy", "gemini", "codex"] {
        assert_eq!(agent_command(program), Some((program, vec![])));
    }
    assert_eq!(
        agent_command("exec ~/.local/bin/agy --no-server"),
        Some(("~/.local/bin/agy", vec!["--no-server".into()]))
    );
    for code in [
        "agy; env",
        "./agy",
        "cd repo && gemini",
        "echo codex",
        "bash -c claude",
        "echo claude",
        "claude; env",
        "claude && zsh",
        "claude $(env)",
        "claude\nenv",
        "claude | cat",
        "./claude",
        "claude --dir ~/dir",
    ] {
        assert!(agent_command(code).is_none(), "{code}");
    }
}
