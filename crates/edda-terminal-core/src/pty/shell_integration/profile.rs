//! Prepare shell startup commands from a terminal profile.
use super::*;

#[cfg(test)]
pub fn profile_shell(program: &str, integration: bool) -> Result<ShellLaunchPlan, String> {
    profile_shell_with(program, integration, None, None)
}

pub fn profile_shell_with(
    program: &str,
    integration: bool,
    orig_zdotdir: Option<&str>,
    startup: Option<&str>,
) -> Result<ShellLaunchPlan, String> {
    profile_shell_in(
        program,
        integration,
        edda_platform::cache_dir().as_deref(),
        orig_zdotdir,
        startup,
    )
}

pub(in crate::pty) fn profile_shell_in(
    program: &str,
    integration: bool,
    cache_base: Option<&Path>,
    orig_zdotdir: Option<&str>,
    startup: Option<&str>,
) -> Result<ShellLaunchPlan, String> {
    let base = cache_base.ok_or("Missing cache directory")?;
    let root = base
        .join("profile-init")
        .join(if integration { "integrated" } else { "plain" });
    let mut plan = ShellLaunchPlan {
        program: program.to_owned(),
        args: vec![],
        extra_env: vec![],
    };
    let kind = detect_shell_kind(program);
    let init = "__edda_init=$EDDA_PROFILE_INIT; unset EDDA_PROFILE_INIT; eval \"$__edda_init\"; unset __edda_init";
    match kind {
        Some(ShellKind::Bash | ShellKind::Zsh) => {
            let zsh = kind == Some(ShellKind::Zsh);
            let dir = root.join(if zsh { "zsh" } else { "bash" });
            std::fs::create_dir_all(&dir).map_err(|_| "Cannot create profile startup directory")?;
            let rc = if zsh {
                let env_zdotdir = std::env::var("ZDOTDIR").ok();
                let orig = orig_zdotdir.or(env_zdotdir.as_deref());
                plan.extra_env
                    .push(("ZDOTDIR".into(), dir.to_string_lossy().into_owned()));
                if let Some(orig) = orig.filter(|s| !s.is_empty() && Path::new(s) != dir) {
                    plan.extra_env
                        .push(("EDDA_ORIG_ZDOTDIR".into(), orig.to_owned()));
                } else {
                    plan.extra_env
                        .push(("EDDA_ORIG_ZDOTDIR".into(), String::new()));
                }
                let escaped_dir = escape_single_quotes(&dir);
                let zshenv = format!(
                    "if [[ -n \"$EDDA_ORIG_ZDOTDIR\" && \"$EDDA_ORIG_ZDOTDIR\" != '{escaped_dir}' ]]; then\n  \
                     [[ ! -r \"$EDDA_ORIG_ZDOTDIR/.zshenv\" ]] || source \"$EDDA_ORIG_ZDOTDIR/.zshenv\"\n\
                     elif [[ -r \"$HOME/.zshenv\" ]]; then\n  \
                     source \"$HOME/.zshenv\"\n\
                     fi\n"
                );
                write_if_changed(&dir.join(".zshenv"), &zshenv)?;
                format!(
                    "if [[ -n \"$EDDA_ORIG_ZDOTDIR\" && \"$EDDA_ORIG_ZDOTDIR\" != '{escaped_dir}' ]]; then\n  \
                     export ZDOTDIR=\"$EDDA_ORIG_ZDOTDIR\"\n  \
                     [[ ! -r \"$ZDOTDIR/.zshrc\" ]] || source \"$ZDOTDIR/.zshrc\"\n\
                     else\n  \
                     unset ZDOTDIR\n  \
                     [[ ! -r \"$HOME/.zshrc\" ]] || source \"$HOME/.zshrc\"\n\
                     fi\n\
                     unset EDDA_ORIG_ZDOTDIR"
                )
            } else {
                plan.args = vec![
                    "--rcfile".into(),
                    dir.join("bashrc").to_string_lossy().into_owned(),
                ];
                "[ ! -r /etc/bash.bashrc ] || . /etc/bash.bashrc\n[ ! -r ~/.bashrc ] || . ~/.bashrc"
                    .to_owned()
            };
            let integration = if !integration {
                ""
            } else if zsh {
                ZSH_SCRIPT
            } else {
                BASH_SCRIPT
            };
            write_if_changed(
                &dir.join(if zsh { ".zshrc" } else { "bashrc" }),
                &format!("{rc}\n{init}\n{integration}\n"),
            )?;
        }
        Some(ShellKind::Fish | ShellKind::Pwsh) => {
            if integration {
                plan = prepare_shell_launch(program, true, Some(base));
            }
            if kind == Some(ShellKind::Fish) {
                plan.args.extend([
                    "-C".into(),
                    "set -l edda_init $EDDA_PROFILE_INIT; set -e EDDA_PROFILE_INIT; eval $edda_init"
                        .into(),
                ]);
            } else {
                let script = "$eddaInit=$env:EDDA_PROFILE_INIT; Remove-Item Env:EDDA_PROFILE_INIT -ErrorAction SilentlyContinue; if ($eddaInit) { . ([scriptblock]::Create($eddaInit)) }; Remove-Variable eddaInit -ErrorAction SilentlyContinue";
                if let Some(cmd) = plan.args.last_mut() {
                    // Run profile startup before edda.ps1 so custom prompt functions get wrapped with OSC 133.
                    *cmd = format!("{script}; {cmd}");
                } else {
                    plan.args = vec!["-NoExit".into(), "-Command".into(), script.into()];
                }
            }
        }
        None if matches!(
            program
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str(),
            "cmd" | "cmd.exe"
        ) =>
        {
            let (dir, content) = if let Some(hook) = startup {
                let hash = fnv1a_64(hook.as_bytes());
                let dir = base
                    .join("profile-init")
                    .join(format!("{hash:016x}"))
                    .join("cmd");
                let body = hook.replace("\r\n", "\n").replace('\n', "\r\n");
                let content = format!("@set \"EDDA_PROFILE_INIT=\"\r\n{body}\r\n");
                (dir, content)
            } else {
                let dir = root.join("cmd");
                let content = concat!(
                    "@set \"__edda_init=%EDDA_PROFILE_INIT%\"\r\n",
                    "@set \"EDDA_PROFILE_INIT=\"\r\n",
                    "@if defined __edda_init %__edda_init%\r\n",
                    "@set \"__edda_init=\"\r\n",
                )
                .to_owned();
                (dir, content)
            };
            std::fs::create_dir_all(&dir).map_err(|_| "Cannot create profile startup directory")?;
            let init_cmd = dir.join("init.cmd");
            write_if_changed(&init_cmd, &content)?;
            plan.args = vec!["/K".into(), "@call".into(), init_cmd.display().to_string()];
        }
        _ => return Err("Unsupported startup shell".to_owned()),
    }
    Ok(plan)
}
