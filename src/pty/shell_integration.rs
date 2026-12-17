//! Optional automatic shell integration (`zsh`, `bash`, `fish`, `pwsh`) emitting OSC 133 + OSC 7,
//! plus the honest cross-platform shell telemetry capability matrix.

use std::path::Path;

use edda::plugin_host::ShellTelemetryCapability;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Zsh,
    Bash,
    Fish,
    Pwsh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellTransport {
    Zsh,
    Bash,
    Fish,
    Pwsh,
    Cmd,
    Ssh,
    Wsl,
    Tmux,
    Unknown,
}

impl ShellTransport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zsh => "zsh",
            Self::Bash => "bash",
            Self::Fish => "fish",
            Self::Pwsh => "pwsh",
            Self::Cmd => "cmd",
            Self::Ssh => "ssh",
            Self::Wsl => "wsl",
            Self::Tmux => "tmux",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryFidelity {
    Exact,
    Partial,
    None,
}

/// Honest per-pane shell telemetry and blocking capability matrix.
///
/// Edda never fakes `before_command` guarantees by intercepting raw `Enter` keystrokes,
/// so `can_prevent_command_exec` is strictly `false` across all transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellCapabilityMatrix {
    pub transport: ShellTransport,
    pub shell_integration_enabled: bool,
    pub osc133_prompt: TelemetryFidelity,
    pub osc133_preexec: TelemetryFidelity,
    pub command_text: TelemetryFidelity,
    pub osc7_cwd: TelemetryFidelity,
    pub can_prevent_command_exec: bool,
    pub capability: ShellTelemetryCapability,
}

impl ShellCapabilityMatrix {
    /// Computes an honest per-domain `SessionCoverageSnapshot` for this shell transport.
    /// Interactive PTY transports cannot intercept typed shell lines pre-execution, so
    /// `CommandExec` is never reported as `Enforced` or `Cooperative`.
    pub fn execution_coverage_snapshot(
        self,
        _daemon_backed: bool,
    ) -> edda::execution::SessionCoverageSnapshot {
        use edda::execution::{CoverageDomain, ExecutionCoverage, SessionCoverageSnapshot};

        let mut snap = SessionCoverageSnapshot::default();
        let command_exec = match self.transport {
            ShellTransport::Zsh
            | ShellTransport::Bash
            | ShellTransport::Fish
            | ShellTransport::Pwsh => {
                if self.shell_integration_enabled && self.osc133_preexec != TelemetryFidelity::None
                {
                    ExecutionCoverage::Observed
                } else {
                    ExecutionCoverage::Unsupported
                }
            }
            ShellTransport::Ssh | ShellTransport::Tmux => ExecutionCoverage::Degraded,
            ShellTransport::Wsl => {
                if self.shell_integration_enabled && self.osc133_preexec != TelemetryFidelity::None
                {
                    ExecutionCoverage::Degraded
                } else {
                    ExecutionCoverage::Unsupported
                }
            }
            ShellTransport::Cmd | ShellTransport::Unknown => ExecutionCoverage::Unsupported,
        };
        let process_tree = match self.transport {
            ShellTransport::Zsh
            | ShellTransport::Bash
            | ShellTransport::Fish
            | ShellTransport::Pwsh
            | ShellTransport::Cmd => ExecutionCoverage::Observed,
            ShellTransport::Wsl | ShellTransport::Ssh | ShellTransport::Tmux => {
                ExecutionCoverage::Degraded
            }
            ShellTransport::Unknown => ExecutionCoverage::Unavailable,
        };
        let fs_cov = match self.transport {
            ShellTransport::Ssh | ShellTransport::Tmux | ShellTransport::Wsl => {
                ExecutionCoverage::Degraded
            }
            _ => ExecutionCoverage::Unsupported,
        };
        snap.update(
            CoverageDomain::CommandExec,
            command_exec,
            "interactive PTY transport coverage",
        );
        snap.update(
            CoverageDomain::ToolCall,
            ExecutionCoverage::Unsupported,
            "no active cooperative adapter attached to pane",
        );
        snap.update(
            CoverageDomain::FileSystem,
            fs_cov,
            "shell child filesystem calls outside host FS mediator",
        );
        snap.update(
            CoverageDomain::Network,
            ExecutionCoverage::Unsupported,
            "no host OS network isolation on interactive shell",
        );
        snap.update(
            CoverageDomain::ProcessTree,
            process_tree,
            "host process supervisor observation",
        );
        snap.update(
            CoverageDomain::CredentialAccess,
            ExecutionCoverage::Observed,
            "edda credential broker mediates host profile secrets",
        );
        snap
    }
}

impl Default for ShellCapabilityMatrix {
    fn default() -> Self {
        resolve_shell_capability_matrix(ShellTransport::Unknown, false, None)
    }
}

pub fn detect_shell_transport(
    program: &str,
    is_ssh: bool,
    is_tmux_gateway: bool,
) -> ShellTransport {
    if is_tmux_gateway {
        return ShellTransport::Tmux;
    }
    if is_ssh {
        return ShellTransport::Ssh;
    }
    let trimmed = program.trim();
    if crate::wsl::is_wsl_executable(trimmed) {
        return ShellTransport::Wsl;
    }
    let base = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let stem = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .unwrap_or(&base);
    match stem {
        "zsh" => ShellTransport::Zsh,
        "bash" => ShellTransport::Bash,
        "fish" => ShellTransport::Fish,
        "pwsh" | "powershell" => ShellTransport::Pwsh,
        "cmd" => ShellTransport::Cmd,
        "ssh" => ShellTransport::Ssh,
        "tmux" => ShellTransport::Tmux,
        _ => ShellTransport::Unknown,
    }
}

pub fn resolve_shell_capability_matrix(
    transport: ShellTransport,
    shell_integration_enabled: bool,
    inner_wsl_shell: Option<&str>,
) -> ShellCapabilityMatrix {
    match transport {
        ShellTransport::Zsh if shell_integration_enabled => ShellCapabilityMatrix {
            transport,
            shell_integration_enabled,
            osc133_prompt: TelemetryFidelity::Exact,
            osc133_preexec: TelemetryFidelity::Exact,
            command_text: TelemetryFidelity::Partial,
            osc7_cwd: TelemetryFidelity::Exact,
            can_prevent_command_exec: false,
            capability: ShellTelemetryCapability::TelemetryAndHook,
        },
        ShellTransport::Bash if shell_integration_enabled => ShellCapabilityMatrix {
            transport,
            shell_integration_enabled,
            osc133_prompt: TelemetryFidelity::Exact,
            osc133_preexec: TelemetryFidelity::Partial,
            command_text: TelemetryFidelity::Partial,
            osc7_cwd: TelemetryFidelity::Exact,
            can_prevent_command_exec: false,
            capability: ShellTelemetryCapability::TelemetryLimited,
        },
        ShellTransport::Fish if shell_integration_enabled => ShellCapabilityMatrix {
            transport,
            shell_integration_enabled,
            osc133_prompt: TelemetryFidelity::Exact,
            osc133_preexec: TelemetryFidelity::Exact,
            command_text: TelemetryFidelity::Exact,
            osc7_cwd: TelemetryFidelity::Exact,
            can_prevent_command_exec: false,
            capability: ShellTelemetryCapability::ObserveCommand,
        },
        ShellTransport::Pwsh if shell_integration_enabled => ShellCapabilityMatrix {
            transport,
            shell_integration_enabled,
            osc133_prompt: TelemetryFidelity::Exact,
            osc133_preexec: TelemetryFidelity::Partial,
            command_text: TelemetryFidelity::Partial,
            osc7_cwd: TelemetryFidelity::Exact,
            can_prevent_command_exec: false,
            capability: ShellTelemetryCapability::TelemetryLimited,
        },
        ShellTransport::Ssh => ShellCapabilityMatrix {
            transport,
            shell_integration_enabled: false,
            osc133_prompt: TelemetryFidelity::Partial,
            osc133_preexec: TelemetryFidelity::Partial,
            command_text: TelemetryFidelity::None,
            osc7_cwd: TelemetryFidelity::Partial,
            can_prevent_command_exec: false,
            capability: ShellTelemetryCapability::OpaqueRemote,
        },
        ShellTransport::Tmux => ShellCapabilityMatrix {
            transport,
            shell_integration_enabled: false,
            osc133_prompt: TelemetryFidelity::Partial,
            osc133_preexec: TelemetryFidelity::Partial,
            command_text: TelemetryFidelity::None,
            osc7_cwd: TelemetryFidelity::Partial,
            can_prevent_command_exec: false,
            capability: ShellTelemetryCapability::GatewayMultiplexed,
        },
        ShellTransport::Wsl => {
            let inner = inner_wsl_shell
                .map(|s| detect_shell_transport(s, false, false))
                .filter(|t| {
                    matches!(
                        t,
                        ShellTransport::Zsh
                            | ShellTransport::Bash
                            | ShellTransport::Fish
                            | ShellTransport::Pwsh
                    )
                });
            if let Some(inner_transport) = inner {
                let mut m = resolve_shell_capability_matrix(
                    inner_transport,
                    shell_integration_enabled,
                    None,
                );
                m.transport = ShellTransport::Wsl;
                m
            } else {
                ShellCapabilityMatrix {
                    transport: ShellTransport::Wsl,
                    shell_integration_enabled,
                    osc133_prompt: TelemetryFidelity::None,
                    osc133_preexec: TelemetryFidelity::None,
                    command_text: TelemetryFidelity::None,
                    osc7_cwd: if shell_integration_enabled {
                        TelemetryFidelity::Partial
                    } else {
                        TelemetryFidelity::None
                    },
                    can_prevent_command_exec: false,
                    capability: if shell_integration_enabled {
                        ShellTelemetryCapability::TelemetryLimited
                    } else {
                        ShellTelemetryCapability::None
                    },
                }
            }
        }
        ShellTransport::Zsh
        | ShellTransport::Bash
        | ShellTransport::Fish
        | ShellTransport::Pwsh
        | ShellTransport::Cmd
        | ShellTransport::Unknown => ShellCapabilityMatrix {
            transport,
            shell_integration_enabled,
            osc133_prompt: TelemetryFidelity::None,
            osc133_preexec: TelemetryFidelity::None,
            command_text: TelemetryFidelity::None,
            osc7_cwd: TelemetryFidelity::None,
            can_prevent_command_exec: false,
            capability: ShellTelemetryCapability::None,
        },
    }
}

pub fn shell_capability_matrix_for_program(
    program: &str,
    shell_integration_enabled: bool,
    is_ssh: bool,
    is_tmux_gateway: bool,
    inner_wsl_shell: Option<&str>,
) -> ShellCapabilityMatrix {
    let transport = detect_shell_transport(program, is_ssh, is_tmux_gateway);
    resolve_shell_capability_matrix(transport, shell_integration_enabled, inner_wsl_shell)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellLaunchPlan {
    pub program: String,
    pub args: Vec<String>,
    pub extra_env: Vec<(String, String)>,
}

/// Detects a supported shell kind from a program path or executable name.
pub fn detect_shell_kind(program: &str) -> Option<ShellKind> {
    let base = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    let base = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .unwrap_or(&base);
    match base {
        "zsh" => Some(ShellKind::Zsh),
        "bash" => Some(ShellKind::Bash),
        "fish" => Some(ShellKind::Fish),
        "pwsh" | "powershell" => Some(ShellKind::Pwsh),
        _ => None,
    }
}

/// Transient shell helpers should never replace the directory in a tab title.
pub(crate) fn is_shell_helper(name: &str) -> bool {
    let name = name.trim_start_matches('-');
    detect_shell_kind(name).is_some()
        || matches!(
            name.to_ascii_lowercase().as_str(),
            "sh" | "dash" | "cmd" | "cmd.exe" | "conhost.exe"
        )
}

/// Returns the minimal shell integration script for `shell` emitting `OSC 133` and `OSC 7`.
#[cfg(test)]
pub fn generate_script(shell: ShellKind) -> &'static str {
    match shell {
        ShellKind::Zsh => ZSH_SCRIPT,
        ShellKind::Bash => BASH_SCRIPT,
        ShellKind::Fish => FISH_SCRIPT,
        ShellKind::Pwsh => PWSH_SCRIPT,
    }
}

/// Prepares shell launch arguments and environment overrides for optional automatic shell
/// integration. When `enabled` is `false` or the shell is unsupported, returns `program` untouched.
pub fn prepare_shell_launch(
    program: &str,
    enabled: bool,
    cache_base: Option<&Path>,
) -> ShellLaunchPlan {
    let untouched = || ShellLaunchPlan {
        program: program.to_owned(),
        args: Vec::new(),
        extra_env: Vec::new(),
    };

    if !enabled {
        return untouched();
    }
    let Some(kind) = detect_shell_kind(program) else {
        return untouched();
    };
    let Some(base) = cache_base else {
        return untouched();
    };

    let root = base.join("shell-integration");
    match kind {
        ShellKind::Zsh => prepare_zsh(program, &root).unwrap_or_else(untouched),
        ShellKind::Bash => prepare_bash(program, &root).unwrap_or_else(untouched),
        ShellKind::Fish => prepare_fish(program, &root).unwrap_or_else(untouched),
        ShellKind::Pwsh => prepare_pwsh(program, &root).unwrap_or_else(untouched),
    }
}

pub(super) fn write_if_changed(path: &Path, content: &str) -> Result<(), String> {
    if std::fs::read_to_string(path).ok().as_deref() == Some(content) {
        return Ok(());
    }
    crate::platform::atomic_write(path, content.as_bytes())
}

fn prepare_zsh(program: &str, root: &Path) -> Option<ShellLaunchPlan> {
    let orig = std::env::var("ZDOTDIR").ok();
    prepare_zsh_with_orig(program, root, orig.as_deref())
}

pub(super) fn prepare_zsh_with_orig(
    program: &str,
    root: &Path,
    orig_zdotdir: Option<&str>,
) -> Option<ShellLaunchPlan> {
    let dir = root.join("zsh");
    std::fs::create_dir_all(&dir).ok()?;
    let edda_zsh = dir.join("edda.zsh");
    write_if_changed(&edda_zsh, ZSH_SCRIPT).ok()?;

    let escaped_dir = escape_single_quotes(&dir);
    let escaped_edda_zsh = escape_single_quotes(&edda_zsh);

    let zshenv = format!(
        "if [[ -n \"$EDDA_ORIG_ZDOTDIR\" && \"$EDDA_ORIG_ZDOTDIR\" != '{escaped_dir}' ]]; then\n  \
         [[ -f \"$EDDA_ORIG_ZDOTDIR/.zshenv\" ]] && source \"$EDDA_ORIG_ZDOTDIR/.zshenv\"\n\
         elif [[ -f \"$HOME/.zshenv\" ]]; then\n  \
         source \"$HOME/.zshenv\"\n\
         fi\n"
    );
    write_if_changed(&dir.join(".zshenv"), &zshenv).ok()?;

    let zshrc = format!(
        "if [[ -n \"$EDDA_ORIG_ZDOTDIR\" && \"$EDDA_ORIG_ZDOTDIR\" != '{escaped_dir}' ]]; then\n  \
         export ZDOTDIR=\"$EDDA_ORIG_ZDOTDIR\"\n  \
         [[ -f \"$ZDOTDIR/.zshrc\" ]] && source \"$ZDOTDIR/.zshrc\"\n\
         else\n  \
         unset ZDOTDIR\n  \
         [[ -f \"$HOME/.zshrc\" ]] && source \"$HOME/.zshrc\"\n\
         fi\n\
         [[ -f '{escaped_edda_zsh}' ]] && source '{escaped_edda_zsh}'\n"
    );
    write_if_changed(&dir.join(".zshrc"), &zshrc).ok()?;

    let mut extra_env = vec![("ZDOTDIR".to_owned(), dir.to_string_lossy().into_owned())];
    if let Some(orig) = orig_zdotdir
        && !orig.is_empty()
        && Path::new(orig) != dir
    {
        extra_env.push(("EDDA_ORIG_ZDOTDIR".to_owned(), orig.to_owned()));
    }

    Some(ShellLaunchPlan {
        program: program.to_owned(),
        args: Vec::new(),
        extra_env,
    })
}

fn prepare_bash(program: &str, root: &Path) -> Option<ShellLaunchPlan> {
    let dir = root.join("bash");
    std::fs::create_dir_all(&dir).ok()?;
    let edda_bash = dir.join("edda.bash");
    write_if_changed(&edda_bash, BASH_SCRIPT).ok()?;

    let rcfile = dir.join("edda-bashrc");
    let rc_content = format!(
        "[ -r /etc/bash.bashrc ] && . /etc/bash.bashrc\n\
         [ -r ~/.bashrc ] && . ~/.bashrc\n\
         . '{}'\n",
        escape_single_quotes(&edda_bash),
    );
    write_if_changed(&rcfile, &rc_content).ok()?;

    Some(ShellLaunchPlan {
        program: program.to_owned(),
        args: vec!["--rcfile".to_owned(), rcfile.to_string_lossy().into_owned()],
        extra_env: Vec::new(),
    })
}

fn prepare_fish(program: &str, root: &Path) -> Option<ShellLaunchPlan> {
    let dir = root.join("fish");
    std::fs::create_dir_all(&dir).ok()?;
    let edda_fish = dir.join("edda.fish");
    write_if_changed(&edda_fish, FISH_SCRIPT).ok()?;

    Some(ShellLaunchPlan {
        program: program.to_owned(),
        args: vec![
            "-C".to_owned(),
            format!("source '{}'", escape_single_quotes(&edda_fish)),
        ],
        extra_env: Vec::new(),
    })
}

fn prepare_pwsh(program: &str, root: &Path) -> Option<ShellLaunchPlan> {
    let dir = root.join("pwsh");
    std::fs::create_dir_all(&dir).ok()?;
    let edda_ps1 = dir.join("edda.ps1");
    write_if_changed(&edda_ps1, PWSH_SCRIPT).ok()?;

    let escaped = edda_ps1.to_string_lossy().replace('\'', "''");
    Some(ShellLaunchPlan {
        program: program.to_owned(),
        args: vec![
            "-NoExit".to_owned(),
            "-Command".to_owned(),
            format!(". '{escaped}'"),
        ],
        extra_env: Vec::new(),
    })
}

fn escape_single_quotes(path: &Path) -> String {
    path.to_string_lossy().replace('\'', "'\\''")
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Dedicated startup files keep hooks out of terminal input, history, and the
/// shared integration scripts. The hook runs in the interactive shell itself.
#[cfg(test)]
pub(crate) fn profile_shell(program: &str, integration: bool) -> Result<ShellLaunchPlan, String> {
    profile_shell_with(program, integration, None, None)
}

pub(crate) fn profile_shell_with(
    program: &str,
    integration: bool,
    orig_zdotdir: Option<&str>,
    startup: Option<&str>,
) -> Result<ShellLaunchPlan, String> {
    profile_shell_in(
        program,
        integration,
        crate::platform::cache_dir().as_deref(),
        orig_zdotdir,
        startup,
    )
}

pub(super) fn profile_shell_in(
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

const ZSH_SCRIPT: &str = r#"[[ -n "$EDDA_SHELL_INTEGRATION_LOADED" ]] && return
EDDA_SHELL_INTEGRATION_LOADED=1
autoload -Uz add-zsh-hook
__edda_osc7() {
  emulate -L zsh
  local LC_ALL=C str="$PWD" out="" i ch hex
  for (( i = 1; i <= ${#str}; i++ )); do
    ch="$str[i]"
    case "$ch" in
      [a-zA-Z0-9._~/-]) out+="$ch" ;;
      *) printf -v hex '%%%02X' "'$ch"; out+="$hex" ;;
    esac
  done
  printf '\033]7;file://%s%s\007' "${HOST:-localhost}" "$out"
}
__edda_precmd() {
  local code=$?
  if [[ -n "$__edda_cmd_running" ]]; then
    unset __edda_cmd_running
    printf '\033]133;D;%s\007' "$code"
  fi
  __edda_osc7
  printf '\033]133;A\007'
  return $code
}
__edda_preexec() {
  __edda_cmd_running=1
  printf '\033]133;C\007'
}
add-zsh-hook preexec __edda_preexec
precmd_functions=(__edda_precmd "${(@)precmd_functions:#__edda_precmd}")
PS1="${PS1}%{"$'\033]133;B\007'"%}"
"#;

const BASH_SCRIPT: &str = r#"[[ -n "$EDDA_SHELL_INTEGRATION_LOADED" ]] && return
EDDA_SHELL_INTEGRATION_LOADED=1
__edda_osc7() {
  local LC_ALL=C str="$PWD" out="" i ch hex
  for (( i = 0; i < ${#str}; i++ )); do
    ch="${str:i:1}"
    case "$ch" in
      [a-zA-Z0-9._~/-]) out+="$ch" ;;
      *) printf -v hex '%%%02X' "'$ch"; out+="$hex" ;;
    esac
  done
  printf '\033]7;file://%s%s\007' "${HOSTNAME:-localhost}" "$out"
}
__edda_capture_status() {
  __edda_last_status=$?
  return "$__edda_last_status"
}
__edda_prompt_cmd() {
  local code="${__edda_last_status:-$?}"
  if [[ -n "$__edda_cmd_running" ]]; then
    unset __edda_cmd_running
    printf '\033]133;D;%s\007' "$code"
  fi
  __edda_osc7
  printf '\033]133;A\007'
  __edda_in_prompt=1
}
__edda_preexec() {
  if [[ -n "$__edda_in_prompt" ]]; then
    if [[ "$BASH_COMMAND" == "__edda_capture_status"* || "$BASH_COMMAND" == "__edda_prompt_cmd"* ]]; then
      unset __edda_in_prompt
      return
    fi
    unset __edda_in_prompt
    __edda_cmd_running=1
    printf '\033]133;C\007'
  fi
}
trap '__edda_preexec' DEBUG
if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
  PROMPT_COMMAND=(__edda_capture_status "${PROMPT_COMMAND[@]}" __edda_prompt_cmd)
elif [[ -n "$PROMPT_COMMAND" ]]; then
  __edda_orig_prompt_cmd="$PROMPT_COMMAND"
  PROMPT_COMMAND='__edda_capture_status; eval "$__edda_orig_prompt_cmd"; __edda_prompt_cmd'
else
  PROMPT_COMMAND='__edda_capture_status; __edda_prompt_cmd'
fi
PS1="${PS1}\[\033]133;B\007\]"
"#;

const FISH_SCRIPT: &str = r#"if not set -q EDDA_SHELL_INTEGRATION_LOADED
    set -g EDDA_SHELL_INTEGRATION_LOADED 1
    function __edda_osc7
        set -l encoded (string replace -ai '%2f' '/' -- (string escape --style=url -- "$PWD"))
        printf '\033]7;file://%s%s\007' (hostname) "$encoded"
    end
    function __edda_fish_prompt --on-event fish_prompt
        set -l code $status
        if set -q __edda_cmd_running
            set -e __edda_cmd_running
            printf '\033]133;D;%s\007' $code
        end
        __edda_osc7
        printf '\033]133;A\007'
        printf '\033]133;B\007'
    end
    function __edda_fish_preexec --on-event fish_preexec
        set -g __edda_cmd_running 1
        printf '\033]133;C\007'
    end
end
"#;

const PWSH_SCRIPT: &str = r#"if (-not $global:EDDA_SHELL_INTEGRATION_LOADED) {
    $global:EDDA_SHELL_INTEGRATION_LOADED = $true
    if (-not (Test-Path Variable:Global:__eddaOrigPrompt)) {
        $global:__eddaOrigPrompt = $function:prompt
    }
    if (Get-Command PSConsoleHostReadLine -ErrorAction SilentlyContinue) {
        if (-not (Test-Path Variable:Global:__eddaOrigReadLine)) {
            $global:__eddaOrigReadLine = $function:PSConsoleHostReadLine
            function global:PSConsoleHostReadLine {
                $line = & $global:__eddaOrigReadLine
                $esc = [char]27
                $bel = [char]7
                $global:__eddaCmdRunning = $true
                [Console]::Write("$esc]133;C$bel")
                return $line
            }
        }
    }
    function global:prompt {
        $code = $LASTEXITCODE
        $esc = [char]27
        $bel = [char]7
        if ($global:__eddaCmdRunning) {
            $global:__eddaCmdRunning = $false
            [Console]::Write("$esc]133;D;$code$bel")
        }
        $cwdPath = ($ExecutionContext.SessionState.Path.CurrentFileSystemLocation.Path -replace '\\', '/')
        if ($cwdPath -match '^[A-Za-z]:') { $cwdPath = "/$cwdPath" }
        $encodedPath = ($cwdPath.Split('/') | ForEach-Object {
            if ($_ -match '^[A-Za-z]:$') { $_ } else { [System.Uri]::EscapeDataString($_) }
        }) -join '/'
        $hostName = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { [System.Net.Dns]::GetHostName() }
        [Console]::Write("$esc]7;file://$hostName$encodedPath$bel")
        [Console]::Write("$esc]133;A$bel")
        $out = & $global:__eddaOrigPrompt
        return "$out$esc]133;B$bel"
    }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_titles_ignore_shell_helpers() {
        for name in [
            "-zsh",
            "sh",
            "PowerShell.EXE",
            "pwsh.exe",
            "cmd.exe",
            "conhost.exe",
        ] {
            assert!(is_shell_helper(name));
        }
        assert!(!is_shell_helper("codex.exe"));
    }

    #[test]
    fn detects_shells_and_generates_osc_scripts() {
        assert_eq!(detect_shell_kind("/bin/zsh"), Some(ShellKind::Zsh));
        assert_eq!(detect_shell_kind("/usr/bin/bash"), Some(ShellKind::Bash));
        assert_eq!(
            detect_shell_kind("/opt/homebrew/bin/fish"),
            Some(ShellKind::Fish)
        );
        assert_eq!(detect_shell_kind("pwsh.exe"), Some(ShellKind::Pwsh));
        assert_eq!(detect_shell_kind("powershell.exe"), Some(ShellKind::Pwsh));
        assert_eq!(detect_shell_kind("cmd.exe"), None);

        for kind in [
            ShellKind::Zsh,
            ShellKind::Bash,
            ShellKind::Fish,
            ShellKind::Pwsh,
        ] {
            let script = generate_script(kind);
            assert!(script.contains("EDDA_SHELL_INTEGRATION_LOADED"));
            assert!(!script.contains("export EDDA_SHELL_INTEGRATION_LOADED"));
            assert!(!script.contains("set -gx EDDA_SHELL_INTEGRATION_LOADED"));
            assert!(!script.contains("$env:EDDA_SHELL_INTEGRATION_LOADED"));
            assert!(script.contains("133;A"));
            assert!(script.contains("133;B"));
            assert!(script.contains("133;C"));
            assert!(script.contains("133;D"));
            assert!(script.contains("7;file://"));
        }

        // Regression: zsh must use ANSI-C quoting for ESC/BEL in PS1, not literal \033.
        let zsh = generate_script(ShellKind::Zsh);
        assert!(zsh.contains(r#"$'\033]133;B\007'"#));
        assert!(!zsh.contains(r#"%{\033]133;B\007%}"#));

        // Regression: fish must guard with `if not set -q` and never `exit 0`.
        let fish = generate_script(ShellKind::Fish);
        assert!(fish.contains("if not set -q EDDA_SHELL_INTEGRATION_LOADED"));
        assert!(!fish.contains("exit 0"));

        // Regression: bash must capture exit status before user PROMPT_COMMAND and run __edda_prompt_cmd last.
        let bash = generate_script(ShellKind::Bash);
        assert!(bash.contains("__edda_capture_status"));
        assert!(bash.contains("__edda_orig_prompt_cmd"));
        assert!(bash.contains(
            r#"__edda_capture_status; eval "$__edda_orig_prompt_cmd"; __edda_prompt_cmd"#
        ));
        assert!(generate_script(ShellKind::Pwsh).contains("EscapeDataString"));
    }

    #[cfg(unix)]
    #[test]
    fn bash_and_zsh_scripts_pass_syntax_and_osc7_encoding() {
        let tmp = std::env::temp_dir().join(format!("edda-si-syntax-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let special_dir = tmp.join("a b%#?dir");
        std::fs::create_dir_all(&special_dir).unwrap();

        if std::process::Command::new("bash")
            .arg("--version")
            .output()
            .is_ok()
        {
            let bash_file = tmp.join("edda.bash");
            std::fs::write(&bash_file, generate_script(ShellKind::Bash)).unwrap();
            let syntax = std::process::Command::new("bash")
                .arg("-n")
                .arg(&bash_file)
                .status()
                .unwrap();
            assert!(syntax.success());

            let out = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!(
                    "PROMPT_COMMAND='true'; source '{}'; cd '{}'; __edda_osc7; echo \"|ENV=$(printenv EDDA_SHELL_INTEGRATION_LOADED || true)|\"",
                    bash_file.display(),
                    special_dir.display()
                ))
                .output()
                .unwrap();
            assert!(out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("a%20b%25%23%3Fdir"),
                "bash stdout: {stdout}"
            );
            assert!(
                stdout.contains("|ENV=|"),
                "guard must not be exported: {stdout}"
            );
        }

        if std::process::Command::new("zsh")
            .arg("--version")
            .output()
            .is_ok()
        {
            let zsh_file = tmp.join("edda.zsh");
            std::fs::write(&zsh_file, generate_script(ShellKind::Zsh)).unwrap();
            let syntax = std::process::Command::new("zsh")
                .arg("-n")
                .arg(&zsh_file)
                .status()
                .unwrap();
            assert!(syntax.success());

            let out = std::process::Command::new("zsh")
                .arg("-c")
                .arg(format!(
                    "PS1='> '; source '{}'; cd '{}'; __edda_osc7; print -r -- \"|$PS1|ENV=$(printenv EDDA_SHELL_INTEGRATION_LOADED || true)|\"",
                    zsh_file.display(),
                    special_dir.display()
                ))
                .output()
                .unwrap();
            assert!(out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("a%20b%25%23%3Fdir"), "zsh stdout: {stdout}");
            assert!(
                stdout.contains("\x1b]133;B\x07"),
                "zsh PS1 must contain real ESC/BEL: {stdout}"
            );
            assert!(
                !stdout.contains(r"\033]133;B"),
                "zsh PS1 must not contain literal \\033"
            );
            assert!(
                stdout.contains("|ENV=|"),
                "guard must not be exported: {stdout}"
            );

            // Regression: __edda_precmd must run BEFORE Starship/p10k precmd hooks and preserve $?
            let hook_out = std::process::Command::new("zsh")
                .arg("-c")
                .arg(format!(
                    "fake_starship() {{ print -r -- \"|STARSHIP=$?|\"; true; }}; \
                     precmd_functions=(fake_starship); \
                     source '{}'; \
                     __edda_preexec; \
                     (exit 2); \
                     for fn in \"${{precmd_functions[@]}}\"; do \"$fn\"; done",
                    zsh_file.display()
                ))
                .output()
                .unwrap();
            assert!(hook_out.status.success());
            let hook_stdout = String::from_utf8_lossy(&hook_out.stdout);
            assert!(
                hook_stdout.contains("\x1b]133;D;2\x07"),
                "edda must capture exit 2 before starship: {hook_stdout}"
            );
            assert!(
                hook_stdout.contains("|STARSHIP=2|"),
                "edda must preserve $? for starship: {hook_stdout}"
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn disabled_shell_integration_makes_zero_modifications() {
        let tmp = std::env::temp_dir().join(format!("edda-si-off-{}", std::process::id()));
        let plan = prepare_shell_launch("/bin/zsh", false, Some(&tmp));
        assert_eq!(plan.program, "/bin/zsh");
        assert!(plan.args.is_empty());
        assert!(plan.extra_env.is_empty());
        assert!(!tmp.exists());
    }

    #[test]
    fn enabled_shell_integration_creates_scripts_for_all_shells() {
        let tmp = std::env::temp_dir().join(format!("edda-si-on-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);

        let zsh = prepare_shell_launch("/bin/zsh", true, Some(&tmp));
        assert!(zsh.extra_env.iter().any(|(k, _)| k == "ZDOTDIR"));
        assert!(tmp.join("shell-integration/zsh/.zshrc").is_file());
        assert!(tmp.join("shell-integration/zsh/edda.zsh").is_file());

        let bash = prepare_shell_launch("/bin/bash", true, Some(&tmp));
        assert_eq!(bash.args.first().map(String::as_str), Some("--rcfile"));
        assert!(tmp.join("shell-integration/bash/edda-bashrc").is_file());

        let fish = prepare_shell_launch("fish", true, Some(&tmp));
        assert_eq!(fish.args.first().map(String::as_str), Some("-C"));
        assert!(tmp.join("shell-integration/fish/edda.fish").is_file());

        let pwsh = prepare_shell_launch("pwsh.exe", true, Some(&tmp));
        assert_eq!(pwsh.args.first().map(String::as_str), Some("-NoExit"));
        assert!(tmp.join("shell-integration/pwsh/edda.ps1").is_file());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn profile_shell_generates_plans_for_all_five_shells() {
        let tmp = std::env::temp_dir().join(format!("edda-ps-all-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);

        // 1. Zsh (with and without integration)
        let zsh_plain =
            profile_shell_in("/bin/zsh", false, Some(&tmp), Some("/tmp/orig-zdot"), None).unwrap();
        let zsh_dir = tmp.join("profile-init/plain/zsh");
        assert!(
            zsh_plain
                .extra_env
                .contains(&("ZDOTDIR".into(), zsh_dir.to_string_lossy().into_owned()))
        );
        assert!(
            zsh_plain
                .extra_env
                .contains(&("EDDA_ORIG_ZDOTDIR".into(), "/tmp/orig-zdot".into()))
        );
        let zshenv = std::fs::read_to_string(zsh_dir.join(".zshenv")).unwrap();
        let zshrc = std::fs::read_to_string(zsh_dir.join(".zshrc")).unwrap();
        assert!(zshenv.contains("!= '"));
        assert!(zshrc.contains("unset EDDA_ORIG_ZDOTDIR"));
        assert!(zshrc.contains("unset EDDA_PROFILE_INIT"));
        assert!(!zshrc.contains("EDDA_SHELL_INTEGRATION_LOADED"));

        let zsh_int = profile_shell_in("/bin/zsh", true, Some(&tmp), None, None).unwrap();
        assert!(zsh_int.extra_env.iter().any(|(k, _)| k == "ZDOTDIR"));
        let zshrc_int =
            std::fs::read_to_string(tmp.join("profile-init/integrated/zsh/.zshrc")).unwrap();
        assert!(zshrc_int.contains("EDDA_SHELL_INTEGRATION_LOADED"));

        // 2. Bash (includes /etc/bash.bashrc before ~/.bashrc)
        let bash = profile_shell_in("/bin/bash", true, Some(&tmp), None, None).unwrap();
        assert_eq!(bash.args.first().map(String::as_str), Some("--rcfile"));
        let bashrc =
            std::fs::read_to_string(tmp.join("profile-init/integrated/bash/bashrc")).unwrap();
        let etc_pos = bashrc.find("/etc/bash.bashrc").unwrap();
        let user_pos = bashrc.find("~/.bashrc").unwrap();
        let init_pos = bashrc.find("EDDA_PROFILE_INIT").unwrap();
        let int_pos = bashrc.find("EDDA_SHELL_INTEGRATION_LOADED").unwrap();
        assert!(etc_pos < user_pos && user_pos < init_pos && init_pos < int_pos);

        // 3. Fish
        let fish = profile_shell_in("fish", true, Some(&tmp), None, None).unwrap();
        assert!(
            fish.args
                .windows(2)
                .any(|w| w[0] == "-C" && w[1].contains("edda.fish"))
        );
        assert!(
            fish.args
                .windows(2)
                .any(|w| w[0] == "-C" && w[1].contains("set -e EDDA_PROFILE_INIT"))
        );

        // 4. Pwsh (hook runs BEFORE edda.ps1 so custom prompt functions stay wrapped)
        let pwsh_plain = profile_shell_in("pwsh.exe", false, Some(&tmp), None, None).unwrap();
        assert_eq!(pwsh_plain.args[0], "-NoExit");
        assert_eq!(pwsh_plain.args[1], "-Command");
        assert!(pwsh_plain.args[2].contains("Remove-Item Env:EDDA_PROFILE_INIT"));
        assert!(!pwsh_plain.args[2].contains("edda.ps1"));

        let pwsh_int = profile_shell_in("pwsh.exe", true, Some(&tmp), None, None).unwrap();
        let cmd = &pwsh_int.args[2];
        let hook_idx = cmd.find("Remove-Item Env:EDDA_PROFILE_INIT").unwrap();
        let ps1_idx = cmd.find("edda.ps1").unwrap();
        assert!(
            hook_idx < ps1_idx,
            "pwsh hook must execute before edda.ps1 OSC 133 wrapper: {cmd}"
        );

        // 5. cmd.exe (multiline startup + fallback clearing EDDA_PROFILE_INIT)
        let cmd_multiline = profile_shell_in(
            r"C:\Windows\System32\cmd.exe",
            false,
            Some(&tmp),
            None,
            Some("echo line1\necho line2"),
        )
        .unwrap();
        assert_eq!(cmd_multiline.args.len(), 3);
        assert_eq!(cmd_multiline.args[0], "/K");
        assert_eq!(cmd_multiline.args[1], "@call");
        let cmd_path = &cmd_multiline.args[2];
        let cmd_body = std::fs::read_to_string(cmd_path).unwrap();
        assert!(cmd_body.contains("@set \"EDDA_PROFILE_INIT=\""));
        assert!(cmd_body.contains("echo line1\r\necho line2"));

        let cmd_fallback = profile_shell_in("cmd.exe", false, Some(&tmp), None, None).unwrap();
        assert_eq!(cmd_fallback.args.len(), 3);
        assert_eq!(cmd_fallback.args[0], "/K");
        assert_eq!(cmd_fallback.args[1], "@call");
        let fallback_path = &cmd_fallback.args[2];
        let fallback_body = std::fs::read_to_string(fallback_path).unwrap();
        assert!(fallback_body.contains("@set \"EDDA_PROFILE_INIT=\""));
        assert!(fallback_body.contains("%__edda_init%"));

        // 6. Unsupported shell returns Err
        assert!(profile_shell_in("tcsh", false, Some(&tmp), None, None).is_err());
        assert!(profile_shell("tcsh", false).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn profile_shell_zsh_guards_against_self_zdotdir_recursion() {
        let tmp = std::env::temp_dir().join(format!("edda-ps-zdot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let self_dir = tmp.join("profile-init/plain/zsh");
        let self_dir_str = self_dir.to_string_lossy().into_owned();

        let plan =
            profile_shell_in("/bin/zsh", false, Some(&tmp), Some(&self_dir_str), None).unwrap();
        // EDDA_ORIG_ZDOTDIR must NOT be set back to `self_dir`.
        assert!(
            plan.extra_env
                .contains(&("EDDA_ORIG_ZDOTDIR".into(), String::new()))
        );
        assert!(
            !plan
                .extra_env
                .iter()
                .any(|(k, v)| k == "EDDA_ORIG_ZDOTDIR" && v == &self_dir_str)
        );

        #[cfg(unix)]
        if std::process::Command::new("zsh")
            .arg("--version")
            .output()
            .is_ok()
        {
            // Syntax check generated files.
            for file in [self_dir.join(".zshenv"), self_dir.join(".zshrc")] {
                let status = std::process::Command::new("zsh")
                    .arg("-n")
                    .arg(&file)
                    .status()
                    .unwrap();
                assert!(status.success(), "zsh -n failed for {}", file.display());
            }
            // Even if BOTH ZDOTDIR and EDDA_ORIG_ZDOTDIR point to `self_dir`, zsh must not recurse.
            let out = std::process::Command::new("zsh")
                .env("HOME", &tmp)
                .env("ZDOTDIR", &self_dir)
                .env("EDDA_ORIG_ZDOTDIR", &self_dir)
                .env("EDDA_PROFILE_INIT", "echo OK_NO_RECURSION")
                .args(["-i", "-c", "true"])
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                !stderr.contains("recursion limit") && !stderr.contains("job table full"),
                "zsh recursed: stderr={stderr}"
            );
            assert!(out.status.success(), "zsh failed: stderr={stderr}");
            assert!(stdout.contains("OK_NO_RECURSION"), "stdout={stdout}");
        }

        #[cfg(unix)]
        if std::process::Command::new("bash")
            .arg("--version")
            .output()
            .is_ok()
        {
            let _ = profile_shell_in("/bin/bash", true, Some(&tmp), None, None).unwrap();
            let syntax = std::process::Command::new("bash")
                .arg("-n")
                .arg(tmp.join("profile-init/integrated/bash/bashrc"))
                .status()
                .unwrap();
            assert!(syntax.success());
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn shell_capability_matrix_never_claims_preexec_blocking_across_all_transports() {
        let all_transports = [
            ShellTransport::Zsh,
            ShellTransport::Bash,
            ShellTransport::Fish,
            ShellTransport::Pwsh,
            ShellTransport::Cmd,
            ShellTransport::Ssh,
            ShellTransport::Wsl,
            ShellTransport::Tmux,
            ShellTransport::Unknown,
        ];
        for transport in all_transports {
            for si in [false, true] {
                let m = resolve_shell_capability_matrix(transport, si, None);
                assert!(
                    !m.can_prevent_command_exec,
                    "transport {:?} (si={si}) must honestly report can_prevent_command_exec=false",
                    transport
                );
            }
        }
        assert_eq!(
            resolve_shell_capability_matrix(ShellTransport::Zsh, true, None).osc133_preexec,
            TelemetryFidelity::Exact
        );
        assert_eq!(
            resolve_shell_capability_matrix(ShellTransport::Cmd, true, None).osc133_preexec,
            TelemetryFidelity::None
        );
        assert_eq!(
            resolve_shell_capability_matrix(ShellTransport::Ssh, true, None).capability,
            ShellTelemetryCapability::OpaqueRemote
        );
        assert_eq!(
            resolve_shell_capability_matrix(ShellTransport::Tmux, true, None).capability,
            ShellTelemetryCapability::GatewayMultiplexed
        );
        assert_eq!(
            shell_capability_matrix_for_program("/usr/bin/zsh", true, false, false, None).transport,
            ShellTransport::Zsh
        );
    }
}
