//! Optional automatic shell integration (`zsh`, `bash`, `fish`, `pwsh`) emitting OSC 133 + OSC 7,
//! plus the honest cross-platform shell telemetry capability matrix.

use std::path::Path;

use edda_plugin_host::ShellTelemetryCapability;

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
    ) -> edda_security_core::execution::SessionCoverageSnapshot {
        use edda_security_core::execution::{
            CoverageDomain, ExecutionCoverage, SessionCoverageSnapshot,
        };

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
    if edda_platform::wsl::is_wsl_executable(trimmed) {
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
pub fn is_shell_helper(name: &str) -> bool {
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
    edda_platform::atomic_write(path, content.as_bytes())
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
mod profile;
mod scripts;
#[cfg(test)]
use profile::profile_shell;
#[cfg(test)]
use profile::profile_shell_in;
pub use profile::profile_shell_with;
use scripts::*;
#[cfg(test)]
mod tests;
