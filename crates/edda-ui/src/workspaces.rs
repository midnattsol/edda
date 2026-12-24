//! Named project workspaces defined in `config.toml` (`[workspaces.<name>]`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use edda::policy::ResolvedPolicyOutcome;

use crate::config::{EddaConfig, PolicyResolutionContext, SandboxConfig, ScopedPolicyConfig};
use crate::pane::SplitAxis;
use crate::theme::TAB_GROUP_COLOR_COUNT;

const DEFAULT_RATIO: f32 = 0.5;
const MIN_RATIO: f32 = 0.15;
const MAX_RATIO: f32 = 0.85;

fn default_ratio() -> f32 {
    DEFAULT_RATIO
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceSplitAxis {
    Horizontal,
    Vertical,
}

impl From<WorkspaceSplitAxis> for SplitAxis {
    fn from(axis: WorkspaceSplitAxis) -> Self {
        match axis {
            WorkspaceSplitAxis::Horizontal => Self::Horizontal,
            WorkspaceSplitAxis::Vertical => Self::Vertical,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WorkspacePaneConfig {
    pub cwd: Option<String>,
    pub command: Option<String>,
    pub focus: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum WorkspaceLayoutNode {
    Leaf {
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        command: Option<String>,
        #[serde(default)]
        focus: bool,
    },
    Split {
        axis: WorkspaceSplitAxis,
        #[serde(default = "default_ratio")]
        ratio: f32,
        first: Box<WorkspaceLayoutNode>,
        second: Box<WorkspaceLayoutNode>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WorkspaceTabConfig {
    pub profile: Option<String>,
    pub title: Option<String>,
    pub group: Option<String>,
    pub color: Option<u8>,
    pub protected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<ScopedPolicyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxConfig>,
    pub cwd: Option<String>,
    pub command: Option<String>,
    pub split: Option<WorkspaceSplitAxis>,
    pub ratio: Option<f32>,
    pub panes: Vec<WorkspacePaneConfig>,
    pub layout: Option<WorkspaceLayoutNode>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WorkspaceConfig {
    pub root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<ScopedPolicyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxConfig>,
    pub tabs: Vec<WorkspaceTabConfig>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedWorkspace {
    pub name: String,
    pub policy: Option<ScopedPolicyConfig>,
    pub sandbox: Option<SandboxConfig>,
    pub tabs: Vec<ResolvedWorkspaceTab>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedWorkspaceTab {
    pub profile: Option<String>,
    pub title: Option<String>,
    pub group: Option<String>,
    pub color_idx: Option<u8>,
    pub protected: Option<bool>,
    pub policy: Option<ScopedPolicyConfig>,
    pub sandbox: Option<SandboxConfig>,
    pub effective_policy: ResolvedPolicyOutcome,
    pub effective_sandbox: SandboxConfig,
    pub root: ResolvedWorkspaceNode,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ResolvedWorkspaceNode {
    Leaf {
        cwd: PathBuf,
        command: Option<String>,
        focus: bool,
    },
    Split {
        axis: SplitAxis,
        ratio: f32,
        first: Box<Self>,
        second: Box<Self>,
    },
}

pub fn expand_workspace_path(raw: &str, base: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return base.to_path_buf();
    }
    if trimmed == "~" {
        return crate::platform::home_dir().unwrap_or_else(|| base.to_path_buf());
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        return crate::platform::home_dir().map_or_else(|| base.join(rest), |h| h.join(rest));
    }
    let path = PathBuf::from(trimmed);
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

fn clean_opt(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn clamp_ratio(r: f32) -> f32 {
    if r.is_finite() {
        r.clamp(MIN_RATIO, MAX_RATIO)
    } else {
        DEFAULT_RATIO
    }
}

fn resolve_layout_node(node: &WorkspaceLayoutNode, base_cwd: &Path) -> ResolvedWorkspaceNode {
    match node {
        WorkspaceLayoutNode::Leaf {
            cwd,
            command,
            focus,
        } => ResolvedWorkspaceNode::Leaf {
            cwd: cwd.as_deref().map_or_else(
                || base_cwd.to_path_buf(),
                |c| expand_workspace_path(c, base_cwd),
            ),
            command: clean_opt(command.as_deref()),
            focus: *focus,
        },
        WorkspaceLayoutNode::Split {
            axis,
            ratio,
            first,
            second,
        } => ResolvedWorkspaceNode::Split {
            axis: (*axis).into(),
            ratio: clamp_ratio(*ratio),
            first: Box::new(resolve_layout_node(first, base_cwd)),
            second: Box::new(resolve_layout_node(second, base_cwd)),
        },
    }
}

fn build_panes_tree(
    panes: &[WorkspacePaneConfig],
    axis: SplitAxis,
    explicit_ratio: Option<f32>,
    base_cwd: &Path,
) -> ResolvedWorkspaceNode {
    let first_cfg = &panes[0];
    let first_leaf = ResolvedWorkspaceNode::Leaf {
        cwd: first_cfg.cwd.as_deref().map_or_else(
            || base_cwd.to_path_buf(),
            |c| expand_workspace_path(c, base_cwd),
        ),
        command: clean_opt(first_cfg.command.as_deref()),
        focus: first_cfg.focus,
    };
    if panes.len() == 1 {
        return first_leaf;
    }
    let ratio = explicit_ratio
        .map(clamp_ratio)
        .unwrap_or_else(|| clamp_ratio(1.0 / panes.len() as f32));
    ResolvedWorkspaceNode::Split {
        axis,
        ratio,
        first: Box::new(first_leaf),
        second: Box::new(build_panes_tree(
            &panes[1..],
            axis,
            explicit_ratio,
            base_cwd,
        )),
    }
}

pub fn resolve_workspace_plan(
    config: &EddaConfig,
    name: &str,
    fallback_dir: &Path,
) -> Result<ResolvedWorkspace, String> {
    let Some(ws) = config.workspaces.get(name) else {
        if config.workspaces.is_empty() {
            return Err(format!(
                "workspace '{name}' not found (no workspaces configured in config.toml)"
            ));
        }
        let available: Vec<&str> = config.workspaces.keys().map(String::as_str).collect();
        return Err(format!(
            "workspace '{name}' not found (available: {})",
            available.join(", ")
        ));
    };
    if ws.tabs.is_empty() {
        return Err(format!("workspace '{name}' has no tabs configured"));
    }

    for tab in &ws.tabs {
        if let Some(id) = &tab.profile
            && !config.profiles.contains_key(id)
        {
            return Err(format!("unknown profile '{id}' in workspace '{name}'"));
        }
    }
    let ws_root = ws.root.as_deref().map_or_else(
        || fallback_dir.to_path_buf(),
        |r| expand_workspace_path(r, fallback_dir),
    );
    let tabs = ws
        .tabs
        .iter()
        .map(|tab| {
            let tab_cwd = tab
                .cwd
                .as_deref()
                .map_or_else(|| ws_root.clone(), |c| expand_workspace_path(c, &ws_root));
            let root = if let Some(layout) = &tab.layout {
                resolve_layout_node(layout, &tab_cwd)
            } else if !tab.panes.is_empty() {
                build_panes_tree(
                    &tab.panes,
                    tab.split.map_or(SplitAxis::Horizontal, Into::into),
                    tab.ratio,
                    &tab_cwd,
                )
            } else {
                ResolvedWorkspaceNode::Leaf {
                    cwd: tab_cwd,
                    command: clean_opt(tab.command.as_deref()),
                    focus: true,
                }
            };
            let effective_policy = config.resolve_scoped_policy(&PolicyResolutionContext {
                workspace: Some(name),
                profile: tab.profile.as_deref(),
                group: clean_opt(tab.group.as_deref()).as_deref(),
                tab_policy: tab.policy.as_ref(),
                ..Default::default()
            });
            let effective_sandbox = config.effective_sandbox(
                Some(name),
                tab.profile.as_deref(),
                clean_opt(tab.group.as_deref()).as_deref(),
                tab.sandbox.as_ref(),
            );
            ResolvedWorkspaceTab {
                profile: tab.profile.clone(),
                title: clean_opt(tab.title.as_deref()),
                group: clean_opt(tab.group.as_deref()),
                color_idx: tab.color.map(|c| c % TAB_GROUP_COLOR_COUNT),
                protected: tab.protected,
                policy: tab.policy.clone(),
                sandbox: tab.sandbox.clone(),
                effective_policy,
                effective_sandbox,
                root,
            }
        })
        .collect();

    Ok(ResolvedWorkspace {
        name: name.to_owned(),
        policy: ws.policy.clone(),
        sandbox: ws.sandbox.clone(),
        tabs,
    })
}

pub fn workspace_command_args(shell: &str, cmd: &str) -> (String, Vec<String>) {
    let (program, mut prefix) = crate::wsl::parse_shell_spec(shell);
    if crate::wsl::is_wsl_executable(&program) {
        prefix.extend(["--exec".into(), "bash".into(), "-lc".into(), cmd.into()]);
        return (program, prefix);
    }
    let shell = program.as_str();
    let base = shell
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(shell)
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    let args = match stem {
        "cmd" => vec!["/C".to_owned(), cmd.to_owned()],
        "pwsh" | "powershell" => vec!["-Command".to_owned(), cmd.to_owned()],
        _ => vec!["-lc".to_owned(), cmd.to_owned()],
    };
    prefix.extend(args);
    (program, prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_workspace_toml_with_tabs_groups_splits_and_commands() {
        let raw = "\
[workspaces.api]\nroot = \"/opt/my-api\"\n\
[[workspaces.api.tabs]]\ntitle = \"Server\"\ngroup = \"Backend\"\ncolor = 2\nsplit = \"horizontal\"\nratio = 0.6\n\
  [[workspaces.api.tabs.panes]]\n  cwd = \"services/auth\"\n  command = \"cargo run\"\n  focus = true\n\
  [[workspaces.api.tabs.panes]]\n  cwd = \"services/db\"\n  command = \"psql\"\n\
[[workspaces.api.tabs]]\ntitle = \"Logs\"\ncommand = \"tail -f app.log\"\n";
        let cfg: EddaConfig = toml::from_str(raw).expect("valid workspace toml");
        let plan = resolve_workspace_plan(&cfg, "api", Path::new("/tmp")).expect("resolved");
        assert_eq!((plan.name.as_str(), plan.tabs.len()), ("api", 2));
        assert_eq!(
            (
                plan.tabs[0].title.as_deref(),
                plan.tabs[0].group.as_deref(),
                plan.tabs[0].color_idx
            ),
            (Some("Server"), Some("Backend"), Some(2))
        );
        match &plan.tabs[0].root {
            ResolvedWorkspaceNode::Split {
                axis,
                ratio,
                first,
                second,
            } => {
                assert_eq!(*axis, SplitAxis::Horizontal);
                assert!((*ratio - 0.6).abs() < 1e-6);
                assert_eq!(
                    **first,
                    ResolvedWorkspaceNode::Leaf {
                        cwd: PathBuf::from("/opt/my-api/services/auth"),
                        command: Some("cargo run".into()),
                        focus: true
                    }
                );
                assert_eq!(
                    **second,
                    ResolvedWorkspaceNode::Leaf {
                        cwd: PathBuf::from("/opt/my-api/services/db"),
                        command: Some("psql".into()),
                        focus: false
                    }
                );
            }
            _ => panic!("expected split root"),
        }
        assert_eq!(
            plan.tabs[1].root,
            ResolvedWorkspaceNode::Leaf {
                cwd: PathBuf::from("/opt/my-api"),
                command: Some("tail -f app.log".into()),
                focus: true
            }
        );
    }

    #[test]
    fn resolve_workspace_plan_errors_with_available_names() {
        let cfg: EddaConfig = toml::from_str(
            "[workspaces.api]\n[[workspaces.api.tabs]]\ntitle = \"Main\"\n[workspaces.empty]\n",
        )
        .unwrap();
        let err = resolve_workspace_plan(&cfg, "missing", Path::new("/tmp")).unwrap_err();
        assert!(err.contains("missing") && err.contains("api"));
        assert!(
            resolve_workspace_plan(&cfg, "empty", Path::new("/tmp"))
                .unwrap_err()
                .contains("no tabs")
        );
    }

    #[test]
    fn expands_tilde_and_builds_shell_command_args() {
        assert_eq!(
            expand_workspace_path("sub/dir", Path::new("/work")),
            PathBuf::from("/work/sub/dir")
        );
        assert_eq!(
            expand_workspace_path("/etc", Path::new("/work")),
            PathBuf::from("/etc")
        );
        if let Some(home) = crate::platform::home_dir() {
            assert_eq!(expand_workspace_path("~", Path::new("/work")), home);
            assert_eq!(
                expand_workspace_path("~/proj", Path::new("/work")),
                home.join("proj")
            );
        }
        assert_eq!(
            workspace_command_args("/bin/zsh", "cargo test"),
            ("/bin/zsh".into(), vec!["-lc".into(), "cargo test".into()])
        );
        assert_eq!(
            workspace_command_args("pwsh.exe", "Get-Date"),
            (
                "pwsh.exe".into(),
                vec!["-Command".into(), "Get-Date".into()]
            )
        );
        assert_eq!(
            workspace_command_args(r"C:\cmd.exe", "dir"),
            (r"C:\cmd.exe".into(), vec!["/C".into(), "dir".into()])
        );
    }
}

#[test]
fn workspace_profile_and_wsl_command() {
    let mut cfg: EddaConfig = toml::from_str("[[workspaces.dev.tabs]]\nprofile='client'").unwrap();
    assert!(resolve_workspace_plan(&cfg, "dev", Path::new(".")).is_err());
    cfg.profiles.insert("client".into(), Default::default());
    assert_eq!(
        resolve_workspace_plan(&cfg, "dev", Path::new("."))
            .unwrap()
            .tabs[0]
            .profile
            .as_deref(),
        Some("client")
    );
    let (program, args) = workspace_command_args("wsl:Ubuntu", "echo test");
    assert_eq!(program, "wsl.exe");
    assert_eq!(args, ["-d", "Ubuntu", "--exec", "bash", "-lc", "echo test"]);
}

#[test]
fn workspace_tab_protected_flag_is_optional_and_preserved() {
    let cfg: EddaConfig = toml::from_str(
        r#"
[workspaces.prod]
[[workspaces.prod.tabs]]
title = "Prod Shell"
protected = true
[[workspaces.prod.tabs]]
title = "Readonly Check"
protected = false
[[workspaces.prod.tabs]]
title = "Legacy Tab"
"#,
    )
    .expect("valid workspace with protected field");
    let plan = resolve_workspace_plan(&cfg, "prod", Path::new("/tmp")).expect("resolved");
    assert_eq!(plan.tabs[0].protected, Some(true));
    assert_eq!(plan.tabs[1].protected, Some(false));
    assert_eq!(plan.tabs[2].protected, None);
}
