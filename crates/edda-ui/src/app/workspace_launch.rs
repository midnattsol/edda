//! Named workspace launch integration on `EddaApp` (`edda --workspace <name>`).

use std::collections::BTreeMap;
use std::path::Path;

use crate::pane::{PaneId, PaneNode, SplitId};
use crate::profiles::Profile;
use crate::theme::TAB_GROUP_COLOR_COUNT;
use crate::workspaces::{ResolvedWorkspaceNode, resolve_workspace_plan, workspace_command_args};

use super::profiles::profile_group_color_idx;
use super::{EddaApp, Tab, TabGroup};

pub(super) fn workspace_wsl_cwd_for_dir(dir: &Path) -> Option<String> {
    let s = dir.to_str()?;
    crate::wsl::windows_unc_to_wsl_linux(s)
        .map(|(_, p)| p)
        .or_else(|| s.starts_with('/').then(|| s.to_owned()))
}

pub(super) fn resolve_workspace_group_color(
    ws_color_idx: Option<u8>,
    profile: Option<&str>,
    profiles: &BTreeMap<String, Profile>,
    group_count: usize,
) -> u8 {
    ws_color_idx
        .or_else(|| {
            profile
                .and_then(|id| profiles.get(id))
                .map(profile_group_color_idx)
        })
        .unwrap_or((group_count as u8) % TAB_GROUP_COLOR_COUNT)
}

impl EddaApp {
    /// Launches all tabs, tab groups, splits, CWDs, and commands defined by `[workspaces.<name>]`.
    pub(super) fn launch_workspace(
        &mut self,
        name: &str,
        fallback_dir: &Path,
        prepared: &super::profiles::Prepared,
        cx: &mut gpui::Context<Self>,
    ) -> bool {
        let plan = match resolve_workspace_plan(&self.config, name, fallback_dir) {
            Ok(plan) => plan,
            Err(err) => {
                eprintln!("edda: {err}");
                return false;
            }
        };

        let mut tabs: Vec<Tab> = Vec::new();
        let mut launches = Vec::new();
        for ws_tab in &plan.tabs {
            let group_id = ws_tab.group.as_ref().map(|group_name| {
                if let Some(existing) = self
                    .tab_groups
                    .iter()
                    .find(|g| g.profile == ws_tab.profile && g.name == *group_name)
                {
                    existing.id
                } else {
                    let gid = self.alloc_id();
                    let color_idx = resolve_workspace_group_color(
                        ws_tab.color_idx,
                        ws_tab.profile.as_deref(),
                        &self.config.profiles,
                        self.tab_groups.len(),
                    );
                    self.tab_groups.push(TabGroup {
                        profile: ws_tab.profile.clone(),
                        id: gid,
                        name: group_name.clone(),
                        color_idx,
                        collapsed: false,
                        default_protected: false,
                    });
                    gid
                }
            });

            let group_id = group_id.or_else(|| {
                ws_tab
                    .profile
                    .as_deref()
                    .and_then(|id| self.profile_group(id))
            });
            let mut focused_pane: Option<PaneId> = None;
            let Some(root) = self.spawn_workspace_node(
                &ws_tab.root,
                fallback_dir,
                &mut focused_pane,
                ws_tab.profile.as_deref().map(|id| (id, prepared)),
                (group_id, ws_tab.title.as_deref()),
                &mut launches,
            ) else {
                continue;
            };
            let focused = focused_pane.unwrap_or_else(|| root.first_leaf());
            let insert_at = group_id
                .and_then(|gid| tabs.iter().rposition(|t| t.group_id == Some(gid)))
                .map_or(tabs.len(), |last| last + 1);
            let tab_id = self.alloc_id();
            let (protection_override, protection_origin_hint) = match ws_tab.protected {
                Some(true) => (
                    edda::protection::ProtectionOverride::Protected,
                    edda::protection::ProtectionOrigin::WorkspaceRule,
                ),
                Some(false) => (
                    edda::protection::ProtectionOverride::Unprotected,
                    edda::protection::ProtectionOrigin::WorkspaceRule,
                ),
                None if ws_tab
                    .profile
                    .as_deref()
                    .is_some_and(|pid| self.is_migrated_protected_profile(pid)) =>
                {
                    (
                        edda::protection::ProtectionOverride::Protected,
                        edda::protection::ProtectionOrigin::MigratedProfile,
                    )
                }
                None => (
                    edda::protection::ProtectionOverride::Inherit,
                    edda::protection::ProtectionOrigin::None,
                ),
            };
            tabs.insert(
                insert_at,
                Tab {
                    keep_alive: false,
                    id: tab_id,
                    root,
                    focused_pane: focused,
                    zoomed: false,
                    is_working: false,
                    title_activity: Default::default(),
                    needs_attention: false,
                    progress: None,
                    custom_title: ws_tab.title.clone(),
                    active_process: None,
                    group_id,
                    protection_override,
                    protection_origin_hint,
                },
            );
        }

        let name = name.to_owned();
        self.launch_planned_tabs(tabs, launches, cx, move |app, _| {
            app.active_tab = 0;
            app.trigger_workspace_plugin_activation(&name);
        })
    }

    fn spawn_workspace_node(
        &mut self,
        node: &ResolvedWorkspaceNode,
        fallback_dir: &Path,
        focused_out: &mut Option<PaneId>,
        profile: Option<(&str, &super::profiles::Prepared)>,
        tab_ctx: (Option<u64>, Option<&str>),
        launches: &mut Vec<super::panes::PlannedLaunch>,
    ) -> Option<PaneNode> {
        let (group_id, tab_title) = tab_ctx;
        match node {
            ResolvedWorkspaceNode::Leaf {
                cwd,
                command,
                focus,
            } => {
                let dir = if cwd.is_dir() {
                    cwd.as_path()
                } else {
                    fallback_dir
                };
                let (cmd_owned, linux_dir, result) = if let Some(cmd) = command {
                    let shell = self
                        .config
                        .terminal
                        .shell
                        .as_deref()
                        .map(str::to_owned)
                        .unwrap_or_else(crate::platform::default_shell);
                    let shell = if let Some((id, _)) = profile {
                        self.config
                            .profiles
                            .get(id)?
                            .resolve(id, std::env::consts::OS, &shell)
                            .ok()?
                            .shell?
                    } else {
                        shell
                    };
                    let (prog, mut args) = workspace_command_args(&shell, cmd);
                    if crate::wsl::is_wsl_executable(&prog) {
                        let linux_dir = workspace_wsl_cwd_for_dir(dir);
                        crate::wsl::append_wsl_cd_arg(&prog, &mut args, linux_dir.as_deref());
                    }
                    let res = self.build_configured_launch_request(
                        dir,
                        None,
                        Some((&prog, &args)),
                        profile,
                        false,
                    );
                    (Some((prog, args)), None, res)
                } else {
                    let linux_dir = workspace_wsl_cwd_for_dir(dir);
                    let res = self.build_configured_launch_request(
                        dir,
                        linux_dir.clone(),
                        None,
                        profile,
                        false,
                    );
                    (None, linux_dir, res)
                };
                let req = result
                    .map_err(|e| eprintln!("edda: {}", e.into_message()))
                    .ok()?;
                let spawn = edda::security_runtime::PendingSpawnRequest {
                    cwd: dir.to_owned(),
                    wsl_cwd: linux_dir,
                    command: cmd_owned,
                    profile: profile.map(|(id, _)| id.to_owned()),
                    group_id,
                    use_profile_dir: false,
                    target: req.target.clone(),
                    title: tab_title.map(str::to_owned),
                };
                let pane_id = self.plan_launch(launches, req, spawn);
                if *focus && focused_out.is_none() {
                    *focused_out = Some(pane_id);
                }
                Some(PaneNode::Leaf(pane_id))
            }
            ResolvedWorkspaceNode::Split {
                axis,
                ratio,
                first,
                second,
            } => {
                let first_node = self.spawn_workspace_node(
                    first,
                    fallback_dir,
                    focused_out,
                    profile,
                    (group_id, tab_title),
                    launches,
                );
                let second_node = self.spawn_workspace_node(
                    second,
                    fallback_dir,
                    focused_out,
                    profile,
                    (group_id, tab_title),
                    launches,
                );
                match (first_node, second_node) {
                    (Some(a), Some(b)) => Some(PaneNode::Split {
                        id: SplitId(self.alloc_id()),
                        axis: *axis,
                        ratio: *ratio,
                        first: Box::new(a),
                        second: Box::new(b),
                    }),
                    (Some(only), None) | (None, Some(only)) => Some(only),
                    (None, None) => None,
                }
            }
        }
    }
}
