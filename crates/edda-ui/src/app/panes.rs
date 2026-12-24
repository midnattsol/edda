//! Pane and tab lifecycle: spawning, focusing, splitting, zooming, and closing.

mod cleanup;
mod close;
mod launch;
mod planning;
mod reopen;
mod spawn_confirmation;
mod splits;
mod tabs;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui::{Context, Window};

use crate::pane::{PaneId, PaneNode, SplitAxis, SplitId};
use crate::profiles::Profile;
use crate::pty::PtySession;

use super::{
    ClosedTabRecord, EddaApp, PendingClose, PendingOperationKind, SpawnPlacement, Tab,
    TmuxPendingCmd, next_tab_index,
};

pub(crate) struct LaunchPtyRequest {
    pub(crate) pane_id: Option<PaneId>,
    pub(crate) cwd: PathBuf,
    pub(crate) wsl_cwd: Option<String>,
    pub(crate) shell_override: Option<String>,
    pub(crate) command: Option<(String, Vec<String>)>,
    pub(crate) extra_env: Vec<(String, String)>,
    pub(crate) size: crate::pty::TerminalSize,
    pub(crate) shell_integration: bool,
    pub(crate) allow_daemon: bool,
    pub(crate) profile: Option<String>,
    pub(crate) group_name: Option<String>,
    pub(crate) target: edda::sandbox::LaunchTarget,
    pub(crate) skip_process_spawn_hook: bool,
    pub(crate) actor_identity: edda::identity::ExecutionIdentity,
    pub(crate) origin: edda::execution::ExecutionOrigin,
}

pub(super) struct PlannedLaunch {
    req: LaunchPtyRequest,
    spawn: edda::security_runtime::PendingSpawnRequest,
}

pub(crate) enum LaunchPtyError {
    NeedsConfirmation {
        request: Box<edda::execution::ExecutionRequest>,
        verdict: Box<edda::execution::ExecutionEvaluationVerdict>,
        program: String,
    },
    Failed(String),
}

impl LaunchPtyError {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::NeedsConfirmation { program, .. } => {
                format!("Process spawn '{program}' requires confirmation by policy")
            }
            Self::Failed(msg) => msg,
        }
    }
}

pub(super) fn build_wsl_hook_args() -> Vec<String> {
    vec![
        "--exec".into(),
        "bash".into(),
        "-c".into(),
        r#"exec bash --rcfile <(printf '%s\n' '[ ! -r /etc/bash.bashrc ] || . /etc/bash.bashrc' '[ ! -r ~/.bashrc ] || . ~/.bashrc' '__edda_init=$EDDA_PROFILE_INIT; unset EDDA_PROFILE_INIT; eval "$__edda_init"; unset __edda_init') -i"#.into(),
    ]
}

pub(super) fn configure_wsl_profile_args(
    program: &str,
    args: &mut Vec<String>,
    profile_cwd: Option<&str>,
    host_cwd: &Path,
    wsl_cwd: Option<&str>,
    use_profile_dir: bool,
    has_hook: bool,
) {
    let unc_linux = host_cwd
        .to_str()
        .and_then(|s| crate::wsl::windows_unc_to_wsl_linux(s).map(|(_, p)| p));
    let host_linux = host_cwd
        .to_str()
        .filter(|s| s.starts_with('/') || *s == "~" || s.starts_with("~/"));
    let cd_target = if use_profile_dir {
        Some(profile_cwd.filter(|s| !s.is_empty()).unwrap_or("~"))
    } else {
        wsl_cwd.or(unc_linux.as_deref()).or(host_linux)
    };
    crate::wsl::append_wsl_cd_arg(program, args, cd_target);
    if has_hook {
        args.extend(build_wsl_hook_args());
    }
}

pub(super) fn pop_reopenable_tab(
    closed_tabs: &mut Vec<ClosedTabRecord>,
    profiles: &BTreeMap<String, Profile>,
) -> (Option<ClosedTabRecord>, Option<String>) {
    let mut skipped_profile: Option<String> = None;
    while let Some(rec) = closed_tabs.pop() {
        if let Some(id) = rec.profile.as_deref()
            && !profiles.contains_key(id)
        {
            skipped_profile.get_or_insert_with(|| id.to_owned());
            continue;
        }
        return (Some(rec), skipped_profile);
    }
    (None, skipped_profile)
}

pub(super) fn resolve_split_profile(
    pane_profile: Option<&str>,
    has_command: bool,
    profiles: &BTreeMap<String, Profile>,
) -> (Option<String>, Option<String>) {
    if has_command {
        return (None, None);
    }
    let Some(id) = pane_profile else {
        return (None, None);
    };
    if profiles.contains_key(id) {
        (Some(id.to_owned()), None)
    } else {
        (None, Some(id.to_owned()))
    }
}

pub(super) fn context_menu_target_exists(
    target: crate::ui::context_menu::ContextMenuTarget,
    tabs: &[Tab],
    tab_groups: &[super::TabGroup],
    panes: &HashMap<PaneId, PtySession>,
) -> bool {
    match target {
        crate::ui::context_menu::ContextMenuTarget::Tab(id) => Tab::index_by_id(tabs, id).is_some(),
        crate::ui::context_menu::ContextMenuTarget::TabGroup(gid) => {
            tab_groups.iter().any(|g| g.id == gid)
        }
        crate::ui::context_menu::ContextMenuTarget::Pane(pid) => panes.contains_key(&pid),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PaneCloseOutcome {
    SplitUpdated {
        tab_idx: usize,
        focused_changed: bool,
    },
    TabRemoved {
        removed_active: bool,
    },
}

pub(super) fn detach_pane_from_tabs(
    pane_id: PaneId,
    tabs: &mut Vec<Tab>,
    active_tab: &mut usize,
    tmux_gateways: &mut HashMap<PaneId, super::TmuxGatewayState>,
) -> Option<PaneCloseOutcome> {
    let tab_idx = tabs.iter().position(|t| t.root.contains(pane_id))?;
    let old_tab = tabs.remove(tab_idx);
    if let Some(new_root) = old_tab.root.remove(pane_id) {
        let focused_changed = old_tab.focused_pane == pane_id;
        let next_focus = if focused_changed {
            new_root.first_leaf()
        } else {
            old_tab.focused_pane
        };
        let has_splits = matches!(new_root, PaneNode::Split { .. });
        tabs.insert(
            tab_idx,
            Tab {
                keep_alive: old_tab.keep_alive,
                id: old_tab.id,
                root: new_root,
                focused_pane: next_focus,
                zoomed: old_tab.zoomed && has_splits,
                is_working: old_tab.is_working,
                title_activity: old_tab.title_activity,
                needs_attention: old_tab.needs_attention,
                progress: old_tab.progress,
                custom_title: old_tab.custom_title,
                active_process: None,
                group_id: old_tab.group_id,
                protection_override: old_tab.protection_override,
                protection_origin_hint: old_tab.protection_origin_hint,
            },
        );
        Some(PaneCloseOutcome::SplitUpdated {
            tab_idx,
            focused_changed,
        })
    } else {
        for gw in tmux_gateways.values_mut() {
            gw.window_to_tab_id.retain(|_, &mut tid| tid != old_tab.id);
        }
        let removed_active = tab_idx == *active_tab;
        if tab_idx < *active_tab {
            *active_tab -= 1;
        }
        Some(PaneCloseOutcome::TabRemoved { removed_active })
    }
}

pub(super) fn can_detach_pane_to_tab(
    tmux_pane_map: &HashMap<PaneId, (PaneId, u64)>,
    pane_id: PaneId,
) -> bool {
    !tmux_pane_map.contains_key(&pane_id)
}

pub(super) fn remove_tab_for_close(
    tabs: &mut Vec<Tab>,
    active_tab: &mut usize,
    tab_idx: usize,
) -> Option<(Tab, Option<u64>, bool)> {
    if tab_idx >= tabs.len() {
        return None;
    }
    let active_id = tabs.get(*active_tab).map(|t| t.id);
    let removed_active = tab_idx == *active_tab;
    let removed = tabs.remove(tab_idx);
    if tab_idx < *active_tab {
        *active_tab -= 1;
    } else if *active_tab >= tabs.len() {
        *active_tab = tabs.len().saturating_sub(1);
    }
    Some((removed, active_id, removed_active))
}

pub(super) fn reconcile_active_tab_after_close(
    tabs: &[Tab],
    active_tab: &mut usize,
    active_id: Option<u64>,
    removed_active: bool,
) -> bool {
    let still_removed =
        removed_active || active_id.is_some_and(|aid| Tab::index_by_id(tabs, aid).is_none());
    if let Some(aid) = active_id
        && let Some(pos) = Tab::index_by_id(tabs, aid)
    {
        *active_tab = pos;
    } else if *active_tab >= tabs.len() {
        *active_tab = tabs.len().saturating_sub(1);
    }
    still_removed
}
