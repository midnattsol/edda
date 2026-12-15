//! Named workspace launch integration on `EddaApp` (`edda --workspace <name>`).

use std::path::Path;

use crate::pane::{PaneId, PaneNode, SplitId};
use crate::theme::TAB_GROUP_COLOR_COUNT;
use crate::workspaces::{ResolvedWorkspaceNode, resolve_workspace_plan, workspace_command_args};

use super::{EddaApp, Tab, TabGroup};

impl EddaApp {
    /// Launches all tabs, tab groups, splits, CWDs, and commands defined by `[workspaces.<name>]`.
    pub(super) fn launch_workspace(&mut self, name: &str, fallback_dir: &Path) -> bool {
        let plan = match resolve_workspace_plan(&self.config, name, fallback_dir) {
            Ok(plan) => plan,
            Err(err) => {
                eprintln!("edda: {err}");
                return false;
            }
        };

        for ws_tab in &plan.tabs {
            let group_id = ws_tab.group.as_ref().map(|group_name| {
                if let Some(existing) = self.tab_groups.iter().find(|g| g.name == *group_name) {
                    existing.id
                } else {
                    let gid = self.alloc_id();
                    let color_idx = ws_tab
                        .color_idx
                        .unwrap_or((self.tab_groups.len() as u8) % TAB_GROUP_COLOR_COUNT);
                    self.tab_groups.push(TabGroup {
                        id: gid,
                        name: group_name.clone(),
                        color_idx,
                        collapsed: false,
                    });
                    gid
                }
            });

            let mut focused_pane: Option<PaneId> = None;
            let Some(root) =
                self.spawn_workspace_node(&ws_tab.root, fallback_dir, &mut focused_pane)
            else {
                continue;
            };
            let focused = focused_pane.unwrap_or_else(|| root.first_leaf());
            let insert_at = group_id
                .and_then(|gid| self.tabs.iter().rposition(|t| t.group_id == Some(gid)))
                .map_or(self.tabs.len(), |last| last + 1);
            let tab_id = self.alloc_id();
            self.tabs.insert(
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
                },
            );
        }

        if self.tabs.is_empty() {
            self.tab_groups.clear();
            return false;
        }

        self.prune_empty_tab_groups();
        self.active_tab = 0;
        self.bump_layout_version();
        true
    }

    fn spawn_workspace_node(
        &mut self,
        node: &ResolvedWorkspaceNode,
        fallback_dir: &Path,
        focused_out: &mut Option<PaneId>,
    ) -> Option<PaneNode> {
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
                let pane_id = if let Some(cmd) = command {
                    let shell = self
                        .config
                        .terminal
                        .shell
                        .as_deref()
                        .map(str::to_owned)
                        .unwrap_or_else(crate::platform::default_shell);
                    let (prog, args) = workspace_command_args(&shell, cmd);
                    self.spawn_pane(dir, Some((&prog, &args)))?
                } else {
                    self.spawn_pane(dir, None)?
                };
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
                let first_node = self.spawn_workspace_node(first, fallback_dir, focused_out);
                let second_node = self.spawn_workspace_node(second, fallback_dir, focused_out);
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
