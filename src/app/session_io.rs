//! Workspace session save and restore integration on `EddaApp`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::pane::{PaneId, PaneNode, SplitId};
use crate::pty::PtySession;
use crate::session::{
    SESSION_SCHEMA_VERSION, SavedPaneNode, SavedSession, SavedSplitAxis, SavedTab, SavedTabGroup,
    load_session, save_session,
};

use super::{EddaApp, Tab, TabGroup};

impl EddaApp {
    /// Captures the current workspace (tabs, tab groups, split layouts, and live CWDs) to disk.
    pub fn save_workspace_session(&self) {
        if !self.config.window.restore_session {
            return;
        }
        let fallback = crate::platform::home_dir().unwrap_or_else(|| PathBuf::from("/"));

        let mut tabs = Vec::new();
        let mut active_tab_out = 0usize;

        for (idx, tab) in self.tabs.iter().enumerate() {
            // Skip ephemeral tmux gateway virtual tabs
            let mut has_virtual = false;
            tab.root.for_each_leaf(&mut |pid| {
                if self.panes.get(&pid).is_some_and(PtySession::is_virtual) {
                    has_virtual = true;
                }
            });
            if has_virtual {
                continue;
            }
            if idx == self.active_tab {
                active_tab_out = tabs.len();
            }
            let root = self.serialize_pane_node(&tab.root, tab.focused_pane, &fallback);
            tabs.push(SavedTab {
                custom_title: tab.custom_title.clone(),
                group_id: tab.group_id,
                zoomed: tab.zoomed,
                root,
            });
        }

        if tabs.is_empty() {
            return;
        }

        let used_groups: std::collections::HashSet<u64> =
            tabs.iter().filter_map(|t| t.group_id).collect();
        let tab_groups: Vec<SavedTabGroup> = self
            .tab_groups
            .iter()
            .filter(|g| used_groups.contains(&g.id))
            .map(|g| SavedTabGroup {
                id: g.id,
                name: g.name.clone(),
                color_idx: g.color_idx,
                collapsed: g.collapsed,
            })
            .collect();

        save_session(&SavedSession {
            version: SESSION_SCHEMA_VERSION,
            active_tab: active_tab_out.min(tabs.len().saturating_sub(1)),
            tab_groups,
            tabs,
        });
        if self.config.window.persist_sessions {
            for session in self.panes.values() {
                session.mark_detach_on_drop();
            }
        }
    }

    fn serialize_pane_node(
        &self,
        node: &PaneNode,
        focused_pane: PaneId,
        fallback: &Path,
    ) -> SavedPaneNode {
        match node {
            PaneNode::Leaf(pid) => {
                let session = self.panes.get(pid);
                let cwd = session
                    .and_then(PtySession::current_cwd)
                    .filter(|p| p.is_dir())
                    .unwrap_or_else(|| fallback.to_path_buf());
                let daemon_pane_id = if self.config.window.persist_sessions {
                    session.and_then(PtySession::daemon_pane_id)
                } else {
                    None
                };
                let ssh_target = self
                    .pane_ssh
                    .get(pid)
                    .map(|s| (s.target.clone(), s.auto_tmux));
                SavedPaneNode::Leaf {
                    cwd,
                    focused: *pid == focused_pane,
                    daemon_pane_id,
                    ssh_target,
                }
            }
            PaneNode::Split {
                axis,
                ratio,
                first,
                second,
                ..
            } => SavedPaneNode::Split {
                axis: SavedSplitAxis::from(*axis),
                ratio: *ratio,
                first: Box::new(self.serialize_pane_node(first, focused_pane, fallback)),
                second: Box::new(self.serialize_pane_node(second, focused_pane, fallback)),
            },
        }
    }

    /// Restores the last saved workspace if available. Returns `true` if at least one tab was restored.
    pub(super) fn try_restore_workspace_session(&mut self, fallback: &Path) -> bool {
        let Some(saved) = load_session() else {
            return false;
        };

        let mut group_id_map: HashMap<u64, u64> = HashMap::new();
        for g in &saved.tab_groups {
            let new_id = self.alloc_id();
            group_id_map.insert(g.id, new_id);
            self.tab_groups.push(TabGroup {
                id: new_id,
                name: g.name.clone(),
                color_idx: g.color_idx,
                collapsed: g.collapsed,
            });
        }

        for saved_tab in &saved.tabs {
            let mut focused_pane: Option<PaneId> = None;
            let Some(root) = self.restore_pane_node(&saved_tab.root, fallback, &mut focused_pane)
            else {
                continue;
            };
            let focused = focused_pane.unwrap_or_else(|| root.first_leaf());
            let tab_id = self.alloc_id();
            self.tabs.push(Tab {
                id: tab_id,
                root,
                focused_pane: focused,
                zoomed: saved_tab.zoomed,
                is_working: false,
                needs_attention: false,
                progress: None,
                custom_title: saved_tab.custom_title.clone(),
                active_process: None,
                group_id: saved_tab
                    .group_id
                    .and_then(|old| group_id_map.get(&old).copied()),
            });
        }

        if self.tabs.is_empty() {
            self.tab_groups.clear();
            return false;
        }

        self.prune_empty_tab_groups();
        self.active_tab = saved.active_tab.min(self.tabs.len() - 1);
        self.bump_layout_version();
        true
    }

    fn restore_pane_node(
        &mut self,
        saved: &SavedPaneNode,
        fallback: &Path,
        focused_out: &mut Option<PaneId>,
    ) -> Option<PaneNode> {
        match saved {
            SavedPaneNode::Leaf {
                cwd,
                focused,
                daemon_pane_id,
                ssh_target,
            } => {
                let dir = if cwd.is_dir() { cwd.as_path() } else { fallback };
                let attached_id = daemon_pane_id
                    .filter(|_| self.config.window.persist_sessions)
                    .and_then(|id| self.attach_daemon_pane(id));
                let pane_id = attached_id.or_else(|| self.spawn_pane(dir, None))?;
                if attached_id.is_some()
                    && let Some((target, auto_tmux)) = ssh_target
                {
                    self.pane_ssh.insert(
                        pane_id,
                        crate::ssh_transfer::SshPaneInfo {
                            target: target.clone(),
                            auto_tmux: *auto_tmux,
                        },
                    );
                }
                if *focused {
                    *focused_out = Some(pane_id);
                }
                Some(PaneNode::Leaf(pane_id))
            }
            SavedPaneNode::Split {
                axis,
                ratio,
                first,
                second,
            } => {
                let first_node = self.restore_pane_node(first, fallback, focused_out);
                let second_node = self.restore_pane_node(second, fallback, focused_out);
                match (first_node, second_node) {
                    (Some(a), Some(b)) => Some(PaneNode::Split {
                        id: SplitId(self.alloc_id()),
                        axis: (*axis).into(),
                        ratio: ratio.clamp(0.1, 0.9),
                        first: Box::new(a),
                        second: Box::new(b),
                    }),
                    (Some(only), None) | (None, Some(only)) => Some(only),
                    (None, None) => None,
                }
            }
        }
    }

    fn attach_daemon_pane(&mut self, daemon_id: u64) -> Option<PaneId> {
        #[cfg(unix)]
        {
            let cell_w = self.cell_width_px().round() as u16;
            let cell_h = self.line_height_px().round() as u16;
            let session = PtySession::attach_daemon(
                daemon_id,
                100,
                30,
                cell_w,
                cell_h,
                self.config.terminal.effective_scrollback_lines(),
                self.wake_tx.clone(),
            )
            .ok()?;
            let pane_id = PaneId(self.alloc_id());
            let snap = session.snapshot();
            self.panes.insert(pane_id, session);
            self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
            Some(pane_id)
        }
        #[cfg(not(unix))]
        {
            let _ = daemon_id;
            None
        }
    }
}
