//! Workspace session save and restore integration on `EddaApp`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::pane::{PaneId, PaneNode, SplitId};
use crate::profiles::Profile;
use crate::pty::PtySession;
use crate::session::{
    SavedPaneNode, SavedSplitAxis, SavedTab, SavedTabGroup, SavedWindow, save_window_session,
};

use super::{EddaApp, TITLEBAR_HEIGHT, Tab, TabGroup};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonAttachOutcome {
    #[cfg(unix)]
    Attached(PaneId),
    #[cfg(unix)]
    AlreadyAttached,
    Unavailable,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct WindowSessionMeta {
    window_id: u64,
    epoch: u64,
    started_at_ms: u64,
}

fn unix_now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(1, |d| {
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
    })
}

fn process_session_epoch() -> u64 {
    static EPOCH: OnceLock<u64> = OnceLock::new();
    *EPOCH.get_or_init(|| {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        (nanos ^ (u64::from(std::process::id()) << 16)).max(1)
    })
}

pub(super) fn root_has_migrated_profile(
    node: &PaneNode,
    panes: &HashMap<PaneId, PtySession>,
    security: &crate::config::SecurityConfig,
) -> bool {
    if security.auto_protect_profile_ids.is_empty() {
        return false;
    }
    let mut found = false;
    node.for_each_leaf(&mut |pid| {
        if !found
            && let Some(profile_id) = panes.get(&pid).and_then(|s| s.profile.as_deref())
            && security.auto_protect_profile_ids.contains(profile_id)
        {
            found = true;
        }
    });
    found
}

pub(super) fn window_session_meta() -> WindowSessionMeta {
    static NEXT_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
    let window_id = (u64::from(std::process::id()) << 32) | (seq & 0xFFFF_FFFF);
    WindowSessionMeta {
        window_id,
        epoch: process_session_epoch(),
        started_at_ms: unix_now_ms(),
    }
}

#[cfg(any(unix, test))]
pub(super) fn attach_error_is_already_attached(err: &str) -> bool {
    err.contains("is already attached")
}

pub(super) fn estimate_cols_rows(
    avail_w: f32,
    avail_h: f32,
    pad_x: f32,
    pad_y: f32,
    cell_w: f32,
    cell_h: f32,
) -> (u16, u16) {
    let inner_w = (avail_w - pad_x * 2.0).max(40.0);
    let inner_h = (avail_h - pad_y * 2.0).max(40.0);
    let cw = cell_w.max(4.0);
    let ch = cell_h.max(8.0);
    let cols = (inner_w / cw).floor().clamp(10.0, 500.0) as u16;
    let rows = (inner_h / ch).floor().clamp(4.0, 200.0) as u16;
    (cols, rows)
}

pub(super) fn resolve_existing_profile<'a>(
    profile: Option<&'a str>,
    profiles: &BTreeMap<String, Profile>,
) -> (Option<&'a str>, Option<&'a str>) {
    match profile {
        Some(id) if profiles.contains_key(id) => (Some(id), None),
        Some(missing) => (None, Some(missing)),
        None => (None, None),
    }
}

mod attach;
mod detached;
mod restore;

impl EddaApp {
    /// Captures the current workspace (tabs, tab groups, split layouts, and live CWDs) to disk.
    pub fn save_workspace_session(&self) {
        // Flush any pending debounced config write before window teardown drops `config_save_task`.
        if self.config_dirty {
            self.config.save();
        }
        // Layout restoration and process lifetime are independent: detach kept tabs and
        // synchronously kill ephemeral daemon panes before `cx.quit()` runs.
        for tab in &self.tabs {
            if self.config.window.persist_sessions.keeps(tab.keep_alive) {
                tab.root.for_each_leaf(&mut |id| {
                    if let Some(session) = self.panes.get(&id) {
                        session.mark_detach_on_drop();
                        if let Some(id) = session.daemon_pane_id() {
                            self.emit_session_event(id, false);
                        }
                    }
                });
            } else {
                #[cfg(unix)]
                tab.root.for_each_leaf(&mut |id| {
                    if let Some(session) = self.panes.get(&id)
                        && let Some(daemon_id) = session.daemon_pane_id()
                    {
                        crate::daemon::client::kill_pane_sync(
                            daemon_id,
                            std::time::Duration::from_millis(200),
                        );
                        session.mark_killed_on_drop();
                    }
                });
            }
        }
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
            let root = self.serialize_pane_node(
                &tab.root,
                tab.focused_pane,
                &fallback,
                self.config.window.persist_sessions.keeps(tab.keep_alive),
            );
            tabs.push(SavedTab {
                keep_alive: tab.keep_alive,
                custom_title: tab.custom_title.clone(),
                group_id: tab.group_id,
                zoomed: tab.zoomed,
                protection_override: tab.protection_override,
                protection_origin: (tab.protection_origin_hint
                    != edda::protection::ProtectionOrigin::None)
                    .then_some(tab.protection_origin_hint),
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
                profile: g.profile.clone(),
                id: g.id,
                name: g.name.clone(),
                color_idx: g.color_idx,
                collapsed: g.collapsed,
                default_protected: g.default_protected,
            })
            .collect();

        let meta = self.session_meta;
        let restored_epoch = self
            .restored_session
            .as_ref()
            .map(|w| w.epoch)
            .filter(|&e| e != 0);

        save_window_session(
            SavedWindow {
                window_id: meta.window_id,
                epoch: meta.epoch,
                closed_at_ms: unix_now_ms(),
                active_tab: active_tab_out.min(tabs.len().saturating_sub(1)),
                tab_groups,
                tabs,
            },
            meta.started_at_ms,
            restored_epoch,
        );
    }

    fn serialize_pane_node(
        &self,
        node: &PaneNode,
        focused_pane: PaneId,
        fallback: &Path,
        keep_alive: bool,
    ) -> SavedPaneNode {
        match node {
            PaneNode::Leaf(pid) => {
                let session = self.panes.get(pid);
                let cwd = session
                    .and_then(PtySession::current_cwd)
                    .unwrap_or_else(|| fallback.to_path_buf());
                let daemon_pane_id = keep_alive
                    .then(|| session.and_then(PtySession::daemon_pane_id))
                    .flatten();
                let ssh_target = self
                    .pane_ssh
                    .get(pid)
                    .map(|s| (s.target.clone(), s.auto_tmux));
                SavedPaneNode::Leaf {
                    profile: session.and_then(|s| s.profile.clone()),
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
                first: Box::new(self.serialize_pane_node(
                    first,
                    focused_pane,
                    fallback,
                    keep_alive,
                )),
                second: Box::new(self.serialize_pane_node(
                    second,
                    focused_pane,
                    fallback,
                    keep_alive,
                )),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_cols_rows_uses_viewport_dimensions() {
        let (cols, rows) = estimate_cols_rows(1398.0, 862.0, 8.0, 8.0, 9.0, 18.0);
        assert_ne!((cols, rows), (100, 30));
        assert_eq!(cols, ((1398.0_f32 - 16.0) / 9.0).floor() as u16);
        assert_eq!(rows, ((862.0_f32 - 16.0) / 18.0).floor() as u16);

        let (min_cols, min_rows) = estimate_cols_rows(10.0, 10.0, 0.0, 0.0, 8.0, 16.0);
        assert_eq!((min_cols, min_rows), (10, 4));
    }

    #[test]
    fn distinguishes_already_attached_from_dead_daemon_pane() {
        assert!(attach_error_is_already_attached(
            "pane 42 is already attached"
        ));
        assert!(!attach_error_is_already_attached(
            "pane 42 not found or exited"
        ));
        assert!(!attach_error_is_already_attached(
            "pane 42 is not confirmed detached"
        ));
    }

    #[test]
    fn deleted_profile_degrades_to_none_while_existing_profile_is_preserved() {
        let mut profiles = BTreeMap::new();
        profiles.insert("prod".to_owned(), Profile::default());

        assert_eq!(
            resolve_existing_profile(Some("deleted"), &profiles),
            (None, Some("deleted"))
        );
        assert_eq!(
            resolve_existing_profile(Some("prod"), &profiles),
            (Some("prod"), None)
        );
        assert_eq!(resolve_existing_profile(None, &profiles), (None, None));
    }

    #[cfg(unix)]
    #[test]
    fn clean_close_sends_sync_kill_for_non_kept_daemon_panes() {
        use std::os::unix::net::UnixListener;
        use std::time::Duration;

        use crate::config::SessionPersistence;
        use crate::daemon::protocol::{ClientReq, DaemonResp, Frame, read_frame, write_json};

        assert!(!SessionPersistence::Selected.keeps(false));
        assert!(SessionPersistence::Selected.keeps(true));

        let dir = std::env::temp_dir().join(format!("edda-aud019-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let Frame::Json(raw) = read_frame(&mut stream).unwrap() else {
                panic!("expected json kill frame");
            };
            let req: ClientReq = serde_json::from_slice(&raw).unwrap();
            assert!(matches!(req, ClientReq::Kill { id: 77 }));
            write_json(&mut stream, &DaemonResp::Ok).unwrap();
        });

        crate::daemon::client::kill_pane_on_socket(&sock, 77, Duration::from_millis(200))
            .expect("sync kill should succeed");
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
