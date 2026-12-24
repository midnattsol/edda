//! Workspace session persistence (tabs, Chrome-style tab groups, split trees, and per-pane CWDs).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::EddaConfig;
use crate::pane::SplitAxis;
use crate::protection::{ProtectionOrigin, ProtectionOverride};

pub const SESSION_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SavedSplitAxis {
    Horizontal,
    Vertical,
}

impl From<SplitAxis> for SavedSplitAxis {
    fn from(axis: SplitAxis) -> Self {
        match axis {
            SplitAxis::Horizontal => Self::Horizontal,
            SplitAxis::Vertical => Self::Vertical,
        }
    }
}

impl SavedPaneNode {
    pub fn collect_profiles(&self, ids: &mut Vec<String>) {
        match self {
            Self::Leaf { profile, .. } => ids.extend(profile.clone()),
            Self::Split { first, second, .. } => {
                first.collect_profiles(ids);
                second.collect_profiles(ids);
            }
        }
    }
}

impl From<SavedSplitAxis> for SplitAxis {
    fn from(axis: SavedSplitAxis) -> Self {
        match axis {
            SavedSplitAxis::Horizontal => Self::Horizontal,
            SavedSplitAxis::Vertical => Self::Vertical,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SavedPaneNode {
    Leaf {
        #[serde(default)]
        profile: Option<String>,
        cwd: PathBuf,
        #[serde(default)]
        focused: bool,
        #[serde(default)]
        daemon_pane_id: Option<u64>,
        #[serde(default)]
        ssh_target: Option<(String, bool)>,
    },
    Split {
        axis: SavedSplitAxis,
        ratio: f32,
        first: Box<SavedPaneNode>,
        second: Box<SavedPaneNode>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedTabGroup {
    #[serde(default)]
    pub profile: Option<String>,
    pub id: u64,
    pub name: String,
    pub color_idx: u8,
    #[serde(default)]
    pub collapsed: bool,
    #[serde(default)]
    pub default_protected: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedTab {
    #[serde(default)]
    pub keep_alive: bool,
    #[serde(default)]
    pub custom_title: Option<String>,
    #[serde(default)]
    pub group_id: Option<u64>,
    #[serde(default)]
    pub zoomed: bool,
    #[serde(default)]
    pub protection_override: ProtectionOverride,
    #[serde(default)]
    pub protection_origin: Option<ProtectionOrigin>,
    pub root: SavedPaneNode,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedWindow {
    pub window_id: u64,
    pub epoch: u64,
    pub closed_at_ms: u64,
    #[serde(default)]
    pub active_tab: usize,
    #[serde(default)]
    pub tab_groups: Vec<SavedTabGroup>,
    pub tabs: Vec<SavedTab>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedSession {
    pub version: u32,
    #[serde(default)]
    pub active_tab: usize,
    #[serde(default)]
    pub tab_groups: Vec<SavedTabGroup>,
    #[serde(default)]
    pub tabs: Vec<SavedTab>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<SavedWindow>,
}

impl SavedSession {
    /// Returns the list of saved windows, migrating legacy v1 top-level `tabs`
    /// into a single `SavedWindow` when `windows` is empty.
    pub fn effective_windows(&self) -> Vec<SavedWindow> {
        if !self.windows.is_empty() {
            return self.windows.clone();
        }
        if self.tabs.is_empty() {
            return Vec::new();
        }
        vec![SavedWindow {
            window_id: 0,
            epoch: 0,
            closed_at_ms: 0,
            active_tab: self.active_tab,
            tab_groups: self.tab_groups.clone(),
            tabs: self.tabs.clone(),
        }]
    }
}

/// Returns the default workspace session file path (`~/.config/edda/session.json`).
pub fn session_file_path() -> Option<PathBuf> {
    EddaConfig::config_path().and_then(|p| p.parent().map(|dir| dir.join("session.json")))
}

/// Atomically writes `session` to `path` via a sibling temp file + rename.
pub fn save_session_to(path: &Path, session: &SavedSession) -> Result<(), String> {
    let json =
        serde_json::to_string_pretty(session).map_err(|e| format!("serialize session: {e}"))?;
    crate::platform::atomic_write(path, json.as_bytes())
}

/// Loads and validates a saved session from `path`.
pub fn load_session_from(path: &Path) -> Option<SavedSession> {
    let raw = std::fs::read_to_string(path).ok()?;
    let session: SavedSession = serde_json::from_str(&raw).ok()?;
    if session.version != SESSION_SCHEMA_VERSION
        || (session.tabs.is_empty() && session.windows.is_empty())
    {
        return None;
    }
    Some(session)
}

#[cfg(unix)]
struct SessionFileLock {
    file: std::fs::File,
}

#[cfg(unix)]
impl SessionFileLock {
    fn acquire(session_path: &Path) -> Option<Self> {
        use std::os::unix::io::AsRawFd;
        let lock_path = session_path.with_extension("json.lock");
        if let Some(parent) = lock_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .ok()?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 { Some(Self { file }) } else { None }
    }
}

#[cfg(unix)]
impl Drop for SessionFileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

static SAVE_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Saves or updates a single window's workspace snapshot in `path`, preserving sibling
/// windows from the active `session_epoch` (and any concurrently running sibling that closed
/// after `started_at_ms`), while resetting stale entries from an earlier consumed epoch.
pub fn save_window_session_to(
    path: &Path,
    mut window: SavedWindow,
    started_at_ms: u64,
    restored_epoch: Option<u64>,
) -> Result<(), String> {
    let _proc_guard = SAVE_MUTEX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(unix)]
    let _file_lock = SessionFileLock::acquire(path);

    let mut merged_windows = Vec::new();
    if let Some(existing) = load_session_from(path) {
        for w in existing.effective_windows() {
            if w.window_id == window.window_id {
                continue;
            }
            let same_epoch =
                w.epoch != 0 && w.epoch == window.epoch && Some(w.epoch) != restored_epoch;
            let concurrent_sibling = Some(w.epoch) != restored_epoch
                && w.closed_at_ms >= started_at_ms
                && w.closed_at_ms > 0;
            if same_epoch || concurrent_sibling {
                merged_windows.push(w);
            }
        }
    }
    if let Some(first_epoch) = merged_windows.first().map(|w| w.epoch).filter(|&e| e != 0) {
        window.epoch = first_epoch;
    }
    let active_tab = window.active_tab;
    let tab_groups = window.tab_groups.clone();
    let tabs = window.tabs.clone();
    merged_windows.push(window);

    let session = SavedSession {
        version: SESSION_SCHEMA_VERSION,
        active_tab,
        tab_groups,
        tabs,
        windows: merged_windows,
    };
    save_session_to(path, &session)
}

pub fn save_window_session(window: SavedWindow, started_at_ms: u64, restored_epoch: Option<u64>) {
    if let Some(path) = session_file_path() {
        let _ = save_window_session_to(&path, window, started_at_ms, restored_epoch);
    }
}

// Another window may have saved a different workspace since startup.
fn clear_restored_session_at(path: &Path, restored: &SavedWindow) -> Result<(), String> {
    let _guard = SAVE_MUTEX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(unix)]
    let _file_lock = SessionFileLock::acquire(path);
    let Some(saved) = load_session_from(path) else {
        return Ok(());
    };
    let mut windows = saved.effective_windows();
    let Some(index) = windows.iter().position(|w| w == restored) else {
        return Ok(());
    };
    windows.remove(index);
    if let Some(primary) = windows.last() {
        save_session_to(
            path,
            &SavedSession {
                version: SESSION_SCHEMA_VERSION,
                active_tab: primary.active_tab,
                tab_groups: primary.tab_groups.clone(),
                tabs: primary.tabs.clone(),
                windows,
            },
        )
    } else {
        std::fs::remove_file(path).map_err(|e| e.to_string())
    }
}

pub fn clear_restored_session(restored: &SavedWindow) {
    if let Some(path) = session_file_path()
        && let Err(err) = clear_restored_session_at(&path, restored)
    {
        eprintln!("edda: failed to clear restored session: {err}");
    }
}

pub fn load_session() -> Option<SavedSession> {
    session_file_path().and_then(|p| load_session_from(&p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tab(cwd: &str, daemon_pane_id: Option<u64>) -> SavedTab {
        SavedTab {
            keep_alive: daemon_pane_id.is_some(),
            custom_title: None,
            group_id: None,
            zoomed: false,
            protection_override: ProtectionOverride::Inherit,
            protection_origin: None,
            root: SavedPaneNode::Leaf {
                profile: None,
                cwd: PathBuf::from(cwd),
                focused: true,
                daemon_pane_id,
                ssh_target: None,
            },
        }
    }

    #[test]
    fn session_round_trips_nested_splits_and_groups() {
        let dir = std::env::temp_dir().join(format!("edda-session-test-{}", std::process::id()));
        let path = dir.join("session.json");
        let session = SavedSession {
            version: SESSION_SCHEMA_VERSION,
            active_tab: 1,
            tab_groups: vec![SavedTabGroup {
                profile: None,
                id: 10,
                name: "Backend".to_owned(),
                color_idx: 2,
                collapsed: false,
                default_protected: true,
            }],
            tabs: vec![
                SavedTab {
                    keep_alive: true,
                    custom_title: Some("API".to_owned()),
                    group_id: Some(10),
                    zoomed: false,
                    protection_override: ProtectionOverride::Protected,
                    protection_origin: Some(ProtectionOrigin::WorkspaceRule),
                    root: SavedPaneNode::Split {
                        axis: SavedSplitAxis::Horizontal,
                        ratio: 0.45,
                        first: Box::new(SavedPaneNode::Leaf {
                            profile: None,
                            cwd: PathBuf::from("/tmp"),
                            focused: false,
                            daemon_pane_id: Some(7),
                            ssh_target: Some(("dev@prod".to_owned(), true)),
                        }),
                        second: Box::new(SavedPaneNode::Leaf {
                            profile: None,
                            cwd: PathBuf::from("/var"),
                            focused: true,
                            daemon_pane_id: None,
                            ssh_target: None,
                        }),
                    },
                },
                SavedTab {
                    keep_alive: false,
                    custom_title: None,
                    group_id: None,
                    zoomed: true,
                    protection_override: ProtectionOverride::Unprotected,
                    protection_origin: None,
                    root: SavedPaneNode::Leaf {
                        profile: None,
                        cwd: PathBuf::from("/"),
                        focused: true,
                        daemon_pane_id: Some(9),
                        ssh_target: None,
                    },
                },
            ],
            windows: Vec::new(),
        };

        save_session_to(&path, &session).expect("save session");
        let loaded = load_session_from(&path).expect("load session");
        assert_eq!(loaded, session);

        let mut newer = loaded.clone();
        newer.tabs[0].custom_title = Some("new workspace".into());
        save_session_to(&path, &newer).unwrap();
        clear_restored_session_at(&path, &loaded.effective_windows()[0]).unwrap();
        assert_eq!(load_session_from(&path).as_ref(), Some(&newer));
        clear_restored_session_at(&path, &newer.effective_windows()[0]).unwrap();
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_v1_json_without_windows_field_and_migrates_effective_windows() {
        let dir = std::env::temp_dir().join(format!("edda-session-v1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.json");
        let v1_json = r#"{
            "version": 1,
            "active_tab": 0,
            "tab_groups": [
                {
                    "id": 5,
                    "name": "Legacy",
                    "color_idx": 1,
                    "collapsed": false
                }
            ],
            "tabs": [
                {
                    "keep_alive": false,
                    "group_id": 5,
                    "root": { "type": "leaf", "cwd": "/tmp", "focused": true }
                }
            ]
        }"#;
        std::fs::write(&path, v1_json).unwrap();

        let loaded = load_session_from(&path).expect("v1 session should load");
        assert!(loaded.windows.is_empty());
        let wins = loaded.effective_windows();
        assert_eq!(wins.len(), 1);
        assert_eq!(wins[0].tabs.len(), 1);
        assert!(!wins[0].tab_groups[0].default_protected);
        assert_eq!(
            wins[0].tabs[0].protection_override,
            ProtectionOverride::Inherit
        );
        assert_eq!(wins[0].tabs[0].protection_origin, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_window_sequential_close_preserves_siblings_and_resets_consumed_epoch() {
        let dir = std::env::temp_dir().join(format!("edda-session-multi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.json");

        // W1 and W2 open in epoch 100 (W2 started at t=1001, W1 closes at t=1002, W2 closes at t=1005).
        let w1 = SavedWindow {
            window_id: 101,
            epoch: 100,
            closed_at_ms: 1002,
            active_tab: 0,
            tab_groups: vec![SavedTabGroup {
                profile: None,
                id: 1,
                name: "W1Group".into(),
                color_idx: 1,
                collapsed: false,
                default_protected: false,
            }],
            tabs: vec![sample_tab("/tmp", Some(11))],
        };
        let w2 = SavedWindow {
            window_id: 202,
            epoch: 100,
            closed_at_ms: 1005,
            active_tab: 0,
            tab_groups: vec![SavedTabGroup {
                profile: None,
                id: 1,
                name: "W2Group".into(),
                color_idx: 2,
                collapsed: false,
                default_protected: false,
            }],
            tabs: vec![sample_tab("/var", Some(22))],
        };

        save_window_session_to(&path, w1.clone(), 1000, None).unwrap();
        save_window_session_to(&path, w2.clone(), 1001, None).unwrap();

        let loaded = load_session_from(&path).expect("multi-window session");
        assert_eq!(loaded.windows.len(), 2);
        assert_eq!(loaded.windows[0].window_id, 101);
        assert_eq!(loaded.windows[1].window_id, 202);
        assert_eq!(loaded.effective_windows().len(), 2);
        let partial = dir.join("partial.json");
        save_session_to(&partial, &loaded).unwrap();
        clear_restored_session_at(&partial, &w1).unwrap();
        assert_eq!(
            load_session_from(&partial).unwrap().windows,
            vec![w2.clone()]
        );

        // Inter-process sibling with a different initial epoch whose closed_at_ms >= started_at_ms is also preserved.
        let w3_other_proc = SavedWindow {
            window_id: 303,
            epoch: 999,
            closed_at_ms: 1010,
            active_tab: 0,
            tab_groups: vec![],
            tabs: vec![sample_tab("/", Some(33))],
        };
        save_window_session_to(&path, w3_other_proc, 1001, None).unwrap();
        let loaded_3 = load_session_from(&path).unwrap();
        assert_eq!(loaded_3.windows.len(), 3);

        // After relaunch (restored_epoch = Some(100)) at t=2000, closing W4 replaces stale consumed epoch 100.
        let w4 = SavedWindow {
            window_id: 404,
            epoch: 2000,
            closed_at_ms: 2010,
            active_tab: 0,
            tab_groups: vec![],
            tabs: vec![sample_tab("/home", Some(44))],
        };
        save_window_session_to(&path, w4, 2000, Some(100)).unwrap();
        let loaded_new = load_session_from(&path).unwrap();
        assert_eq!(loaded_new.windows.len(), 1);
        assert_eq!(loaded_new.windows[0].window_id, 404);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
