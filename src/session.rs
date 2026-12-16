//! Workspace session persistence (tabs, Chrome-style tab groups, split trees, and per-pane CWDs).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::EddaConfig;
use crate::pane::SplitAxis;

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
    pub root: SavedPaneNode,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedSession {
    pub version: u32,
    #[serde(default)]
    pub active_tab: usize,
    #[serde(default)]
    pub tab_groups: Vec<SavedTabGroup>,
    pub tabs: Vec<SavedTab>,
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
    if session.version != SESSION_SCHEMA_VERSION || session.tabs.is_empty() {
        return None;
    }
    Some(session)
}

// Another window may have saved a different workspace since startup.
fn clear_restored_session_at(path: &Path, restored: &SavedSession) -> std::io::Result<()> {
    if load_session_from(path).as_ref() == Some(restored) {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

pub fn clear_restored_session(restored: &SavedSession) {
    if let Some(path) = session_file_path()
        && let Err(err) = clear_restored_session_at(&path, restored)
    {
        eprintln!("edda: failed to clear restored session: {err}");
    }
}

pub fn save_session(session: &SavedSession) {
    if let Some(path) = session_file_path() {
        let _ = save_session_to(&path, session);
    }
}

pub fn load_session() -> Option<SavedSession> {
    session_file_path().and_then(|p| load_session_from(&p))
}

#[cfg(test)]
mod tests {
    use super::*;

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
            }],
            tabs: vec![
                SavedTab {
                    keep_alive: true,
                    custom_title: Some("API".to_owned()),
                    group_id: Some(10),
                    zoomed: false,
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
                    root: SavedPaneNode::Leaf {
                        profile: None,
                        cwd: PathBuf::from("/"),
                        focused: true,
                        daemon_pane_id: Some(9),
                        ssh_target: None,
                    },
                },
            ],
        };

        save_session_to(&path, &session).expect("save session");
        let loaded = load_session_from(&path).expect("load session");
        assert_eq!(loaded, session);

        let mut newer = loaded.clone();
        newer.tabs[0].custom_title = Some("new workspace".into());
        save_session_to(&path, &newer).unwrap();
        clear_restored_session_at(&path, &loaded).unwrap();
        assert_eq!(load_session_from(&path).as_ref(), Some(&newer));
        clear_restored_session_at(&path, &newer).unwrap();
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
