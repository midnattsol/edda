//! Workspace session persistence (tabs, Chrome-style tab groups, split trees, and per-pane CWDs).

use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use edda::identity::ProcessFingerprint;
use edda::process_supervision::ProcessSupervisor;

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
    /// Set only on a recovery snapshot. Another instance must leave a live window alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_owner: Option<ProcessFingerprint>,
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
    pub fn into_windows(self) -> Vec<SavedWindow> {
        if !self.windows.is_empty() {
            return self.windows;
        }
        if self.tabs.is_empty() {
            return Vec::new();
        }
        vec![SavedWindow {
            window_id: 0,
            epoch: 0,
            closed_at_ms: 0,
            checkpoint_owner: None,
            active_tab: self.active_tab,
            tab_groups: self.tab_groups,
            tabs: self.tabs,
        }]
    }
}

/// Returns the default workspace session file path (`~/.config/edda/session.json`).
pub fn session_file_path() -> Option<PathBuf> {
    EddaConfig::config_path().and_then(|p| p.parent().map(|dir| dir.join("session.json")))
}

/// Atomically writes `session` to `path` via a sibling temp file + rename.
pub fn save_session_to(path: &Path, session: &SavedSession) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    // Session metadata contains paths, remote targets and user-assigned titles.
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    {
        let mut writer = BufWriter::new(&mut tmp);
        serde_json::to_writer_pretty(&mut writer, session)
            .map_err(|e| format!("serialize session: {e}"))?;
        writer.flush().map_err(|e| e.to_string())?;
    }
    tmp.persist(path).map_err(|e| e.to_string())?;
    Ok(())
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

// Serialize read/modify/write across windows and independent Edda processes.
// The sibling lock stays valid when the session file is atomically replaced.
fn update_windows(
    path: &Path,
    edit: impl FnOnce(&mut Vec<SavedWindow>) -> bool,
) -> Result<(), String> {
    static SAVE_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = SAVE_MUTEX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path.with_extension("json.lock"))
        .map_err(|e| e.to_string())?;
    file.lock().map_err(|e| e.to_string())?;
    let mut windows = load_session_from(path)
        .map(SavedSession::into_windows)
        .unwrap_or_default();
    if !edit(&mut windows) {
        return Ok(());
    }
    if let Some(session) = from_windows(windows) {
        save_session_to(path, &session)
    } else {
        std::fs::remove_file(path).map_err(|e| e.to_string())
    }
}

fn from_windows(windows: Vec<SavedWindow>) -> Option<SavedSession> {
    let primary = windows.last()?;
    Some(SavedSession {
        version: SESSION_SCHEMA_VERSION,
        active_tab: primary.active_tab,
        tab_groups: primary.tab_groups.clone(),
        tabs: primary.tabs.clone(),
        windows,
    })
}

fn save_window_session_to(
    path: &Path,
    mut window: SavedWindow,
    started_at_ms: u64,
    restored: Option<&SavedWindow>,
) -> Result<(), String> {
    update_windows(path, |windows| {
        windows.retain(|w| {
            if w.window_id == window.window_id || Some(w) == restored {
                return false;
            }
            // Never consume a sibling's recovery point on clean shutdown.
            if w.checkpoint_owner.is_some() {
                return true;
            }
            let same_epoch = w.epoch != 0 && w.epoch == window.epoch;
            let concurrent = w.closed_at_ms >= started_at_ms && w.closed_at_ms > 0;
            restored.is_none_or(|old| old.epoch == 0 || old.epoch != w.epoch)
                && (same_epoch || concurrent)
        });
        if let Some(first) = windows
            .iter()
            .find(|w| w.checkpoint_owner.is_none() && w.epoch != 0)
        {
            window.epoch = first.epoch;
        }
        windows.push(window);
        true
    })
}

pub fn save_window_session(
    window: SavedWindow,
    started_at_ms: u64,
    restored: Option<&SavedWindow>,
) {
    if let Some(path) = session_file_path()
        && let Err(err) = save_window_session_to(&path, window, started_at_ms, restored)
    {
        eprintln!("edda: failed to save workspace: {err}");
    }
}

pub(super) fn save_checkpoint_to(
    path: &Path,
    window: &SavedWindow,
    restored: Option<&SavedWindow>,
    valid: &AtomicBool,
) -> Result<(), String> {
    update_windows(path, |windows| {
        // Recheck after locking so delayed work cannot undo a close or an opt-out.
        if !valid.load(Ordering::Acquire) {
            return false;
        }
        windows.retain(|w| w.window_id != window.window_id && Some(w) != restored);
        windows.push(window.clone());
        true
    })
}

fn clear_window_at(path: &Path, id: u64, restored: Option<&SavedWindow>) -> Result<(), String> {
    update_windows(path, |windows| {
        let before = windows.len();
        windows.retain(|w| {
            !(w.window_id == id && w.checkpoint_owner.is_some()) && Some(w) != restored
        });
        windows.len() != before
    })
}

pub fn clear_window(id: u64, restored: Option<&SavedWindow>) {
    if let Some(path) = session_file_path()
        && let Err(err) = clear_window_at(&path, id, restored)
    {
        eprintln!("edda: failed to clear workspace: {err}");
    }
}

fn restorable_session_from(path: &Path) -> Option<SavedSession> {
    let mut windows = load_session_from(path)?.into_windows();
    windows.retain(|w| {
        !w.checkpoint_owner
            .is_some_and(ProcessSupervisor::is_process_alive)
    });
    from_windows(windows)
}

pub fn load_session() -> Option<SavedSession> {
    session_file_path().and_then(|p| restorable_session_from(&p))
}

#[cfg(test)]
mod tests;
