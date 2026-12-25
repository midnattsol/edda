//! Snapshot construction, scrollback search, live filtering, command block capture, and URL lookup.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rio_graphics::kitty_image_key;
use rio_vt::crosswords::grid::Scroll;
use rio_vt::crosswords::pos::{Column, Line};
use rio_vt::crosswords::square::ContentTag;
use rio_vt::crosswords::style::StyleFlags;
use rio_vt::crosswords::{Crosswords, Mode};
use rio_vt::event::EventListener;

use super::extract::{display_width, extract_line};
use super::listener::EddaEventListener;
use super::session::PtySession;
use super::{CwdLocation, ProgressStatus, SearchMatch, TermImagePlacement, TermLine, TermSnapshot};

const MAX_SYNC_SCAN_HISTORY: usize = 100_000;
const MAX_SEARCH_MATCHES: usize = 20_000;
const EXTRACT_BATCH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirtyTail {
    Clean,
    Contended,
    Dirty(Vec<String>),
}

impl CwdLocation {
    fn with_host(&self, path: &str) -> String {
        if self.is_remote {
            format!("{}:{path}", self.host.as_deref().unwrap_or("remote"))
        } else {
            path.to_owned()
        }
    }

    pub fn display_path(&self) -> String {
        self.with_host(&self.path)
    }

    /// OSC 7 may describe a different platform. A backslash in a local Unix
    /// directory name, however, is a literal character.
    pub fn components_rev(&self) -> impl Iterator<Item = &str> {
        let windows_drive =
            matches!(self.path.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic());
        let backslash = self.is_remote || cfg!(windows) || windows_drive;
        self.path
            .rsplit(move |c| c == '/' || (backslash && c == '\\'))
            .filter(|part| !part.is_empty() && *part != ".")
    }

    pub fn title(&self) -> String {
        self.with_host(self.components_rev().next().unwrap_or("/"))
    }
}

impl PtySession {
    /// Read a small absolute range without moving the terminal's own viewport.
    pub fn preview_before(&self, end: i64, rows: usize) -> Option<Vec<TermLine>> {
        let term = self.term.try_lock().ok()?;
        let oldest = term.lines_evicted() as i64;
        let base = oldest + term.history_size() as i64;
        let end = end.clamp(oldest, base + term.screen_lines() as i64);
        let start = (end - rows as i64).max(oldest);
        Some(
            (start..end)
                .map(|row| extract_line(&term, Line((row - base) as i32), term.columns()))
                .collect(),
        )
    }

    /// Read just the requested tail for hidden cards, without extracting a
    /// styled snapshot or waiting on the parser.
    pub fn dirty_screen_tail(&self, limit: usize) -> DirtyTail {
        if !self.is_dirty() {
            return DirtyTail::Clean;
        }
        let Ok(grid) = self.term.try_lock() else {
            return DirtyTail::Contended;
        };
        let mut lines = Vec::new();
        let mut buf = String::new();
        for row in (0..grid.screen_lines()).rev() {
            extract_plain_line(&grid, Line(row as i32), grid.columns(), &mut buf);
            if buf.is_empty() && lines.is_empty() {
                continue;
            }
            lines.push(std::mem::take(&mut buf));
            if lines.len() == limit {
                break;
            }
        }
        DirtyTail::Dirty(lines)
    }

    pub fn visible_plain_text(&self) -> String {
        let mut lines = {
            let guard = self.lock_term();
            let cols = guard.columns();
            let rows = guard.screen_lines();
            let offset_i32 = guard.display_offset() as i32;
            let mut lines = Vec::with_capacity(rows);
            let mut buf = String::with_capacity(cols);
            for row in 0..rows {
                extract_plain_line(&guard, Line(row as i32 - offset_i32), cols, &mut buf);
                lines.push(buf.clone());
            }
            lines
        };
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        lines.join("\n")
    }

    /// Scrolls the viewport so `abs_row` is visible near the center and returns the fresh snapshot.
    pub fn scroll_to_abs_row(&self, abs_row: i64) -> Option<TermSnapshot> {
        {
            let mut guard = self.lock_term();
            let hist = guard.history_size() as i64;
            let rows = guard.screen_lines() as i64;
            let base_abs = guard.lines_evicted() as i64 + hist;
            let desired_offset = (base_abs - (abs_row - rows / 2)).clamp(0, hist) as usize;
            let current_offset = guard.display_offset();
            let delta = desired_offset as i32 - current_offset as i32;
            if delta == 0 {
                return None;
            }
            guard.scroll_display(Scroll::Delta(delta));
        }
        self.snapshot_after_scroll()
    }

    pub fn osc7_location(&self) -> Option<CwdLocation> {
        self.osc7.lock().ok().and_then(|g| g.clone())
    }

    pub fn progress(&self) -> Option<ProgressStatus> {
        if self.exited.load(Ordering::Acquire) {
            return None;
        }
        self.progress.lock().ok().and_then(|g| *g)
    }

    pub fn current_cwd(&self) -> Option<PathBuf> {
        if let Some(loc) = self.osc7_location()
            && !loc.is_remote
        {
            return Some(PathBuf::from(loc.path));
        }
        self.process_cwd()
    }

    fn process_cwd(&self) -> Option<PathBuf> {
        let pid = self.shell_pid()?;
        let now = std::time::Instant::now();
        if let Ok(t) = self.timing.lock()
            && let Some((at, ref cached)) = t.cached_cwd
            && now.saturating_duration_since(at) < std::time::Duration::from_millis(500)
        {
            return cached.clone();
        }
        let fresh = edda_platform::process_cwd(pid);
        if let Ok(mut t) = self.timing.lock() {
            t.cached_cwd = Some((now, fresh.clone()));
        }
        fresh
    }

    fn cwd_location(&self) -> Option<CwdLocation> {
        self.osc7_location().or_else(|| {
            self.process_cwd().map(|path| CwdLocation {
                host: None,
                path: path
                    .into_os_string()
                    .into_string()
                    .unwrap_or_else(|path| path.to_string_lossy().into_owned()),
                is_remote: false,
            })
        })
    }

    pub fn display_cwd(&self) -> Option<String> {
        self.cwd_location().map(|loc| loc.display_path())
    }

    pub fn launch_title(&self) -> &str {
        &self.title
    }

    pub fn snapshot(&self) -> TermSnapshot {
        let snap = {
            let guard = self.lock_term();
            let offset = guard.display_offset() as i32;
            let lines = (0..guard.screen_lines())
                .map(|r| extract_line(&guard, Line(r as i32 - offset), guard.columns()))
                .collect();
            self.snapshot_locked(&guard, lines)
        };
        self.finish_snapshot(snap)
    }

    pub(super) fn finish_snapshot(&self, mut snap: TermSnapshot) -> TermSnapshot {
        snap.progress = if snap.exited { None } else { self.progress() };
        snap.last_exit_code = if snap.exited {
            None
        } else {
            self.last_exit_code()
        };
        snap.cwd = self.cwd_location();
        snap.title = snap
            .cwd
            .as_ref()
            .map(CwdLocation::title)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.title.clone());
        snap
    }

    pub(super) fn snapshot_locked(
        &self,
        guard: &Crosswords<EddaEventListener>,
        lines: Vec<TermLine>,
    ) -> TermSnapshot {
        let exited = self.exited.load(Ordering::Acquire);
        let rows = guard.screen_lines();
        let display_offset = guard.display_offset();
        let history_size = guard.history_size();
        let cursor = guard.grid.cursor.pos;
        let cursor_visible =
            display_offset == 0 && !exited && guard.mode().contains(Mode::SHOW_CURSOR);

        // Collect visible Kitty & Sixel/iTerm2 image placements in stable absolute row space.
        let viewport_top_abs =
            guard.lines_evicted() as i64 + history_size as i64 - display_offset as i64;
        let mut images = Vec::new();
        if !(guard.graphics.kitty_placements.is_empty()
            && guard.graphics.atlas_placements.is_empty())
            && let Ok(mut tex_map) = self.textures.lock()
        {
            for p in guard.graphics.kitty_placements.values() {
                let key = kitty_image_key(p.image_id);
                let Some((img, exposed)) = tex_map.get_mut(&key) else {
                    continue;
                };
                let vis_row = (p.dest_row - viewport_top_abs) as f32;
                let span_rows = p.rows.max(1) as f32;
                if vis_row + span_rows <= 0.0 || vis_row >= rows as f32 {
                    continue;
                }
                *exposed = true;
                images.push(TermImagePlacement {
                    image: Arc::clone(img),
                    col: p.dest_col,
                    vis_row,
                    cols: p.columns.max(1) as f32,
                    rows: span_rows,
                    z_index: p.z_index,
                });
            }
            for p in &guard.graphics.atlas_placements {
                let Some((img, exposed)) = tex_map.get_mut(&p.image_key) else {
                    continue;
                };
                let vis_row = (p.abs_row - viewport_top_abs) as f32;
                let span_rows = p.rows.max(1) as f32;
                if vis_row + span_rows <= 0.0 || vis_row >= rows as f32 {
                    continue;
                }
                *exposed = true;
                images.push(TermImagePlacement {
                    image: Arc::clone(img),
                    col: p.col,
                    vis_row,
                    cols: p.columns.max(1) as f32,
                    rows: span_rows,
                    z_index: 0,
                });
            }
        }
        images.sort_by_key(|p| p.z_index);

        TermSnapshot {
            generation: super::next_snapshot_generation(),
            columns: guard.columns(),
            alternate_screen: guard.mode().contains(Mode::ALT_SCREEN),
            history_epoch: self.history_epoch.load(Ordering::Acquire),
            colors: super::TerminalDefaults::from_colors(guard.colors()),
            title: String::new(),
            cursor_col: cursor.col.0,
            cursor_row: cursor.row.0.max(0) as usize,
            cursor_visible,
            cursor_shape: guard.cursor_shape.into(),
            cursor_blinking: guard.blinking_cursor,
            display_offset,
            history_size,
            viewport_top_abs,
            exited,
            progress: None,
            last_exit_code: None,
            cwd: None,
            lines,
            images,
        }
    }
}

fn lowercase_into<'a>(buf: &'a mut str, lower_buf: &'a mut String) -> &'a str {
    if buf.is_ascii() {
        buf.make_ascii_lowercase();
        buf
    } else {
        lower_buf.clear();
        for ch in buf.chars() {
            for lc in ch.to_lowercase() {
                lower_buf.push(lc);
            }
        }
        lower_buf.as_str()
    }
}

pub(super) fn plain_line_effective_cols<T: EventListener>(
    term: &Crosswords<T>,
    line_idx: Line,
    cols: usize,
) -> usize {
    let row = &term.grid[line_idx];
    let mut effective = cols.min(row.len());
    while effective > 0 {
        let sq = row[Column(effective - 1)];
        if sq.is_spacer() || sq.is_leading_spacer() {
            effective -= 1;
            continue;
        }
        if !matches!(sq.content_tag(), ContentTag::Codepoint)
            || (matches!(sq.c(), ' ' | '\0') && sq.extras_id_checked().is_none())
            || (row.has_styles && term.grid.style_of(&sq).flags.contains(StyleFlags::HIDDEN))
        {
            effective -= 1;
            continue;
        }
        break;
    }
    effective
}

/// Walk newest first, keeping the initial absolute range even when output scrolls.
/// Only copy a small batch under the terminal lock. Regex and text matching can
/// take arbitrarily longer and must run after releasing it.
fn scan_recent<T: EventListener>(
    term: &Mutex<Crosswords<T>>,
    cancelled: &impl Fn() -> bool,
    mut range: Option<(i64, i64)>,
    mut visit: impl FnMut(i64, &mut str) -> bool,
) {
    const BATCH: usize = 64;
    let mut buffers: [String; BATCH] = std::array::from_fn(|_| String::new());
    while !cancelled() {
        let (end, count) = {
            let grid = term
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let oldest = grid.lines_evicted() as i64;
            let base = oldest + grid.history_size() as i64;
            let top = base + grid.screen_lines() as i64;
            let (start, end) = range.unwrap_or((
                base - grid.history_size().min(MAX_SYNC_SCAN_HISTORY) as i64,
                top,
            ));
            let end = end.min(top);
            let floor = start.max(oldest);
            if end <= floor {
                break;
            }
            let count = BATCH.min((end - floor) as usize);
            for (i, buf) in buffers[..count].iter_mut().enumerate() {
                let row = Line((end - 1 - i as i64 - base) as i32);
                extract_plain_line(&grid, row, grid.columns(), buf);
            }
            range = Some((start, end - count as i64));
            (end, count)
        };
        for (i, buf) in buffers[..count].iter_mut().enumerate() {
            if !buf.is_empty() && !visit(end - 1 - i as i64, buf) {
                return;
            }
        }
    }
}

pub(super) fn search_all<T: EventListener>(
    term: &Mutex<Crosswords<T>>,
    query: &str,
    case_sensitive: bool,
    regex: Option<&regex::Regex>,
    cancelled: impl Fn() -> bool,
) -> Vec<SearchMatch> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let q = if case_sensitive {
        trimmed.to_owned()
    } else {
        trimmed.to_lowercase()
    };
    let q_width = display_width(&q);
    let mut matches = Vec::new();
    let mut lower_buf = String::new();
    scan_recent(term, &cancelled, None, |abs_row, buf| {
        let first = matches.len();
        if let Some(re) = regex {
            let mut cursor = 0;
            let mut col = 0;
            for m in re.find_iter(buf).filter(|m| !m.is_empty()) {
                let start_col = col + display_width(&buf[cursor..m.start()]);
                col = start_col + display_width(m.as_str());
                cursor = m.end();
                matches.push(SearchMatch {
                    abs_row,
                    start_col,
                    end_col: col,
                });
            }
        } else {
            let haystack = if case_sensitive {
                &*buf
            } else {
                lowercase_into(buf, &mut lower_buf)
            };
            let mut cursor = 0;
            let mut col = 0;
            for (offset, _) in haystack.match_indices(&q) {
                let start_col = col + display_width(&haystack[cursor..offset]);
                col = start_col + q_width;
                cursor = offset + q.len();
                matches.push(SearchMatch {
                    abs_row,
                    start_col,
                    end_col: col,
                });
            }
        }
        // Keep the rightmost hits if the last row crosses the result limit.
        matches[first..].reverse();
        matches.len() < MAX_SEARCH_MATCHES
    });
    matches.truncate(MAX_SEARCH_MATCHES);
    matches.reverse();
    matches
}

mod scrollback;
pub use scrollback::FilterCache;
pub(super) use scrollback::*;

/// Find the foreground job from the controlling terminal's process group.
/// Prompt helpers and background jobs can outlive the command that started them.
#[cfg(target_os = "linux")]
fn foreground_job(stat: &str) -> Option<u32> {
    // /proc/PID/stat fields after "(comm)" start at 3. The name can contain ')'.
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    let shell_group = fields.nth(2)?.parse::<u32>().ok()?; // pgrp (5)
    let foreground = fields.nth(2)?.parse::<u32>().ok()?; // tpgid (8), -1 without a tty
    (foreground != 0 && foreground != shell_group).then_some(foreground)
}

/// Read the job leader so helper processes cannot replace the application's title.
#[cfg(target_os = "linux")]
pub fn linux_foreground_child(shell_pid: u32) -> Option<(String, String)> {
    let stat = std::fs::read_to_string(format!("/proc/{shell_pid}/stat")).ok()?;
    let leader = foreground_job(&stat)?;
    let comm = std::fs::read_to_string(format!("/proc/{leader}/comm"))
        .ok()?
        .trim()
        .to_owned();
    if comm.is_empty() || super::shell_integration::is_shell_helper(&comm) {
        return None;
    }
    let cmdline = std::fs::read(format!("/proc/{leader}/cmdline"))
        .ok()
        .map(|bytes| {
            String::from_utf8_lossy(&bytes)
                .replace('\0', " ")
                .trim()
                .to_owned()
        })
        .unwrap_or_else(|| comm.clone());
    Some((comm, cmdline))
}

#[cfg(all(test, target_os = "linux"))]
mod foreground_tests {
    use super::foreground_job;

    #[test]
    fn idle_shell_and_detached_tty_keep_directory_title() {
        assert_eq!(foreground_job("120 (zsh) S 1 120 120 34818 120 0"), None);
        assert_eq!(foreground_job("120 (zsh) S 1 120 120 0 -1 0"), None);
    }

    #[test]
    fn foreground_group_is_independent_of_shell_name_and_pid() {
        assert_eq!(
            foreground_job("122 (my ) shell) S 1 120 120 34818 421 0"),
            Some(421)
        );
    }
}
