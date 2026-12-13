//! Snapshot construction, scrollback search, live filtering, command block capture, and URL lookup.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rio_graphics::kitty_image_key;
use rio_vt::crosswords::{Crosswords, Mode};
use rio_vt::crosswords::grid::Scroll;
use rio_vt::crosswords::pos::{Column, Line};
use rio_vt::crosswords::square::{ContentTag, Square};
use rio_vt::event::EventListener;

use super::extract::{display_width, extract_line};
use super::radar::EddaEventListener;
use super::session::PtySession;
use super::{SearchMatch, TermImagePlacement, TermLine, TermSnapshot};

impl PtySession {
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

    /// Searches case-insensitively across the entire scrollback + visible grid without building styles.
    /// Returned matches are guaranteed sorted by `(abs_row, start_col)`.
    pub fn search_all(&self, query: &str) -> Vec<SearchMatch> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        let q_width = display_width(&q);
        let guard = self.lock_term();
        let cols = guard.columns();
        let rows = guard.screen_lines();
        let hist = guard.history_size();
        let base_abs = guard.lines_evicted() as i64 + hist as i64;
        let mut matches = Vec::new();
        let mut buf = String::with_capacity(cols);
        let mut lower_buf = String::with_capacity(cols);

        for line_i32 in -(hist as i32)..(rows as i32) {
            extract_plain_line(&guard, Line(line_i32), cols, &mut buf);
            if buf.is_empty() {
                continue;
            }
            let (haystack, is_ascii) = lowercase_into(&mut buf, &mut lower_buf);
            let abs_row = base_abs + i64::from(line_i32);
            let mut search_from = 0usize;
            let mut cell_col = 0usize;
            while let Some(rel) = haystack[search_from..].find(&q) {
                let byte_start = search_from + rel;
                let byte_end = byte_start + q.len();
                let start_col = if is_ascii {
                    byte_start
                } else {
                    cell_col += display_width(&haystack[search_from..byte_start]);
                    cell_col
                };
                let end_col = start_col + q_width;
                matches.push(SearchMatch {
                    abs_row,
                    start_col,
                    end_col,
                });
                cell_col = end_col;
                search_from = byte_end;
            }
        }
        matches
    }

    /// Scrolls the viewport so `abs_row` is visible near the center and returns the fresh snapshot.
    pub fn scroll_to_abs_row(&self, abs_row: i64) -> Option<TermSnapshot> {
        let snap = {
            let mut guard = self.lock_term();
            let hist = guard.history_size() as i64;
            let rows = guard.screen_lines() as i64;
            let base_abs = guard.lines_evicted() as i64 + hist;
            let desired_offset = (base_abs - (abs_row - rows / 2)).clamp(0, hist) as usize;
            let current_offset = guard.display_offset();
            let delta = desired_offset as i32 - current_offset as i32;
            if delta != 0 {
                guard.scroll_display(Scroll::Delta(delta));
                self.dirty.store(false, Ordering::Release);
                Some(self.snapshot_locked(&guard))
            } else {
                None
            }
        };
        snap.map(|s| self.finish_snapshot(s))
    }

    fn live_title(&self) -> String {
        self.current_cwd()
            .and_then(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .or_else(|| (p == Path::new("/")).then(|| "/".to_owned()))
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.title.clone())
    }

    /// Resolves a URL at visible `(row, col)` from either native OSC 8 hyperlinks or `http(s)://` text.
    pub fn url_at(&self, vis_row: usize, col: usize) -> Option<String> {
        let mut buf = String::new();
        {
            let guard = self.lock_term();
            let cols = guard.columns();
            if vis_row >= guard.screen_lines() || col >= cols {
                return None;
            }
            let offset = guard.display_offset() as i32;
            let line_idx = Line(vis_row as i32 - offset);
            if let Some(hl) = guard.cell_hyperlink(line_idx, Column(col)) {
                let uri = hl.uri();
                if !uri.is_empty() {
                    return Some(uri.to_owned());
                }
            }
            extract_plain_line(&guard, line_idx, cols, &mut buf);
        }
        find_url_at_col(&buf, col)
    }

    pub fn snapshot(&self) -> TermSnapshot {
        let snap = {
            let guard = self.lock_term();
            self.snapshot_locked(&guard)
        };
        self.finish_snapshot(snap)
    }

    pub(super) fn finish_snapshot(&self, mut snap: TermSnapshot) -> TermSnapshot {
        snap.title = self.live_title();
        snap
    }

    pub(super) fn snapshot_locked(&self, guard: &Crosswords<EddaEventListener>) -> TermSnapshot {
        let exited = self.exited.load(Ordering::Acquire);
        let cols = guard.columns();
        let rows = guard.screen_lines();
        let display_offset = guard.display_offset();
        let history_size = guard.history_size();
        let cursor = guard.grid.cursor.pos;
        let cursor_visible =
            display_offset == 0 && !exited && guard.mode().contains(Mode::SHOW_CURSOR);

        let mut lines = Vec::with_capacity(rows);
        let offset_i32 = display_offset as i32;
        for row in 0..rows {
            let line_idx = Line(row as i32 - offset_i32);
            lines.push(extract_line(guard, line_idx, cols));
        }

        // Collect visible Kitty & Sixel/iTerm2 image placements in stable absolute row space.
        let viewport_top_abs =
            guard.lines_evicted() as i64 + history_size as i64 - display_offset as i64;
        let mut images = Vec::new();
        if let Ok(tex_map) = self.textures.lock() {
            for p in guard.graphics.kitty_placements.values() {
                let key = kitty_image_key(p.image_id);
                let Some(img) = tex_map.get(&key) else {
                    continue;
                };
                let vis_row = (p.dest_row - viewport_top_abs) as f32;
                let span_rows = p.rows.max(1) as f32;
                if vis_row + span_rows <= 0.0 || vis_row >= rows as f32 {
                    continue;
                }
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
                let Some(img) = tex_map.get(&p.image_key) else {
                    continue;
                };
                let vis_row = (p.abs_row - viewport_top_abs) as f32;
                let span_rows = p.rows.max(1) as f32;
                if vis_row + span_rows <= 0.0 || vis_row >= rows as f32 {
                    continue;
                }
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
            title: String::new(),
            cursor_col: cursor.col.0,
            cursor_row: cursor.row.0.max(0) as usize,
            cursor_visible,
            display_offset,
            history_size,
            viewport_top_abs,
            exited,
            lines,
            images,
        }
    }
}


fn lowercase_into<'a>(buf: &'a mut str, lower_buf: &'a mut String) -> (&'a str, bool) {
    if buf.is_ascii() {
        buf.make_ascii_lowercase();
        (buf, true)
    } else {
        lower_buf.clear();
        for ch in buf.chars() {
            for lc in ch.to_lowercase() {
                lower_buf.push(lc);
            }
        }
        (lower_buf.as_str(), false)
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
        {
            effective -= 1;
            continue;
        }
        break;
    }
    effective
}

pub(super) fn filter_lines_locked<T: EventListener>(
    term: &Crosswords<T>,
    query: &str,
    regex: Option<&regex::Regex>,
    max_lines: usize,
) -> (Vec<TermLine>, usize) {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return (Vec::new(), 0);
    }
    let q = if regex.is_none() {
        trimmed.to_lowercase()
    } else {
        String::new()
    };
    let q_ascii = q.is_ascii();
    let cap = max_lines.max(1);
    let cols = term.columns();
    let rows = term.screen_lines();
    let hist = term.history_size();
    let mut buf = String::with_capacity(cols);
    let mut lower_buf = String::with_capacity(cols);
    let mut matched_indices: VecDeque<i32> = VecDeque::with_capacity(cap);
    let mut total_non_empty = 0usize;

    for line_i32 in -(hist as i32)..(rows as i32) {
        extract_plain_line(term, Line(line_i32), cols, &mut buf);
        if buf.is_empty() {
            continue;
        }
        total_non_empty += 1;
        let is_match = if let Some(re) = regex {
            re.is_match(&buf)
        } else if q_ascii && buf.is_ascii() && buf.len() < q.len() {
            false
        } else {
            let (hay, _) = lowercase_into(&mut buf, &mut lower_buf);
            hay.contains(&q)
        };
        if is_match {
            if matched_indices.len() == cap {
                matched_indices.pop_front();
            }
            matched_indices.push_back(line_i32);
        }
    }

    let lines = matched_indices
        .into_iter()
        .map(|idx| extract_line(term, Line(idx), cols))
        .collect();
    (lines, total_non_empty)
}

pub(super) fn recent_plain_text_locked<T: EventListener>(term: &Crosswords<T>, max_lines: usize) -> String {
    let cap = max_lines.clamp(1, 500);
    let cols = term.columns();
    let rows = term.screen_lines();
    let hist = term.history_size();
    let first_line = -(hist as i32);

    // Find the last non-blank row so blank bottom viewport rows do not crowd out real output.
    let mut end_idx = None;
    for line_i32 in (first_line..(rows as i32)).rev() {
        if plain_line_effective_cols(term, Line(line_i32), cols) > 0 {
            end_idx = Some(line_i32);
            break;
        }
    }
    let Some(end_line) = end_idx else {
        return String::new();
    };

    let start_line = (end_line - (cap as i32) + 1).max(first_line);
    let line_count = (end_line - start_line + 1) as usize;
    let mut out = String::with_capacity(line_count * 32);
    let mut buf = String::with_capacity(cols);
    for (idx, line_i32) in (start_line..=end_line).enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        extract_plain_line(term, Line(line_i32), cols, &mut buf);
        out.push_str(&buf);
    }
    out
}

pub(super) fn extract_plain_line<T: EventListener>(
    term: &Crosswords<T>,
    line_idx: Line,
    cols: usize,
    out: &mut String,
) {
    out.clear();
    let limit = plain_line_effective_cols(term, line_idx, cols);
    if limit == 0 {
        return;
    }
    let grid = &term.grid;
    let row = &grid[line_idx];
    for col in 0..limit {
        let sq: Square = row[Column(col)];
        if sq.is_spacer() || sq.is_leading_spacer() {
            continue;
        }
        if matches!(sq.content_tag(), ContentTag::Codepoint) {
            let c = sq.c();
            out.push(if c == '\0' { ' ' } else { c });
            if let Some(eid) = sq.extras_id_checked()
                && let Some(ex) = grid.extras_table.get(eid)
            {
                out.extend(ex.zerowidth.iter().copied());
            }
        } else {
            out.push(' ');
        }
    }
}


fn is_empty_prompt_line(line: &str) -> bool {
    let t = line.trim();
    matches!(t, "❯" | ">" | "$" | "%" | "#" | "λ")
}

pub(super) fn is_prompt_header_or_clock_line(line: &str) -> bool {
    let t = line.trim();
    if t == "~"
        || t.starts_with("~/")
        || t.starts_with("~ ")
        || t.starts_with('/')
        || t.contains(" on ")
    {
        return true;
    }
    // Wrapped right-prompt clock fragments (e.g. `12:45:19`, ` 12:4`, `5:19`).
    t.len() <= 20
        && t.contains(':')
        && t.chars()
            .all(|c| c.is_ascii_digit() || c == ':' || c.is_whitespace() || !c.is_ascii())
}

pub(super) fn strip_trailing_prompts(lines: &mut Vec<String>) {
    loop {
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        let Some(last) = lines.last() else {
            break;
        };
        if !is_empty_prompt_line(last) {
            break;
        }
        lines.pop();
        for _ in 0..3 {
            while lines.last().is_some_and(String::is_empty) {
                lines.pop();
            }
            let Some(prev) = lines.last() else {
                break;
            };
            if is_prompt_header_or_clock_line(prev) {
                lines.pop();
            } else {
                break;
            }
        }
    }
}

pub(super) fn extract_last_command_block_from_lines(mut history: Vec<String>, mut screen: Vec<String>) -> String {
    strip_trailing_prompts(&mut screen);
    if screen.is_empty() {
        return String::new();
    }
    history.append(&mut screen);
    let lines = history;

    let max_back = lines.len().saturating_sub(100);
    let mut start = max_back;
    for idx in (max_back..lines.len()).rev() {
        if is_command_prompt_line(&lines[idx]) {
            start = idx;
            break;
        }
    }

    lines[start..].join("\n")
}

pub(super) fn is_command_prompt_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("❯ ")
        || t.starts_with("> ")
        || t.starts_with("$ ")
        || t.starts_with("% ")
        || t.starts_with("# ")
        || t.starts_with("λ ")
}


pub fn find_url_at_col(line: &str, target_col: usize) -> Option<String> {
    let mut scan = 0usize;
    while scan < line.len() {
        let rest = &line[scan..];
        let rel = match (rest.find("https://"), rest.find("http://")) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };
        let byte_start = scan + rel;
        let tail = &line[byte_start..];
        let mut byte_len = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
            .unwrap_or(tail.len());
        let mut candidate = &tail[..byte_len];
        // Strip common trailing punctuation not part of URLs.
        while candidate.ends_with(['.', ',', ';', ':', ')', ']', '}']) {
            byte_len -= 1;
            candidate = &tail[..byte_len];
        }
        let col_start = display_width(&line[..byte_start]);
        let col_end = col_start + display_width(candidate);
        let min_len = if candidate.starts_with("https://") { 8 } else { 7 };
        if target_col >= col_start && target_col < col_end && candidate.len() > min_len {
            return Some(candidate.to_owned());
        }
        scan = byte_start + byte_len.max(1);
    }
    None
}

