//! Incremental filters and text extraction in absolute row space.
use super::*;
use crate::selection::TextSelection;

impl PtySession {
    /// Read absolute selection rows without moving the viewport or consuming damage.
    /// Use the painted frame wherever possible, even during a synchronized redraw.
    pub fn selection_text(&self, selection: TextSelection, snap: &TermSnapshot) -> Option<String> {
        let ((first, _), (last, _)) = selection.ordered();
        let visible = snap.viewport_rows();
        if visible.contains(&first) && visible.contains(&last) {
            return selection.in_rows(visible)?.extract_text(snap);
        }
        let screen = visible.start + snap.display_offset;
        if snap.alternate_screen
            || !selection.is_non_empty()
            || first < screen.saturating_sub(snap.history_size)
            || last >= screen + snap.lines.len()
        {
            return None;
        }

        let mut out = String::new();
        let mut batch = Vec::with_capacity(EXTRACT_BATCH);
        for start in (first..=last).step_by(EXTRACT_BATCH) {
            let end = (start + EXTRACT_BATCH).min(last + 1);
            {
                let grid = self.lock_term();
                let oldest = grid.lines_evicted() as usize;
                let base = oldest + grid.history_size();
                if self.history_epoch.load(Ordering::Acquire) != snap.history_epoch
                    || grid.mode().contains(Mode::ALT_SCREEN)
                    || grid.columns() != snap.columns
                    || start < oldest
                    || end > base + grid.screen_lines()
                {
                    return None;
                }
                for row in start..end {
                    if visible.contains(&row) {
                        batch.push(snap.lines[row - visible.start].clone());
                    } else {
                        let idx = Line((row as i64 - base as i64) as i32);
                        batch.push(extract_line(&grid, idx, snap.columns));
                    }
                }
            }
            for (row, line) in (start..end).zip(batch.drain(..)) {
                selection.append_row(row, &line, &mut out);
            }
        }
        (!out.is_empty()).then_some(out)
    }
}

/// Absolute row numbers only. The mutable screen is rescanned on each update.
/// Each filter edit starts a new cache, even when the previous scan is in flight.
#[derive(Debug, Default, Clone)]
pub struct FilterCache {
    geometry: (usize, usize, bool),
    history_epoch: u64,
    start: i64,
    screen: i64,
    nonempty: std::collections::VecDeque<i64>,
    hits: std::collections::VecDeque<i64>,
}

#[cfg(test)]
pub(in crate::pty) fn filter_lines<T: EventListener>(
    term: &Mutex<Crosswords<T>>,
    query: &str,
    regex: Option<&regex::Regex>,
    max_lines: usize,
    cancelled: impl Fn() -> bool,
) -> (Vec<TermLine>, usize) {
    FilterCache::default().update(term, query, regex, max_lines, cancelled)
}

impl FilterCache {
    #[cfg(test)]
    pub(in crate::pty) fn update<T: EventListener>(
        &mut self,
        term: &Mutex<Crosswords<T>>,
        query: &str,
        regex: Option<&regex::Regex>,
        max_lines: usize,
        cancelled: impl Fn() -> bool,
    ) -> (Vec<TermLine>, usize) {
        let zero_epoch = AtomicU64::new(0);
        self.update_with_epoch(term, &zero_epoch, query, regex, max_lines, cancelled)
    }

    pub(in crate::pty) fn update_with_epoch<T: EventListener>(
        &mut self,
        term: &Mutex<Crosswords<T>>,
        history_epoch: &AtomicU64,
        query: &str,
        regex: Option<&regex::Regex>,
        max_lines: usize,
        cancelled: impl Fn() -> bool,
    ) -> (Vec<TermLine>, usize) {
        let q = query.trim().to_lowercase();
        if q.is_empty() || cancelled() {
            return (Vec::new(), 0);
        }
        let (epoch, start, screen, geometry) = {
            let grid = term
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let base = grid.lines_evicted() as i64 + grid.history_size() as i64;
            (
                history_epoch.load(Ordering::Acquire),
                base - grid.history_size().min(MAX_SYNC_SCAN_HISTORY) as i64,
                base,
                (
                    grid.columns(),
                    grid.screen_lines(),
                    grid.mode().contains(Mode::ALT_SCREEN),
                ),
            )
        };
        if self.geometry != geometry
            || self.history_epoch != epoch
            || start < self.start
            || screen < self.screen
        {
            *self = Self::default();
        }
        let from = self.screen.max(start);
        for rows in [&mut self.nonempty, &mut self.hits] {
            while rows.front().is_some_and(|&row| row < start) {
                rows.pop_front();
            }
        }
        let mut new_rows = Vec::new();
        let mut new_hits = Vec::new();
        let mut lower_buf = String::new();
        let mut visible_count = 0;
        let mut visible_hits = Vec::new();
        let range = (from, screen + geometry.1 as i64);
        scan_recent(term, &cancelled, Some(range), |abs, buf| {
            let history = abs < screen;
            if history {
                new_rows.push(abs);
            } else {
                visible_count += 1;
            }
            // Keep a full history budget even when the screen temporarily
            // contains many matches. Those can disappear on the next redraw.
            let hits = if history {
                &mut new_hits
            } else {
                &mut visible_hits
            };
            if hits.len() < max_lines
                && match regex {
                    Some(re) => re.is_match(buf),
                    None => lowercase_into(buf, &mut lower_buf).contains(&q),
                }
            {
                hits.push(abs);
            }
            true
        });
        if cancelled() || history_epoch.load(Ordering::Acquire) != epoch {
            if history_epoch.load(Ordering::Acquire) != epoch {
                *self = Self::default();
            }
            return (Vec::new(), 0);
        }
        self.geometry = geometry;
        self.history_epoch = epoch;
        self.screen = screen;
        self.start = start;
        self.nonempty.extend(new_rows.into_iter().rev());
        self.hits.extend(new_hits.into_iter().rev());
        self.hits.drain(..self.hits.len().saturating_sub(max_lines));

        let target_rows: Vec<i64> = visible_hits
            .into_iter()
            .chain(self.hits.iter().rev().copied())
            .take(max_lines)
            .collect();
        let mut lines = Vec::with_capacity(target_rows.len());
        for chunk in target_rows.chunks(EXTRACT_BATCH) {
            if cancelled() {
                return (Vec::new(), 0);
            }
            let grid = term
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let oldest = grid.lines_evicted() as i64;
            let base = oldest + grid.history_size() as i64;
            let top = base + grid.screen_lines() as i64;
            let cols = grid.columns();
            for &abs in chunk {
                if (oldest..top).contains(&abs) {
                    lines.push(extract_line(&grid, Line((abs - base) as i32), cols));
                }
            }
        }
        lines.reverse();
        (lines, self.nonempty.len() + visible_count)
    }
}

pub(in crate::pty) fn recent_plain_text_locked<T: EventListener>(
    term: &Crosswords<T>,
    max_lines: usize,
) -> String {
    recent_text_with_cursor(term, max_lines).0
}

/// Capture text and its absolute first row under the same lock, independent
/// of the UI viewport, publication cadence and scrollback eviction.
pub(in crate::pty) fn recent_text_with_cursor<T: EventListener>(
    term: &Crosswords<T>,
    max_lines: usize,
) -> (String, u64) {
    scoped_text_with_cursor(term, max_lines, true)
}

pub(in crate::pty) fn scoped_text_with_cursor<T: EventListener>(
    term: &Crosswords<T>,
    max_lines: usize,
    history: bool,
) -> (String, u64) {
    let base = term.lines_evicted() + term.history_size() as u64;
    let cap = max_lines.clamp(1, 500);
    let cols = term.columns();
    let rows = term.screen_lines();
    let hist = if history {
        term.history_size().min(MAX_SYNC_SCAN_HISTORY)
    } else {
        0
    };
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
        return (String::new(), base);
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
    (out, base.saturating_add_signed(i64::from(start_line)))
}

pub(in crate::pty) fn extract_plain_line<T: EventListener>(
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
    let mut previous_style = None;
    let mut hidden = false;
    for &sq in &row.inner[..limit] {
        if sq.is_spacer() || sq.is_leading_spacer() {
            continue;
        }
        if let Some(style) = sq.style_id_checked() {
            if row.has_styles && previous_style != Some(style) {
                hidden = grid.style_of(&sq).flags.contains(StyleFlags::HIDDEN);
                previous_style = Some(style);
            }
            if hidden {
                out.push(' ');
                if sq.is_wide() {
                    out.push(' ');
                }
                continue;
            }
            let c = sq.c();
            out.push(if c == '\0' { ' ' } else { c });
            if row.has_extras
                && let Some(eid) = sq.extras_id()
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

pub(in crate::pty) fn is_prompt_header_or_clock_line(line: &str) -> bool {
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

pub(in crate::pty) fn strip_trailing_prompts(lines: &mut Vec<String>) {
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

pub(in crate::pty) fn extract_last_command_block_from_lines(
    mut history: Vec<String>,
    mut screen: Vec<String>,
) -> String {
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

pub(in crate::pty) fn is_command_prompt_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("❯ ")
        || t.starts_with("> ")
        || t.starts_with("$ ")
        || t.starts_with("% ")
        || t.starts_with("# ")
        || t.starts_with("λ ")
}
