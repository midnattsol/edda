//! Character-accurate terminal text selection (half-open `[start, end)` cell ranges).

use unicode_width::UnicodeWidthChar;

use crate::pane::PaneId;
use crate::pty::TermSnapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextSelection {
    pub pane_id: PaneId,
    pub anchor: (usize, usize),
    pub head: (usize, usize),
    pub dragging: bool,
}

impl TextSelection {
    pub fn ordered(self) -> ((usize, usize), (usize, usize)) {
        if self.anchor <= self.head {
            (self.anchor, self.head)
        } else {
            (self.head, self.anchor)
        }
    }

    pub fn is_non_empty(self) -> bool {
        self.anchor != self.head
    }

    /// Returns the half-open column range `[start_col, end_col)` selected on `row`.
    pub fn row_range(self, row: usize) -> Option<(usize, usize)> {
        if !self.is_non_empty() {
            return None;
        }
        let ((sr, sc), (er, ec)) = self.ordered();
        if row < sr || row > er {
            return None;
        }
        let start_col = if row == sr { sc } else { 0 };
        let end_col = if row == er { ec } else { usize::MAX };
        (start_col < end_col).then_some((start_col, end_col))
    }

    /// Extracts the plain text covered by this selection from `snap`.
    pub fn extract_text(self, snap: &TermSnapshot) -> Option<String> {
        if !self.is_non_empty() {
            return None;
        }
        let ((sr, sc), (er, ec)) = self.ordered();
        let mut out = Vec::new();
        for row in sr..=er.min(snap.lines.len().saturating_sub(1)) {
            let line_str = snap.lines[row].plain_text();
            let mut row_out = String::new();
            let mut col = 0usize;
            for ch in line_str.chars() {
                let w = ch.width().unwrap_or(1);
                let in_start = row > sr || col >= sc;
                let in_end = row < er || col < ec;
                if in_start && in_end {
                    row_out.push(ch);
                }
                col += w;
            }
            out.push(row_out.trim_end().to_owned());
        }
        let joined = out.join("\n");
        (!joined.is_empty()).then_some(joined)
    }
}

/// Finds the half-open `[start_col, end_col)` word bounds around `target_col`.
pub fn word_bounds_at(line: &str, target_col: usize) -> Option<(usize, usize)> {
    let mut chars = Vec::new();
    let mut col = 0usize;
    for ch in line.chars() {
        chars.push((col, ch));
        col += ch.width().unwrap_or(1);
    }
    if chars.is_empty() {
        return None;
    }
    let idx = chars
        .iter()
        .position(|(c, _)| *c >= target_col)
        .unwrap_or(chars.len() - 1);
    let is_word = |ch: char| !ch.is_whitespace();
    if !is_word(chars[idx].1) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_word(chars[start - 1].1) {
        start -= 1;
    }
    let mut end = idx;
    while end + 1 < chars.len() && is_word(chars[end + 1].1) {
        end += 1;
    }
    let end_width = chars[end].1.width().unwrap_or(1);
    Some((chars[start].0, chars[end].0 + end_width))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_bounds_finds_non_whitespace_span() {
        assert_eq!(word_bounds_at("cargo build --release", 7), Some((6, 11)));
        assert_eq!(word_bounds_at("cargo build", 5), None);
    }
}
