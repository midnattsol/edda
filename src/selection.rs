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
    pub rectangular: bool,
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
        if self.rectangular {
            self.anchor.1 != self.head.1
        } else {
            self.anchor != self.head
        }
    }

    /// Returns the half-open column range `[start_col, end_col)` selected on `row`.
    pub fn row_range(self, row: usize) -> Option<(usize, usize)> {
        if !self.is_non_empty() {
            return None;
        }
        if self.rectangular {
            let sr = self.anchor.0.min(self.head.0);
            let er = self.anchor.0.max(self.head.0);
            if row < sr || row > er {
                return None;
            }
            let sc = self.anchor.1.min(self.head.1);
            let ec = self.anchor.1.max(self.head.1);
            return (sc < ec).then_some((sc, ec));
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
        if !self.is_non_empty() || snap.lines.is_empty() {
            return None;
        }
        let (sr, er) = if self.rectangular {
            (self.anchor.0.min(self.head.0), self.anchor.0.max(self.head.0))
        } else {
            let ((sr, _), (er, _)) = self.ordered();
            (sr, er)
        };
        if sr >= snap.lines.len() {
            return None;
        }
        let last_row = er.min(snap.lines.len() - 1);
        let mut out = String::new();
        for (row, line) in snap.lines.iter().enumerate().take(last_row + 1).skip(sr) {
            if row > sr {
                out.push('\n');
            }
            let Some((sc, ec)) = self.row_range(row) else {
                continue;
            };
            let row_start = out.len();
            let mut col = 0usize;
            let mut prev_included = false;
            for span in &line.spans {
                for ch in span.text.chars() {
                    let w = ch.width().unwrap_or(1);
                    if w == 0 {
                        if prev_included {
                            out.push(ch);
                        }
                        continue;
                    }
                    let include = col >= sc && col < ec;
                    if include {
                        out.push(ch);
                    }
                    prev_included = include;
                    col += w;
                }
            }
            let trimmed_len = out[row_start..].trim_end().len();
            out.truncate(row_start + trimmed_len);
        }
        (!out.is_empty()).then_some(out)
    }
}

/// Finds the half-open `[start_col, end_col)` word bounds around `target_col`.
pub fn word_bounds_at(line: &str, target_col: usize) -> Option<(usize, usize)> {
    let mut chars = Vec::new();
    let mut col = 0usize;
    for ch in line.chars() {
        let w = ch.width().unwrap_or(1);
        chars.push((col, w, ch));
        col += w;
    }
    if chars.is_empty() {
        return None;
    }
    let idx = chars.iter().position(|&(c, w, _)| c + w > target_col)?;
    let is_word = |ch: char| !ch.is_whitespace();
    if !is_word(chars[idx].2) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_word(chars[start - 1].2) {
        start -= 1;
    }
    let mut end = idx;
    while end + 1 < chars.len() && is_word(chars[end + 1].2) {
        end += 1;
    }
    Some((chars[start].0, chars[end].0 + chars[end].1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::{TermCursorShape, TermLine, TermSpan};
    use crate::theme::TermColor;

    fn snap_with_lines(rows: &[&str]) -> TermSnapshot {
        TermSnapshot {
            generation: 0,
            title: String::new(),
            cursor_col: 0,
            cursor_row: 0,
            cursor_visible: false,
            cursor_shape: TermCursorShape::Block,
            cursor_blinking: false,
            display_offset: 0,
            history_size: 0,
            viewport_top_abs: 0,
            exited: false,
            progress: None,
            last_exit_code: None,
            osc7: None,
            lines: rows
                .iter()
                .map(|s| TermLine {
                    spans: vec![TermSpan {
                        text: (*s).to_owned(),
                        fg: TermColor::DefaultFg,
                        ..Default::default()
                    }],
                })
                .collect(),
            images: Vec::new(),
        }
    }

    #[test]
    fn word_bounds_finds_non_whitespace_span() {
        assert_eq!(word_bounds_at("cargo build --release", 7), Some((6, 11)));
        assert_eq!(word_bounds_at("cargo build", 5), None);
        // Clicking past the end of a trimmed line must not select the last word.
        assert_eq!(word_bounds_at("cargo build", 20), None);
        // Second cell of wide CJK character still selects the word.
        assert_eq!(word_bounds_at("a中b x", 2), Some((0, 4)));
    }

    #[test]
    fn extract_text_handles_empty_multiline_and_combining_marks() {
        let empty = snap_with_lines(&[]);
        let sel = TextSelection {
            pane_id: PaneId(1),
            anchor: (0, 0),
            head: (0, 5),
            dragging: false,
            rectangular: false,
        };
        assert_eq!(sel.extract_text(&empty), None);

        let snap = snap_with_lines(&["hello world   ", "second line"]);
        let multi = TextSelection {
            pane_id: PaneId(1),
            anchor: (0, 6),
            head: (1, 6),
            dragging: false,
            rectangular: false,
        };
        assert_eq!(multi.extract_text(&snap).as_deref(), Some("world\nsecond"));

        // Zero-width combining acute on 'e' stays attached to col 0 and does not leak to col 1.
        let combining = snap_with_lines(&["e\u{0301}x"]);
        let first_cell = TextSelection {
            pane_id: PaneId(1),
            anchor: (0, 0),
            head: (0, 1),
            dragging: false,
            rectangular: false,
        };
        assert_eq!(first_cell.extract_text(&combining).as_deref(), Some("e\u{0301}"));
        let second_cell = TextSelection {
            pane_id: PaneId(1),
            anchor: (0, 1),
            head: (0, 2),
            dragging: false,
            rectangular: false,
        };
        assert_eq!(second_cell.extract_text(&combining).as_deref(), Some("x"));

        // Rectangular block selection extracts a vertical column slice across rows.
        let table = snap_with_lines(&["PID  NAME", "101  bash", "202  nvim"]);
        let rect = TextSelection {
            pane_id: PaneId(1),
            anchor: (0, 5),
            head: (2, 9),
            dragging: false,
            rectangular: true,
        };
        assert_eq!(rect.row_range(1), Some((5, 9)));
        assert_eq!(rect.extract_text(&table).as_deref(), Some("NAME\nbash\nnvim"));
    }
}
