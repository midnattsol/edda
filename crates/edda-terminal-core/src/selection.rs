//! Character-accurate terminal text selection (half-open `[start, end)` cell ranges).

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::pane::PaneId;
use crate::pty::{TermLine, TermSnapshot};

mod tui;
pub use tui::TuiSelection;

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

    /// Convert a viewport selection to the row coordinates of its backing buffer.
    pub fn shifted(mut self, rows: usize) -> Self {
        self.anchor.0 += rows;
        self.head.0 += rows;
        self
    }

    /// Intersect with the visible rows and translate back to viewport coordinates.
    /// Clipping an endpoint in a linear selection selects the rest of that line.
    pub fn in_rows(self, rows: std::ops::Range<usize>) -> Option<Self> {
        let ((first, mut left), (last, mut right)) = self.ordered();
        if rows.is_empty() || last < rows.start || first >= rows.end || !self.is_non_empty() {
            return None;
        }
        if !self.rectangular {
            if first < rows.start {
                left = 0;
            }
            if last >= rows.end {
                right = usize::MAX;
            }
        }
        Some(Self {
            anchor: (first.saturating_sub(rows.start), left),
            head: (last.min(rows.end - 1) - rows.start, right),
            ..self
        })
    }

    /// Extract a viewport-relative selection from the displayed frame.
    pub fn extract_text(self, snap: &TermSnapshot) -> Option<String> {
        let visible = self.in_rows(0..snap.lines.len())?;
        let ((first, _), (last, _)) = visible.ordered();
        let mut out = String::new();
        for (row, line) in snap.lines.iter().enumerate().take(last + 1).skip(first) {
            visible.append_row(row, line, &mut out);
        }
        (!out.is_empty()).then_some(out)
    }

    pub(crate) fn append_row(self, row: usize, line: &TermLine, out: &mut String) {
        let Some((sc, ec)) = self.row_range(row) else {
            return;
        };
        let more = row < self.anchor.0.max(self.head.0);
        let row_start = out.len();
        let text = line.plain_text();
        append_columns(&text, sc, ec, out);
        if more && !self.rectangular && line.wrapped {
            return;
        }
        out.truncate(row_start + out[row_start..].trim_end().len());
        if more {
            out.push('\n');
        }
    }
}

fn append_columns(line: &str, sc: usize, ec: usize, out: &mut String) {
    if line.is_ascii() {
        out.push_str(&line[sc.min(line.len())..ec.min(line.len())]);
        return;
    }
    let mut col = 0usize;
    let mut prev_included = false;
    for cluster in line.graphemes(true) {
        let w = cluster.width();
        if w == 0 {
            if prev_included {
                out.push_str(cluster);
            }
            continue;
        }
        if col >= ec {
            break;
        }
        prev_included = col + w > sc;
        if prev_included {
            out.push_str(cluster);
        }
        col += w;
    }
}

/// Finds the half-open `[start_col, end_col)` word bounds around `target_col`.
pub fn word_bounds_at(line: &str, target_col: usize) -> Option<(usize, usize)> {
    let mut clusters = Vec::new();
    let mut col = 0usize;
    for cluster in line.graphemes(true) {
        let w = cluster.width();
        let is_word = !cluster.chars().all(char::is_whitespace);
        if w == 0 {
            if let Some((_, _, prev_word)) = clusters.last_mut() {
                *prev_word |= is_word;
            }
            continue;
        }
        clusters.push((col, w, is_word));
        col += w;
    }
    if clusters.is_empty() {
        return None;
    }
    let idx = clusters.iter().position(|&(c, w, _)| c + w > target_col)?;
    if !clusters[idx].2 {
        return None;
    }
    let mut start = idx;
    while start > 0 && clusters[start - 1].2 {
        start -= 1;
    }
    let mut end = idx;
    while end + 1 < clusters.len() && clusters[end + 1].2 {
        end += 1;
    }
    Some((clusters[start].0, clusters[end].0 + clusters[end].1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::TermColor;
    use crate::pty::{TermCursorShape, TermLine, TermSpan};

    fn snap_with_lines(rows: &[&str]) -> TermSnapshot {
        TermSnapshot {
            generation: 0,
            colors: Default::default(),
            title: String::new(),
            cursor_col: 0,
            cursor_row: 0,
            cursor_visible: false,
            cursor_shape: TermCursorShape::Block,
            cursor_blinking: false,
            display_offset: 0,
            history_size: 0,
            viewport_top_abs: 0,
            columns: 80,
            alternate_screen: false,
            history_epoch: 0,
            exited: false,
            progress: None,
            last_exit_code: None,
            cwd: None,
            lines: rows
                .iter()
                .map(|s| TermLine {
                    wrapped: false,
                    spans: vec![TermSpan {
                        text: (*s).to_owned(),
                        fg: TermColor::DefaultFg,
                        ..Default::default()
                    }]
                    .into(),
                })
                .collect(),
            images: Vec::new(),
        }
    }

    #[test]
    fn clipping_changes_linear_endpoints_but_preserves_block_columns() {
        let sel = TextSelection {
            pane_id: PaneId(1),
            anchor: (24, 2),
            head: (10, 7),
            dragging: true,
            rectangular: false,
        };
        assert!(sel.in_rows(25..30).is_none());
        assert!(sel.in_rows(0..10).is_none());
        let top = sel.in_rows(9..14).unwrap();
        assert_eq!(top.row_range(0), None);
        assert_eq!(top.row_range(1), Some((7, usize::MAX)));
        assert_eq!(top.row_range(4), Some((0, usize::MAX)));
        let bottom = sel.in_rows(20..25).unwrap();
        assert_eq!(bottom.row_range(4), Some((0, 2)));
        let middle = sel.in_rows(14..19).unwrap();
        assert_eq!(middle.row_range(0), Some((0, usize::MAX)));
        assert_eq!(middle.row_range(4), Some((0, usize::MAX)));
        let block = TextSelection {
            rectangular: true,
            ..sel
        }
        .in_rows(14..19)
        .unwrap();
        assert_eq!(block.row_range(0), Some((2, 7)));
        assert_eq!(block.row_range(4), Some((2, 7)));
    }

    #[test]
    fn tui_selection_keeps_the_anchor_across_multiple_scrolls_and_reversal() {
        let rows = |start: usize| {
            let mut labels = vec!["header".to_owned()];
            labels.extend((start..start + 8).map(|i| format!("row{i:02}")));
            labels.push("prompt".into());
            snap_with_lines(&labels.iter().map(String::as_str).collect::<Vec<_>>()).lines
        };
        let mut view = TuiSelection::default();
        let cells = TextSelection {
            pane_id: PaneId(1),
            anchor: (7, 5),
            head: (1, 0),
            dragging: true,
            rectangular: false,
        };
        let mut prev = 20;
        for start in [17, 15, 11, 6, 9, 14, 17, 21, 24] {
            view.advance(7, &rows(prev), &rows(start), start < prev);
            let expected = (start..=26)
                .map(|i| format!("row{i:02}"))
                .collect::<Vec<_>>()
                .join("\n");
            assert_eq!(view.text(cells).as_deref(), Some(expected.as_str()));
            let visible = view.visible(cells).unwrap();
            assert_eq!(visible.row_range(0), None);
            assert_eq!(visible.row_range(9), None);
            prev = start;
        }
        let down = TextSelection {
            head: (9, 2),
            ..cells
        };
        view.advance(7, &rows(24), &rows(28), false);
        assert_eq!(
            view.text(down).unwrap(),
            "\nrow27\nrow28\nrow29\nrow30\nrow31\nrow32\nrow33\nrow34\nrow35"
        );
        let block = TextSelection {
            head: (8, 3),
            rectangular: true,
            ..cells
        };
        assert_eq!(
            view.text(block).unwrap(),
            "26\n27\n28\n29\n30\n31\n32\n33\n34\n35"
        );
    }

    #[test]
    fn tui_selection_keeps_blank_paragraphs_separate_from_fixed_margins() {
        let line = |i: usize| {
            if i.is_multiple_of(4) {
                String::new()
            } else {
                format!("line{i:03}")
            }
        };
        let view = |start: usize| {
            let mut rows = vec!["header".to_owned(), String::new()];
            rows.extend((start..start + 37).map(line));
            rows.extend([String::new(), "prompt".into(), "status".into()]);
            snap_with_lines(&rows.iter().map(String::as_str).collect::<Vec<_>>()).lines
        };
        let cells = TextSelection {
            pane_id: PaneId(1),
            anchor: (35, 7),
            head: (7, 0),
            dragging: true,
            rectangular: false,
        };
        for step in 1..=5 {
            let mut selection = TuiSelection::default();
            let mut prev = 161;
            for scroll in (1..=10).chain((0..10).rev()) {
                let start = 161 - scroll * step;
                let up = start < prev;
                assert!(
                    selection.advance(35, &view(prev), &view(start), up),
                    "{prev} to {start}"
                );
                let expected = (start + 5..=194).map(line).collect::<Vec<_>>().join("\n");
                assert_eq!(
                    selection.text(cells).unwrap(),
                    expected,
                    "{prev} to {start}"
                );
                assert!(!selection.at_limit(false, 10));
                assert_eq!(selection.at_limit(true, 10), scroll * step >= 13);
                prev = start;
            }
        }
    }

    #[test]
    fn tui_selection_ignores_fixed_rows_blanks_and_non_scrolling_redraws() {
        let mut view = TuiSelection::default();
        let before = snap_with_lines(&["head", "line1", "line2", "line3", "line4", "", ""]);
        let after = snap_with_lines(&["head", "new", "line1", "line2", "line3", "", ""]);
        view.advance(0, &before.lines, &after.lines, true);
        assert!(!view.is_active());
        view.advance(2, &before.lines, &after.lines, false);
        assert!(!view.is_active());
        let changed = snap_with_lines(&["HEAD", "line1", "line2", "line3", "line4", "", ""]);
        view.advance(2, &before.lines, &changed.lines, true);
        assert!(!view.is_active());
        view.advance(2, &before.lines, &after.lines, true);
        assert!(view.is_active());
        let unrelated = snap_with_lines(&["head", "abc", "def", "ghi", "jkl", "", ""]);
        assert!(!view.advance(2, &after.lines, &unrelated.lines, true));
        assert!(!view.is_active());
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
        assert_eq!(
            first_cell.extract_text(&combining).as_deref(),
            Some("e\u{0301}")
        );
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
        assert_eq!(
            rect.extract_text(&table).as_deref(),
            Some("NAME\nbash\nnvim")
        );
    }

    #[test]
    fn grapheme_clusters_and_wide_second_cell_selection_stay_aligned() {
        for (emoji, sample) in [("👨‍💻", "👨‍💻 abc"), ("👍🏽", "👍🏽 abc"), ("❤️", "❤️ abc")]
        {
            let snap = snap_with_lines(&[sample]);
            let emoji_w = emoji.width();
            let abc_start = emoji_w + 1;
            let abc_end = abc_start + 3;

            let sel_abc = TextSelection {
                pane_id: PaneId(1),
                anchor: (0, abc_start),
                head: (0, abc_end),
                dragging: false,
                rectangular: false,
            };
            assert_eq!(
                sel_abc.extract_text(&snap).as_deref(),
                Some("abc"),
                "extract_text misaligned after {sample:?}"
            );
            assert_eq!(
                word_bounds_at(sample, abc_start),
                Some((abc_start, abc_end)),
                "word_bounds_at misaligned after {sample:?}"
            );
            assert_eq!(
                word_bounds_at(sample, 0),
                Some((0, emoji_w)),
                "word_bounds_at failed on cluster {sample:?}"
            );
        }

        // Starting selection in the 2nd cell of a wide CJK character includes that character.
        let wide = snap_with_lines(&["中x"]);
        let from_second_cell = TextSelection {
            pane_id: PaneId(1),
            anchor: (0, 1),
            head: (0, 3),
            dragging: false,
            rectangular: false,
        };
        assert_eq!(from_second_cell.extract_text(&wide).as_deref(), Some("中x"));
        let only_second_cell = TextSelection {
            pane_id: PaneId(1),
            anchor: (0, 1),
            head: (0, 2),
            dragging: false,
            rectangular: false,
        };
        assert_eq!(only_second_cell.extract_text(&wide).as_deref(), Some("中"));
    }
}
