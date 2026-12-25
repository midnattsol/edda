//! Character-accurate terminal text selection (half-open `[start, end)` cell ranges).

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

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
            (
                self.anchor.0.min(self.head.0),
                self.anchor.0.max(self.head.0),
            )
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
            for span in line.spans.iter() {
                for cluster in span.text.graphemes(true) {
                    let w = cluster.width();
                    if w == 0 {
                        if prev_included {
                            out.push_str(cluster);
                        }
                        continue;
                    }
                    let include = col < ec && col + w > sc;
                    if include {
                        out.push_str(cluster);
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
            exited: false,
            progress: None,
            last_exit_code: None,
            cwd: None,
            lines: rows
                .iter()
                .map(|s| TermLine {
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
