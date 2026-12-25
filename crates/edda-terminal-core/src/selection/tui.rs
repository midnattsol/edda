//! A full-screen application scrolls by repainting, often with fixed rows above
//! and below its content. Only track overlapping frames during a local drag.

use std::collections::VecDeque;
use std::ops::Range;

use super::TextSelection;
use crate::pty::TermLine;

/// Keep just the moving viewport and the rows between it and the original press.
/// The application controls the actual distance moved per wheel event.
#[derive(Default)]
pub struct TuiSelection {
    region: Range<usize>,
    rows: VecDeque<TermLine>,
    top: usize,
    anchor: usize,
}

impl TuiSelection {
    pub fn is_active(&self) -> bool {
        !self.rows.is_empty()
    }

    /// Limit offscreen rows to terminal scrollback. Scrolling back toward
    /// the anchor must still work when the limit is reached.
    pub fn at_limit(&self, up: bool, history: usize) -> bool {
        let offscreen = if up {
            (self.anchor + 1).saturating_sub(self.top + self.region.len())
        } else {
            self.top.saturating_sub(self.anchor)
        };
        self.is_active() && offscreen >= history
    }

    pub fn advance(&mut self, anchor: usize, old: &[TermLine], new: &[TermLine], up: bool) -> bool {
        if old.len() != new.len() || self.region.end > new.len() {
            *self = Self::default();
            return false;
        }
        if old == new {
            return false;
        }
        // Once the moving panel is known, compare within it. A blank paragraph
        // can line up with a fixed blank margin on just one of the frames.
        let panel = if self.is_active() {
            self.region.clone()
        } else {
            0..old.len()
        };
        let before: Vec<_> = old[panel.clone()]
            .iter()
            .map(TermLine::plain_text)
            .collect();
        let after: Vec<_> = new[panel].iter().map(TermLine::plain_text).collect();
        let (from, to) = if up {
            (&before, &after)
        } else {
            (&after, &before)
        };
        let movement = moved_rows(from, to).filter(|(region, _)| {
            !self.is_active() || region.len() >= self.region.len().div_ceil(2)
        });
        let Some((region, step)) = movement else {
            if self.is_active() {
                let changes = before.iter().zip(&after).filter(|(a, b)| a != b).count();
                if changes > self.region.len() / 2 {
                    // A jump with no reliable overlap cannot be joined to the old page.
                    *self = Self::default();
                } else if changes > 0 {
                    self.refresh(new);
                }
            }
            return false;
        };
        if !self.is_active() {
            if !region.contains(&anchor) {
                return false;
            }
            self.anchor = anchor - region.start;
            self.rows.extend(old[region.clone()].iter().cloned());
            self.region = region;
        }

        if up {
            let extra = step.saturating_sub(self.top);
            for _ in 0..extra {
                self.rows.push_front(TermLine::default());
            }
            self.anchor += extra;
            self.top = self.top.saturating_sub(step);
        } else {
            self.top += step;
            let discard = self.top.min(self.anchor);
            self.rows.drain(..discard);
            self.anchor -= discard;
            self.top -= discard;
        }
        let len = (self.top + self.region.len()).max(self.anchor + 1);
        self.rows.resize_with(len, TermLine::default);
        self.refresh(new);
        true
    }

    fn refresh(&mut self, new: &[TermLine]) {
        for (row, line) in self
            .rows
            .iter_mut()
            .skip(self.top)
            .zip(&new[self.region.clone()])
        {
            row.clone_from(line);
        }
    }

    fn logical(&self, mut cells: TextSelection) -> TextSelection {
        cells.anchor.0 = self.anchor;
        let (row, col) = cells.head;
        let last = self.region.end - 1;
        cells.head = (
            self.top + (row.clamp(self.region.start, last) - self.region.start),
            if cells.rectangular {
                col
            } else if row < self.region.start {
                0
            } else if row > last {
                usize::MAX
            } else {
                col
            },
        );
        cells
    }

    pub fn visible(&self, cells: TextSelection) -> Option<TextSelection> {
        if !self.is_active() {
            return None;
        }
        self.logical(cells)
            .in_rows(self.top..self.top + self.region.len())
            .map(|s| s.shifted(self.region.start))
    }

    pub fn text(&self, cells: TextSelection) -> Option<String> {
        if !self.is_active() {
            return None;
        }
        let logical = self.logical(cells);
        let ((start, _), (end, _)) = logical.ordered();
        let mut text = String::new();
        for (row, line) in self.rows.iter().enumerate().take(end + 1).skip(start) {
            logical.append_row(row, line, &mut text);
        }
        (!text.is_empty()).then_some(text)
    }
}

/// Find consecutive rows that moved down together. Ignore repeated blanks,
/// spinners and changes to a single line. Never infer movement from input alone.
fn moved_rows(from: &[String], to: &[String]) -> Option<(Range<usize>, usize)> {
    let mut best = None;
    let mut best_score = 1;
    for step in 1..from.len() {
        let mut start = 0;
        let mut score = 0;
        for row in 0..=from.len() - step {
            if row + step < from.len() && from[row] == to[row + step] {
                if !from[row].trim().is_empty() && from[row] != to[row] {
                    score += 1;
                }
                continue;
            }
            if score > best_score {
                best_score = score;
                best = Some((start..row + step, step));
            } else if score == best_score {
                // Two equally plausible scrolls would make the anchor ambiguous.
                best = None;
            }
            start = row + 1;
            score = 0;
        }
    }
    let (mut region, step) = best?;
    // At either end a fixed spacer can accidentally extend an otherwise
    // unambiguous run by matching a blank row inside the scrollable area.
    while from[region.start] == to[region.start] && from[region.start].trim().is_empty() {
        region.start += 1;
    }
    while from[region.end - 1] == to[region.end - 1] && from[region.end - 1].trim().is_empty() {
        region.end -= 1;
    }
    Some((region, step))
}
