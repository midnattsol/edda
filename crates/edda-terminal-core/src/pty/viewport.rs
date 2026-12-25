//! Own the single consumer of rio-vt's visible-row dirty bits.
//! Ad-hoc reads (selection, search, control) never acknowledge renderer damage.

use rio_vt::crosswords::pos::Line;
use rio_vt::crosswords::{Crosswords, Mode};
use rio_vt::event::EventListener;

use super::{TermLine, extract::extract_line};

#[derive(Default)]
pub struct Viewport {
    geometry: Option<Geometry>,
    lines: Vec<TermLine>,
    /// Allocation identities are compared only, never dereferenced. New and
    /// recycled rows start dirty, even if an allocator reuses an address.
    row_ids: Vec<usize>,
    pub(super) glyphs: Vec<u16>,
}

#[derive(PartialEq)]
struct Geometry {
    cols: usize,
    rows: usize,
    offset: usize,
    top: i64,
    alternate: bool,
}

impl Geometry {
    fn scroll_from(&self, old: &Self) -> Option<i64> {
        let delta = self.top - old.top;
        (self.rows == old.rows
            && self.cols == old.cols
            && self.alternate == old.alternate
            && delta != 0
            && delta.unsigned_abs() < self.rows as u64)
            .then_some(delta)
    }
}

impl Viewport {
    pub(super) fn invalidate(&mut self) {
        self.geometry = None;
    }

    /// Resolve style ids and extras while the grid is locked. Only immutable
    /// spans survive the lock, so a later style-table sweep cannot alias them.
    pub fn snapshot<T: EventListener>(&mut self, term: &mut Crosswords<T>) -> Vec<TermLine> {
        let offset = term.display_offset();
        let rows = term.screen_lines();
        let cols = term.columns();
        let geometry = Geometry {
            cols,
            rows,
            offset,
            top: term.lines_evicted() as i64 + term.history_size() as i64 - offset as i64,
            alternate: term.mode().contains(Mode::ALT_SCREEN),
        };
        // A whole-screen scroll marks the whole grid damaged but moves row
        // buffers intact. Align the cache with the still-visible absolute rows.
        // Partial scrolls, reflows and screen swaps use the normal damage path.
        let shift = self
            .geometry
            .as_ref()
            .and_then(|old| geometry.scroll_from(old));
        if let Some(delta) = shift {
            let rotate = delta.rem_euclid(rows as i64) as usize;
            self.lines.rotate_left(rotate);
            self.row_ids.rotate_left(rotate);
            self.glyphs.rotate_left(rotate);
        }
        let full = shift.is_none()
            && (self.geometry.as_ref() != Some(&geometry) || term.is_fully_damaged());
        self.geometry = Some(geometry);
        self.lines.resize_with(rows, TermLine::default);
        self.glyphs.resize(rows, 0);
        self.row_ids.resize(rows, 0);
        for (i, line) in self.lines.iter_mut().enumerate() {
            let idx = Line(i as i32 - offset as i32);
            let row = &term.grid[idx];
            let row_id = row.inner.as_ptr() as usize;
            let newly_visible =
                shift.is_some_and(|delta| !(0..rows as i64).contains(&(i as i64 + delta)));
            if full || row.dirty || newly_visible || self.row_ids[i] != row_id {
                self.row_ids[i] = row_id;
                *line = extract_line(term, idx, cols);
                self.glyphs[i] = line
                    .spans
                    .iter()
                    .map(|s| {
                        if s.text.is_ascii() {
                            s.text.bytes().filter(|b| !b.is_ascii_whitespace()).count()
                        } else {
                            s.text.chars().filter(|c| !c.is_whitespace()).count()
                        }
                    })
                    .sum::<usize>()
                    .min(u16::MAX as usize) as u16;
                term.grid[idx].dirty = false;
            }
        }
        term.reset_damage();
        self.lines.clone()
    }
}
