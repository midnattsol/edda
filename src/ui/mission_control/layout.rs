//! Shared geometry for live panes and background sessions.
use super::MissionControlState;
use gpui::{Div, Styled, div, px, relative};

pub(super) struct Layout {
    pub indices: std::ops::Range<usize>,
    cols: usize,
    rows: usize,
}

impl Layout {
    pub fn new(state: &MissionControlState, total: usize, ghost: bool) -> Self {
        let (cols, rows) = state.grid(total);
        let range = state.visible_range(total);
        let first = range.start;
        let cols = if ghost && total == 1 && state.width >= 600. {
            2
        } else {
            cols
        };
        let end =
            range.end + usize::from(ghost && range.end == total && !total.is_multiple_of(cols));
        let rows = rows.min((end - first).div_ceil(cols)).max(1);
        Self {
            indices: first..end,
            cols,
            rows,
        }
    }
    pub fn slot(&self, index: usize) -> Div {
        let position = index.saturating_sub(self.indices.start);
        let w = 1. / self.cols as f32;
        let h = 1. / self.rows as f32;
        let x = (position % self.cols) as f32 * w;
        let y = (position / self.cols) as f32 * h;
        div()
            .absolute()
            .left(relative(x))
            .top(relative(y))
            .w(relative(w))
            .h(relative(h))
            .p(px(7.))
            .flex()
    }
}

pub(super) fn stage() -> Div {
    div()
        .relative()
        .flex_1()
        .min_h_0()
        .w_full()
        .overflow_hidden()
}
