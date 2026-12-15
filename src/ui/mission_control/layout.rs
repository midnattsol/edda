//! Shared geometry for live panes and background sessions.
use super::MissionControlState;
use gpui::{Div, Styled, div, px, relative};

pub(super) struct Layout {
    pub indices: Vec<usize>,
    selected: usize,
    total: usize,
    first: usize,
    cols: usize,
    rows: usize,
    fraction: f32,
    width: f32,
    height: f32,
}

impl Layout {
    pub fn new(state: &MissionControlState, total: usize, ghost: bool) -> Self {
        let (cols, rows) = state.grid(total);
        let selected = state.selected.min(total.saturating_sub(1));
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
        let fraction = state.gallery_fraction();
        let mut indices = Vec::new();
        if fraction < 1. {
            indices.extend(first..end);
        }
        if fraction > 0. {
            for i in selected.saturating_sub(1)..(selected + 2).min(total) {
                if !indices.contains(&i) {
                    indices.push(i);
                }
            }
            if total > 2 {
                let opposite = if selected == 0 { total - 1 } else { 0 };
                if (selected == 0 || selected == total - 1) && !indices.contains(&opposite) {
                    indices.push(opposite);
                }
            }
            // Paint the foreground card last.
            indices.sort_by_key(|i| *i == selected);
        }
        Self {
            indices,
            selected,
            total,
            first,
            cols,
            rows,
            fraction,
            width: if state.width < 720. {
                0.91
            } else {
                (830. / state.width).min(0.55)
            },
            height: (548. / (state.height - 310.).max(1.)).min(0.86),
        }
    }

    fn offset(&self, index: usize) -> isize {
        let delta = index as isize - self.selected as isize;
        if self.total > 2 && index < self.total && delta.unsigned_abs() == self.total - 1 {
            -delta.signum()
        } else {
            delta
        }
    }

    pub fn projection(&self, index: usize) -> (f32, f32) {
        let tilt = self.offset(index).signum() as f32 * self.fraction;
        // The centre extends 0.5 of its width, the side starts at 0.3.
        (tilt, self.width * 0.20 * tilt.max(0.))
    }

    pub fn slot(&self, index: usize) -> Div {
        let position = index.saturating_sub(self.first);
        let w = 1. / self.cols as f32;
        let h = 1. / self.rows as f32;
        let x = (position % self.cols) as f32 * w;
        let y = (position / self.cols) as f32 * h;
        let delta = self.offset(index);
        let distance = delta.unsigned_abs();
        let offset = delta.signum() as f32;
        let depth = offset.abs();
        // Keep the outer corners on screen and tuck the inner fifth under the centre.
        let side_width = (self.width * 0.76).min(0.48 - self.width * 0.30);
        let width = self.width + (side_width - self.width) * depth;
        let height = self.height * (1. - 0.06 * depth);
        let center = 0.5 + offset * (self.width * 0.30 + side_width * 0.5);
        let mix = |a: f32, b: f32| relative(a + (b - a) * self.fraction);
        let fade = if distance > 1 || index >= self.total {
            1.
        } else {
            0.32 * depth
        };
        div()
            .absolute()
            .left(mix(x, center - width / 2.))
            .top(mix(y, (1. - height) / 2.))
            .w(mix(w, width))
            .h(mix(h, height))
            .p(px(7.))
            .opacity(1. - fade * self.fraction)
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
