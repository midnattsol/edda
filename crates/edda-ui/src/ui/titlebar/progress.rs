//! Micro progress bar (`OSC 9;4`) rendered on titlebar tabs.

use gpui::{Div, ParentElement, Styled, div, px, relative};

use crate::pty::ProgressStatus;
use crate::theme::Theme;
use crate::ui::ds;

pub(super) fn render_tab_progress_bar(progress: ProgressStatus, t: Theme) -> Div {
    let color = match progress {
        ProgressStatus::Error(_) => t.danger_hsla(),
        ProgressStatus::Pause(_) => t.warning_hsla(),
        ProgressStatus::Set(_) | ProgressStatus::Indeterminate => t.accent_hsla(),
    };

    let mut track = div()
        .absolute()
        .top_0()
        .left(ds::space::md())
        .right(ds::space::md())
        .h(px(2.0))
        .bg(color.opacity(0.22));

    match progress {
        ProgressStatus::Set(pct) | ProgressStatus::Error(pct) | ProgressStatus::Pause(pct) => {
            let ratio = f32::from(pct.min(100)) / 100.0;
            track = track.child(div().h_full().w(relative(ratio)).bg(color));
        }
        ProgressStatus::Indeterminate => {
            track = track.child(
                div()
                    .absolute()
                    .top_0()
                    .bottom_0()
                    .left(relative(0.3))
                    .w(relative(0.4))
                    .bg(color),
            );
        }
    }

    track
}
