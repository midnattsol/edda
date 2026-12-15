//! Background tab feedback. All visible labels share a single sweep phase.
use std::time::Duration;

use gpui::{Div, HighlightStyle, Hsla, ParentElement, SharedString, Styled, StyledText, div};
use unicode_segmentation::UnicodeSegmentation;

use crate::{app::Tab, pty::TitleActivity, theme::Theme};

pub(super) fn status(tab: &Tab) -> TitleActivity {
    if tab.title_activity == TitleActivity::Idle && tab.needs_attention {
        TitleActivity::Waiting
    } else {
        tab.title_activity
    }
}

pub(super) fn color(activity: TitleActivity, t: Theme) -> Option<Hsla> {
    match activity {
        TitleActivity::Idle => None,
        TitleActivity::Working | TitleActivity::Waiting => Some(t.warning_hsla()),
        TitleActivity::Done => Some(t.success_hsla()),
        TitleActivity::Failed => Some(t.danger_hsla()),
    }
}

// Pause between passes without waking the window for identical frames.
pub(super) fn sweep(elapsed: Duration) -> (Option<f32>, Duration) {
    let ms = (elapsed.as_millis() % 2800) as u64;
    let x = (ms as f32 / 2800. - 0.08) / 0.7;
    let center = 2. * x.clamp(0., 1.).powi(2) * (3. - 2. * x.clamp(0., 1.)) - 0.5;
    if center < -0.33 {
        (None, Duration::from_millis(600 - ms))
    } else if center > 1.33 {
        (None, Duration::from_millis(3400 - ms))
    } else {
        (Some(center), Duration::from_millis(40))
    }
}

pub(super) fn label(
    title: SharedString,
    activity: TitleActivity,
    phase: Option<f32>,
    t: Theme,
) -> Div {
    let label = div().min_w_0().truncate();
    let Some(base) = color(activity, t) else {
        return label.child(title);
    };
    let label = label.text_color(base);
    let Some(center) = phase.filter(|_| activity == TitleActivity::Working) else {
        return label.child(title);
    };
    // Bound the animated prefix to the tab width and preserve grapheme clusters.
    let letters = title.grapheme_indices(true).take(16);
    let count = letters.clone().count() as f32;
    let light = if t.bg_hsla().l < 0.5 {
        gpui::rgb(0xfff5da).into()
    } else {
        t.fg_hsla()
    };
    let highlights = letters.enumerate().filter_map(|(i, (start, letter))| {
        let distance = ((i as f32 + 0.5) / count - center).abs();
        let strength = 1. - distance / 0.33;
        (strength > 0.).then(|| {
            (
                start..start + letter.len(),
                HighlightStyle {
                    color: Some(base.blend(light.opacity(strength))),
                    ..Default::default()
                },
            )
        })
    });
    label.child(StyledText::new(title.clone()).with_highlights(highlights))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_advances_and_sleeps_between_passes() {
        let at = |ms| sweep(Duration::from_millis(ms));
        assert_eq!(at(0), at(2800));
        assert!(at(2000).1 > Duration::from_secs(1));
        assert!(at(900).0.unwrap() < at(1400).0.unwrap());
        for ms in 0..2800 {
            assert!(at(ms).1 >= Duration::from_millis(1));
        }
    }
}
