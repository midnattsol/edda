//! Modal displaying a line-by-line diff between two terminal output snapshots.

use gpui::{
    ClipboardItem, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    ParentElement, ScrollEvent, SharedString, Styled, div, px,
};

use crate::app::{DIFF_MODAL_VISIBLE_ROWS, DiffModalState, DiffRow, EddaApp};
use crate::i18n::{current_language, strings};
use crate::theme::Theme;
use crate::ui::ds::{
    ButtonTone, backdrop, compact_button, modal_backdrop, modal_shell, radius, shadow, space, text,
};

pub fn render_diff_modal(
    diff: &DiffModalState,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(current_language());
    let green = t.success_hsla();
    let red = t.error_hsla();

    let mut list = div()
        .max_h(px(600.0))
        .overflow_hidden()
        .flex()
        .flex_col()
        .gap(px(1.0))
        .font_family(mono_font)
        .text_size(text::base())
        .line_height(px(18.0));

    let total_rows = diff.rows.len();
    if diff.added == 0 && diff.removed == 0 {
        list = list.child(
            div()
                .py(px(14.0))
                .px(px(10.0))
                .text_color(t.muted_hsla())
                .child(s.diff_no_differences),
        );
    } else {
        for row in diff
            .rows
            .iter()
            .skip(diff.scroll_offset)
            .take(DIFF_MODAL_VISIBLE_ROWS)
        {
            let (prefix, line, bg, fg) = match row {
                DiffRow::Removed(s) => ("- ", s.as_str(), red.opacity(0.16), red),
                DiffRow::Added(s) => ("+ ", s.as_str(), green.opacity(0.16), green),
                DiffRow::Same(s) => ("  ", s.as_str(), backdrop::transparent(), t.muted_hsla()),
            };
            list = list.child(
                div()
                    .flex_shrink_0()
                    .px(space::md())
                    .py(space::xxs())
                    .rounded(radius::xs())
                    .bg(bg)
                    .text_color(fg)
                    .whitespace_nowrap()
                    .overflow_x_hidden()
                    .child(SharedString::from(format!("{prefix}{line}"))),
            );
        }
    }

    let summary = format!("{}  (+{} / -{})", diff.title, diff.added, diff.removed);
    let mut header_actions = div().flex().items_center().gap(space::sm());
    if total_rows > DIFF_MODAL_VISIBLE_ROWS {
        let start = diff.scroll_offset + 1;
        let end = (diff.scroll_offset + DIFF_MODAL_VISIBLE_ROWS).min(total_rows);
        header_actions = header_actions.child(
            div()
                .text_size(text::xs())
                .text_color(t.muted_hsla())
                .pr(space::xs())
                .child(SharedString::from(format!("{start}–{end} / {total_rows}"))),
        );
    }
    if total_rows > 0 {
        header_actions = header_actions.child(
            compact_button("edda-diff-copy", s.diff_copy_btn, ButtonTone::Accent, t).on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(diff) = &this.diff_modal {
                        let text = diff.to_unified_text();
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        let msg = strings(this.language()).diff_copied_toast.to_owned();
                        this.show_toast(msg, cx);
                    }
                }),
            ),
        );
    }
    header_actions = header_actions.child(
        compact_button("edda-diff-close", s.hint_esc_close, ButtonTone::Neutral, t).on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.diff_modal = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        ),
    );

    let dialog = modal_shell("edda-diff-modal", px(780.0), t)
        .p(space::lg())
        .shadow(shadow::modal_lg())
        .gap(px(10.0))
        .on_scroll(cx.listener(|this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = crate::ui::scroll_delta_steps(event.delta);
            if delta != 0
                && let Some(diff) = this.diff_modal.as_mut()
                && diff.scroll_by(delta * 3)
            {
                cx.notify();
            }
        }))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(space::md())
                .child(
                    div()
                        .text_size(text::lg())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.fg_hsla())
                        .child(SharedString::from(summary)),
                )
                .child(header_actions),
        )
        .child(list);

    modal_backdrop("edda-diff-backdrop", true)
        .items_start()
        .justify_center()
        .pt(px(56.0))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.diff_modal = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .child(dialog)
}
