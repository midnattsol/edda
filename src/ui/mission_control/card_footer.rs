//! Mission Control pane card contextual footer and terminal preview line renderer.

use gpui::{
    Context, Div, FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, Styled, div, px,
};

use crate::app::EddaApp;
use crate::i18n::{Language, strings};
use crate::pty::{PaneLiveStatus, TermLine};
use crate::theme::Theme;
use crate::ui::text_input::TextInput;

use super::state::MissionCard;

#[allow(clippy::too_many_arguments)]
pub(super) fn render_card_footer(
    card: &MissionCard,
    is_replying: bool,
    reply_input: &TextInput,
    terminal_bg: Hsla,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Option<Div> {
    let s = strings(lang);
    let pane_id = card.pane_id;
    let green = t.success_hsla();
    let amber = t.warning_hsla();
    let red = t.error_hsla();
    let quick_btn = |id_tag: &'static str,
                     label: &'static str,
                     bytes: &'static [u8],
                     color: Hsla,
                     subtle: bool| {
        div()
            .id((id_tag, pane_id.0))
            .px(px(7.5))
            .py(px(2.5))
            .rounded(px(6.0))
            .bg(if subtle {
                t.fg_hsla().opacity(0.05)
            } else {
                color.opacity(0.14)
            })
            .border_1()
            .border_color(if subtle {
                t.border_hsla().opacity(0.45)
            } else {
                color.opacity(0.38)
            })
            .hover(move |s| {
                s.bg(if subtle {
                    t.fg_hsla().opacity(0.11)
                } else {
                    color.opacity(0.24)
                })
                .border_color(if subtle {
                    t.border_hsla().opacity(0.75)
                } else {
                    color.opacity(0.65)
                })
            })
            .cursor_pointer()
            .text_size(px(10.5))
            .font_weight(FontWeight::MEDIUM)
            .text_color(if subtle {
                t.fg_hsla().opacity(0.85)
            } else {
                color
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(session) = this.panes.get(&pane_id) {
                        session.write_input(bytes);
                    }
                    cx.notify();
                }),
            )
            .child(label)
    };

    let llm_btn = |accent: Hsla, label: &'static str| {
        div()
            .id(("mc-llm", pane_id.0))
            .px(px(8.0))
            .py(px(2.5))
            .rounded(px(6.0))
            .bg(accent.opacity(0.12))
            .border_1()
            .border_color(accent.opacity(0.32))
            .hover(move |s| s.bg(accent.opacity(0.22)).border_color(accent.opacity(0.6)))
            .cursor_pointer()
            .text_size(px(10.5))
            .font_weight(FontWeight::MEDIUM)
            .text_color(accent)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    this.copy_pane_for_llm(pane_id, cx);
                }),
            )
            .child(label)
    };

    // Only show a contextual footer when the card has an active prompt, proposal, running job,
    // failure, or inline reply box. Idle/Done cards keep 100% clean terminal space (actions live
    // in the right-click context menu).
    if is_replying {
        Some(
            div()
                .flex_shrink_0()
                .h(px(27.0))
                .px(px(9.0))
                .rounded(px(7.0))
                .bg(terminal_bg)
                .border_1()
                .border_color(t.accent_hsla())
                .flex()
                .items_center()
                .text_size(px(11.0))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(reply_input.render_styled(
                    Some(s.mc_reply_placeholder),
                    false,
                    t,
                )),
        )
    } else if let Some(proposal) = &card.proposal {
        let who = proposal.agent_name.as_deref().unwrap_or(s.agent_fallback);
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .px(px(8.0))
                .py(px(4.0))
                .rounded(px(7.0))
                .bg(amber.opacity(0.11))
                .border_1()
                .border_color(amber.opacity(0.45))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.0))
                        .text_size(px(10.5))
                        .text_color(t.fg_hsla())
                        .whitespace_nowrap()
                        .overflow_hidden()
                        .child(SharedString::from(format!(
                            "⚡ {who}: {}",
                            proposal.text.trim()
                        ))),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(
                            div()
                                .id(("mc-prop-ok", pane_id.0))
                                .px(px(8.0))
                                .py(px(2.0))
                                .rounded(px(5.0))
                                .bg(green.opacity(0.20))
                                .border_1()
                                .border_color(green.opacity(0.55))
                                .hover(move |s| s.bg(green.opacity(0.30)))
                                .cursor_pointer()
                                .text_size(px(10.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(green)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.approve_pane_proposal(pane_id, cx);
                                    }),
                                )
                                .child(s.proposal_run_btn),
                        )
                        .child(
                            div()
                                .id(("mc-prop-no", pane_id.0))
                                .px(px(6.5))
                                .py(px(2.0))
                                .rounded(px(5.0))
                                .bg(red.opacity(0.12))
                                .border_1()
                                .border_color(red.opacity(0.40))
                                .hover(move |s| s.bg(red.opacity(0.24)))
                                .cursor_pointer()
                                .text_size(px(10.0))
                                .text_color(red)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.reject_pane_proposal(pane_id, cx);
                                    }),
                                )
                                .child("×"),
                        ),
                ),
        )
    } else if matches!(card.status, PaneLiveStatus::NeedsInput { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(5.0))
                .child(quick_btn("mc-yes", "y ↵", b"y\r", green, false))
                .child(quick_btn("mc-no", "n ↵", b"n\r", amber, false))
                .child(quick_btn("mc-enter", "↵", b"\r", t.fg_hsla(), true))
                .child(quick_btn("mc-ctrlc", "^C", b"\x03", red, false)),
        )
    } else if matches!(card.status, PaneLiveStatus::Working { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(5.0))
                .child(quick_btn("mc-ctrlc", s.mc_stop_ctrlc, b"\x03", red, false)),
        )
    } else if matches!(card.status, PaneLiveStatus::Failed { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(5.0))
                .child(llm_btn(red, s.mc_copy_error_llm)),
        )
    } else {
        None
    }
}

pub(super) fn render_preview_line(
    line: &TermLine,
    cursor_col: Option<usize>,
    line_h: f32,
    t: Theme,
) -> impl IntoElement {
    use unicode_width::UnicodeWidthChar;

    let mut row_el = div()
        .flex()
        .flex_row()
        .whitespace_nowrap()
        .overflow_x_hidden()
        .flex_shrink_0();

    let Some(target_col) = cursor_col else {
        if line.spans.is_empty() {
            return row_el.h(px(line_h));
        }
        for span in &line.spans {
            let (fg, _) = t.resolve_span_colors(span.fg, span.bg);
            row_el = row_el.child(
                div()
                    .text_color(fg)
                    .child(SharedString::from(span.text.clone())),
            );
        }
        return row_el;
    };

    let mut col = 0usize;
    let mut cursor_drawn = false;
    for span in &line.spans {
        let (fg, _) = t.resolve_span_colors(span.fg, span.bg);
        if cursor_drawn {
            row_el = row_el.child(
                div()
                    .text_color(fg)
                    .child(SharedString::from(span.text.clone())),
            );
            continue;
        }
        let mut before = String::new();
        let mut cursor_ch = None;
        let mut after = String::new();
        for ch in span.text.chars() {
            let w = ch.width().unwrap_or(1).max(1);
            if !cursor_drawn && col <= target_col && target_col < col + w {
                cursor_ch = Some(ch);
                cursor_drawn = true;
            } else if !cursor_drawn {
                before.push(ch);
            } else {
                after.push(ch);
            }
            col += w;
        }
        if !before.is_empty() {
            row_el = row_el.child(div().text_color(fg).child(SharedString::from(before)));
        }
        if let Some(ch) = cursor_ch {
            row_el = row_el.child(
                div()
                    .bg(t.cursor_hsla())
                    .text_color(t.bg_hsla())
                    .child(SharedString::from(ch.to_string())),
            );
        }
        if !after.is_empty() {
            row_el = row_el.child(div().text_color(fg).child(SharedString::from(after)));
        }
    }

    if !cursor_drawn {
        let pad = target_col.saturating_sub(col).min(80);
        if pad > 0 {
            row_el = row_el.child(div().child(SharedString::from(" ".repeat(pad))));
        }
        row_el = row_el.child(div().bg(t.cursor_hsla()).text_color(t.bg_hsla()).child(" "));
    }

    row_el
}

