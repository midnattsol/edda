//! Mission Control pane card contextual footer and terminal preview line renderer.

use gpui::{
    Context, Div, FontWeight, Hsla, InteractiveElement, MouseButton, ParentElement, SharedString,
    Styled, div, px,
};

use crate::app::EddaApp;
use crate::i18n::{Language, strings};
use crate::pty::{PaneLiveStatus, TermLine};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::text_input::TextInput;

use super::state::MissionCard;

#[allow(clippy::too_many_arguments)]
pub(super) fn render_card_footer(
    card: &MissionCard,
    is_live: bool,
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
            .px(ds::space::md())
            .py(ds::space::xxs())
            .rounded(ds::radius::md())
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
            .text_size(ds::text::xs())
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
            .px(ds::space::md())
            .py(ds::space::xxs())
            .rounded(ds::radius::md())
            .bg(accent.opacity(0.12))
            .border_1()
            .border_color(accent.opacity(0.32))
            .hover(move |s| s.bg(accent.opacity(0.22)).border_color(accent.opacity(0.6)))
            .cursor_pointer()
            .text_size(ds::text::xs())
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
                .px(ds::space::md())
                .rounded(ds::radius::md())
                .bg(terminal_bg)
                .border_1()
                .border_color(t.accent_hsla())
                .flex()
                .items_center()
                .text_size(ds::text::xs())
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(reply_input.render_styled(Some(s.mc_reply_placeholder), false, t)),
        )
    } else if let Some(proposal) = &card.proposal {
        let who = proposal.agent_name.as_deref().unwrap_or(s.agent_fallback);
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_between()
                .gap(ds::space::sm())
                .px(ds::space::md())
                .py(ds::space::xs())
                .rounded(ds::radius::md())
                .bg(amber.opacity(0.11))
                .border_1()
                .border_color(amber.opacity(0.45))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.0))
                        .text_size(ds::text::xs())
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
                        .gap(ds::space::xs())
                        .child(
                            div()
                                .id(("mc-prop-ok", pane_id.0))
                                .px(ds::space::md())
                                .py(ds::space::xxs())
                                .rounded(ds::radius::md())
                                .bg(green.opacity(0.20))
                                .border_1()
                                .border_color(green.opacity(0.55))
                                .hover(move |s| s.bg(green.opacity(0.30)))
                                .cursor_pointer()
                                .text_size(ds::text::xxs())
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
                                .px(ds::space::sm())
                                .py(ds::space::xxs())
                                .rounded(ds::radius::md())
                                .bg(red.opacity(0.12))
                                .border_1()
                                .border_color(red.opacity(0.40))
                                .hover(move |s| s.bg(red.opacity(0.24)))
                                .cursor_pointer()
                                .text_size(ds::text::xxs())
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
                .gap(ds::space::xs())
                .child(quick_btn("mc-yes", "y ↵", b"y\r", green, false))
                .child(quick_btn("mc-no", "n ↵", b"n\r", amber, false))
                .child(quick_btn("mc-enter", "↵", b"\r", t.fg_hsla(), true))
                .child(quick_btn("mc-ctrlc", "^C", b"\x03", red, false)),
        )
    // PTY echo can look like work. Live cards already forward Ctrl+C directly.
    } else if !is_live && matches!(card.status, PaneLiveStatus::Working { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(ds::space::xs())
                .child(quick_btn("mc-ctrlc", s.mc_stop_ctrlc, b"\x03", red, false)),
        )
    } else if matches!(card.status, PaneLiveStatus::Failed { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(ds::space::xs())
                .child(llm_btn(red, s.mc_copy_error_llm)),
        )
    } else {
        None
    }
}

/// Renders all preview lines of a Mission Control card in a single GPUI `canvas`, replacing
/// hundreds of per-span `div()` flexbox nodes with direct `shape_line` + GPU painting.
#[allow(clippy::too_many_arguments)]
pub(super) fn render_preview_canvas(
    lines: Vec<TermLine>,
    capacity: std::rc::Rc<std::cell::Cell<usize>>,
    cursor: Option<(usize, usize)>,
    gallery: bool,
    font_family: SharedString,
    ligatures: bool,
    compact: bool,
    t: Theme,
) -> gpui::AnyElement {
    use crate::ui::terminal_view::build_line_text_and_runs;
    use gpui::{Bounds, FontFeatures, IntoElement, Pixels, TextAlign, canvas, font, point};

    let (font_size_px, line_h) = if gallery {
        (14., 22.)
    } else if compact {
        (10.5, 15.)
    } else {
        (11.5, 16.5)
    };
    canvas(
        move |bounds: Bounds<Pixels>, window, _| {
            let rows = ((f32::from(bounds.size.height) / line_h) as usize).max(1);
            capacity.set(rows.min(capacity.get()));
            let skip = super::state::preview_start(lines.len(), rows, cursor);
            let mut base_font = font(font_family.clone());
            if !ligatures {
                base_font.features = FontFeatures::disable_ligatures();
            }
            let mut shaped = Vec::with_capacity(lines.len());
            for (row_idx, line) in lines.iter().enumerate().skip(skip).take(rows) {
                let cursor_col = cursor.and_then(|(cr, cc)| (cr == row_idx).then_some(cc));
                if line.spans.is_empty() && cursor_col.is_none() {
                    shaped.push(None);
                    continue;
                }
                let (text, runs) =
                    build_line_text_and_runs(line, cursor_col, None, &[], None, &base_font, t);
                if text.is_empty() {
                    shaped.push(None);
                } else {
                    let line = window.text_system().shape_line(
                        SharedString::from(text),
                        px(font_size_px),
                        &runs,
                        None,
                    );
                    let mut offset = px(0.);
                    if let Some(col) = cursor_col
                        && line.width > bounds.size.width
                    {
                        let end = cursor_byte_end(&line.text, col);
                        offset = (line.x_for_index(end) + px(2.) - bounds.size.width).max(px(0.));
                    }
                    shaped.push(Some((line, offset)));
                }
            }
            shaped
        },
        move |bounds: Bounds<Pixels>, shaped_lines, window, cx| {
            let line_h_px = px(line_h);
            for (row_idx, line_opt) in shaped_lines.into_iter().enumerate() {
                let Some((shaped, offset)) = line_opt else {
                    continue;
                };
                let origin = point(
                    bounds.origin.x - offset,
                    bounds.origin.y + px(row_idx as f32 * line_h),
                );
                let _ =
                    shaped.paint_background(origin, line_h_px, TextAlign::Left, None, window, cx);
                let _ = shaped.paint(origin, line_h_px, TextAlign::Left, None, window, cx);
            }
        },
    )
    .flex_1()
    .w_full()
    .min_h(px(0.0))
    .overflow_hidden()
    .into_any_element()
}

pub(super) fn cursor_byte_end(text: &str, cursor_col: usize) -> usize {
    use unicode_segmentation::UnicodeSegmentation;
    use unicode_width::UnicodeWidthStr;
    let mut col = 0;
    for (byte, cluster) in text.grapheme_indices(true) {
        col += cluster.width();
        if col > cursor_col {
            return byte + cluster.len();
        }
    }
    text.len()
}
