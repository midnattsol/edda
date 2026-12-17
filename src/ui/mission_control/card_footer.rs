//! Mission Control pane card contextual footer and terminal preview line renderer.

use gpui::{
    Context, Div, Hsla, InteractiveElement, MouseButton, ParentElement, SharedString, Styled, div,
    px,
};

use crate::app::EddaApp;
use crate::i18n::{Language, strings};
use crate::pane::PaneId;
use crate::pty::{PaneLiveStatus, TermLine};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::text_input::TextInput;

use super::state::{MissionCard, PreviewShapeCache, PreviewShapeKey};

pub(super) struct ReplyState<'a> {
    pub(super) is_live: bool,
    pub(super) is_replying: bool,
    pub(super) reply_input: &'a TextInput,
}

pub(super) fn render_card_footer(
    card: &MissionCard,
    ReplyState {
        is_live,
        is_replying,
        reply_input,
    }: ReplyState<'_>,
    terminal_bg: Hsla,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Option<Div> {
    let s = strings(lang);
    let pane_id = card.pane_id;
    let amber = t.warning_hsla();
    let quick_btn =
        |id_tag: &'static str, label: &'static str, bytes: &'static [u8], tone: ds::ButtonTone| {
            ds::compact_button((id_tag, pane_id.0), label, tone, t)
                .py(ds::space::xxs())
                .text_size(ds::text::xs())
                .font_weight(gpui::FontWeight::MEDIUM)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.mc_quick_write(pane_id, bytes, cx);
                        cx.notify();
                    }),
                )
        };

    let llm_btn = |label: &'static str| {
        ds::compact_button(("mc-llm", pane_id.0), label, ds::ButtonTone::Danger, t)
            .py(ds::space::xxs())
            .text_size(ds::text::xs())
            .font_weight(gpui::FontWeight::MEDIUM)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    this.copy_pane_for_llm(pane_id, cx);
                }),
            )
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
                .child(reply_input.render_scrollable(
                    ("mc-reply-input", pane_id.0),
                    Some(s.mc_reply_placeholder),
                    true,
                    t,
                )),
        )
    } else if let Some(proposal) = &card.proposal {
        let who = proposal.agent_name.as_deref().unwrap_or(s.agent_fallback);
        let accent = if proposal.is_protected {
            t.danger_hsla()
        } else {
            amber
        };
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
                .bg(accent.opacity(0.11))
                .border_1()
                .border_color(accent.opacity(0.45))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.0))
                        .flex()
                        .items_center()
                        .gap(ds::space::xs())
                        .children(proposal.is_protected.then(|| {
                            ds::shield_indicator(
                                ("mc-prop-shield", pane_id.0),
                                ds::ShieldVariant::from_posture(true, card.coverage),
                                12.0,
                                false,
                                lang,
                                t,
                            )
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.0))
                                .truncate()
                                .text_size(ds::text::xs())
                                .text_color(t.fg_hsla())
                                .child(SharedString::from(format!(
                                    "⚡ {who}: {}",
                                    proposal.text.trim()
                                ))),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(ds::space::xs())
                        .child(
                            ds::compact_button(
                                ("mc-prop-ok", pane_id.0),
                                s.proposal_run_btn,
                                ds::ButtonTone::Success,
                                t,
                            )
                            .py(ds::space::xxs())
                            .text_size(ds::text::xxs())
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.approve_pane_proposal(pane_id, cx);
                                }),
                            ),
                        )
                        .child(
                            ds::compact_button(
                                ("mc-prop-no", pane_id.0),
                                "×",
                                ds::ButtonTone::Danger,
                                t,
                            )
                            .px(ds::space::sm())
                            .py(ds::space::xxs())
                            .text_size(ds::text::xxs())
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.reject_pane_proposal(pane_id, cx);
                                }),
                            ),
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
                .child(quick_btn("mc-yes", "y ↵", b"y\r", ds::ButtonTone::Success))
                .child(quick_btn("mc-no", "n ↵", b"n\r", ds::ButtonTone::Warning))
                .child(quick_btn("mc-enter", "↵", b"\r", ds::ButtonTone::Neutral))
                .child(quick_btn("mc-ctrlc", "^C", b"\x03", ds::ButtonTone::Danger)),
        )
    // PTY echo can look like work. Live cards already forward Ctrl+C directly.
    } else if !is_live && matches!(card.status, PaneLiveStatus::Working { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(ds::space::xs())
                .child(quick_btn(
                    "mc-ctrlc",
                    s.mc_stop_ctrlc,
                    b"\x03",
                    ds::ButtonTone::Danger,
                )),
        )
    } else if matches!(card.status, PaneLiveStatus::Failed { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(ds::space::xs())
                .child(llm_btn(s.mc_copy_error_llm)),
        )
    } else {
        None
    }
}

pub(super) struct PreviewContent {
    pub(super) pane_id: PaneId,
    pub(super) lines: Vec<TermLine>,
    pub(super) generation: u64,
    pub(super) history_end: Option<i64>,
    pub(super) capacity: std::rc::Rc<std::cell::Cell<usize>>,
    pub(super) shape_cache:
        std::rc::Rc<std::cell::RefCell<std::collections::HashMap<PaneId, PreviewShapeCache>>>,
    pub(super) cursor: Option<(usize, usize)>,
}

/// Renders all preview lines of a Mission Control card in a single GPUI `canvas`, replacing
/// hundreds of per-span `div()` flexbox nodes with direct `shape_line` + GPU painting.
pub(super) fn render_preview_canvas(
    PreviewContent {
        pane_id,
        lines,
        generation,
        history_end,
        capacity,
        shape_cache,
        cursor,
    }: PreviewContent,
    font_family: SharedString,
    ligatures: bool,
    compact: bool,
    t: Theme,
) -> gpui::AnyElement {
    use crate::ui::terminal_view::build_line_text_and_runs;
    use gpui::{Bounds, FontFeatures, IntoElement, Pixels, TextAlign, canvas, font, point};
    use std::rc::Rc;

    let (font_size_px, line_h) = if compact { (10.5, 15.) } else { (11.5, 16.5) };
    canvas(
        move |bounds: Bounds<Pixels>, window, _| {
            let rows = ((f32::from(bounds.size.height) / line_h) as usize).max(1);
            capacity.set(rows.min(capacity.get()));
            let key = PreviewShapeKey {
                generation,
                history_end,
                compact,
                theme_id: t.id,
                font_family: font_family.clone(),
                ligatures,
                width_bits: f32::from(bounds.size.width).to_bits(),
                rows,
                cursor,
            };
            if let Some(hit) = shape_cache.borrow().get(&pane_id).filter(|c| c.key == key) {
                return hit.shaped.clone();
            }

            let skip = super::state::preview_start(lines.len(), rows, cursor);
            let mut base_font = font(font_family.clone());
            if !ligatures {
                base_font.features = FontFeatures::disable_ligatures();
            }
            let mut shaped = Vec::with_capacity(lines.len().min(rows));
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
            let shaped = Rc::new(shaped);
            shape_cache.borrow_mut().insert(
                pane_id,
                PreviewShapeCache {
                    key,
                    shaped: shaped.clone(),
                },
            );
            shaped
        },
        move |bounds: Bounds<Pixels>, shaped_lines, window, cx| {
            let line_h_px = px(line_h);
            for (row_idx, line_opt) in shaped_lines.iter().enumerate() {
                let Some((shaped, offset)) = line_opt else {
                    continue;
                };
                let origin = point(
                    bounds.origin.x - *offset,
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
