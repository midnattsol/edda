//! Mission Control individual pane card shell and live terminal preview body.

use gpui::{
    BoxShadow, Context, Div, Hsla, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, Styled, div, hsla, point, px, relative,
};

use crate::app::EddaApp;
use crate::i18n::{Language, strings, translate_input_hint};
use crate::pty::{PaneLiveStatus, ProgressStatus};
use crate::theme::Theme;
use crate::ui::text_input::TextInput;

use super::card_footer::{render_card_footer, render_preview_line};
use super::card_header::render_card_header;
use super::state::{GridDensity, MissionCard, MissionCardMenu};

pub(super) fn card_status_pill(
    status: &PaneLiveStatus,
    lang: Language,
    t: Theme,
) -> Option<(String, Hsla)> {
    let s = strings(lang);
    match status {
        PaneLiveStatus::Working { elapsed_secs } => {
            let lbl = if *elapsed_secs > 0 {
                format!("{elapsed_secs}s")
            } else {
                s.mc_status_working.to_owned()
            };
            Some((lbl, t.success_hsla()))
        }
        PaneLiveStatus::NeedsInput { hint } => {
            Some((translate_input_hint(hint, lang).to_owned(), t.warning_hsla()))
        }
        PaneLiveStatus::Failed { exit_code } => {
            Some((format!("{} {exit_code}", s.mc_exit_prefix), t.error_hsla()))
        }
        PaneLiveStatus::Done => Some((s.mc_status_done.to_owned(), t.accent_hsla())),
        PaneLiveStatus::Idle => None,
    }
}

fn render_card_top_bar(progress: Option<ProgressStatus>, fallback_col: Hsla, t: Theme) -> Div {
    let Some(prog) = progress else {
        return div().flex_shrink_0().w_full().h(px(2.5)).bg(fallback_col);
    };
    let color = match prog {
        ProgressStatus::Error(_) => t.danger_hsla(),
        ProgressStatus::Pause(_) => t.warning_hsla(),
        ProgressStatus::Set(_) | ProgressStatus::Indeterminate => t.accent_hsla(),
    };
    let mut bar = div()
        .relative()
        .flex_shrink_0()
        .w_full()
        .h(px(2.5))
        .bg(color.opacity(0.22));
    match prog {
        ProgressStatus::Set(pct) | ProgressStatus::Error(pct) | ProgressStatus::Pause(pct) => {
            let ratio = f32::from(pct.min(100)) / 100.0;
            bar = bar.child(div().h_full().w(relative(ratio)).bg(color));
        }
        ProgressStatus::Indeterminate => {
            bar = bar.child(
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
    bar
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_pane_card(
    card: &MissionCard,
    global_idx: usize,
    is_selected: bool,
    is_live: bool,
    is_pinned: bool,
    is_replying: bool,
    density: GridDensity,
    has_groups: bool,
    reply_input: &TextInput,
    mono_font: SharedString,
    terminal_bg: Hsla,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(lang);
    let card_num = global_idx + 1;
    let green = t.success_hsla();
    let amber = t.warning_hsla();
    let red = t.error_hsla();

    let compact = density == GridDensity::Compact;
    let needs_attention =
        card.proposal.is_some() || matches!(card.status, PaneLiveStatus::NeedsInput { .. });
    let is_failed = matches!(card.status, PaneLiveStatus::Failed { .. });

    let status_pill = card_status_pill(&card.status, lang, t);

    let top_strip_col = if is_live {
        green
    } else if needs_attention {
        amber
    } else if is_failed {
        red
    } else if matches!(card.status, PaneLiveStatus::Working { .. }) {
        green.opacity(0.8)
    } else if is_pinned {
        t.accent_hsla().opacity(0.85)
    } else if matches!(card.status, PaneLiveStatus::Done) {
        t.accent_hsla().opacity(0.6)
    } else {
        hsla(0.0, 0.0, 0.0, 0.0)
    };

    let header_tint = if is_live {
        green.opacity(0.08)
    } else if needs_attention {
        amber.opacity(0.07)
    } else if is_failed {
        red.opacity(0.07)
    } else if is_pinned {
        t.accent_hsla().opacity(0.05)
    } else {
        hsla(0.0, 0.0, 0.0, 0.0)
    };

    let border_col = if is_live {
        green
    } else if is_selected {
        t.accent_hsla()
    } else if is_pinned {
        t.accent_hsla().opacity(0.65)
    } else if needs_attention {
        amber.opacity(0.55)
    } else if is_failed {
        red.opacity(0.55)
    } else {
        t.border_hsla().opacity(0.75)
    };

    let card_shadows = if is_live {
        vec![
            BoxShadow {
                color: green.opacity(0.32),
                offset: point(px(0.0), px(0.0)),
                blur_radius: px(16.0),
                spread_radius: px(1.5),
                inset: false,
            },
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.40),
                offset: point(px(0.0), px(8.0)),
                blur_radius: px(22.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ]
    } else if is_selected {
        vec![
            BoxShadow {
                color: t.accent_hsla().opacity(0.28),
                offset: point(px(0.0), px(0.0)),
                blur_radius: px(14.0),
                spread_radius: px(1.0),
                inset: false,
            },
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.36),
                offset: point(px(0.0), px(8.0)),
                blur_radius: px(20.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ]
    } else {
        vec![BoxShadow {
            color: hsla(0.0, 0.0, 0.0, 0.24),
            offset: point(px(0.0), px(4.0)),
            blur_radius: px(12.0),
            spread_radius: px(0.0),
            inset: false,
        }]
    };


    let pane_id = card.pane_id;
    let tab_idx = card.tab_idx;
    let card_header = render_card_header(
        card,
        global_idx,
        card_num,
        is_selected,
        is_live,
        is_pinned,
        compact,
        has_groups,
        header_tint,
        status_pill,
        lang,
        t,
        cx,
    );
    let line_h = if compact { 14.0 } else { 15.5 };
    let mut preview_box = div()
        .id(("mc-card-term", pane_id.0))
        .flex_1()
        .min_h(px(if compact { 92.0 } else { 145.0 }))
        .px(px(if compact { 9.0 } else { 12.0 }))
        .py(px(if compact { 7.0 } else { 10.0 }))
        .rounded(px(8.0))
        .bg(terminal_bg)
        .border_1()
        .border_color(if is_live {
            green.opacity(0.45)
        } else {
            t.bar_hsla().opacity(0.9)
        })
        .cursor_text()
        .overflow_hidden()
        .flex()
        .flex_col()
        .justify_start()
        .gap(px(1.0))
        .font_family(mono_font.clone())
        .text_size(px(if compact { 10.5 } else { 11.5 }))
        .line_height(px(line_h))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    if event.modifiers.control || event.modifiers.shift {
                        mc.toggle_pin(pane_id);
                        mc.selected = global_idx;
                        mc.card_menu = None;
                    } else {
                        mc.selected = global_idx;
                        mc.enter_live(pane_id);
                    }
                    cx.notify();
                }
            }),
        );

    if card.preview.is_empty() {
        if is_live {
            preview_box = preview_box.child(
                div()
                    .flex()
                    .flex_row()
                    .h(px(line_h))
                    .child(div().bg(t.cursor_hsla()).text_color(t.bg_hsla()).child(" ")),
            );
        } else {
            preview_box = preview_box.child(
                div()
                    .text_color(t.muted_hsla().opacity(0.55))
                    .child(s.mc_empty_pane),
            );
        }
    } else {
        for (row_idx, line) in card.preview.iter().enumerate() {
            let cursor_col = if is_live {
                card.cursor.and_then(|(cr, cc)| (cr == row_idx).then_some(cc))
            } else {
                None
            };
            preview_box = preview_box.child(render_preview_line(line, cursor_col, line_h, t));
        }
    }


    let footer = render_card_footer(card, is_replying, reply_input, terminal_bg, lang, t, cx);
    let mut body = div()
        .flex_1()
        .min_h(px(0.0))
        .px(px(if compact { 8.0 } else { 10.0 }))
        .pb(px(if compact { 8.0 } else { 10.0 }))
        .flex()
        .flex_col()
        .gap(px(if compact { 6.0 } else { 8.0 }))
        .child(preview_box);

    if let Some(footer_el) = footer {
        body = body.child(footer_el);
    }

    div()
        .id(("mc-card", pane_id.0))
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .rounded(px(12.0))
        .overflow_hidden()
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(border_col)
        .shadow(card_shadows)
        .hover(move |s| {
            s.border_color(if is_live {
                green
            } else if is_selected {
                t.accent_hsla()
            } else if needs_attention {
                amber.opacity(0.85)
            } else if is_failed {
                red.opacity(0.85)
            } else {
                t.fg_hsla().opacity(0.32)
            })
        })
        .flex()
        .flex_col()
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.selected = global_idx;
                    mc.card_menu = Some(MissionCardMenu {
                        pane_id,
                        tab_idx,
                        position: event.position,
                    });
                    cx.notify();
                }
            }),
        )
        .child(render_card_top_bar(card.progress, top_strip_col, t))
        .child(card_header)
        .child(body)
}
