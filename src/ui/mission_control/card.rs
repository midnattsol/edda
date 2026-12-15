//! Mission Control individual pane card shell and live terminal preview body.

use gpui::{
    BoxShadow, Context, Div, Hsla, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, Styled, div, point, px, relative,
};

use crate::app::EddaApp;
use crate::i18n::{Language, strings, translate_input_hint};
use crate::pty::{PaneLiveStatus, ProgressStatus};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{backdrop, shadow};
use crate::ui::text_input::TextInput;

use super::card_footer::{render_card_footer, render_preview_canvas};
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
        PaneLiveStatus::NeedsInput { hint } => Some((
            translate_input_hint(hint, lang).to_owned(),
            t.warning_hsla(),
        )),
        PaneLiveStatus::Failed { exit_code } => {
            Some((format!("{} {exit_code}", s.mc_exit_prefix), t.error_hsla()))
        }
        PaneLiveStatus::Done => Some((s.mc_status_done.to_owned(), t.accent_hsla())),
        PaneLiveStatus::Idle => None,
    }
}

fn render_card_progress_bar(prog: ProgressStatus, t: Theme) -> Div {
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
    card: &mut MissionCard,
    global_idx: usize,
    total: usize,
    browsing: bool,
    gallery: bool,
    is_selected: bool,
    is_live: bool,
    is_pinned: bool,
    is_replying: bool,
    density: GridDensity,
    has_groups: bool,
    reply_input: &TextInput,
    mono_font: SharedString,
    ligatures: bool,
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

    let compact = !gallery && density == GridDensity::Compact;
    let needs_attention =
        card.proposal.is_some() || matches!(card.status, PaneLiveStatus::NeedsInput { .. });
    let is_failed = matches!(card.status, PaneLiveStatus::Failed { .. });

    let status_pill = card_status_pill(&card.status, lang, t);

    let header_tint = if is_live {
        green.opacity(0.08)
    } else if needs_attention {
        amber.opacity(0.07)
    } else if is_failed {
        red.opacity(0.07)
    } else if is_pinned {
        t.accent_hsla().opacity(0.05)
    } else {
        backdrop::transparent()
    };

    let border_col = if is_live && !gallery {
        green
    } else if gallery {
        t.fg_hsla().opacity(if is_selected { 0.18 } else { 0.10 })
    } else if is_selected {
        t.fg_hsla().opacity(0.48)
    } else if is_pinned {
        t.accent_hsla().opacity(0.65)
    } else if needs_attention {
        amber.opacity(0.55)
    } else if is_failed {
        red.opacity(0.55)
    } else {
        t.border_hsla().opacity(0.75)
    };

    let card_shadows = if is_live && !gallery {
        vec![
            BoxShadow {
                color: green.opacity(0.32),
                offset: point(px(0.0), px(0.0)),
                blur_radius: px(16.0),
                spread_radius: px(1.5),
                inset: false,
            },
            BoxShadow {
                color: shadow::scrim(0.40),
                offset: point(px(0.0), px(8.0)),
                blur_radius: px(22.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ]
    } else if gallery && is_selected {
        vec![
            BoxShadow {
                color: shadow::scrim(0.68),
                offset: point(px(0.), px(14.)),
                blur_radius: px(42.),
                spread_radius: px(-10.),
                inset: false,
            },
            BoxShadow {
                color: shadow::scrim(0.20),
                offset: point(px(0.), px(4.)),
                blur_radius: px(12.),
                spread_radius: px(0.),
                inset: false,
            },
        ]
    } else if is_selected {
        vec![
            BoxShadow {
                color: shadow::scrim(0.18),
                offset: point(px(0.0), px(0.0)),
                blur_radius: px(14.0),
                spread_radius: px(1.0),
                inset: false,
            },
            BoxShadow {
                color: shadow::scrim(0.36),
                offset: point(px(0.0), px(8.0)),
                blur_radius: px(20.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ]
    } else {
        vec![BoxShadow {
            color: shadow::scrim(0.24),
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
        gallery,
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
    let capacity = std::rc::Rc::new(std::cell::Cell::new(
        card.preview.len().max(density.preview_lines()),
    ));
    let visible_rows = capacity.clone();
    let mut preview_box = div()
        .relative()
        .id(("mc-card-term", pane_id.0))
        .flex_1()
        .min_h_0()
        .px(if compact {
            ds::space::md()
        } else {
            ds::space::lg()
        })
        .py(ds::space::md())
        .rounded(ds::radius::lg())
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
        .gap(ds::space::hairline())
        .font_family(mono_font.clone())
        .text_size(if compact {
            ds::text::xs()
        } else {
            ds::text::sm()
        })
        .line_height(px(line_h))
        .on_scroll(cx.listener(move |this, event: &gpui::ScrollEvent, _, cx| {
            let Some(mc) = this.mission_control.as_mut() else {
                return;
            };
            let (cols, rows) = mc.grid(total);
            if total > cols * rows && !is_live && !event.modifiers.shift {
                return; // Let the grid handle the gesture.
            }
            cx.stop_propagation();
            let delta = mc
                .wheel
                .steps(Some(pane_id), event.delta, event.modifiers.shift);
            if delta != 0
                && let Some(session) = this.panes.get(&pane_id)
                && let Some(snap) = this.snapshots.get(&pane_id)
                && mc.scroll_preview(pane_id, session, snap, visible_rows.get(), delta)
            {
                cx.notify();
            }
        }))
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

    if gallery {
        preview_box = preview_box
            .border_0()
            .rounded_none()
            .bg(backdrop::transparent())
            .px(px(23.))
            .py(px(19.));
    }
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
            preview_box =
                preview_box.child(div().text_color(t.muted_hsla()).child(s.mc_empty_pane));
        }
    } else {
        preview_box = preview_box.child(render_preview_canvas(
            std::mem::take(&mut card.preview),
            capacity,
            if is_live { card.cursor } else { None },
            gallery,
            mono_font.clone(),
            ligatures,
            compact,
            t,
        ));
    }

    if browsing {
        preview_box = preview_box.child(
            div()
                .id(("mc-resume", pane_id.0))
                .absolute()
                .bottom(ds::space::xs())
                .right(ds::space::xs())
                .rounded(ds::radius::md())
                .px(ds::space::md())
                .bg(t.border_hsla())
                .text_color(t.fg_hsla())
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(mc) = this.mission_control.as_mut() {
                            mc.history.remove(&pane_id);
                            cx.notify();
                        }
                    }),
                )
                .child(if lang == Language::Es {
                    "↓ Al final"
                } else {
                    "↓ Latest"
                }),
        );
    }

    let footer = render_card_footer(
        card,
        is_live,
        is_replying,
        reply_input,
        terminal_bg,
        lang,
        t,
        cx,
    );
    let mut body = div()
        .flex_1()
        .min_h(px(0.0))
        .px(ds::space::md())
        .pb(ds::space::md())
        .flex()
        .flex_col()
        .gap(if compact {
            ds::space::sm()
        } else {
            ds::space::md()
        })
        .child(preview_box);

    if gallery {
        body = body.px(px(0.)).pb(px(0.));
    }
    if let Some(footer_el) = footer {
        body = body.child(footer_el);
    }

    let mut card_el = div()
        .id(("mc-card", pane_id.0))
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .rounded(ds::radius::xl())
        .overflow_hidden()
        .bg(if gallery {
            terminal_bg
        } else {
            t.tab_active_hsla()
        })
        .border_1()
        .border_color(border_col)
        .shadow(card_shadows)
        .hover(move |s| {
            s.border_color(if is_live && !gallery {
                green
            } else if gallery && is_selected {
                border_col
            } else if is_selected {
                t.fg_hsla().opacity(0.6)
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
                    mc.exit_live();
                    mc.menu_scroll = gpui::ScrollHandle::new();
                    mc.card_menu = Some(MissionCardMenu {
                        pane_id,
                        tab_idx,
                        position: event.position,
                    });
                    cx.notify();
                }
            }),
        );

    if let Some(prog) = card.progress {
        card_el = card_el.child(render_card_progress_bar(prog, t));
    }

    card_el.child(card_header).child(body)
}
