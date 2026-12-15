//! Mission Control pane card header (status dot, pin, title, badges, and quick controls).

use gpui::{
    Context, FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, div, px,
};

use crate::app::EddaApp;
use crate::i18n::{Language, strings};
use crate::pty::ProgressStatus;
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{backdrop, tooltip};

use super::state::{MissionCard, next_grant_scope};
use super::widgets::status_badge;

pub(super) fn progress_badge_label(progress: ProgressStatus) -> String {
    match progress {
        ProgressStatus::Set(pct) => format!("{}%", pct.min(100)),
        ProgressStatus::Pause(pct) => format!("⏸ {}%", pct.min(100)),
        ProgressStatus::Error(pct) => format!("! {}%", pct.min(100)),
        ProgressStatus::Indeterminate => "···".to_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_card_header(
    card: &MissionCard,
    global_idx: usize,
    card_num: usize,
    gallery: bool,
    is_selected: bool,
    is_live: bool,
    is_pinned: bool,
    compact: bool,
    has_groups: bool,
    header_tint: Hsla,
    status_pill: Option<(String, Hsla)>,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement + use<> {
    let s = strings(lang);
    let green = t.success_hsla();
    let amber = t.warning_hsla();
    let cyan = t.info_hsla();
    let pane_id = card.pane_id;
    let tab_idx = card.tab_idx;

    let mut title_row = div()
        .flex_1()
        .min_w(px(0.0))
        .flex()
        .items_center()
        .gap(ds::space::sm())
        .overflow_hidden();

    if gallery {
        use crate::ui::titlebar::icons;
        title_row = title_row.child(icons::icon(icons::PALETTE, 15., t.muted_hsla()));
    } else {
        title_row = title_row.child(
            div()
                .flex_shrink_0()
                .w(px(19.0))
                .h(px(19.0))
                .rounded(ds::radius::md())
                .bg(if is_live {
                    green.opacity(0.24)
                } else if is_selected {
                    t.fg_hsla().opacity(0.10)
                } else {
                    t.fg_hsla().opacity(0.07)
                })
                .border_1()
                .border_color(if is_live {
                    green.opacity(0.6)
                } else if is_selected {
                    t.fg_hsla().opacity(0.22)
                } else {
                    t.border_hsla().opacity(0.5)
                })
                .flex()
                .items_center()
                .justify_center()
                .text_size(ds::text::xxs())
                .font_weight(FontWeight::BOLD)
                .text_color(if is_live {
                    green
                } else if is_selected {
                    t.fg_hsla()
                } else {
                    t.muted_hsla()
                })
                .child(SharedString::from(card_num.to_string())),
        );
    }
    if let (Some(gname), Some(gcol)) = (&card.group_name, card.group_color) {
        title_row = title_row.child(
            div()
                .id(("mc-card-group", pane_id.0))
                .flex_shrink_0()
                .px(ds::space::sm())
                .py(ds::space::xxs())
                .rounded(ds::radius::sm())
                .bg(gcol.opacity(0.18))
                .cursor_pointer()
                .text_size(ds::text::xxs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(gcol)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.cycle_tab_group(tab_idx, cx);
                    }),
                )
                .child(SharedString::from(gname.clone())),
        );
    } else if has_groups {
        title_row = title_row.child(
            div()
                .id(("mc-card-add-group", pane_id.0))
                .flex_shrink_0()
                .px(ds::space::xs())
                .py(ds::space::hairline())
                .rounded(ds::radius::sm())
                .bg(t.fg_hsla().opacity(0.05))
                .hover(move |s| s.bg(t.fg_hsla().opacity(0.11)))
                .cursor_pointer()
                .text_size(ds::text::xxs())
                .text_color(t.muted_hsla())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.cycle_tab_group(tab_idx, cx);
                    }),
                )
                .child("+grp"),
        );
    }
    if card.is_tmux {
        title_row = title_row.child(
            div()
                .flex_shrink_0()
                .px(ds::space::xs())
                .py(ds::space::xxs())
                .rounded(ds::radius::sm())
                .bg(green.opacity(0.18))
                .text_size(ds::text::xxs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(green)
                .child("tmux"),
        );
    }
    title_row = title_row.child(
        div()
            .flex_shrink_0()
            .text_size(if compact {
                ds::text::sm()
            } else {
                ds::text::md()
            })
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(t.fg_hsla())
            .whitespace_nowrap()
            .child(SharedString::from(if gallery {
                card.process_badge
                    .as_ref()
                    .map(|(name, _)| name.clone())
                    .unwrap_or_else(|| "Terminal".to_owned())
            } else {
                card.title.clone()
            })),
    );
    if !gallery
        && let Some((ref proc_name, is_agent)) = card.process_badge
        && (is_agent || !card.title.eq_ignore_ascii_case(proc_name))
    {
        let (bg, fg) = if is_agent {
            (t.accent_hsla().opacity(0.20), t.accent_hsla())
        } else {
            (t.fg_hsla().opacity(0.08), t.fg_hsla().opacity(0.78))
        };
        title_row = title_row.child(
            div()
                .flex_shrink_0()
                .px(ds::space::sm())
                .py(ds::space::xxs())
                .rounded(ds::radius::sm())
                .bg(bg)
                .text_size(ds::text::xxs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(fg)
                .child(SharedString::from(proc_name.clone())),
        );
    }
    if !gallery && card.memory_bytes >= 1024 * 1024 {
        title_row = title_row.child(
            div()
                .flex_shrink_0()
                .px(ds::space::xs())
                .py(ds::space::xxs())
                .rounded(ds::radius::sm())
                .bg(t.fg_hsla().opacity(0.06))
                .text_size(ds::text::xxs())
                .text_color(t.fg_hsla().opacity(0.62))
                .child(SharedString::from(crate::platform::format_memory_bytes(
                    card.memory_bytes,
                ))),
        );
    }
    if !gallery && let Some(cwd) = card.cwd.as_deref().filter(|c| !c.is_empty() && *c != "-") {
        title_row = title_row.child(
            div()
                .min_w(px(0.0))
                .text_size(if compact {
                    ds::text::xxs()
                } else {
                    ds::text::xs()
                })
                .text_color(t.muted_hsla())
                .whitespace_nowrap()
                .overflow_hidden()
                .child(SharedString::from(format!("· {cwd}"))),
        );
    }

    // Active MCP badge (shown inline only when granted; toggleable via right-click or ^M).
    let active_grant = match card.grant_scope {
        tieline::CapabilityScope::None => None,
        tieline::CapabilityScope::ReadOnly => {
            let lbl = match card.owner_name.as_deref() {
                Some(owner) => format!("⚡ R · {owner}"),
                None => "⚡ R".to_owned(),
            };
            Some((lbl, cyan))
        }
        tieline::CapabilityScope::ReadWrite => {
            let lbl = match card.owner_name.as_deref() {
                Some(owner) => format!("⚡ RW · {owner}"),
                None => "⚡ RW".to_owned(),
            };
            Some((lbl, green))
        }
    };
    let current_scope = card.grant_scope;

    let (pin_tip, expand_tip, live_tip, current_tip, grant_tip) = match lang {
        Language::En => (
            if is_pinned {
                "Unpin from Focus Mode (Space)"
            } else {
                "Pin to Focus Mode (Space)"
            },
            "Open pane full screen (Enter)",
            "Interactive mode: type directly in pane (Esc to exit)",
            "Currently focused pane in the main window",
            "AI agent access (click to cycle RO / RW / Off)",
        ),
        Language::Es => (
            if is_pinned {
                "Dejar de fijar (Espacio)"
            } else {
                "Fijar panel (Espacio)"
            },
            "Abrir panel a pantalla completa (Enter)",
            "Modo interactivo: escribe directo en el panel (Esc salir)",
            "Panel activo en la ventana principal",
            "Acceso de agentes IA (clic para cambiar RO / RW / Off)",
        ),
    };

    let accent = t.accent_hsla();
    let pin_btn = div()
        .id(("mc-card-pin", pane_id.0))
        .tooltip(tooltip(pin_tip, t))
        .w(px(20.0))
        .h(px(20.0))
        .rounded(ds::radius::md())
        .bg(if is_pinned {
            accent.opacity(0.20)
        } else {
            backdrop::transparent()
        })
        .border_1()
        .border_color(if is_pinned {
            accent.opacity(0.55)
        } else {
            backdrop::transparent()
        })
        .hover(move |s| {
            s.bg(if is_pinned {
                accent.opacity(0.28)
            } else {
                t.fg_hsla().opacity(0.10)
            })
            .text_color(if is_pinned { accent } else { t.fg_hsla() })
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_center()
        .text_size(ds::text::xs())
        .text_color(if is_pinned {
            accent
        } else {
            t.fg_hsla().opacity(0.55)
        })
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.toggle_pin(pane_id);
                    mc.card_menu = None;
                    cx.notify();
                }
            }),
        )
        .child(if is_pinned { "◉" } else { "◎" });

    let expand_btn = div()
        .id(("mc-card-expand", pane_id.0))
        .tooltip(tooltip(expand_tip, t))
        .w(px(20.0))
        .h(px(20.0))
        .rounded(ds::radius::md())
        .hover(move |s| s.bg(t.fg_hsla().opacity(0.10)).text_color(t.fg_hsla()))
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_center()
        .text_size(ds::text::sm())
        .text_color(t.fg_hsla().opacity(0.60))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                this.mission_control = None;
                this.focus_tab_and_pane(tab_idx, pane_id, window, cx);
                cx.notify();
            }),
        )
        .child("⤢");

    let mut right_header = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap(ds::space::xs());
    if is_live && !gallery {
        right_header = right_header.child(
            div()
                .id(("mc-live-pill", pane_id.0))
                .tooltip(tooltip(live_tip, t))
                .child(status_badge(
                    if lang == Language::En {
                        "LIVE"
                    } else {
                        "EN VIVO"
                    }
                    .to_owned(),
                    green,
                )),
        );
    } else if card.is_active && !compact && !gallery {
        right_header = right_header.child(
            div()
                .id(("mc-current-pill", pane_id.0))
                .tooltip(tooltip(current_tip, t))
                .px(ds::space::sm())
                .py(ds::space::xxs())
                .rounded(ds::radius::pill())
                .bg(t.fg_hsla().opacity(0.07))
                .border_1()
                .border_color(t.fg_hsla().opacity(0.14))
                .flex()
                .items_center()
                .gap(ds::space::xs())
                .text_size(ds::text::xxs())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla().opacity(0.82))
                .child(div().w(px(5.0)).h(px(5.0)).rounded_full().bg(green))
                .child(s.mc_card_current),
        );
    }
    if let Some((lbl, col)) = status_pill {
        right_header = right_header.child(status_badge(lbl, col));
    }
    if let Some(prog) = card.progress {
        let pcol = match prog {
            ProgressStatus::Error(_) => t.danger_hsla(),
            ProgressStatus::Pause(_) => t.warning_hsla(),
            ProgressStatus::Set(_) | ProgressStatus::Indeterminate => t.accent_hsla(),
        };
        right_header = right_header.child(
            div()
                .px(ds::space::sm())
                .py(ds::space::xxs())
                .rounded(ds::radius::md())
                .bg(pcol.opacity(0.16))
                .border_1()
                .border_color(pcol.opacity(0.45))
                .text_size(ds::text::xxs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(pcol)
                .child(SharedString::from(progress_badge_label(prog))),
        );
    }
    if let Some((grant_label, grant_color)) = active_grant {
        right_header = right_header.child(
            div()
                .id(("mc-grant", pane_id.0))
                .tooltip(tooltip(grant_tip, t))
                .px(ds::space::sm())
                .py(ds::space::xxs())
                .rounded(ds::radius::md())
                .bg(grant_color.opacity(0.18))
                .border_1()
                .border_color(grant_color.opacity(0.50))
                .hover(move |s| s.bg(grant_color.opacity(0.28)))
                .cursor_pointer()
                .text_size(ds::text::xxs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(grant_color)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.set_pane_grant(pane_id, next_grant_scope(current_scope), None, cx);
                    }),
                )
                .child(SharedString::from(grant_label)),
        );
    }
    if card.has_diff_baseline {
        right_header = right_header.child(
            div()
                .id(("mc-diff-badge", pane_id.0))
                .px(ds::space::sm())
                .py(ds::space::xxs())
                .rounded(ds::radius::md())
                .bg(amber.opacity(0.16))
                .border_1()
                .border_color(amber.opacity(0.45))
                .hover(move |s| s.bg(amber.opacity(0.26)))
                .cursor_pointer()
                .text_size(ds::text::xxs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(amber)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.toggle_pane_diff_baseline(pane_id, cx);
                    }),
                )
                .child("± Diff"),
        );
    }
    if gallery {
        right_header = right_header.child(
            div()
                .text_size(px(12.))
                .text_color(t.muted_hsla())
                .child(format!("#{}", pane_id.0)),
        );
    }
    right_header = right_header.child(pin_btn).child(expand_btn);

    div()
        .id(("mc-card-hdr", pane_id.0))
        .flex_shrink_0()
        .px(if gallery {
            px(20.)
        } else if compact {
            ds::space::md()
        } else {
            ds::space::lg()
        })
        .py(if gallery {
            px(11.)
        } else if compact {
            ds::space::sm()
        } else {
            ds::space::md()
        })
        .border_b(px(if gallery { 1. } else { 0. }))
        .border_color(t.fg_hsla().opacity(0.08))
        .rounded_t(if gallery { ds::radius::xl() } else { px(0.) })
        .bg(if gallery {
            t.fg_hsla().opacity(0.028)
        } else {
            header_tint
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_between()
        .gap(ds::space::md())
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, event: &gpui::MouseDownEvent, window, cx| {
                cx.stop_propagation();
                if event.modifiers.control || event.modifiers.shift {
                    if let Some(mc) = this.mission_control.as_mut() {
                        mc.toggle_pin(pane_id);
                        mc.selected = global_idx;
                        mc.card_menu = None;
                        cx.notify();
                    }
                    return;
                }
                if event.click_count >= 2 {
                    this.mission_control = None;
                    this.focus_tab_and_pane(tab_idx, pane_id, window, cx);
                    cx.notify();
                    return;
                }
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.selected = global_idx;
                    if gallery {
                        mc.enter_live(pane_id);
                    } else {
                        mc.exit_live();
                    }
                    mc.filter_focused = false;
                    mc.card_menu = None;
                    cx.notify();
                }
            }),
        )
        .child(title_row)
        .child(right_header)
}
