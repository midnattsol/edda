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

use super::state::MissionCard;
use crate::ui::ds::toolbar::status_badge;

pub(super) fn progress_badge_label(progress: ProgressStatus) -> String {
    match progress {
        ProgressStatus::Set(pct) => format!("{}%", pct.min(100)),
        ProgressStatus::Pause(pct) => format!("⏸ {}%", pct.min(100)),
        ProgressStatus::Error(pct) => format!("! {}%", pct.min(100)),
        ProgressStatus::Indeterminate => "···".to_owned(),
    }
}

pub(super) struct HeaderState {
    pub(super) global_idx: usize,
    pub(super) card_num: usize,
    pub(super) is_selected: bool,
    pub(super) is_live: bool,
    pub(super) is_pinned: bool,
    pub(super) compact: bool,
    pub(super) has_groups: bool,
    pub(super) header_tint: Hsla,
    pub(super) status_pill: Option<(String, Hsla)>,
    pub(super) lang: Language,
}

pub(super) fn render_card_header(
    card: &MissionCard,
    HeaderState {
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
    }: HeaderState,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement + use<> {
    let s = strings(lang);
    let green = t.success_hsla();
    let amber = t.warning_hsla();

    let pane_id = card.pane_id;
    let tab_idx = card.tab_idx;

    let mut title_row = div()
        .flex_1()
        .min_w(px(0.0))
        .flex()
        .items_center()
        .gap(ds::space::sm())
        .overflow_hidden();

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
    if card.is_protected || card.coverage_tooltip.is_some() {
        let variant = ds::ShieldVariant::from_posture(card.is_protected, card.coverage);
        let tip = card.coverage_tooltip.clone().unwrap_or_else(|| {
            let eff = edda::protection::EffectiveProtection {
                protected: card.is_protected,
                origin: card.protection_origin,
                override_mode: edda::protection::ProtectionOverride::Inherit,
            };
            crate::ui::titlebar::protection_tooltip(eff, card.group_name.as_deref(), lang)
        });
        title_row = title_row.child(
            ds::shield_indicator(("mc-card-shield", pane_id.0), variant, 14.0, true, lang, t)
                .tooltip(tooltip(tip, t)),
        );
    }
    title_row = title_row.children(card.participant.iter().map(|role| {
        div()
            .text_size(ds::text::xs())
            .text_color(t.accent_hsla())
            .child(role.clone())
    }));
    title_row = title_row.child(
        div()
            .min_w_0()
            .truncate()
            .text_size(if compact {
                ds::text::sm()
            } else {
                ds::text::md()
            })
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(t.fg_hsla())
            .child(SharedString::from(card.title.clone())),
    );
    if let Some((ref proc_name, is_agent)) = card.process_badge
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
    if card.memory_bytes >= 1024 * 1024 {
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
    if let Some(cwd) = card.cwd.as_deref().filter(|c| !c.is_empty() && *c != "-") {
        title_row = title_row.child(
            div()
                .min_w(px(0.0))
                .truncate()
                .text_size(if compact {
                    ds::text::xxs()
                } else {
                    ds::text::xs()
                })
                .text_color(t.muted_hsla())
                .child(SharedString::from(format!("· {cwd}"))),
        );
    }

    use crate::ui::titlebar::icons;
    let active_grant = match card.grant_scope {
        tieline::CapabilityScope::None => None,
        tieline::CapabilityScope::ReadOnly => Some(icons::EYE),
        tieline::CapabilityScope::ReadWrite => Some(icons::PENCIL),
    };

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
            "Manage AI access",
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
            "Gestionar acceso IA",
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
    if is_live {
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
    } else if card.is_active && !compact {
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
                .child(ds::status_dot(green, 5.))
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
        right_header = right_header.child(ds::tinted_badge(progress_badge_label(prog), pcol));
    }
    if let Some(glyph) = active_grant {
        let tip = card.owner_name.as_ref().map_or_else(
            || grant_tip.to_owned(),
            |name| format!("{grant_tip}\n{name}"),
        );
        right_header = right_header.child(
            div()
                .id(("mc-grant", pane_id.0))
                .flex()
                .items_center()
                .justify_center()
                .size(px(22.))
                .rounded(ds::radius::md())
                .child(icons::icon(glyph, 15., t.muted_hsla()))
                .tooltip(tooltip(tip, t))
                .hover(move |s| s.bg(t.row_hover_hsla()))
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        this.open_pane_access(pane_id, window, cx);
                    }),
                ),
        );
    }
    if card.has_diff_baseline {
        right_header = right_header.child(
            ds::tinted_badge("± Diff", amber)
                .id(("mc-diff-badge", pane_id.0))
                .hover(move |s| s.bg(amber.opacity(0.28)))
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.toggle_pane_diff_baseline(pane_id, cx);
                    }),
                ),
        );
    }
    right_header = right_header.child(
        div()
            .id(("mc-pane-id", pane_id.0))
            .flex_shrink_0()
            .px(ds::space::sm())
            .py(ds::space::xxs())
            .bg(t.fg_hsla().opacity(0.06))
            .rounded(ds::radius::sm())
            .text_size(ds::text::xs())
            .text_color(t.muted_hsla())
            .hover(move |style| style.bg(t.row_hover_hsla()).text_color(t.fg_hsla()))
            .cursor_pointer()
            .tooltip(tooltip(s.copy_pane_id, t))
            .child(format!("ID {}", pane_id.0))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    this.copy_pane_id(pane_id, cx);
                }),
            ),
    );
    right_header = right_header.child(pin_btn).child(expand_btn);

    div()
        .id(("mc-card-hdr", pane_id.0))
        .flex_shrink_0()
        .px(if compact {
            ds::space::md()
        } else {
            ds::space::lg()
        })
        .py(if compact {
            ds::space::sm()
        } else {
            ds::space::md()
        })
        .border_b_1()
        .border_color(t.fg_hsla().opacity(0.08))
        .rounded_t(ds::radius::xl())
        .bg(t.fg_hsla().opacity(0.028).blend(header_tint))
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
                    mc.exit_live();
                    mc.filter_focused = false;
                    mc.card_menu = None;
                    cx.notify();
                }
            }),
        )
        .child(title_row)
        .child(right_header)
}
