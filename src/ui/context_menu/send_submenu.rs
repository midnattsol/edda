//! Lateral "Send to ▸" submenu for routing pane context to detected AI agents or other panes.

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, Stateful, StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};

use crate::app::{EddaApp, SendTarget};
use crate::i18n::Language;
use crate::pane::PaneId;
use crate::theme::Theme;
use crate::ui::ds::{popover_shell, radius, space, text};

use super::menu_sep;

#[allow(clippy::too_many_arguments)]
pub(super) fn render_send_to_submenu(
    app: &EddaApp,
    source_pane: PaneId,
    targets: &[SendTarget],
    x: f32,
    y: f32,
    w: f32,
    height: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let is_en = app.language() == Language::En;
    let agents: Vec<&SendTarget> = targets
        .iter()
        .filter(|tgt| tgt.agent_name.is_some())
        .collect();
    let others: Vec<&SendTarget> = targets
        .iter()
        .filter(|tgt| tgt.agent_name.is_none())
        .collect();

    let mut sub = popover_shell("edda-send-to-submenu", t)
        .absolute()
        .left(px(x))
        .top(px(y))
        .w(px(w))
        .max_h(px(height))
        .overflow_y_scroll()
        .p(space::sm())
        .gap(space::xxs())
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation());

    let section_hdr = |label: &'static str| {
        div()
            .px(space::md())
            .pt(space::xs())
            .pb(space::xxs())
            .text_size(text::xxs())
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(t.muted_hsla())
            .child(label)
    };

    let push_rows = |sub: Stateful<Div>, list: &[&SendTarget], is_agent: bool| -> Stateful<Div> {
        list.iter().fold(sub, |acc, tgt| {
            let pid = tgt.pane_id;
            let label = tgt.display_label();
            let title = tgt.title.clone();
            let loc = tgt.location.clone();
            let show_sub = is_agent && !loc.is_empty();
            acc.child(
                div()
                    .id(("ctx-send-target", pid.0))
                    .px(space::md())
                    .py(space::xs())
                    .rounded(radius::md())
                    .cursor_pointer()
                    .tab_index(0)
                    .focus(move |s| s.bg(t.accent_hsla().opacity(0.35)))
                    .hover(move |st| st.bg(t.border_hsla()))
                    .on_hover(cx.listener(move |this, &hovered, _, cx| {
                        if let Some(m) = this.context_menu.as_mut() {
                            let next = if hovered {
                                Some(pid)
                            } else if m.hovered_send_target == Some(pid) {
                                None
                            } else {
                                m.hovered_send_target
                            };
                            if m.hovered_send_target != next {
                                m.hovered_send_target = next;
                                cx.notify();
                            }
                        }
                    }))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        this.context_menu = None;
                        window.focus(&this.focus, cx);
                        this.send_context_to_pane(source_pane, pid, &label, window, cx);
                        cx.notify();
                    }))
                    .flex()
                    .items_center()
                    .gap(space::md())
                    .child(
                        div()
                            .w(px(6.0))
                            .h(px(6.0))
                            .rounded_full()
                            .flex_shrink_0()
                            .bg(if is_agent {
                                t.accent_hsla()
                            } else {
                                t.muted_hsla()
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(text::md())
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.fg_hsla())
                                    .truncate()
                                    .child(SharedString::from(title)),
                            )
                            .when(show_sub, |d| {
                                d.child(
                                    div()
                                        .text_size(text::xs())
                                        .text_color(t.muted_hsla())
                                        .truncate()
                                        .child(SharedString::from(loc)),
                                )
                            }),
                    ),
            )
        })
    };

    if !agents.is_empty() {
        sub = sub.child(section_hdr(if is_en { "AI AGENTS" } else { "AGENTES IA" }));
        sub = push_rows(sub, &agents, true);
    }
    if !others.is_empty() {
        if !agents.is_empty() {
            sub = sub.child(menu_sep(t));
        }
        sub = sub.child(section_hdr(if is_en {
            "OTHER PANES"
        } else {
            "OTROS PANELES"
        }));
        sub = push_rows(sub, &others, false);
    }
    sub
}
