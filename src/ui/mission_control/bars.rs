//! Mission Control secondary bars: tab-group filter strip and broadcast command bar.

use gpui::{
    Context, Div, Hsla, InteractiveElement, MouseButton, ParentElement, StatefulInteractiveElement,
    Styled, div, px,
};

use crate::app::EddaApp;
use crate::theme::Theme;
use crate::ui::ds;

use super::state::MissionControlState;
use crate::ui::ds::toolbar::filter_pill;

pub(super) fn render_secondary_bars(
    app: &EddaApp,
    state: &MissionControlState,
    cards: &[super::state::MissionCard],
    terminal_bg: Hsla,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> (Option<Div>, Option<Div>) {
    let s = crate::i18n::strings(app.language());
    let group_bar = if !app.tab_groups.is_empty() {
        let mut bar = div()
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap(ds::space::sm());
        bar = bar.child(filter_pill(
            "mc-gf-all",
            s.mc_all_groups.to_owned(),
            None,
            t.fg_hsla(),
            state.group_filter.is_none(),
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.group_filter = None;
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
        for group in &app.tab_groups {
            let gid = group.id;
            let gcol = app.group_color(group, t);
            let label = if group.name.is_empty() {
                s.mc_group_default.to_owned()
            } else {
                group.name.clone()
            };
            bar = bar.child(filter_pill(
                ("mc-gf", gid),
                label,
                Some(gcol),
                gcol,
                state.group_filter == Some(gid),
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = this.mission_control.as_mut() {
                        if mc.group_filter == Some(gid) {
                            mc.group_filter = None;
                        } else {
                            mc.group_filter = Some(gid);
                        }
                        mc.reset_view();
                        cx.notify();
                    }
                }),
            ));
        }
        Some(
            div().flex_shrink_0().child(
                div()
                    .id("mc-groups")
                    .overflow_x_scroll()
                    .child(bar.whitespace_nowrap()),
            ),
        )
    } else {
        None
    };

    let broadcast_bar = if state.broadcast_mode {
        let total = cards.len();
        let all_panes: Vec<crate::pane::PaneId> = cards.iter().map(|c| c.pane_id).collect();
        let eligible_flags: Vec<bool> = cards
            .iter()
            .map(|c| app.is_mc_broadcast_pane_eligible(c.pane_id, &all_panes))
            .collect();
        let protected_count = cards.iter().filter(|c| c.is_protected).count();
        let excluded_count = cards
            .iter()
            .zip(&eligible_flags)
            .filter(|(c, eligible)| c.is_protected && !**eligible)
            .count();
        let included_total = eligible_flags.iter().filter(|eligible| **eligible).count();
        let hidden = total - state.visible_range(total).len();
        let en = app.language() == crate::i18n::Language::En;
        let label = match (en, hidden) {
            (true, 0) => format!("Send to {included_total}"),
            (false, 0) => format!("Enviar a {included_total}"),
            (true, _) => format!("Send to {included_total} · {hidden} off screen"),
            (false, _) => format!("Enviar a {included_total} · {hidden} fuera de vista"),
        };
        let destinations = cards
            .iter()
            .enumerate()
            .filter(|(i, _)| eligible_flags.get(*i).copied().unwrap_or(false))
            .map(|(i, card)| format!("{} · {}", i + 1, card.title))
            .collect::<Vec<_>>()
            .join("\n");
        let mut bar = div()
            .flex_shrink_0()
            .h(px(36.0))
            .px(ds::space::lg())
            .rounded(ds::radius::lg())
            .bg(terminal_bg)
            .border_1()
            .border_color(t.accent_hsla().opacity(0.85))
            .shadow(ds::shadow::focus(t.accent_hsla()))
            .flex()
            .items_center()
            .gap(ds::space::md())
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                ds::tinted_badge(label, t.accent_hsla())
                    .id("mc-recipients")
                    .flex_shrink_0()
                    .tooltip(ds::tooltip(destinations, t)),
            );
        if excluded_count > 0 {
            bar = bar
                .child(
                    ds::tinted_badge(
                        format!("{excluded_count} {}", s.mc_broadcast_excluded),
                        t.danger_hsla(),
                    )
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(ds::space::xs()),
                )
                .child(
                    ds::compact_button(
                        "mc-broadcast-opt-in",
                        s.mc_broadcast_include_btn,
                        ds::ButtonTone::Warning,
                        t,
                    )
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            this.request_mc_broadcast_protected_opt_in(cx);
                        }),
                    ),
                );
        } else if protected_count > 0 && app.mc_broadcast_protected_opt_in.is_some() {
            bar = bar.child(
                ds::tinted_badge(s.mc_broadcast_included_btn, t.warning_hsla())
                    .id("mc-broadcast-opt-in")
                    .flex_shrink_0()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            this.revoke_mc_broadcast_protected_opt_in(cx);
                        }),
                    ),
            );
        }
        Some(
            bar.child(div().flex_1().min_w_0().text_size(ds::text::base()).child(
                state.broadcast_input.render_scrollable(
                    "mc-broadcast-input",
                    Some(s.mc_broadcast_placeholder),
                    true,
                    t,
                ),
            )),
        )
    } else {
        None
    };

    (group_bar, broadcast_bar)
}
