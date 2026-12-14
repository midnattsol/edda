//! Mission Control secondary bars: tab-group filter strip and broadcast command bar.

use gpui::{
    BoxShadow, Context, Div, FontWeight, Hsla, InteractiveElement, MouseButton, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, div, point, px,
};

use crate::app::EddaApp;
use crate::theme::{Theme, tab_group_color};
use crate::ui::ds;

use super::state::MissionControlState;
use super::widgets::filter_pill;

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
            let gcol = tab_group_color(group.color_idx, t);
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
        let hidden = total - state.visible_range(total).len();
        let en = app.language() == crate::i18n::Language::En;
        let label = match (en, hidden) {
            (true, 0) => format!("Send to {total}"),
            (false, 0) => format!("Enviar a {total}"),
            (true, _) => format!("Send to {total} · {hidden} off screen"),
            (false, _) => format!("Enviar a {total} · {hidden} fuera de vista"),
        };
        let destinations = cards
            .iter()
            .enumerate()
            .map(|(i, card)| format!("{} · {}", i + 1, card.title))
            .collect::<Vec<_>>()
            .join("\n");
        Some(
            div()
                .flex_shrink_0()
                .h(px(36.0))
                .px(ds::space::lg())
                .rounded(ds::radius::lg())
                .bg(terminal_bg)
                .border_1()
                .border_color(t.accent_hsla().opacity(0.85))
                .shadow(vec![BoxShadow {
                    color: t.accent_hsla().opacity(0.18),
                    offset: point(px(0.0), px(0.0)),
                    blur_radius: px(12.0),
                    spread_radius: px(0.0),
                    inset: false,
                }])
                .flex()
                .items_center()
                .gap(ds::space::md())
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .flex_shrink_0()
                        .px(ds::space::md())
                        .py(ds::space::xxs())
                        .rounded(ds::radius::md())
                        .bg(t.accent_hsla().opacity(0.2))
                        .text_size(ds::text::xs())
                        .font_weight(FontWeight::BOLD)
                        .text_color(t.accent_hsla())
                        .id("mc-recipients")
                        .tooltip(ds::tooltip(destinations, t))
                        .child(SharedString::from(label)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .text_size(ds::text::base())
                        .child(state.broadcast_input.render_styled(
                            Some(s.mc_broadcast_placeholder),
                            false,
                            t,
                        )),
                ),
        )
    } else {
        None
    };

    (group_bar, broadcast_bar)
}
