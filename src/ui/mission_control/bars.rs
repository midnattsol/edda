//! Mission Control secondary bars: tab-group filter strip and broadcast command bar.

use gpui::{
    BoxShadow, Context, Div, FontWeight, Hsla, InteractiveElement, MouseButton, ParentElement,
    SharedString, Styled, div, point, px,
};

use crate::app::EddaApp;
use crate::theme::{Theme, tab_group_color};

use super::state::MissionControlState;
use super::widgets::filter_pill;

pub(super) fn render_secondary_bars(
    app: &EddaApp,
    state: &MissionControlState,
    total: usize,
    terminal_bg: Hsla,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> (Option<Div>, Option<Div>) {
    let s = crate::i18n::strings(app.language());
    let group_bar = if !app.tab_groups.is_empty() {
        let mut bar = div().flex_shrink_0().flex().items_center().gap(px(6.0));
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
        Some(bar)
    } else {
        None
    };

    let broadcast_bar = if state.broadcast_mode {
        Some(
            div()
                .flex_shrink_0()
                .h(px(36.0))
                .px(px(12.0))
                .rounded(px(9.0))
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
                .gap(px(10.0))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(7.0))
                        .py(px(2.0))
                        .rounded(px(5.0))
                        .bg(t.accent_hsla().opacity(0.2))
                        .text_size(px(10.5))
                        .font_weight(FontWeight::BOLD)
                        .text_color(t.accent_hsla())
                        .child(SharedString::from(format!(
                            "BROADCAST → {total} {}",
                            if total == 1 { s.mc_pane_sg } else { s.mc_pane_pl }
                        ))),
                )
                .child(div().flex_1().text_size(px(12.0)).child(
                    state.broadcast_input.render_styled(
                        Some(s.mc_broadcast_placeholder),
                        false,
                        t,
                    ),
                )),
        )
    } else {
        None
    };

    (group_bar, broadcast_bar)
}
