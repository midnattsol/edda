//! Mission Control floating right-click context menu for a pane card.

use gpui::{
    BoxShadow, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    ParentElement, SharedString, Styled, Window, div, hsla, point, px,
};

use crate::app::EddaApp;
use crate::theme::Theme;
use crate::ui::ds::TITLEBAR_HEIGHT;

use super::state::{MissionCardMenu, MissionControlState, next_grant_scope};
use super::widgets::kbd_chip;

pub(super) fn render_card_context_menu(
    app: &EddaApp,
    state: &MissionControlState,
    menu: MissionCardMenu,
    mono_font: SharedString,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = crate::i18n::strings(app.language());
    let pane_id = menu.pane_id;
    let tab_idx = menu.tab_idx;
    let is_pinned = state.is_pinned(pane_id);
    let has_diff = app.pane_diff_baselines.contains_key(&pane_id);
    let grant_scope = app.pane_grant_scope(pane_id);
    let has_groups = !app.tab_groups.is_empty();
    let mcp_label = match grant_scope {
        tieline::CapabilityScope::None => s.mc_cm_mcp_enable,
        tieline::CapabilityScope::ReadOnly => s.mc_cm_mcp_rw,
        tieline::CapabilityScope::ReadWrite => s.mc_cm_mcp_disable,
    };

    let vp = window.viewport_size();
    let menu_w = 248.0f32;
    let menu_h = if has_groups { 324.0f32 } else { 292.0f32 };
    let max_x = (f32::from(vp.width) - menu_w - 12.0).max(12.0);
    let max_y = (f32::from(vp.height) - TITLEBAR_HEIGHT - menu_h - 12.0).max(8.0);
    let x = f32::from(menu.position.x).clamp(12.0, max_x);
    let y = (f32::from(menu.position.y) - TITLEBAR_HEIGHT).clamp(8.0, max_y);

    let divider = || {
        div()
            .my(px(4.0))
            .mx(px(6.0))
            .h(px(1.0))
            .bg(t.border_hsla().opacity(0.75))
    };

    type CardMenuAction = Box<dyn Fn(&mut EddaApp, &mut Window, &mut Context<EddaApp>)>;

    let row_item = |id: &'static str,
                    label: SharedString,
                    key: &'static str,
                    danger: bool,
                    on_click: CardMenuAction| {
        let fg = if danger { t.danger_hsla() } else { t.fg_hsla() };
        let mut r = div()
            .id(id)
            .h(px(29.0))
            .px(px(9.0))
            .rounded(px(6.0))
            .cursor_pointer()
            .hover(move |s| {
                if danger {
                    s.bg(t.danger_hsla()).text_color(t.bar_hsla())
                } else {
                    s.bg(t.accent_hsla().opacity(0.22)).text_color(t.fg_hsla())
                }
            })
            .flex()
            .items_center()
            .justify_between()
            .gap(px(10.0))
            .text_size(px(12.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(fg)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = this.mission_control.as_mut() {
                        mc.card_menu = None;
                    }
                    on_click(this, window, cx);
                    cx.notify();
                }),
            )
            .child(label);
        if !key.is_empty() {
            r = r.child(kbd_chip(key, mono_font.clone(), t));
        }
        r
    };

    let mut panel = div()
        .id("mc-card-context-menu")
        .occlude()
        .absolute()
        .left(px(x))
        .top(px(y))
        .w(px(menu_w))
        .p(px(5.0))
        .rounded(px(10.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.border_hsla())
        .shadow(vec![
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.50),
                offset: point(px(0.0), px(12.0)),
                blur_radius: px(28.0),
                spread_radius: px(0.0),
                inset: false,
            },
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.25),
                offset: point(px(0.0), px(2.0)),
                blur_radius: px(6.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ])
        .flex()
        .flex_col()
        .gap(px(1.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .child(row_item(
            "mc-cm-open",
            s.mc_cm_open.into(),
            "Enter",
            false,
            Box::new(move |this, window, cx| {
                this.mission_control = None;
                this.focus_tab_and_pane(tab_idx, pane_id, window, cx);
            }),
        ))
        .child(row_item(
            "mc-cm-live",
            s.mc_cm_live.into(),
            "i",
            false,
            Box::new(move |this, _, _| {
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.enter_live(pane_id);
                }
            }),
        ))
        .child(row_item(
            "mc-cm-pin",
            if is_pinned {
                s.mc_cm_unpin
            } else {
                s.mc_cm_pin
            }
            .into(),
            "Space",
            false,
            Box::new(move |this, _, _| {
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.toggle_pin(pane_id);
                }
            }),
        ))
        .child(divider())
        .child(row_item(
            "mc-cm-llm",
            s.ctx_copy_llm.into(),
            "^L",
            false,
            Box::new(move |this, _, cx| {
                this.copy_pane_for_llm(pane_id, cx);
            }),
        ))
        .child(row_item(
            "mc-cm-diff",
            if has_diff {
                SharedString::from(s.mc_cm_diff_view)
            } else {
                SharedString::from(format!("± {}", s.diff_before_after))
            },
            "^D",
            false,
            Box::new(move |this, _, cx| {
                this.toggle_pane_diff_baseline(pane_id, cx);
            }),
        ))
        .child(row_item(
            "mc-cm-mcp",
            mcp_label.into(),
            "^M",
            false,
            Box::new(move |this, _, cx| {
                this.set_pane_grant(pane_id, next_grant_scope(grant_scope), None, cx);
            }),
        ));

    if has_groups {
        panel = panel.child(row_item(
            "mc-cm-group",
            s.mc_cm_change_group.into(),
            "",
            false,
            Box::new(move |this, _, cx| {
                this.cycle_tab_group(tab_idx, cx);
            }),
        ));
    }

    panel
        .child(divider())
        .child(row_item(
            "mc-cm-ctrlc",
            s.mc_cm_send_ctrlc.into(),
            "^K",
            false,
            Box::new(move |this, _, cx| {
                if let Some(session) = this.panes.get(&pane_id) {
                    session.write_input(b"\x03");
                    let s = crate::i18n::strings(this.language());
                    this.show_toast(format!("{} 1 {}", s.mc_toast_ctrlc_sent, s.mc_pane_sg), cx);
                }
            }),
        ))
        .child(row_item(
            "mc-cm-close",
            s.ctx_close_pane.into(),
            "^W",
            true,
            Box::new(move |this, window, cx| {
                this.close_pane(pane_id, window, cx);
            }),
        ))
}
