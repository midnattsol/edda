//! Mission Control floating right-click context menu for a pane card.

use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, Window, div, px,
};

use crate::app::EddaApp;
use crate::theme::Theme;
use crate::ui::ds;

use super::state::{MissionCardMenu, MissionControlState};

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
    let has_groups = !app.tab_groups.is_empty();

    let vp = window.viewport_size();
    let is_protected = app.pane_protection(pane_id).protected;
    let menu_w = 286.0f32;
    let menu_h = if has_groups { 418.0f32 } else { 386.0f32 }
        + if app.config.control.enabled { 29. } else { 0. };
    let max_x = (f32::from(vp.width) - menu_w - 12.0).max(12.0);
    let max_y = (f32::from(vp.height) - menu_h - 12.0).max(8.0);
    let x = f32::from(menu.position.x).clamp(12.0, max_x);
    let y = f32::from(menu.position.y).clamp(8.0, max_y);

    let rows = ds::surface::MenuRows::default();
    let divider = || rows.separator(t);

    type CardMenuAction = Box<dyn Fn(&mut EddaApp, &mut Window, &mut Context<EddaApp>)>;

    let row_item = |id: &'static str,
                    label: SharedString,
                    key: &str,
                    danger: bool,
                    on_click: CardMenuAction| {
        let mut r = ds::menu_row(rows.next(), id, true, danger, t)
            .on_click(cx.listener(move |this, _, window, cx| {
                window.focus(&this.focus, cx);
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.card_menu = None;
                }
                on_click(this, window, cx);
                cx.notify();
            }))
            .child(div().flex_1().min_w_0().truncate().child(label));
        if !key.is_empty() {
            r = r.child(ds::shortcut_badge(
                key.to_owned(),
                mono_font.clone(),
                true,
                t,
            ));
        }
        r
    };

    let mut panel = ds::popover_shell("mc-card-context-menu", t)
        .absolute()
        .left(px(x))
        .top(px(y))
        .w(px(menu_w))
        .max_h(px((f32::from(vp.height) - y - 8.).max(40.)))
        .overflow_y_scroll()
        .track_scroll(&state.menu_scroll)
        .p(ds::space::sm())
        .gap(ds::space::hairline())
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
            "mc-cm-copy",
            s.ctx_copy_visible.into(),
            &crate::ui::format_shortcut(&app.config.keybindings.copy),
            false,
            Box::new(move |this, _, cx| {
                this.copy_plain_text(pane_id, cx);
            }),
        ))
        .child(row_item(
            "mc-cm-llm",
            s.ctx_copy_llm.into(),
            "Ctrl+L",
            false,
            Box::new(move |this, _, cx| {
                this.copy_pane_for_llm(pane_id, cx);
            }),
        ))
        .child(row_item(
            "mc-cm-copy-pane-id",
            s.copy_pane_id.into(),
            &format!("#{}", pane_id.0),
            false,
            Box::new(move |this, _, cx| this.copy_pane_id(pane_id, cx)),
        ))
        .child(row_item(
            "mc-cm-diff",
            if has_diff {
                SharedString::from(s.mc_cm_diff_view)
            } else {
                SharedString::from(format!("± {}", s.diff_before_after))
            },
            "Ctrl+D",
            false,
            Box::new(move |this, _, cx| {
                this.toggle_pane_diff_baseline(pane_id, cx);
            }),
        ));
    if app.config.control.enabled {
        panel = panel.child(row_item(
            "mc-cm-mcp",
            format!("{}…", s.ctx_ai_access).into(),
            "Ctrl+M",
            false,
            Box::new(move |this, window, cx| this.open_pane_access(pane_id, window, cx)),
        ));
    }

    panel = panel.child(row_item(
        "mc-coord",
        s.mc_coordination.into(),
        "",
        false,
        Box::new(move |app, _, cx| app.open_pane_coordination(pane_id, cx)),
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

    let prot_label = if is_protected {
        s.ctx_tab_protect_disable
    } else {
        s.ctx_tab_protect_enable
    };
    let panel = panel
        .child(row_item(
            "mc-cm-protect",
            prot_label.into(),
            "",
            false,
            Box::new(move |this, _, cx| {
                this.toggle_tab_protection(tab_idx, cx);
            }),
        ))
        .child(row_item(
            "mc-cm-audit",
            s.ctx_audit_history.into(),
            "Ctrl+Shift+A",
            false,
            Box::new(|this, _, cx| {
                this.mission_control = None;
                this.open_audit_history(cx);
            }),
        ))
        .child(divider())
        .child(row_item(
            "mc-cm-ctrlc",
            s.mc_cm_send_ctrlc.into(),
            "Ctrl+K",
            false,
            Box::new(move |this, _, cx| {
                this.mc_quick_write(pane_id, b"\x03", cx);
            }),
        ))
        .child(row_item(
            "mc-cm-close",
            s.ctx_close_pane.into(),
            "Ctrl+W",
            true,
            Box::new(move |this, window, cx| {
                this.close_pane(pane_id, window, cx);
            }),
        ));

    div()
        .id("mc-card-menu-backdrop")
        .absolute()
        .inset_0()
        .occlude()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut()
                    && dismiss_card_menu(mc)
                {
                    cx.notify();
                }
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut()
                    && dismiss_card_menu(mc)
                {
                    cx.notify();
                }
            }),
        )
        .on_scroll(|_, _, cx| cx.stop_propagation())
        .child(panel)
}

pub(super) fn dismiss_card_menu(mc: &mut MissionControlState) -> bool {
    mc.card_menu.take().is_some()
}
