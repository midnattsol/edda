//! Floating right-click context menu for panes, tabs, and tab groups.

mod pane_menu;
mod tab_menu;

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, Pixels,
    Point, SharedString, Stateful, Styled, Window, div, px,
};

use crate::app::{EddaApp, TabGroupId};
use crate::pane::PaneId;
use crate::theme::Theme;
use crate::ui::ds::{TITLEBAR_HEIGHT, divider, popover_shell, radius, space, text};
use crate::ui::shortcut_badge;

pub(super) type MenuAction = Box<dyn Fn(&mut EddaApp, &mut Window, &mut Context<EddaApp>)>;

#[derive(Debug, Clone, Copy)]
pub enum ContextMenuTarget {
    Pane(PaneId),
    Tab(usize),
    TabGroup(TabGroupId),
}

#[derive(Debug, Clone, Copy)]
pub struct ContextMenuState {
    pub target: ContextMenuTarget,
    pub position: Point<Pixels>,
}


#[allow(clippy::too_many_arguments)]
pub(super) fn menu_item(
    id: &'static str,
    label: &'static str,
    shortcut: String,
    enabled: bool,
    danger: bool,
    auto_notify: bool,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
    on_click: MenuAction,
) -> impl IntoElement + use<> {
    let fg = if !enabled {
        t.fg_hsla().opacity(0.35)
    } else if danger {
        t.danger_hsla()
    } else {
        t.fg_hsla()
    };

    let mut row = div()
        .id(id)
        .h(px(32.0))
        .px(px(10.0))
        .rounded(radius::md())
        .flex()
        .items_center()
        .justify_between()
        .gap(px(14.0))
        .text_size(text::lg())
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg)
        .child(label);

    if !shortcut.is_empty() {
        row = row.child(shortcut_badge(shortcut, mono_font, enabled, t));
    }

    if enabled {
        row = row
            .cursor_pointer()
            .hover(move |s| {
                if danger {
                    s.bg(t.danger_hsla()).text_color(t.bar_hsla())
                } else {
                    s.bg(t.border_hsla()).text_color(t.fg_hsla())
                }
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.context_menu = None;
                    on_click(this, window, cx);
                    window.focus(&this.focus, cx);
                    if auto_notify {
                        cx.notify();
                    }
                }),
            );
    }
    row
}

pub(super) fn menu_sep(t: Theme) -> Div {
    divider(t)
}

pub fn render(
    app: &EddaApp,
    menu: ContextMenuState,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let vp = window.viewport_size();
    let (menu_w, menu_h) = match menu.target {
        ContextMenuTarget::Pane(_) => {
            // 15 (or 16 w/ MCP) * 32px rows + 4 * 11px dividers + 18 (or 19) * 1px gaps + 14px pad/border
            let base = if app.config.control.enabled { 590.0f32 } else { 556.0f32 };
            (286.0f32, base)
        }
        ContextMenuTarget::Tab(tab_idx) => {
            let Some(tab) = app.tabs.get(tab_idx) else {
                return div().id("edda-context-backdrop");
            };
            let other_groups = app
                .tab_groups
                .iter()
                .filter(|g| Some(g.id) != tab.group_id)
                .count();
            let leave_row = usize::from(tab.group_id.is_some());
            // 3 base items (new group, rename, close) + other groups + optional leave + 1 divider + padding
            let rows = 3 + other_groups + leave_row;
            (240.0f32, 12.0 + rows as f32 * 33.0 + 11.0)
        }
        ContextMenuTarget::TabGroup(group_id) => {
            if app.tab_group(group_id).is_none() {
                return div().id("edda-context-backdrop");
            }
            (240.0f32, 236.0f32)
        }
    };
    let max_x = (f32::from(vp.width) - menu_w - 10.0).max(10.0);
    let max_y = (f32::from(vp.height) - menu_h - 10.0).max(TITLEBAR_HEIGHT + 6.0);
    let x = f32::from(menu.position.x).clamp(10.0, max_x);
    let y = f32::from(menu.position.y).clamp(TITLEBAR_HEIGHT + 4.0, max_y);

    let mut popup: Stateful<Div> = popover_shell("edda-context-menu", t)
        .absolute()
        .left(px(x))
        .top(px(y))
        .w(px(menu_w))
        .p(space::sm())
        .gap(px(1.0));

    let mono_font = app.font_family.clone();
    popup = match menu.target {
        ContextMenuTarget::Tab(tab_idx) => {
            tab_menu::populate_tab_menu(popup, app, tab_idx, mono_font, t, cx)
        }
        ContextMenuTarget::TabGroup(group_id) => {
            tab_menu::populate_tab_group_menu(popup, app, group_id, mono_font, t, cx)
        }
        ContextMenuTarget::Pane(pane_id) => {
            pane_menu::populate_pane_menu(popup, app, pane_id, mono_font, t, cx)
        }
    };

    div()
        .id("edda-context-menu-backdrop")
        .absolute()
        .inset_0()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.context_menu = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, window, cx| {
                this.context_menu = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_scroll(|_, _, cx| cx.stop_propagation())
        .child(popup)
}
