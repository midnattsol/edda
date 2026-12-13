//! Floating right-click context menu for panes, tabs, and tab groups.

mod pane_menu;
mod send_submenu;
mod tab_menu;

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, Pixels,
    Point, SharedString, Stateful, StatefulInteractiveElement, Styled, Window, div, px,
};

use crate::app::{BroadcastMode, EddaApp, SendTarget, TabGroupId};
use crate::pane::{PaneId, PaneNode};
use crate::theme::Theme;
use crate::ui::ds::{TITLEBAR_HEIGHT, divider, popover_shell, radius, space, text};

pub(super) type MenuAction = Box<dyn Fn(&mut EddaApp, &mut Window, &mut Context<EddaApp>)>;

#[derive(Debug, Clone, Copy)]
pub enum ContextMenuTarget {
    Pane(PaneId),
    Tab(usize),
    TabGroup(TabGroupId),
}

#[derive(Debug, Clone)]
pub struct ContextMenuState {
    pub target: ContextMenuTarget,
    pub position: Point<Pixels>,
    pub send_to_open: bool,
    pub hovered_send_target: Option<PaneId>,
    pub send_targets: Vec<SendTarget>,
}

impl ContextMenuState {
    pub fn new(
        target: ContextMenuTarget,
        position: Point<Pixels>,
        send_targets: Vec<SendTarget>,
    ) -> Self {
        Self {
            target,
            position,
            send_to_open: false,
            hovered_send_target: None,
            send_targets,
        }
    }
}


#[allow(clippy::too_many_arguments)]
pub(super) fn menu_item(
    id: &'static str,
    label: SharedString,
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
        .h(px(28.0))
        .px(px(10.0))
        .rounded(radius::md())
        .flex()
        .items_center()
        .justify_between()
        .gap(px(14.0))
        .text_size(text::md())
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg)
        .child(label);

    if !shortcut.is_empty() {
        let sc_fg = if enabled {
            t.muted_hsla().opacity(0.9)
        } else {
            t.fg_hsla().opacity(0.22)
        };
        row = row.child(
            div()
                .font_family(mono_font)
                .text_size(text::xs())
                .font_weight(FontWeight::NORMAL)
                .text_color(sc_fg)
                .child(shortcut),
        );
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
            .on_hover(cx.listener(|this, &hovered, _, cx| {
                if hovered
                    && let Some(m) = this.context_menu.as_mut()
                    && (m.send_to_open || m.hovered_send_target.is_some())
                {
                    m.send_to_open = false;
                    m.hovered_send_target = None;
                    cx.notify();
                }
            }))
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
    menu: &ContextMenuState,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let vp = window.viewport_size();
    let (menu_w, menu_h) = match menu.target {
        ContextMenuTarget::Pane(pane_id) => {
            let has_splits = app
                .tabs
                .get(app.active_tab)
                .is_some_and(|tb| matches!(tb.root, PaneNode::Split { .. }) || tb.zoomed);
            let show_broadcast = has_splits
                || app.broadcast != BroadcastMode::Off
                || app.pane_groups.contains_key(&pane_id)
                || app.panes.len() > 1;
            let show_diff = app.pane_diff_baselines.contains_key(&pane_id);
            let mut rows = 9usize; // 4 clipboard + 3 inspect + 1 split row + 1 close
            if show_diff {
                rows += 1;
            }
            if has_splits {
                rows += 1; // zoom
            }
            if show_broadcast {
                rows += 2; // broadcast toggle + group pills
            }
            if !menu.send_targets.is_empty() {
                rows += 1; // Send to ▸
            }
            if app.config.control.enabled {
                rows += 1; // inline AI access pills
            }
            (276.0f32, 14.0 + rows as f32 * 29.0 + 3.0 * 9.0)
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
            pane_menu::populate_pane_menu(popup, app, menu, pane_id, mono_font, t, cx)
        }
    };

    let mut backdrop = div()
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
        .child(popup);

    if let ContextMenuTarget::Pane(source_pane) = menu.target
        && menu.send_to_open
        && !menu.send_targets.is_empty()
    {
        let sub_w = 248.0f32;
        let sub_x = if x + menu_w + 6.0 + sub_w <= f32::from(vp.width) - 10.0 {
            x + menu_w + 6.0
        } else {
            (x - sub_w - 6.0).max(10.0)
        };
        // Align roughly with the 5th row ("Send to ▸" right below Copy for LLM)
        let est_h = (menu.send_targets.len() as f32 * 40.0 + 48.0).min(360.0);
        let sub_y = (y + 116.0).clamp(
            TITLEBAR_HEIGHT + 6.0,
            (f32::from(vp.height) - est_h - 10.0).max(TITLEBAR_HEIGHT + 6.0),
        );
        backdrop = backdrop.child(send_submenu::render_send_to_submenu(
            app,
            source_pane,
            &menu.send_targets,
            sub_x,
            sub_y,
            sub_w,
            t,
            cx,
        ));
    }

    backdrop
}
