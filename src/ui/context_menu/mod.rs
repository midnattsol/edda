//! Floating right-click context menu for panes, tabs, and tab groups.

mod access;
mod pane_menu;
pub(crate) use access::tooltip as access_tooltip;
mod send_submenu;
mod tab_menu;

use std::cell::Cell;

use gpui::{
    Context, Div, FocusHandle, InteractiveElement, IntoElement, MouseButton, ParentElement, Pixels,
    Point, SharedString, Stateful, StatefulInteractiveElement, Styled, Window, div, px,
};

use crate::app::{BroadcastMode, EddaApp, SendTarget, Tab, TabGroupId};
use crate::pane::{PaneId, PaneNode};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{TITLEBAR_HEIGHT, popover_shell, space};

pub(super) type MenuAction = Box<dyn Fn(&mut EddaApp, &mut Window, &mut Context<EddaApp>)>;

use crate::ui::ds::surface::MenuTrigger;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Page {
    Send,
    Split,
    Broadcast,
    Security,
    Access,
    TabGroups,
    Profiles,
}

fn trigger_row(
    app: &mut EddaApp,
    id: &'static str,
    target: Option<(Page, usize)>,
    event: MenuTrigger,
    cx: &mut Context<EddaApp>,
) {
    let Some(menu) = app.context_menu.as_mut() else {
        return;
    };
    if event == MenuTrigger::Leave {
        if menu.hover_task.as_ref().is_some_and(|(row, _)| *row == id) {
            menu.hover_task = None;
        }
        return;
    }
    menu.hover_task = None;
    if menu.submenu == target {
        if event == MenuTrigger::Activate && target.is_some() {
            menu.submenu_needs_focus.set(true);
            cx.notify();
        }
        return;
    }
    // Allow diagonal travel to a lower child without switching to a passing row.
    // Leaving that row or dismissing the menu drops the pending task.
    if menu.submenu.is_some() && event == MenuTrigger::Enter {
        let task = cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(150))
                .await;
            let _ = this.update(cx, |app, cx| apply_target(app, target, event, cx));
        });
        menu.hover_task = Some((id, task));
    } else {
        apply_target(app, target, event, cx);
    }
}

fn apply_target(
    app: &mut EddaApp,
    target: Option<(Page, usize)>,
    event: MenuTrigger,
    cx: &mut Context<EddaApp>,
) {
    let Some(menu) = app.context_menu.as_mut() else {
        return;
    };
    if let Some((page, index)) = target {
        menu.show_page(page, index, event);
        if page == Page::Send {
            app.load_send_targets(cx);
        }
    } else {
        menu.go_back();
    }
    cx.notify();
}

fn navigation_row(
    index: isize,
    label: &'static str,
    value: String,
    page: Page,
    menu: &ContextMenuState,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let id = match page {
        Page::Send => "ctx-send-to-trigger",
        Page::Split => "ctx-split",
        Page::Broadcast => "ctx-group",
        Page::Security => "ctx-security",
        Page::TabGroups => "ctx-tab-groups",
        Page::Profiles => "ctx-grp-profile",
        Page::Access => "ctx-access",
    };
    let row = ds::submenu_row(
        index,
        ds::surface::SubmenuLabel {
            id,
            label,
            value,
            open: menu.page() == Some(page),
        },
        t,
        cx,
        move |app, event, cx| trigger_row(app, id, Some((page, index as usize)), event, cx),
    );
    if parent_row_tab_stop(menu.has_submenu()) {
        row
    } else {
        row.tab_stop(false)
    }
}

pub(super) fn parent_row_tab_stop(submenu_open: bool) -> bool {
    !submenu_open
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextMenuTarget {
    Pane(PaneId),
    Tab(u64),
    TabGroup(TabGroupId),
}

pub struct ContextMenuState {
    pub target: ContextMenuTarget,
    pub position: Point<Pixels>,
    pub(crate) access_only: bool,
    access_draft: Option<crate::app::pane_access::PaneAccess>,
    pub scroll: gpui::ScrollHandle,
    pub submenu_scroll: gpui::ScrollHandle,
    pub submenu_focus: Option<FocusHandle>,
    submenu_needs_focus: Cell<bool>,
    pub link: Option<crate::pty::DetectedLink>,
    submenu: Option<(Page, usize)>,
    hover_task: Option<(&'static str, gpui::Task<()>)>,
    pub hovered_send_target: Option<PaneId>,
    pub send_targets: Vec<SendTarget>,
    pub(crate) send_request: Option<std::sync::Arc<()>>,
}

impl ContextMenuState {
    pub(crate) fn has_submenu(&self) -> bool {
        self.submenu.is_some()
    }

    fn page(&self) -> Option<Page> {
        self.submenu.map(|(page, _)| page)
    }

    fn show_page(&mut self, page: Page, index: usize, event: MenuTrigger) {
        self.submenu = Some((page, index));
        self.hovered_send_target = None;
        self.submenu_scroll = gpui::ScrollHandle::new();
        self.submenu_needs_focus.set(event == MenuTrigger::Activate);
    }

    pub fn go_back(&mut self) -> bool {
        self.hover_task = None;
        self.hovered_send_target = None;
        self.submenu_needs_focus.set(false);
        self.submenu.take().is_some()
    }

    pub fn new(target: ContextMenuTarget, position: Point<Pixels>) -> Self {
        Self {
            target,
            position,
            access_only: false,
            access_draft: None,
            scroll: gpui::ScrollHandle::new(),
            submenu_scroll: gpui::ScrollHandle::new(),
            submenu_focus: None,
            submenu_needs_focus: Cell::new(false),
            link: None,
            submenu: None,
            hover_task: None,
            hovered_send_target: None,
            send_targets: Vec::new(),
            send_request: None,
        }
    }

    pub fn with_submenu_focus(mut self, handle: FocusHandle) -> Self {
        self.submenu_focus = Some(handle);
        self
    }
}

pub(super) struct MenuEntry {
    pub(super) id: &'static str,
    pub(super) label: SharedString,
    pub(super) shortcut: String,
    pub(super) enabled: bool,
    pub(super) danger: bool,
    pub(super) auto_notify: bool,
}

pub(super) fn menu_item(
    index: isize,
    MenuEntry {
        id,
        label,
        shortcut,
        enabled,
        danger,
        auto_notify,
    }: MenuEntry,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
    on_click: MenuAction,
) -> Stateful<Div> {
    let mut row =
        ds::menu_row(index, id, enabled, danger, t).child(div().min_w_0().truncate().child(label));
    if !shortcut.is_empty() {
        row = row.child(
            div()
                .flex_shrink_0()
                .font_family(mono_font)
                .text_size(ds::text::xs())
                .opacity(0.75)
                .child(shortcut),
        );
    }

    if enabled {
        row = row.on_click(cx.listener(move |this, _, window, cx| {
            cx.stop_propagation();
            this.context_menu = None;
            on_click(this, window, cx);
            window.focus(&this.focus, cx);
            if auto_notify {
                cx.notify();
            }
        }));
    }
    row
}

pub(super) struct PluginMenuContribution {
    pub(super) plugin_id: String,
    pub(super) command_id: String,
    pub(super) label: String,
}

pub(super) fn collect_plugin_menu_items(
    target: edda::plugin_host::ContextMenuTarget,
    is_protected: bool,
    lang: crate::i18n::Language,
) -> Vec<PluginMenuContribution> {
    let mut out = Vec::new();
    for plugin in edda::plugin_host::global_plugin_host().list_plugins() {
        if !plugin.enabled
            || !matches!(
                plugin.state,
                edda::plugin_host::PluginState::Available | edda::plugin_host::PluginState::Active
            )
            || !plugin
                .capabilities
                .contains(&edda::plugin_host::PluginCapability::CommandsRegister)
        {
            continue;
        }
        let Some(manifest) = &plugin.manifest else {
            continue;
        };
        for item in &manifest.contributions.context_menu {
            if item.target != target {
                continue;
            }
            let prot_ok = match item.when_protected {
                edda::plugin_host::ProtectionFilter::Any => true,
                edda::plugin_host::ProtectionFilter::Protected => is_protected,
                edda::plugin_host::ProtectionFilter::Unprotected => !is_protected,
            };
            if !prot_ok {
                continue;
            }
            let label = match lang {
                crate::i18n::Language::En => item.title_en.clone(),
                crate::i18n::Language::Es => item.title_es.clone(),
            };
            out.push(PluginMenuContribution {
                plugin_id: plugin.id.clone(),
                command_id: item.command_id.clone(),
                label,
            });
        }
    }
    out
}

pub(super) fn trigger_plugin_command_async(
    app: &mut EddaApp,
    plugin_id: String,
    command_id: String,
    label: String,
    args: serde_json::Value,
    cx: &mut Context<EddaApp>,
) {
    app.sync_bridge_snapshot();
    cx.spawn(async move |this, cx| {
        let result = cx
            .background_executor()
            .spawn(async move {
                edda::plugin_host::global_plugin_host().trigger_command(
                    &plugin_id,
                    &command_id,
                    args,
                )
            })
            .await;
        let _ = this.update(cx, |app, cx| {
            let notifs = edda::plugin_host::global_plugin_host().drain_notifications();
            for n in &notifs {
                app.show_toast(format!("{}: {}", n.title, n.body), cx);
            }
            if let Err(err) = result {
                app.show_toast(format!("{label}: {err}"), cx);
            } else if notifs.is_empty() {
                app.show_toast(label, cx);
            }
            cx.notify();
        });
    })
    .detach();
}

pub(super) fn render_plugin_menu_rows(
    mut popup: Stateful<Div>,
    rows: &ds::surface::MenuRows,
    parent_tab_stop: bool,
    items: Vec<PluginMenuContribution>,
    args: serde_json::Value,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    if items.is_empty() {
        return popup;
    }
    popup = popup.child(rows.separator(t));
    for (idx, item) in items.into_iter().enumerate() {
        let plugin_id = item.plugin_id;
        let command_id = item.command_id;
        let label = item.label;
        let args = args.clone();
        let mut row = ds::menu_row(rows.next(), ("ctx-plugin-item", idx), true, false, t)
            .child(div().min_w_0().truncate().child(label.clone()))
            .on_click(cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                this.context_menu = None;
                trigger_plugin_command_async(
                    this,
                    plugin_id.clone(),
                    command_id.clone(),
                    label.clone(),
                    args.clone(),
                    cx,
                );
                window.focus(&this.focus, cx);
                cx.notify();
            }));
        if !parent_tab_stop {
            row = row.tab_stop(false);
        }
        popup = popup.child(row);
    }
    popup
}

pub fn render(
    app: &EddaApp,
    menu: &ContextMenuState,
    t: Theme,
    window: &mut Window,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let vp = window.viewport_size();
    let (menu_w, menu_h) = match menu.target {
        ContextMenuTarget::Pane(_) if menu.access_only => (276., 360.),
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
            let mut rows = 10usize; // 4 clipboard + 3 inspect + split + security + close
            if let Some(link) = &menu.link {
                rows += 1 + usize::from(matches!(link, crate::pty::DetectedLink::Url { .. }));
            }
            if show_diff {
                rows += 1;
            }
            if has_splits {
                rows += 2; // zoom + move pane
            }
            if show_broadcast {
                rows += 1; // Broadcast submenu
            }
            if app.panes.len() > 1 {
                rows += 1; // Send to ▸
            }
            if app.config.control.enabled {
                rows += 1; // AI access menu
            }
            let plugin_rows = collect_plugin_menu_items(
                edda::plugin_host::ContextMenuTarget::Pane,
                app.pane_protection(pane_id).protected,
                app.language(),
            )
            .len();
            if plugin_rows > 0 {
                rows += plugin_rows + 1;
            }
            (276.0f32, 14.0 + rows as f32 * 29.0 + 3.0 * 9.0)
        }
        ContextMenuTarget::Tab(tab_id) => {
            let Some(tab_idx) = Tab::index_by_id(&app.tabs, tab_id) else {
                return div().id("edda-context-backdrop");
            };
            let tab = &app.tabs[tab_idx];
            let leave_row = usize::from(tab.group_id.is_some());
            let keep_row = usize::from(tab_menu::show_keep_alive(app));
            let prot = app.tab_protection(tab_idx);
            let in_prot_grp = tab
                .group_id
                .and_then(|gid| app.tab_group(gid))
                .is_some_and(|g| g.default_protected);
            let inherit_extra = usize::from(
                in_prot_grp
                    && prot.protected
                    && prot.override_mode == edda::protection::ProtectionOverride::Protected,
            );
            let plugin_rows = collect_plugin_menu_items(
                edda::plugin_host::ContextMenuTarget::Tab,
                prot.protected,
                app.language(),
            )
            .len();
            let rows = 5
                + leave_row
                + keep_row
                + inherit_extra
                + if plugin_rows > 0 { plugin_rows + 1 } else { 0 };
            (272.0f32, 12.0 + rows as f32 * 33.0 + 24.0)
        }
        ContextMenuTarget::TabGroup(group_id) => {
            let Some(group) = app.tab_group(group_id) else {
                return div().id("edda-context-backdrop");
            };
            let is_prot = group.default_protected
                || app.group_protection_summary(group_id)
                    != edda::protection::GroupProtectionSummary::None;
            let plugin_rows = collect_plugin_menu_items(
                edda::plugin_host::ContextMenuTarget::Group,
                is_prot,
                app.language(),
            )
            .len();
            let extra = if plugin_rows > 0 {
                (plugin_rows as f32 + 0.5) * 30.0
            } else {
                0.0
            };
            (292.0f32, 360.0f32 + extra)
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
        .max_h(px((f32::from(vp.height) - y - 8.).max(40.)))
        .overflow_y_scroll()
        .track_scroll(&menu.scroll)
        .w(px(menu_w))
        .p(space::sm())
        .gap(space::hairline());

    let mono_font = app.font_family.clone();
    popup = match menu.target {
        ContextMenuTarget::Pane(id) if menu.access_only => {
            access::render(popup, app, id, None, t, cx)
        }
        ContextMenuTarget::Tab(tab_id) => {
            tab_menu::populate_tab_menu(popup, app, menu, tab_id, mono_font, t, cx)
        }
        ContextMenuTarget::TabGroup(group_id) => {
            tab_menu::populate_tab_group_menu(popup, app, menu, group_id, mono_font, t, cx)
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

    if let Some((page, index)) = menu.submenu
        && let Some(anchor) = menu.scroll.bounds_for_item(index)
    {
        let height = match page {
            Page::Send => (menu.send_targets.len() as f32 * 40. + 48.).min(360.),
            Page::Split => 71.,
            Page::Broadcast => 13. + 29. * pane_menu::broadcast_actions(app).len() as f32,
            Page::Security => 100.,
            Page::Access => 360.,
            Page::TabGroups => (app.tab_groups.len() as f32 * 29. + 52.).min(360.),
            Page::Profiles => (app.config.profiles.len() as f32 * 29. + 81.).min(360.),
        };
        let row_y = f32::from(anchor.origin.y + menu.scroll.offset().y);
        let (sub_x, sub_y, sub_w) = submenu_bounds(
            x,
            menu_w,
            row_y,
            height,
            f32::from(vp.width),
            f32::from(vp.height),
        );
        let max_height = (f32::from(vp.height) - sub_y - 8.).clamp(40., 360.);
        if page == Page::Send {
            if let ContextMenuTarget::Pane(source) = menu.target
                && !menu.send_targets.is_empty()
            {
                if menu.submenu_needs_focus.replace(false)
                    && let Some(handle) = menu.submenu_focus.as_ref()
                {
                    window.focus(handle, cx);
                }
                backdrop = backdrop.child(send_submenu::render_send_to_submenu(
                    app,
                    source,
                    &menu.send_targets,
                    send_submenu::SubmenuNavigation {
                        submenu_scroll: &menu.submenu_scroll,
                        first_focus: menu.submenu_focus.as_ref(),
                    },
                    send_submenu::SubmenuBounds {
                        x: sub_x,
                        y: sub_y,
                        w: sub_w,
                        height: max_height,
                    },
                    t,
                    cx,
                ));
            }
        } else {
            if menu.submenu_needs_focus.replace(false)
                && let Some(handle) = menu.submenu_focus.as_ref()
            {
                window.focus(handle, cx);
            }
            let child = popover_shell("edda-pane-submenu", t)
                .absolute()
                .left(px(sub_x))
                .top(px(sub_y))
                .w(px(sub_w))
                .max_h(px(max_height))
                .overflow_y_scroll()
                .track_scroll(&menu.submenu_scroll)
                .p(space::sm())
                .gap(space::hairline());
            let first_focus = menu.submenu_focus.as_ref();
            backdrop = backdrop.child(match menu.target {
                ContextMenuTarget::Pane(source) => {
                    pane_menu::populate_submenu(child, app, page, source, first_focus, t, cx)
                }
                ContextMenuTarget::Tab(tab_id) => {
                    tab_menu::groups_submenu(child, app, tab_id, first_focus, t, cx)
                }
                ContextMenuTarget::TabGroup(gid) => {
                    tab_menu::profiles_submenu(child, app, gid, first_focus, t, cx)
                }
            });
        }
    }

    backdrop
}

fn submenu_bounds(
    x: f32,
    width: f32,
    row_y: f32,
    height: f32,
    vw: f32,
    vh: f32,
) -> (f32, f32, f32) {
    let gap = space::SM;
    let right = vw - x - width - gap - 10.;
    let left = x - gap - 10.;
    let w = left.max(right).clamp(176., 248.);
    let sub_x = if right >= w || right >= left {
        (x + width + gap).min(vw - 10. - w)
    } else {
        (x - gap - w).max(10.)
    };
    let top = TITLEBAR_HEIGHT + gap;
    let sub_y = (row_y - gap - 1.).clamp(top, (vh - height - 8.).max(top));
    (sub_x, sub_y, w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submenu_tracks_row_and_flips_at_the_right_edge() {
        let right = submenu_bounds(250., 276., 416., 71., 1180., 760.);
        assert_eq!(right, (532., 409., 248.));
        let left = submenu_bounds(835., 276., 416., 71., 1180., 760.);
        assert_eq!(left, (581., 409., 248.));
        let (x, y, w) = submenu_bounds(194., 276., 290., 158., 480., 320.);
        assert!(x >= 10. && x + w <= 194.);
        assert!(y + 158. <= 312.);
    }

    #[test]
    fn submenu_clears_send_preview_and_escape_returns_to_main_menu_once() {
        let mut menu = ContextMenuState::new(ContextMenuTarget::Pane(PaneId(1)), Point::default());
        menu.show_page(Page::Send, 4, MenuTrigger::Activate);
        assert!(menu.has_submenu());
        assert!(menu.submenu_needs_focus.get());
        menu.hovered_send_target = Some(PaneId(2));
        menu.show_page(Page::Split, 9, MenuTrigger::Enter);
        assert!(!menu.submenu_needs_focus.get());
        assert_eq!(menu.page(), Some(Page::Split));
        assert!(menu.hovered_send_target.is_none());
        assert!(menu.go_back());
        assert!(!menu.submenu_needs_focus.get());
        assert!(!menu.go_back());
    }

    #[test]
    fn parent_tab_stops_disabled_when_submenu_open_and_send_submenu_indices_sequential() {
        assert!(parent_row_tab_stop(false));
        assert!(!parent_row_tab_stop(true));

        let indices = send_submenu::compute_send_submenu_tab_indices(2, 3);
        // Child 0: AI AGENTS header -> agents at child 1, 2
        // Child 3: separator -> Child 4: OTHER PANES header -> others at child 5, 6, 7
        assert_eq!(indices, vec![1, 2, 5, 6, 7]);
        for pair in indices.windows(2) {
            assert!(pair[0] < pair[1]);
        }

        // Only others (no agents): header at 0 -> items at 1, 2
        assert_eq!(
            send_submenu::compute_send_submenu_tab_indices(0, 2),
            vec![1, 2]
        );
        // Only agents (no others): header at 0 -> items at 1, 2
        assert_eq!(
            send_submenu::compute_send_submenu_tab_indices(2, 0),
            vec![1, 2]
        );
    }
}
