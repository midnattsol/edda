//! Tab and tab-group context menu items.

use gpui::{
    Context, Div, FocusHandle, InteractiveElement, ParentElement, SharedString, Stateful,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{EddaApp, TAB_GROUP_COLOR_COUNT, Tab, TabGroupId, tab_group_color};
use crate::i18n::strings;
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::backdrop;
use crate::ui::format_shortcut;

use super::{
    ContextMenuState, MenuTrigger, Page, menu_item, navigation_row, parent_row_tab_stop,
    trigger_row,
};

macro_rules! item {
    ($rows:expr, $tab_stop:expr, $cx:expr, $mono:expr, $t:expr; $id:expr, $label:expr, $sc:expr, $en:expr, $danger:expr, $auto:expr, $act:expr $(,)?) => {{
        let row = menu_item(
            $rows.next(),
            super::MenuEntry {
                id: $id,
                label: SharedString::from($label),
                shortcut: $sc,
                enabled: $en,
                danger: $danger,
                auto_notify: $auto,
            },
            $mono.clone(),
            $t,
            $cx,
            $act,
        )
        .on_hover($cx.listener(move |app, &inside, _, cx| {
            trigger_row(
                app,
                $id,
                None,
                if inside {
                    MenuTrigger::Enter
                } else {
                    MenuTrigger::Leave
                },
                cx,
            )
        }));
        if $tab_stop { row } else { row.tab_stop(false) }
    }};
}

pub(super) fn show_keep_alive(app: &EddaApp) -> bool {
    cfg!(unix) && app.config.window.persist_sessions == crate::config::SessionPersistence::Selected
}

pub(super) fn populate_tab_menu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    menu: &ContextMenuState,
    tab_id: u64,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let Some(tab_idx) = Tab::index_by_id(&app.tabs, tab_id) else {
        return popup;
    };
    let rows = ds::surface::MenuRows::default();
    let parent_tab_stop = parent_row_tab_stop(menu.has_submenu());
    let s = strings(app.language());
    let current_gid = app.tabs.get(tab_idx).and_then(|tb| tb.group_id);
    let eff = app.tab_protection(tab_idx);
    let in_protected_group = current_gid
        .and_then(|gid| app.tab_group(gid))
        .is_some_and(|g| g.default_protected);

    popup = popup.child(navigation_row(
        rows.next(),
        s.ctx_tab_move_group,
        String::new(),
        Page::TabGroups,
        menu,
        t,
        cx,
    ));

    if current_gid.is_some() {
        popup = popup.child(item!(rows, parent_tab_stop, cx, mono_font, t;
            "ctx-tab-leave-group",
            s.ctx_tab_leave_group,
            String::new(),
            true,
            false,
            false,
            Box::new(move |this, _, cx| {
                if let Some(idx) = Tab::index_by_id(&this.tabs, tab_id) {
                    this.assign_tab_to_group(idx, None, cx);
                }
            }),
        ));
    }

    popup = popup.child(rows.separator(t));
    if in_protected_group {
        if eff.protected {
            popup = popup.child(item!(rows, parent_tab_stop, cx, mono_font, t;
                "ctx-tab-protect-toggle",
                s.ctx_tab_unprotect_only,
                String::new(),
                true,
                false,
                false,
                Box::new(move |this, _, cx| {
                    if let Some(idx) = Tab::index_by_id(&this.tabs, tab_id) {
                        this.toggle_tab_protection(idx, cx);
                    }
                }),
            ));
            if eff.override_mode == edda::protection::ProtectionOverride::Protected {
                popup = popup.child(item!(rows, parent_tab_stop, cx, mono_font, t;
                    "ctx-tab-protect-inherit",
                    s.ctx_tab_inherit_group,
                    String::new(),
                    true,
                    false,
                    false,
                    Box::new(move |this, _, cx| {
                        if let Some(idx) = Tab::index_by_id(&this.tabs, tab_id) {
                            this.set_tab_protection_override(
                                idx,
                                edda::protection::ProtectionOverride::Inherit,
                                edda::protection::ProtectionOrigin::None,
                                cx,
                            );
                        }
                    }),
                ));
            }
        } else {
            popup = popup.child(item!(rows, parent_tab_stop, cx, mono_font, t;
                "ctx-tab-protect-inherit",
                s.ctx_tab_inherit_group,
                String::new(),
                true,
                false,
                false,
                Box::new(move |this, _, cx| {
                    if let Some(idx) = Tab::index_by_id(&this.tabs, tab_id) {
                        this.toggle_tab_protection(idx, cx);
                    }
                }),
            ));
        }
    } else {
        let label = if eff.protected {
            s.ctx_tab_protect_disable
        } else {
            s.ctx_tab_protect_enable
        };
        popup = popup.child(item!(rows, parent_tab_stop, cx, mono_font, t;
            "ctx-tab-protect-toggle",
            label,
            String::new(),
            true,
            false,
            false,
            Box::new(move |this, _, cx| {
                if let Some(idx) = Tab::index_by_id(&this.tabs, tab_id) {
                    this.toggle_tab_protection(idx, cx);
                }
            }),
        ));
    }

    popup = popup
        .child(rows.separator(t))
        .child(item!(rows, parent_tab_stop, cx, mono_font, t;
            "ctx-tab-rename",
            s.ctx_tab_rename,
            format_shortcut(&app.config.keybindings.rename_tab),
            true,
            false,
            false,
            Box::new(move |this, _, cx| {
                if let Some(idx) = Tab::index_by_id(&this.tabs, tab_id) {
                    this.start_tab_rename(idx, cx);
                }
            }),
        ));
    if show_keep_alive(app)
        && let Some(tab) = app.tabs.get(tab_idx)
    {
        let id = tab.id;
        let mut supported = true;
        tab.root.for_each_leaf(&mut |pid| {
            supported &= app
                .panes
                .get(&pid)
                .is_some_and(|p| p.daemon_pane_id().is_some());
        });
        popup = popup.child(item!(rows, parent_tab_stop, cx, mono_font, t;
            "ctx-tab-keep-alive",
            s.ctx_tab_keep_alive,
            if tab.keep_alive { "✓".to_owned() } else { String::new() },
            supported || tab.keep_alive,
            false,
            true,
            Box::new(move |this, _, cx| {
                if let Some(tab) = this.tabs.iter_mut().find(|tab| tab.id == id) {
                    tab.keep_alive = !tab.keep_alive;
                    this.sync_titlebar(cx);
                }
            }),
        ));
    }
    let plugin_items = super::collect_plugin_menu_items(
        edda::plugin_host::ContextMenuTarget::Tab,
        eff.protected,
        app.language(),
    );
    let ext_tab_id = edda::protection::format_external_id(edda::protection::ExternalEntityId::tab(
        app.window_id,
        tab_id,
    ));
    popup = super::render_plugin_menu_rows(
        popup,
        &rows,
        parent_tab_stop,
        plugin_items,
        serde_json::json!({ "tab_id": ext_tab_id, "protected": eff.protected }),
        t,
        cx,
    );
    popup = popup
        .child(rows.separator(t))
        .child(item!(rows, parent_tab_stop, cx, mono_font, t;
            "ctx-tab-audit-history",
            s.ctx_audit_history,
            "Ctrl+Shift+A".to_owned(),
            true,
            false,
            false,
            Box::new(|this, _, cx| {
                this.open_audit_history(cx);
            }),
        ))
        .child(rows.separator(t))
        .child(item!(rows, parent_tab_stop, cx, mono_font, t;
            "ctx-tab-close",
            s.ctx_tab_close,
            String::new(),
            true,
            true,
            false,
            Box::new(move |this, window, cx| {
                if let Some(idx) = Tab::index_by_id(&this.tabs, tab_id) {
                    this.close_tab(idx, window, cx);
                }
            }),
        ));

    popup
}

pub(super) fn populate_tab_group_menu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    menu: &ContextMenuState,
    group_id: TabGroupId,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let rows = ds::surface::MenuRows::default();
    let parent_tab_stop = parent_row_tab_stop(menu.has_submenu());
    let s = strings(app.language());
    if let Some(group) = app.tab_group(group_id) {
        let current_color = (group.color_idx < TAB_GROUP_COLOR_COUNT).then_some(group.color_idx);
        let collapsed = group.collapsed;
        let default_protected = group.default_protected;
        let summary = app.group_protection_summary(group_id);
        let is_group_protected =
            default_protected || summary != edda::protection::GroupProtectionSummary::None;

        let color_idx = rows.next();
        let mut color_row = div()
            .h(px(34.0))
            .px(ds::space::md())
            .flex()
            .items_center()
            .justify_between()
            .gap(ds::space::sm());
        for c in 0..TAB_GROUP_COLOR_COUNT {
            let swatch = tab_group_color(c, t);
            let selected = current_color == Some(c);
            let swatch_el = div()
                .id(("ctx-grp-color", u64::from(c)))
                .w(px(22.0))
                .h(px(22.0))
                .rounded_full()
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .tab_index(color_idx)
                .tab_stop(parent_tab_stop)
                .focus(move |s| s.bg(t.accent_hsla().opacity(0.35)))
                .border_2()
                .border_color(if selected {
                    t.fg_hsla()
                } else {
                    backdrop::transparent()
                })
                .hover(move |s| s.border_color(t.fg_hsla().opacity(0.65)))
                .on_click(cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.context_menu = None;
                    this.set_tab_group_color(group_id, c, cx);
                    window.focus(&this.focus, cx);
                }))
                .child(div().w(px(14.0)).h(px(14.0)).rounded_full().bg(swatch));
            color_row = color_row.child(swatch_el);
        }

        popup = popup
            .child(color_row)
            .child(navigation_row(
                rows.next(),
                s.ctx_grp_profile,
                group
                    .profile
                    .as_deref()
                    .map(|id| app.profile_label(id))
                    .unwrap_or_else(|| s.ctx_no_profile.to_owned()),
                Page::Profiles,
                menu,
                t,
                cx,
            ))
            .child(rows.separator(t))
            .child(item!(rows, parent_tab_stop, cx, mono_font, t;
                "ctx-grp-rename",
                s.ctx_grp_rename,
                String::new(),
                true,
                false,
                false,
                Box::new(move |this, _, cx| {
                    this.start_group_rename(group_id, cx);
                }),
            ))
            .child(item!(rows, parent_tab_stop, cx, mono_font, t;
                "ctx-grp-new-tab",
                s.ctx_grp_new_tab,
                String::new(),
                true,
                false,
                false,
                Box::new(move |this, window, cx| {
                    this.new_tab_in_group(group_id, window, cx);
                }),
            ))
            .child(item!(rows, parent_tab_stop, cx, mono_font, t;
                "ctx-grp-toggle",
                if collapsed {
                    s.ctx_grp_expand
                } else {
                    s.ctx_grp_collapse
                },
                String::new(),
                true,
                false,
                false,
                Box::new(move |this, window, cx| {
                    this.toggle_tab_group_collapsed(group_id, window, cx);
                }),
            ))
            .child(rows.separator(t))
            .child(item!(rows, parent_tab_stop, cx, mono_font, t;
                "ctx-grp-protect-default",
                s.ctx_grp_protect_default,
                if default_protected { "✓".to_owned() } else { String::new() },
                true,
                false,
                false,
                Box::new(move |this, _, cx| {
                    this.set_group_default_protected(group_id, !default_protected, cx);
                }),
            ))
            .child(item!(rows, parent_tab_stop, cx, mono_font, t;
                "ctx-grp-protect-all",
                s.ctx_grp_protect_all,
                String::new(),
                true,
                false,
                false,
                Box::new(move |this, _, cx| {
                    this.protect_all_tabs_in_group(group_id, cx);
                }),
            ))
            .child(item!(rows, parent_tab_stop, cx, mono_font, t;
                "ctx-grp-unprotect-all",
                s.ctx_grp_unprotect_all,
                String::new(),
                is_group_protected,
                false,
                false,
                Box::new(move |this, _, cx| {
                    this.unprotect_group_and_inherited_tabs(group_id, cx);
                }),
            ))
            .child(rows.separator(t))
            .child(item!(rows, parent_tab_stop, cx, mono_font, t;
                "ctx-grp-ungroup",
                s.ctx_grp_ungroup,
                String::new(),
                true,
                false,
                false,
                Box::new(move |this, _, cx| {
                    this.ungroup_tab_group(group_id, cx);
                }),
            ))
            .child(item!(rows, parent_tab_stop, cx, mono_font, t;
                "ctx-grp-close",
                s.ctx_grp_close,
                String::new(),
                true,
                true,
                false,
                Box::new(move |this, window, cx| {
                    this.close_tab_group(group_id, window, cx);
                }),
            ));

        let plugin_items = super::collect_plugin_menu_items(
            edda::plugin_host::ContextMenuTarget::Group,
            is_group_protected,
            app.language(),
        );
        let ext_gid = edda::protection::format_external_id(
            edda::protection::ExternalEntityId::group(app.window_id, group_id),
        );
        popup = super::render_plugin_menu_rows(
            popup,
            &rows,
            parent_tab_stop,
            plugin_items,
            serde_json::json!({ "group_id": ext_gid, "protected": is_group_protected }),
            t,
            cx,
        );
    }

    popup
}

fn choice(label: String, hint: String, color: Option<gpui::Hsla>, t: Theme) -> Div {
    div()
        .flex()
        .items_center()
        .gap(ds::space::md())
        .w_full()
        .children(color.map(|c| ds::status_dot(c, 8.).flex_shrink_0()))
        .child(div().flex_1().min_w_0().truncate().child(label))
        .child(
            div()
                .max_w(px(116.))
                .truncate()
                .text_size(ds::text::base())
                .text_color(t.fg_hsla().opacity(0.7))
                .child(hint),
        )
}

pub(super) fn groups_submenu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    tab_id: u64,
    first_focus: Option<&FocusHandle>,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let Some(idx) = Tab::index_by_id(&app.tabs, tab_id) else {
        return popup;
    };
    let s = strings(app.language());
    let rows = ds::surface::MenuRows::default();
    let current = app.tabs[idx].group_id;
    let mut first_row = ds::menu_row(rows.next(), "new-group", true, false, t)
        .child(choice(
            format!("+  {}", s.ctx_tab_new_group),
            s.ctx_no_profile.into(),
            None,
            t,
        ))
        .on_click(cx.listener(move |app, _, window, cx| {
            cx.stop_propagation();
            app.context_menu = None;
            if let Some(idx) = Tab::index_by_id(&app.tabs, tab_id) {
                app.create_tab_group_for_tab(idx, true, cx);
            }
            window.focus(&app.focus, cx);
        }));
    if let Some(handle) = first_focus {
        first_row = first_row.track_focus(handle);
    }
    popup = popup.child(first_row);
    let mut first = true;
    for (i, g) in app.tab_groups.iter().enumerate() {
        if current == Some(g.id) {
            continue;
        }
        if first {
            popup = popup.child(rows.separator(t));
            first = false;
        }
        let gid = g.id;
        let name = if g.name.is_empty() {
            format!("{} {}", s.ctx_group_name, i + 1)
        } else {
            g.name.clone()
        };
        let hint = g
            .profile
            .as_deref()
            .map(|id| app.profile_label(id))
            .unwrap_or_else(|| s.ctx_no_profile.into());
        popup = popup.child(
            ds::menu_row(rows.next(), ("join-group", gid), true, false, t)
                .child(choice(name, hint, Some(app.group_color(g, t)), t))
                .on_click(cx.listener(move |app, _, window, cx| {
                    cx.stop_propagation();
                    app.context_menu = None;
                    if let Some(idx) = Tab::index_by_id(&app.tabs, tab_id) {
                        app.assign_tab_to_group(idx, Some(gid), cx);
                    }
                    window.focus(&app.focus, cx);
                    cx.notify();
                })),
        );
    }
    popup
}

pub(super) fn profiles_submenu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    gid: TabGroupId,
    first_focus: Option<&FocusHandle>,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let s = strings(app.language());
    let rows = ds::surface::MenuRows::default();
    let selected = app.tab_group(gid).and_then(|g| g.profile.as_ref());
    let profiles = app.config.profiles.iter().map(|(id, p)| {
        let color = p
            .rgb()
            .map(|rgb| gpui::rgb(rgb).into())
            .unwrap_or_else(|| t.tab_group_color(p.color_idx()));
        (Some(id), app.profile_label(id), Some(color))
    });
    for (i, (id, name, color)) in std::iter::once((None, s.ctx_no_profile.to_owned(), None))
        .chain(profiles)
        .enumerate()
    {
        let hint = if selected == id { "✓" } else { "" };
        let profile = id.cloned();
        let mut row = ds::menu_row(rows.next(), ("bind-profile", i), true, false, t)
            .child(choice(name, hint.into(), color, t))
            .on_click(cx.listener(move |app, _, window, cx| {
                cx.stop_propagation();
                app.context_menu = None;
                app.set_group_profile(gid, profile.clone(), cx);
                window.focus(&app.focus, cx);
                cx.notify();
            }));
        if i == 0
            && let Some(handle) = first_focus
        {
            row = row.track_focus(handle);
        }
        popup = popup.child(row);
    }
    popup.child(rows.separator(t)).child(menu_item(
        rows.next(),
        super::MenuEntry {
            id: "manage-group-profiles",
            label: s.ctx_manage_profiles.into(),
            shortcut: String::new(),
            enabled: true,
            danger: false,
            auto_notify: true,
        },
        app.font_family.clone(),
        t,
        cx,
        Box::new(|app, _, cx| app.manage_profiles(cx)),
    ))
}
