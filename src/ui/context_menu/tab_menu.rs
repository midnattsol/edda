//! Tab and tab-group context menu items.

use gpui::{
    Context, Div, FontWeight, InteractiveElement, ParentElement, SharedString, Stateful,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{EddaApp, TAB_GROUP_COLOR_COUNT, TabGroupId, tab_group_color};
use crate::i18n::strings;
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::backdrop;
use crate::ui::format_shortcut;

use super::menu_item;

macro_rules! item {
    ($rows:expr, $cx:expr, $mono:expr, $t:expr; $id:expr, $label:expr, $sc:expr, $en:expr, $danger:expr, $auto:expr, $act:expr $(,)?) => {
        menu_item(
            $rows.next(),
            $id,
            SharedString::from($label),
            $sc,
            $en,
            $danger,
            $auto,
            $mono.clone(),
            $t,
            $cx,
            $act,
        )
    };
}

pub(super) fn show_keep_alive(app: &EddaApp) -> bool {
    cfg!(unix) && app.config.window.persist_sessions == crate::config::SessionPersistence::Selected
}

pub(super) fn populate_tab_menu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    tab_idx: usize,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let rows = ds::surface::MenuRows::default();
    let s = strings(app.language());
    let current_gid = app.tabs.get(tab_idx).and_then(|tb| tb.group_id);
    popup = popup.child(item!(rows, cx, mono_font, t;
        "ctx-tab-new-group",
        s.ctx_tab_new_group,
        String::new(),
        true,
        false,
        false,
        Box::new(move |this, _, cx| {
            this.create_tab_group_for_tab(tab_idx, false, cx);
        }),
    ));

    for g in &app.tab_groups {
        if Some(g.id) == current_gid {
            continue;
        }
        let gid = g.id;
        let g_color = tab_group_color(g.color_idx, t);
        let g_name = SharedString::from(if g.name.is_empty() {
            s.ctx_tab_move_group.to_owned()
        } else {
            format!("{}: {}", s.ctx_tab_move_to, g.name)
        });
        popup = popup.child(
            div()
                .id(("ctx-tab-join-group", gid))
                .flex_shrink_0()
                .h(px(32.0))
                .px(ds::space::md())
                .rounded(ds::radius::md())
                .flex()
                .items_center()
                .gap(ds::space::md())
                .cursor_pointer()
                .tab_index(rows.next())
                .focus(move |s| s.bg(t.accent_hsla().opacity(0.35)))
                .text_size(ds::text::lg())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .hover(move |s| s.bg(t.border_hsla()))
                .on_click(cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.context_menu = None;
                    this.assign_tab_to_group(tab_idx, Some(gid), cx);
                    window.focus(&this.focus, cx);
                }))
                .child(div().w(px(8.0)).h(px(8.0)).rounded_full().bg(g_color))
                .child(g_name),
        );
    }

    if current_gid.is_some() {
        popup = popup.child(item!(rows, cx, mono_font, t;
            "ctx-tab-leave-group",
            s.ctx_tab_leave_group,
            String::new(),
            true,
            false,
            false,
            Box::new(move |this, _, cx| {
                this.assign_tab_to_group(tab_idx, None, cx);
            }),
        ));
    }

    popup = popup
        .child(rows.separator(t))
        .child(item!(rows, cx, mono_font, t;
            "ctx-tab-rename",
            s.ctx_tab_rename,
            format_shortcut(&app.config.keybindings.rename_tab),
            true,
            false,
            false,
            Box::new(move |this, _, cx| {
                this.start_tab_rename(tab_idx, cx);
            }),
        ));
    if show_keep_alive(app) && let Some(tab) = app.tabs.get(tab_idx) {
        let id = tab.id;
        let mut supported = true;
        tab.root.for_each_leaf(&mut |pid| {
            supported &= app.panes.get(&pid).is_some_and(|p| p.daemon_pane_id().is_some());
        });
        popup = popup.child(item!(rows, cx, mono_font, t;
            "ctx-tab-keep-alive",
            s.ctx_tab_keep_alive,
            if tab.keep_alive { "✓".to_owned() } else { String::new() },
            supported || tab.keep_alive,
            false,
            true,
            Box::new(move |this, _, _| {
                if let Some(tab) = this.tabs.iter_mut().find(|tab| tab.id == id) {
                    tab.keep_alive = !tab.keep_alive;
                }
            }),
        ));
    }
    popup = popup.child(item!(rows, cx, mono_font, t;
            "ctx-tab-close",
            s.ctx_tab_close,
            String::new(),
            true,
            true,
            false,
            Box::new(move |this, window, cx| {
                this.close_tab(tab_idx, window, cx);
            }),
        ));

    popup
}

pub(super) fn populate_tab_group_menu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    group_id: TabGroupId,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let rows = ds::surface::MenuRows::default();
    let s = strings(app.language());
    if let Some(group) = app.tab_group(group_id) {
        let current_color = group.color_idx % TAB_GROUP_COLOR_COUNT;
        let collapsed = group.collapsed;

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
            let selected = c == current_color;
            color_row = color_row.child(
                div()
                    .id(("ctx-grp-color", u64::from(c)))
                    .w(px(22.0))
                    .h(px(22.0))
                    .rounded_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .tab_index(color_idx)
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
                    .child(div().w(px(14.0)).h(px(14.0)).rounded_full().bg(swatch)),
            );
        }

        popup = popup
            .child(color_row)
            .child(rows.separator(t))
            .child(item!(rows, cx, mono_font, t;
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
            .child(item!(rows, cx, mono_font, t;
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
            .child(item!(rows, cx, mono_font, t;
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
            .child(item!(rows, cx, mono_font, t;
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
            .child(item!(rows, cx, mono_font, t;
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
    }

    popup
}
