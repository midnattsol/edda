//! Tab and tab-group context menu items.

use gpui::{
    Context, Div, FontWeight, InteractiveElement, MouseButton, ParentElement, SharedString,
    Stateful, Styled, div, px,
};

use crate::app::{EddaApp, TAB_GROUP_COLOR_COUNT, TabGroupId, tab_group_color};
use crate::i18n::strings;
use crate::theme::Theme;
use crate::ui::ds::backdrop;
use crate::ui::format_shortcut;

use super::{menu_item, menu_sep};

macro_rules! item {
    ($cx:expr, $mono:expr, $t:expr; $id:expr, $label:expr, $sc:expr, $en:expr, $danger:expr, $auto:expr, $act:expr $(,)?) => {
        menu_item($id, SharedString::from($label), $sc, $en, $danger, $auto, $mono.clone(), $t, $cx, $act)
    };
}

pub(super) fn populate_tab_menu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    tab_idx: usize,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
            let s = strings(app.language());
            let current_gid = app.tabs.get(tab_idx).and_then(|tb| tb.group_id);
            popup = popup.child(item!(cx, mono_font, t;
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
                        .h(px(32.0))
                        .px(px(10.0))
                        .rounded(px(6.0))
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .cursor_pointer()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.fg_hsla())
                        .hover(move |s| s.bg(t.border_hsla()))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.context_menu = None;
                                this.assign_tab_to_group(tab_idx, Some(gid), cx);
                                window.focus(&this.focus, cx);
                            }),
                        )
                        .child(div().w(px(8.0)).h(px(8.0)).rounded_full().bg(g_color))
                        .child(g_name),
                );
            }

            if current_gid.is_some() {
                popup = popup.child(item!(cx, mono_font, t;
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
                .child(menu_sep(t))
                .child(item!(cx, mono_font, t;
                    "ctx-tab-rename",
                    s.ctx_tab_rename,
                    format_shortcut(&app.config.keybindings.rename_tab),
                    true,
                    false,
                    false,
                    Box::new(move |this, _, cx| {
                        this.start_tab_rename(tab_idx, cx);
                    }),
                ))
                .child(item!(cx, mono_font, t;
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
            let s = strings(app.language());
            if let Some(group) = app.tab_group(group_id) {
                let current_color = group.color_idx % TAB_GROUP_COLOR_COUNT;
                let collapsed = group.collapsed;

                let mut color_row = div()
                    .h(px(34.0))
                    .px(px(10.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0));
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
                            .border_2()
                            .border_color(if selected {
                                t.fg_hsla()
                            } else {
                                backdrop::transparent()
                            })
                            .hover(move |s| s.border_color(t.fg_hsla().opacity(0.65)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.context_menu = None;
                                    this.set_tab_group_color(group_id, c, cx);
                                    window.focus(&this.focus, cx);
                                }),
                            )
                            .child(div().w(px(14.0)).h(px(14.0)).rounded_full().bg(swatch)),
                    );
                }

                popup = popup
                    .child(color_row)
                    .child(menu_sep(t))
                    .child(item!(cx, mono_font, t;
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
                    .child(item!(cx, mono_font, t;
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
                    .child(item!(cx, mono_font, t;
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
                    .child(menu_sep(t))
                    .child(item!(cx, mono_font, t;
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
                    .child(item!(cx, mono_font, t;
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
