//! Terminal pane context menu items (clipboard, splits, broadcast, diff, AI grants).

use gpui::{
    Context, Div, FontWeight, InteractiveElement, MouseButton, ParentElement, SharedString,
    Stateful, Styled, div, px,
};

use crate::app::{BroadcastMode, EddaApp, group_color};
use crate::i18n::strings;
use crate::pane::{PaneId, SplitAxis};
use crate::theme::Theme;
use crate::ui::format_shortcut;

use super::{menu_item, menu_sep};

macro_rules! item {
    ($cx:expr, $mono:expr, $t:expr; $id:expr, $label:expr, $sc:expr, $en:expr, $danger:expr, $auto:expr, $act:expr $(,)?) => {
        menu_item($id, $label, $sc, $en, $danger, $auto, $mono.clone(), $t, $cx, $act)
    };
}

pub(super) fn populate_pane_menu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    pane_id: PaneId,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
            let has_sel = app.selected_text().is_some();
            let is_broadcast = app.broadcast != BroadcastMode::Off;
            let is_zoomed = app.tabs.get(app.active_tab).is_some_and(|tb| tb.zoomed);
            let current_group = app.pane_groups.get(&pane_id).copied();
            let kb = &app.config.keybindings;
            let s = strings(app.language());

            // 1. Clipboard
            popup = popup
                .child(item!(cx, mono_font, t;
                    "ctx-copy",
                    s.ctx_copy,
                    format_shortcut(&kb.copy),
                    has_sel,
                    false,
                    true,
                    Box::new(|this, _, cx| {
                        this.copy_selection_to_clipboard(cx);
                    }),
                ))
                .child(item!(cx, mono_font, t;
                    "ctx-paste",
                    s.ctx_paste,
                    format_shortcut(&kb.paste),
                    true,
                    false,
                    true,
                    Box::new(move |this, _, cx| {
                        this.paste_clipboard(pane_id, cx);
                    }),
                ))
                .child(item!(cx, mono_font, t;
                    "ctx-paste-redacted",
                    s.ctx_paste_redacted,
                    format_shortcut(&kb.paste_redacted),
                    true,
                    false,
                    false,
                    Box::new(move |this, _, cx| {
                        this.paste_redacted(pane_id, cx);
                    }),
                ))
                .child(item!(cx, mono_font, t;
                    "ctx-copy-llm",
                    s.ctx_copy_llm,
                    format_shortcut(&kb.copy_for_llm),
                    true,
                    false,
                    true,
                    Box::new(|this, _, cx| {
                        this.copy_for_llm(cx);
                    }),
                ))
                .child(menu_sep(t))
                // 2. Output / Inspection
                .child(item!(cx, mono_font, t;
                    "ctx-search",
                    s.ctx_search_scrollback,
                    format_shortcut(&kb.search),
                    true,
                    false,
                    false,
                    Box::new(|this, _, cx| {
                        this.open_search(cx);
                    }),
                ))
                .child(item!(cx, mono_font, t;
                    "ctx-live-filter",
                    s.ctx_live_filter,
                    format_shortcut(&kb.live_filter),
                    true,
                    false,
                    false,
                    Box::new(|this, _, cx| {
                        this.open_live_filter(cx);
                    }),
                ))
                .child(item!(cx, mono_font, t;
                    "ctx-pane-diff",
                    if app.pane_diff_baselines.contains_key(&pane_id) {
                        s.ctx_diff_compare
                    } else {
                        s.diff_before_after
                    },
                    format_shortcut(&kb.toggle_diff),
                    true,
                    false,
                    false,
                    Box::new(move |this, _, cx| {
                        this.toggle_pane_diff_baseline(pane_id, cx);
                    }),
                ))
                .child(item!(cx, mono_font, t;
                    "ctx-clear",
                    s.ctx_clear_terminal,
                    String::new(),
                    true,
                    false,
                    true,
                    Box::new(move |this, _, _| {
                        this.clear_pane(pane_id);
                    }),
                ))
                .child(menu_sep(t))
                // 3. Layout (splits & tabs)
                .child(item!(cx, mono_font, t;
                    "ctx-split-h",
                    s.ctx_split_right,
                    format_shortcut(&kb.split_right),
                    true,
                    false,
                    false,
                    Box::new(|this, window, cx| {
                        this.split_active(SplitAxis::Horizontal, window, cx);
                    }),
                ))
                .child(item!(cx, mono_font, t;
                    "ctx-split-v",
                    s.ctx_split_down,
                    format_shortcut(&kb.split_down),
                    true,
                    false,
                    false,
                    Box::new(|this, window, cx| {
                        this.split_active(SplitAxis::Vertical, window, cx);
                    }),
                ))
                .child(item!(cx, mono_font, t;
                    "ctx-zoom",
                    if is_zoomed {
                        s.ctx_zoom_restore
                    } else {
                        s.ctx_zoom_pane
                    },
                    format_shortcut(&kb.toggle_zoom),
                    true,
                    false,
                    false,
                    Box::new(|this, window, cx| {
                        this.toggle_zoom(window, cx);
                    }),
                ))
                .child(item!(cx, mono_font, t;
                    "ctx-new-tab",
                    s.ctx_new_tab,
                    format_shortcut(&kb.new_tab),
                    true,
                    false,
                    false,
                    Box::new(|this, window, cx| {
                        this.new_tab(window, cx);
                    }),
                ))
                .child(menu_sep(t))
                // 4. Broadcast & Agents
                .child(item!(cx, mono_font, t;
                    "ctx-broadcast",
                    if is_broadcast {
                        s.ctx_broadcast_disable
                    } else if current_group.is_some() {
                        s.ctx_broadcast_group
                    } else {
                        s.ctx_broadcast_splits
                    },
                    format_shortcut(&kb.toggle_broadcast),
                    true,
                    false,
                    false,
                    Box::new(|this, _, cx| {
                        this.toggle_broadcast(cx);
                    }),
                ))
                .child({
                    let mut row = div()
                        .h(px(32.0))
                        .px(px(10.0))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.muted_hsla())
                                .child(s.ctx_broadcast_label),
                        );

                    let mut pills = div().flex().items_center().gap(px(4.0));
                    let none_active = current_group.is_none();
                    pills = pills.child(
                        div()
                            .id("ctx-grp-none")
                            .h(px(22.0))
                            .px(px(7.0))
                            .rounded(px(5.0))
                            .bg(if none_active {
                                t.border_hsla()
                            } else {
                                t.bar_hsla().opacity(0.6)
                            })
                            .flex()
                            .items_center()
                            .cursor_pointer()
                            .text_size(px(11.0))
                            .text_color(if none_active {
                                t.fg_hsla()
                            } else {
                                t.muted_hsla()
                            })
                            .hover(move |s| s.bg(t.border_hsla()).text_color(t.fg_hsla()))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.context_menu = None;
                                    this.set_pane_group(pane_id, None);
                                    window.focus(&this.focus, cx);
                                    cx.notify();
                                }),
                            )
                            .child("—"),
                    );

                    for g in 1u8..=4 {
                        let g_col = group_color(g, t);
                        let active = current_group == Some(g);
                        pills = pills.child(
                            div()
                                .id(("ctx-grp", u64::from(g)))
                                .h(px(22.0))
                                .px(px(7.0))
                                .rounded(px(5.0))
                                .bg(g_col.opacity(if active { 0.32 } else { 0.12 }))
                                .border_1()
                                .border_color(if active {
                                    g_col
                                } else {
                                    g_col.opacity(0.35)
                                })
                                .flex()
                                .items_center()
                                .cursor_pointer()
                                .text_size(px(11.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(g_col)
                                .hover(move |s| s.bg(g_col.opacity(0.35)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.context_menu = None;
                                        this.set_pane_group(pane_id, Some(g));
                                        window.focus(&this.focus, cx);
                                        cx.notify();
                                    }),
                                )
                                .child(SharedString::from(format!("G{g}"))),
                        );
                    }
                    row = row.child(pills);
                    row
                });

            if app.config.control.enabled {
                let grant_scope = app.pane_grant_scope(pane_id);
                if grant_scope != tieline::CapabilityScope::None {
                    popup = popup.child(item!(cx, mono_font, t;
                        "ctx-share-revoke",
                        s.ctx_share_revoke,
                        String::new(),
                        true,
                        false,
                        false,
                        Box::new(move |this, _, cx| {
                            this.set_pane_grant(pane_id, tieline::CapabilityScope::None, None, cx);
                        }),
                    ));
                } else {
                    popup = popup
                        .child(item!(cx, mono_font, t;
                            "ctx-share-ro",
                            s.ctx_share_ro,
                            String::new(),
                            true,
                            false,
                            false,
                            Box::new(move |this, _, cx| {
                                this.set_pane_grant(
                                    pane_id,
                                    tieline::CapabilityScope::ReadOnly,
                                    Some(15 * 60),
                                    cx,
                                );
                            }),
                        ))
                        .child(item!(cx, mono_font, t;
                            "ctx-share-rw",
                            s.ctx_share_rw,
                            String::new(),
                            true,
                            false,
                            false,
                            Box::new(move |this, _, cx| {
                                this.set_pane_grant(
                                    pane_id,
                                    tieline::CapabilityScope::ReadWrite,
                                    None,
                                    cx,
                                );
                            }),
                        ));
                }
            }

            // 5. Destructive action at bottom
            popup = popup.child(menu_sep(t)).child(item!(cx, mono_font, t;
                "ctx-close",
                s.ctx_close_pane,
                format_shortcut(&kb.close_pane),
                true,
                true,
                false,
                Box::new(move |this, window, cx| {
                    this.close_pane(pane_id, window, cx);
                }),
            ));

    popup
}
