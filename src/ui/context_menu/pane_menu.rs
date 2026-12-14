//! Terminal pane context menu items (compact, contextual, with inline split & AI pills).

use gpui::{
    Context, Div, FontWeight, InteractiveElement, ParentElement, SharedString, Stateful,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};

use crate::app::{BroadcastMode, EddaApp, group_color};
use crate::i18n::{Language, UiStrings, strings};
use crate::pane::{PaneId, PaneNode, SplitAxis};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{radius, text};
use crate::ui::format_shortcut;

use super::{ContextMenuState, menu_item};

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

pub(super) fn populate_pane_menu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    menu: &ContextMenuState,
    pane_id: PaneId,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let rows = ds::surface::MenuRows::default();
    let has_sel = app.selection.is_some_and(|s| s.is_non_empty());
    let is_broadcast = app.broadcast != BroadcastMode::Off;
    let active_tab = app.tabs.get(app.active_tab);
    let is_zoomed = active_tab.is_some_and(|tb| tb.zoomed);
    let has_splits = active_tab.is_some_and(|tb| matches!(tb.root, PaneNode::Split { .. }));
    let current_group = app.pane_groups.get(&pane_id).copied();
    let show_broadcast =
        has_splits || is_broadcast || current_group.is_some() || app.panes.len() > 1;
    let has_diff_baseline = app.pane_diff_baselines.contains_key(&pane_id);
    let kb = &app.config.keybindings;
    let s = strings(app.language());

    if let Some(link) = menu.link.clone() {
        let is_en = app.language() == Language::En;
        let shortcut = if cfg!(target_os = "macos") { "⌘" } else { "Ctrl" };
        let target = link.clone();
        popup = popup.child(item!(rows, cx, mono_font, t;
            "ctx-open-link",
            if is_en { "Open link" } else { "Abrir enlace" },
            format!("{shortcut} + {}", if is_en { "Click" } else { "clic" }),
            true, false, true,
            Box::new(move |this, window, cx| {
                this.open_detected_link(pane_id, target.clone(), window, cx);
            }),
        ));
        if let crate::pty::DetectedLink::Url { url, .. } = link {
            popup = popup.child(item!(rows, cx, mono_font, t;
                "ctx-copy-link",
                if is_en { "Copy link" } else { "Copiar enlace" },
                String::new(), true, false, true,
                Box::new(move |_, _, cx| {
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(url.clone()));
                }),
            ));
        }
    }

    // 1. Clipboard
    popup = popup
        .child(item!(rows, cx, mono_font, t;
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
        .child(item!(rows, cx, mono_font, t;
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
        .child(item!(rows, cx, mono_font, t;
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
        .child(item!(rows, cx, mono_font, t;
            "ctx-copy-llm",
            s.ctx_copy_llm,
            format_shortcut(&kb.copy_for_llm),
            true,
            false,
            true,
            Box::new(|this, _, cx| {
                this.copy_for_llm(cx);
            }),
        ));

    if !menu.send_targets.is_empty() {
        let lbl = if app.language() == Language::En {
            "Send to"
        } else {
            "Enviar a"
        };
        let open = menu.send_to_open;
        popup = popup.child(
            div()
                .id("ctx-send-to-trigger")
                .flex_shrink_0()
                .h(px(28.0))
                .px(ds::space::md())
                .rounded(radius::md())
                .flex()
                .items_center()
                .justify_between()
                .cursor_pointer()
                .tab_index(rows.next())
                .focus(move |s| s.bg(t.accent_hsla().opacity(0.35)))
                .text_size(text::md())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .when(open, |d| d.bg(t.border_hsla()))
                .hover(move |st| st.bg(t.border_hsla()))
                .on_hover(cx.listener(|this, &hovered, _, cx| {
                    if hovered
                        && let Some(m) = this.context_menu.as_mut()
                        && !m.send_to_open
                    {
                        m.send_to_open = true;
                        cx.notify();
                    }
                }))
                .on_click(cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(m) = this.context_menu.as_mut() {
                        m.send_to_open = !m.send_to_open;
                        if !m.send_to_open {
                            m.hovered_send_target = None;
                        }
                        cx.notify();
                    }
                }))
                .child(lbl)
                .child(
                    div()
                        .text_size(text::xs())
                        .text_color(t.muted_hsla())
                        .child("▸"),
                ),
        );
    }

    popup = popup
        .child(rows.separator(t))
        // 2. Output / Inspection
        .child(item!(rows, cx, mono_font, t;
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
        .child(item!(rows, cx, mono_font, t;
            "ctx-live-filter",
            s.ctx_live_filter,
            format_shortcut(&kb.live_filter),
            true,
            false,
            false,
            Box::new(|this, _, cx| {
                this.open_live_filter(cx);
            }),
        ));

    if has_diff_baseline {
        popup = popup.child(item!(rows, cx, mono_font, t;
            "ctx-pane-diff",
            s.ctx_diff_compare,
            format_shortcut(&kb.toggle_diff),
            true,
            false,
            false,
            Box::new(move |this, _, cx| {
                this.toggle_pane_diff_baseline(pane_id, cx);
            }),
        ));
    }

    popup = popup
        .child(item!(rows, cx, mono_font, t;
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
        .child(rows.separator(t))
        // 3. Layout & Agents (compact inline controls + contextual items)
        .child(render_split_row(rows.next(), s, t, cx));

    if has_splits || is_zoomed {
        popup = popup.child(item!(rows, cx, mono_font, t;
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
        ));
    }

    if has_splits {
        let detach_lbl = if app.language() == crate::i18n::Language::En {
            "Move pane to new tab"
        } else {
            "Mover panel a pestaña nueva"
        };
        popup = popup.child(item!(rows, cx, mono_font, t;
            "ctx-detach-pane",
            detach_lbl,
            String::new(),
            true,
            false,
            false,
            Box::new(move |this, window, cx| {
                this.detach_pane_to_tab(pane_id, window, cx);
            }),
        ));
    }

    if show_broadcast {
        popup = popup
            .child(item!(rows, cx, mono_font, t;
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
            .child(render_broadcast_group_row(
                rows.next(),
                pane_id,
                current_group,
                s.ctx_broadcast_label,
                t,
                cx,
            ));
    }

    if app.config.control.enabled {
        let grant_scope = app.pane_grant_scope(pane_id);
        popup = popup.child(render_ai_access_row(
            rows.next(),
            pane_id,
            grant_scope,
            s.ctx_ai_access,
            t,
            cx,
        ));
    }

    // 4. Destructive action at bottom
    popup
        .child(rows.separator(t))
        .child(item!(rows, cx, mono_font, t;
            "ctx-close",
            s.ctx_close_pane,
            format_shortcut(&kb.close_pane),
            true,
            true,
            false,
            Box::new(move |this, window, cx| {
                this.close_pane(pane_id, window, cx);
            }),
        ))
}

fn render_split_row(index: isize, s: &UiStrings, t: Theme, cx: &mut Context<EddaApp>) -> Div {
    let pill = |id: &'static str, text_lbl: &'static str, axis: SplitAxis| {
        div()
            .id(id)
            .h(px(22.0))
            .px(ds::space::md())
            .rounded(radius::md())
            .bg(t.bar_hsla().opacity(0.65))
            .border_1()
            .border_color(t.border_hsla().opacity(0.7))
            .flex()
            .items_center()
            .cursor_pointer()
            .tab_index(index)
            .focus(move |s| s.bg(t.accent_hsla().opacity(0.35)))
            .text_size(text::xs())
            .font_weight(FontWeight::MEDIUM)
            .text_color(t.fg_hsla())
            .hover(move |s| {
                s.bg(t.border_hsla())
                    .border_color(t.accent_hsla().opacity(0.6))
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                this.context_menu = None;
                this.split_active(axis, window, cx);
                window.focus(&this.focus, cx);
            }))
            .child(text_lbl)
    };

    div()
        .flex_shrink_0()
        .h(px(28.0))
        .px(ds::space::md())
        .flex()
        .items_center()
        .justify_between()
        .gap(ds::space::sm())
        .child(
            div()
                .text_size(text::md())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child(s.ctx_split_label),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(ds::space::xs())
                .child(pill(
                    "ctx-split-h",
                    s.ctx_split_right_short,
                    SplitAxis::Horizontal,
                ))
                .child(pill(
                    "ctx-split-v",
                    s.ctx_split_down_short,
                    SplitAxis::Vertical,
                )),
        )
}

fn render_broadcast_group_row(
    index: isize,
    pane_id: PaneId,
    current_group: Option<u8>,
    label: &'static str,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let mut pills = div().flex().items_center().gap(ds::space::xs());
    let none_active = current_group.is_none();
    pills = pills.child(
        div()
            .id("ctx-grp-none")
            .h(px(22.0))
            .px(ds::space::md())
            .rounded(radius::md())
            .bg(if none_active {
                t.border_hsla()
            } else {
                t.bar_hsla().opacity(0.6)
            })
            .flex()
            .items_center()
            .cursor_pointer()
            .tab_index(index)
            .focus(move |s| s.bg(t.accent_hsla().opacity(0.35)))
            .text_size(text::xs())
            .text_color(if none_active {
                t.fg_hsla()
            } else {
                t.muted_hsla()
            })
            .hover(move |s| s.bg(t.border_hsla()).text_color(t.fg_hsla()))
            .on_click(cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                this.context_menu = None;
                this.set_pane_group(pane_id, None);
                window.focus(&this.focus, cx);
                cx.notify();
            }))
            .child("—"),
    );

    for g in 1u8..=4 {
        let g_col = group_color(g, t);
        let active = current_group == Some(g);
        pills = pills.child(
            div()
                .id(("ctx-grp", u64::from(g)))
                .h(px(22.0))
                .px(ds::space::md())
                .rounded(radius::md())
                .bg(g_col.opacity(if active { 0.32 } else { 0.12 }))
                .border_1()
                .border_color(if active { g_col } else { g_col.opacity(0.35) })
                .flex()
                .items_center()
                .cursor_pointer()
                .tab_index(index)
                .focus(move |s| s.bg(t.accent_hsla().opacity(0.35)))
                .text_size(text::xs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(g_col)
                .hover(move |s| s.bg(g_col.opacity(0.35)))
                .on_click(cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.context_menu = None;
                    this.set_pane_group(pane_id, Some(g));
                    window.focus(&this.focus, cx);
                    cx.notify();
                }))
                .child(SharedString::from(format!("G{g}"))),
        );
    }

    div()
        .flex_shrink_0()
        .h(px(28.0))
        .px(ds::space::md())
        .flex()
        .items_center()
        .justify_between()
        .gap(ds::space::sm())
        .child(
            div()
                .text_size(text::base())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.muted_hsla())
                .child(label),
        )
        .child(pills)
}

fn render_ai_access_row(
    index: isize,
    pane_id: PaneId,
    current: tieline::CapabilityScope,
    label: &'static str,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let cyan = t.info_hsla();
    let accent = t.accent_hsla();

    let scope_pill = |id: &'static str,
                      lbl: &'static str,
                      target: tieline::CapabilityScope,
                      ttl: Option<u64>,
                      color: Option<gpui::Hsla>| {
        let active = current == target;
        let bg = match (color, active) {
            (Some(c), true) => c.opacity(0.30),
            (Some(c), false) => c.opacity(0.10),
            (None, true) => t.border_hsla(),
            (None, false) => t.bar_hsla().opacity(0.6),
        };
        let border = match (color, active) {
            (Some(c), true) => c,
            (Some(c), false) => c.opacity(0.35),
            (None, true) => t.border_hsla(),
            (None, false) => t.border_hsla().opacity(0.5),
        };
        let fg = match (color, active) {
            (Some(c), _) => c,
            (None, true) => t.fg_hsla(),
            (None, false) => t.muted_hsla(),
        };
        div()
            .id(id)
            .h(px(22.0))
            .px(ds::space::md())
            .rounded(radius::md())
            .bg(bg)
            .border_1()
            .border_color(border)
            .flex()
            .items_center()
            .cursor_pointer()
            .tab_index(index)
            .focus(move |s| s.bg(t.accent_hsla().opacity(0.35)))
            .text_size(text::xs())
            .font_weight(if active {
                FontWeight::SEMIBOLD
            } else {
                FontWeight::MEDIUM
            })
            .text_color(fg)
            .hover(move |s| s.bg(color.map_or_else(|| t.border_hsla(), |c| c.opacity(0.35))))
            .on_click(cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                this.context_menu = None;
                this.set_pane_grant(pane_id, target, ttl, cx);
                window.focus(&this.focus, cx);
            }))
            .child(lbl)
    };

    div()
        .flex_shrink_0()
        .h(px(28.0))
        .px(ds::space::md())
        .flex()
        .items_center()
        .justify_between()
        .gap(ds::space::sm())
        .child(
            div()
                .text_size(text::base())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.muted_hsla())
                .child(label),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(ds::space::xs())
                .child(scope_pill(
                    "ctx-ai-off",
                    "Off",
                    tieline::CapabilityScope::None,
                    None,
                    None,
                ))
                .child(scope_pill(
                    "ctx-ai-ro",
                    "RO",
                    tieline::CapabilityScope::ReadOnly,
                    Some(15 * 60),
                    Some(cyan),
                ))
                .child(scope_pill(
                    "ctx-ai-rw",
                    "RW",
                    tieline::CapabilityScope::ReadWrite,
                    None,
                    Some(accent),
                )),
        )
}
