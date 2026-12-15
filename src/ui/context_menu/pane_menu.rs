//! Terminal pane context menu items.

use gpui::{
    Context, Div, FontWeight, InteractiveElement, ParentElement, SharedString, Stateful,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};

use crate::app::{BroadcastMode, EddaApp};
use crate::i18n::{Language, UiStrings, strings};
use crate::pane::{PaneId, PaneNode, SplitAxis};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{radius, text};
use crate::ui::format_shortcut;

use super::{ContextMenuState, menu_item};
use tieline::CapabilityScope;

#[derive(Clone, Copy, Debug)]
pub(super) enum Page {
    Split,
    Group,
    Access,
}

fn navigation_row(
    index: isize,
    label: &'static str,
    value: String,
    page: Option<Page>,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let id = match page {
        Some(Page::Split) => "ctx-split",
        Some(Page::Group) => "ctx-group",
        Some(Page::Access) => "ctx-access",
        None => "ctx-back",
    };
    ds::menu_row(index, id, true, false, t)
        .child(if page.is_none() {
            format!("‹  {label}")
        } else {
            label.to_owned()
        })
        .when(page.is_some(), |row| {
            row.child(
                div()
                    .text_size(text::base())
                    .opacity(0.75)
                    .child(format!("{value}  ›")),
            )
        })
        .on_hover(cx.listener(|this, &hovered, _, cx| {
            if hovered
                && let Some(menu) = this.context_menu.as_mut()
                && menu.send_to_open
            {
                menu.send_to_open = false;
                menu.hovered_send_target = None;
                cx.notify();
            }
        }))
        .on_click(cx.listener(move |this, _, window, cx| {
            cx.stop_propagation();
            if let Some(menu) = this.context_menu.as_mut() {
                menu.show_page(page);
                window.focus(&this.focus, cx);
                cx.notify();
            }
        }))
}

fn access_label(scope: CapabilityScope, s: &UiStrings) -> &'static str {
    match scope {
        CapabilityScope::None => s.ctx_access_off,
        CapabilityScope::ReadOnly => s.ctx_access_ro,
        CapabilityScope::ReadWrite => s.ctx_access_rw,
    }
}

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

    if let Some(page) = menu.page {
        let title = match page {
            Page::Split => s.ctx_split_label,
            Page::Group => s.ctx_broadcast_label,
            Page::Access => s.ctx_ai_access,
        };
        popup = popup
            .child(navigation_row(
                rows.next(),
                title,
                String::new(),
                None,
                t,
                cx,
            ))
            .child(rows.separator(t));
        match page {
            Page::Split => {
                for (id, label, key, axis) in [
                    (
                        "ctx-split-h",
                        s.ctx_split_right_short,
                        &kb.split_right,
                        SplitAxis::Horizontal,
                    ),
                    (
                        "ctx-split-v",
                        s.ctx_split_down_short,
                        &kb.split_down,
                        SplitAxis::Vertical,
                    ),
                ] {
                    popup = popup.child(item!(rows, cx, mono_font, t;
                        id, label, format_shortcut(key), true, false, true,
                        Box::new(move |this, window, cx| this.split_active(axis, window, cx)),
                    ));
                }
            }
            Page::Group if show_broadcast => {
                for (id, label, group) in [
                    ("ctx-grp-none", s.ctx_no_group, None),
                    ("ctx-grp-1", "G1", Some(1)),
                    ("ctx-grp-2", "G2", Some(2)),
                    ("ctx-grp-3", "G3", Some(3)),
                    ("ctx-grp-4", "G4", Some(4)),
                ] {
                    let mark = if group == current_group { "✓" } else { "" };
                    popup = popup.child(item!(rows, cx, mono_font, t;
                        id, label, mark.to_owned(), true, false, true,
                        Box::new(move |this, _, _| this.set_pane_group(pane_id, group)),
                    ));
                }
            }
            Page::Access if app.config.control.enabled => {
                let current = app.pane_grant_scope(pane_id);
                for (id, scope, ttl) in [
                    ("ctx-ai-off", CapabilityScope::None, None),
                    ("ctx-ai-ro", CapabilityScope::ReadOnly, Some(15 * 60)),
                    ("ctx-ai-rw", CapabilityScope::ReadWrite, None),
                ] {
                    let mark = if scope == current { "✓" } else { "" };
                    popup = popup.child(item!(rows, cx, mono_font, t;
                        id, access_label(scope, s), mark.to_owned(), true, false, true,
                        Box::new(move |this, _, cx| this.set_pane_grant(pane_id, scope, ttl, cx)),
                    ));
                }
            }
            _ => {}
        }
        return popup;
    }

    if let Some(link) = menu.link.clone() {
        let is_en = app.language() == Language::En;
        let shortcut = if cfg!(target_os = "macos") {
            "⌘"
        } else {
            "Ctrl"
        };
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
        // 3. Layout & agents
        .child(navigation_row(
            rows.next(),
            s.ctx_split_label,
            String::new(),
            Some(Page::Split),
            t,
            cx,
        ));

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
            .child(navigation_row(
                rows.next(),
                s.ctx_broadcast_label,
                current_group.map_or_else(|| s.ctx_no_group.to_owned(), |g| format!("G{g}")),
                Some(Page::Group),
                t,
                cx,
            ));
    }

    if app.config.control.enabled {
        popup = popup.child(navigation_row(
            rows.next(),
            s.ctx_ai_access,
            access_label(app.pane_grant_scope(pane_id), s).to_owned(),
            Some(Page::Access),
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
