//! Terminal pane context menu items.

use gpui::{
    Context, Div, FocusHandle, InteractiveElement, ParentElement, SharedString, Stateful,
    StatefulInteractiveElement,
};

use crate::app::{BroadcastMode, EddaApp};
use crate::i18n::{Language, UiStrings, strings};
use crate::pane::{PaneId, PaneNode, SplitAxis};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::surface::MenuTrigger;
use crate::ui::format_shortcut;

use super::{ContextMenuState, Page, menu_item, navigation_row, parent_row_tab_stop, trigger_row};
use tieline::CapabilityScope;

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
    };
}

const GROUP_IDS: [&str; 4] = ["ctx-grp-1", "ctx-grp-2", "ctx-grp-3", "ctx-grp-4"];

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BroadcastAction {
    Toggle,
    Join(u8),
    Create(u8),
    Leave,
}

pub(super) fn broadcast_actions(app: &EddaApp) -> Vec<BroadcastAction> {
    let current = app
        .active_pane_id()
        .and_then(|id| app.pane_groups.get(&id).copied());
    let split = app
        .tabs
        .get(app.active_tab)
        .is_some_and(|tab| matches!(tab.root, PaneNode::Split { .. }));
    let groups = app
        .panes
        .keys()
        .filter_map(|id| app.pane_groups.get(id).copied());
    available_actions(groups, current, split, app.broadcast != BroadcastMode::Off)
}

fn available_actions(
    groups: impl Iterator<Item = u8>,
    current: Option<u8>,
    split: bool,
    broadcasting: bool,
) -> Vec<BroadcastAction> {
    let mut counts = [0usize; GROUP_IDS.len() + 1];
    for group in groups {
        if let Some(count) = counts.get_mut(usize::from(group)) {
            *count += 1;
        }
    }
    let mut actions = Vec::new();
    if broadcasting
        || current.map_or(split, |g| {
            counts.get(usize::from(g)).is_some_and(|n| *n > 1)
        })
    {
        actions.push(BroadcastAction::Toggle);
    }
    for (index, count) in counts.iter().enumerate().skip(1) {
        if *count > 0 {
            actions.push(BroadcastAction::Join(index as u8));
        }
    }
    if let Some(free) = counts[1..].iter().position(|count| *count == 0) {
        actions.push(BroadcastAction::Create(free as u8 + 1));
    }
    if current.is_some() {
        actions.push(BroadcastAction::Leave);
    }
    actions
}

pub(super) fn populate_submenu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    page: Page,
    pane_id: PaneId,
    first_focus: Option<&FocusHandle>,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let rows = ds::surface::MenuRows::default();
    let current_group = app.pane_groups.get(&pane_id).copied();
    let kb = &app.config.keybindings;
    let s = strings(app.language());
    let mono_font = &app.font_family;
    let mut attached_first = false;
    let mut attach_focus = |mut row: Stateful<Div>| -> Stateful<Div> {
        if !attached_first {
            attached_first = true;
            if let Some(handle) = first_focus {
                row = row.track_focus(handle);
            }
        }
        row
    };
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
                popup = popup.child(attach_focus(item!(rows, cx, mono_font, t;
                    id, label, format_shortcut(key), true, false, true,
                    Box::new(move |this, window, cx| this.split_active(axis, window, cx)),
                )));
            }
        }
        Page::Security => {
            let pane_protected = app.pane_protection(pane_id).protected;
            popup = popup
                .child(attach_focus(item!(rows, cx, mono_font, t;
                    "ctx-pane-protect-toggle",
                    if pane_protected {
                        s.ctx_tab_protect_disable
                    } else {
                        s.ctx_tab_protect_enable
                    },
                    String::new(),
                    true,
                    false,
                    false,
                    Box::new(move |this, _, cx| {
                        if let Some(idx) = this.tabs.iter().position(|tb| tb.root.contains(pane_id)) {
                            this.toggle_tab_protection(idx, cx);
                        }
                    }),
                )))
                .child(attach_focus(item!(rows, cx, mono_font, t;
                    "ctx-audit-history",
                    s.ctx_audit_history,
                    "Ctrl+Shift+A".to_owned(),
                    true,
                    false,
                    false,
                    Box::new(|this, _, cx| {
                        this.open_audit_history(cx);
                    }),
                )))
                .child(attach_focus(item!(rows, cx, mono_font, t;
                    "ctx-security-settings",
                    s.ctx_security_settings,
                    String::new(),
                    true,
                    false,
                    false,
                    Box::new(|this, _, cx| {
                        if this.settings_overlay.is_none() {
                            this.toggle_settings(cx);
                        }
                        if let Some(st) = this.settings_overlay.as_mut() {
                            st.active_tab = crate::ui::settings::SettingsTab::Security;
                            st.open_dropdown = None;
                            cx.notify();
                        }
                    }),
                )));
        }
        Page::Broadcast => {
            for action in broadcast_actions(app) {
                let (id, label, shortcut, callback): (_, String, String, super::MenuAction) =
                    match action {
                        BroadcastAction::Toggle => {
                            let label = if app.broadcast != BroadcastMode::Off {
                                s.ctx_broadcast_disable
                            } else if current_group.is_some() {
                                s.ctx_broadcast_group
                            } else {
                                s.ctx_broadcast_splits
                            };
                            (
                                "ctx-broadcast",
                                label.into(),
                                format_shortcut(&kb.toggle_broadcast),
                                Box::new(|this, _, cx| this.toggle_broadcast(cx)),
                            )
                        }
                        BroadcastAction::Join(group) => (
                            GROUP_IDS[usize::from(group - 1)],
                            format!("{} {group}", s.ctx_group_name),
                            if Some(group) == current_group {
                                "✓"
                            } else {
                                ""
                            }
                            .into(),
                            Box::new(move |this, _, _| this.set_pane_group(pane_id, Some(group))),
                        ),
                        BroadcastAction::Create(group) => (
                            "ctx-create-group",
                            s.ctx_create_send_group.into(),
                            String::new(),
                            Box::new(move |this, _, _| this.set_pane_group(pane_id, Some(group))),
                        ),
                        BroadcastAction::Leave => (
                            "ctx-leave-group",
                            s.ctx_leave_send_group.into(),
                            String::new(),
                            Box::new(move |this, _, _| this.set_pane_group(pane_id, None)),
                        ),
                    };
                popup = popup.child(attach_focus(item!(rows, cx, mono_font, t;
                    id, label, shortcut, true, false, true, callback,
                )));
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
                popup = popup.child(attach_focus(item!(rows, cx, mono_font, t;
                    id, access_label(scope, s), mark.to_owned(), true, false, true,
                    Box::new(move |this, _, cx| this.set_pane_grant(pane_id, scope, ttl, cx)),
                )));
            }
        }
        _ => {}
    }
    popup
}

macro_rules! parent_item {
    ($rows:expr, $tab_stop:expr, $cx:expr, $mono:expr, $t:expr; $id:expr, $($rest:tt)*) => {{
        let row = item!($rows, $cx, $mono, $t; $id, $($rest)*)
            .on_hover($cx.listener(move |app, &hovered, _, cx| {
                let event = if hovered { MenuTrigger::Enter } else { MenuTrigger::Leave };
                trigger_row(app, $id, None, event, cx);
            }));
        if $tab_stop { row } else { row.tab_stop(false) }
    }};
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
    let parent_tab_stop = parent_row_tab_stop(menu.has_submenu());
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
        let shortcut = if cfg!(target_os = "macos") {
            "⌘"
        } else {
            "Ctrl"
        };
        let target = link.clone();
        popup = popup.child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
            "ctx-open-link",
            if is_en { "Open link" } else { "Abrir enlace" },
            format!("{shortcut} + {}", if is_en { "Click" } else { "clic" }),
            true, false, true,
            Box::new(move |this, window, cx| {
                this.open_detected_link(pane_id, target.clone(), window, cx);
            }),
        ));
        if let crate::pty::DetectedLink::Url { url, .. } = link {
            popup = popup.child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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
        .child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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
        .child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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
        .child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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
        .child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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

    if app.panes.len() > 1 {
        let lbl = if app.language() == Language::En {
            "Send to"
        } else {
            "Enviar a"
        };
        popup = popup.child(navigation_row(
            rows.next(),
            lbl,
            String::new(),
            Page::Send,
            menu,
            t,
            cx,
        ));
    }

    popup = popup
        .child(rows.separator(t))
        // 2. Output / Inspection
        .child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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
        .child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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
        popup = popup.child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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
        .child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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
            Page::Split,
            menu,
            t,
            cx,
        ));

    if has_splits || is_zoomed {
        popup = popup.child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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
        popup = popup.child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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
        popup = popup.child(navigation_row(
            rows.next(),
            s.ctx_broadcast_label,
            current_group.map_or_else(String::new, |g| format!("{} {g}", s.ctx_group_name)),
            Page::Broadcast,
            menu,
            t,
            cx,
        ));
    }

    if app.config.control.enabled {
        popup = popup.child(navigation_row(
            rows.next(),
            s.ctx_ai_access,
            access_label(app.pane_grant_scope(pane_id), s).to_owned(),
            Page::Access,
            menu,
            t,
            cx,
        ));
    }

    // 4. Security, Plugin contributions & destructive action at bottom
    let pane_protected = app.pane_protection(pane_id).protected;
    popup = popup.child(navigation_row(
        rows.next(),
        s.ctx_security,
        String::new(),
        Page::Security,
        menu,
        t,
        cx,
    ));

    let plugin_items = super::collect_plugin_menu_items(
        edda::plugin_host::ContextMenuTarget::Pane,
        pane_protected,
        app.language(),
    );
    let ext_pane_id = edda::protection::format_external_id(
        edda::protection::ExternalEntityId::pane(app.window_id, pane_id.0),
    );
    popup = super::render_plugin_menu_rows(
        popup,
        &rows,
        parent_tab_stop,
        plugin_items,
        serde_json::json!({ "pane_id": ext_pane_id, "protected": pane_protected }),
        t,
        cx,
    );

    popup
        .child(rows.separator(t))
        .child(parent_item!(rows, parent_tab_stop, cx, mono_font, t;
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

#[cfg(test)]
mod tests {
    use super::{BroadcastAction::*, available_actions};

    #[test]
    fn broadcast_menu_only_lists_populated_groups_and_one_creation_action() {
        assert_eq!(
            available_actions([].into_iter(), None, true, false),
            [Toggle, Create(1)]
        );
        assert_eq!(
            available_actions([3].into_iter(), None, false, false),
            [Join(3), Create(1)]
        );
        assert_eq!(
            available_actions([3].into_iter(), Some(3), true, false),
            [Join(3), Create(1), Leave]
        );
        assert_eq!(
            available_actions([3, 3].into_iter(), Some(3), false, false),
            [Toggle, Join(3), Create(1), Leave]
        );
        assert_eq!(
            available_actions([1, 2, 3, 4].into_iter(), None, false, true),
            [Toggle, Join(1), Join(2), Join(3), Join(4)]
        );
    }
}
