//! Elevated, high-contrast right-click context menu reusing centralized EddaApp actions
//! and dynamically displaying configured keybindings.

use gpui::{
    BoxShadow, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    Pixels, Point, SharedString, Styled, Window, div, hsla, point, px,
};

use crate::app::{
    BroadcastMode, EddaApp, TAB_GROUP_COLOR_COUNT, TITLEBAR_HEIGHT, TabGroupId, group_color,
    tab_group_color,
};
use crate::pane::{PaneId, SplitAxis};
use crate::theme::Theme;
use crate::ui::{format_shortcut, shortcut_badge};

type MenuAction = Box<dyn Fn(&mut EddaApp, &mut Window, &mut Context<EddaApp>)>;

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

    let mono_font = app.font_family.clone();
    let divider = || {
        div()
            .my(px(5.0))
            .mx(px(6.0))
            .h(px(1.0))
            .bg(t.border_hsla())
    };

    let item = |id: &'static str,
                label: &'static str,
                shortcut: String,
                enabled: bool,
                danger: bool,
                auto_notify: bool,
                on_click: MenuAction| {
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
            .rounded(px(6.0))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(14.0))
            .text_size(px(13.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(fg)
            .child(label);

        if !shortcut.is_empty() {
            row = row.child(shortcut_badge(shortcut, mono_font.clone(), enabled, t));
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
    };

    let mut popup = div()
        .id("edda-context-menu")
        .absolute()
        .left(px(x))
        .top(px(y))
        .w(px(menu_w))
        .p(px(6.0))
        .rounded(px(10.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.border_hsla())
        .shadow(vec![
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.45),
                offset: point(px(0.0), px(10.0)),
                blur_radius: px(24.0),
                spread_radius: px(0.0),
                inset: false,
            },
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.25),
                offset: point(px(0.0), px(2.0)),
                blur_radius: px(6.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ])
        .flex()
        .flex_col()
        .gap(px(1.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation());

    match menu.target {
        ContextMenuTarget::Tab(tab_idx) => {
            let current_gid = app.tabs.get(tab_idx).and_then(|tb| tb.group_id);
            popup = popup.child(item(
                "ctx-tab-new-group",
                "Añadir a nuevo grupo",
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
                    "Mover a grupo".to_owned()
                } else {
                    format!("Mover a: {}", g.name)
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
                popup = popup.child(item(
                    "ctx-tab-leave-group",
                    "Sacar del grupo",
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
                .child(divider())
                .child(item(
                    "ctx-tab-rename",
                    "Renombrar pestaña",
                    format_shortcut(&app.config.keybindings.rename_tab),
                    true,
                    false,
                    false,
                    Box::new(move |this, _, cx| {
                        this.start_tab_rename(tab_idx, cx);
                    }),
                ))
                .child(item(
                    "ctx-tab-close",
                    "Cerrar pestaña",
                    String::new(),
                    true,
                    true,
                    false,
                    Box::new(move |this, window, cx| {
                        this.close_tab(tab_idx, window, cx);
                    }),
                ));
        }
        ContextMenuTarget::TabGroup(group_id) => {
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
                                hsla(0.0, 0.0, 0.0, 0.0)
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
                    .child(divider())
                    .child(item(
                        "ctx-grp-rename",
                        "Renombrar grupo",
                        String::new(),
                        true,
                        false,
                        false,
                        Box::new(move |this, _, cx| {
                            this.start_group_rename(group_id, cx);
                        }),
                    ))
                    .child(item(
                        "ctx-grp-new-tab",
                        "Nueva pestaña en grupo",
                        String::new(),
                        true,
                        false,
                        false,
                        Box::new(move |this, window, cx| {
                            this.new_tab_in_group(group_id, window, cx);
                        }),
                    ))
                    .child(item(
                        "ctx-grp-toggle",
                        if collapsed {
                            "Expandir grupo"
                        } else {
                            "Colapsar grupo"
                        },
                        String::new(),
                        true,
                        false,
                        false,
                        Box::new(move |this, window, cx| {
                            this.toggle_tab_group_collapsed(group_id, window, cx);
                        }),
                    ))
                    .child(divider())
                    .child(item(
                        "ctx-grp-ungroup",
                        "Desagrupar",
                        String::new(),
                        true,
                        false,
                        false,
                        Box::new(move |this, _, cx| {
                            this.ungroup_tab_group(group_id, cx);
                        }),
                    ))
                    .child(item(
                        "ctx-grp-close",
                        "Cerrar grupo",
                        String::new(),
                        true,
                        true,
                        false,
                        Box::new(move |this, window, cx| {
                            this.close_tab_group(group_id, window, cx);
                        }),
                    ));
            }
        }
        ContextMenuTarget::Pane(pane_id) => {
            let has_sel = app.selected_text().is_some();
            let is_broadcast = app.broadcast != BroadcastMode::Off;
            let is_zoomed = app.tabs.get(app.active_tab).is_some_and(|tb| tb.zoomed);
            let current_group = app.pane_groups.get(&pane_id).copied();
            let kb = &app.config.keybindings;

            // 1. Clipboard
            popup = popup
                .child(item(
                    "ctx-copy",
                    "Copiar",
                    format_shortcut(&kb.copy),
                    has_sel,
                    false,
                    true,
                    Box::new(|this, _, cx| {
                        this.copy_selection_to_clipboard(cx);
                    }),
                ))
                .child(item(
                    "ctx-paste",
                    "Pegar",
                    format_shortcut(&kb.paste),
                    true,
                    false,
                    true,
                    Box::new(move |this, _, cx| {
                        this.paste_clipboard(pane_id, cx);
                    }),
                ))
                .child(item(
                    "ctx-paste-redacted",
                    "Pegar redactado",
                    format_shortcut(&kb.paste_redacted),
                    true,
                    false,
                    false,
                    Box::new(move |this, _, cx| {
                        this.paste_redacted(pane_id, cx);
                    }),
                ))
                .child(item(
                    "ctx-copy-llm",
                    "Copiar para LLM",
                    format_shortcut(&kb.copy_for_llm),
                    true,
                    false,
                    true,
                    Box::new(|this, _, cx| {
                        this.copy_for_llm(cx);
                    }),
                ))
                .child(divider())
                // 2. Output / Inspection
                .child(item(
                    "ctx-search",
                    "Buscar en scrollback",
                    format_shortcut(&kb.search),
                    true,
                    false,
                    false,
                    Box::new(|this, _, cx| {
                        this.open_search(cx);
                    }),
                ))
                .child(item(
                    "ctx-live-filter",
                    "Filtrar salida en vivo",
                    format_shortcut(&kb.live_filter),
                    true,
                    false,
                    false,
                    Box::new(|this, _, cx| {
                        this.open_live_filter(cx);
                    }),
                ))
                .child(item(
                    "ctx-pane-diff",
                    if app.pane_diff_baselines.contains_key(&pane_id) {
                        "Comparar con referencia"
                    } else {
                        "Diff Antes / Después"
                    },
                    format_shortcut(&kb.toggle_diff),
                    true,
                    false,
                    false,
                    Box::new(move |this, _, cx| {
                        this.toggle_pane_diff_baseline(pane_id, cx);
                    }),
                ))
                .child(item(
                    "ctx-clear",
                    "Limpiar terminal",
                    String::new(),
                    true,
                    false,
                    true,
                    Box::new(move |this, _, _| {
                        this.clear_pane(pane_id);
                    }),
                ))
                .child(divider())
                // 3. Layout (splits & tabs)
                .child(item(
                    "ctx-split-h",
                    "Dividir a la derecha",
                    format_shortcut(&kb.split_right),
                    true,
                    false,
                    false,
                    Box::new(|this, window, cx| {
                        this.split_active(SplitAxis::Horizontal, window, cx);
                    }),
                ))
                .child(item(
                    "ctx-split-v",
                    "Dividir abajo",
                    format_shortcut(&kb.split_down),
                    true,
                    false,
                    false,
                    Box::new(|this, window, cx| {
                        this.split_active(SplitAxis::Vertical, window, cx);
                    }),
                ))
                .child(item(
                    "ctx-zoom",
                    if is_zoomed {
                        "Restaurar splits"
                    } else {
                        "Zoom de panel"
                    },
                    format_shortcut(&kb.toggle_zoom),
                    true,
                    false,
                    false,
                    Box::new(|this, window, cx| {
                        this.toggle_zoom(window, cx);
                    }),
                ))
                .child(item(
                    "ctx-new-tab",
                    "Nueva pestaña",
                    format_shortcut(&kb.new_tab),
                    true,
                    false,
                    false,
                    Box::new(|this, window, cx| {
                        this.new_tab(window, cx);
                    }),
                ))
                .child(divider())
                // 4. Broadcast & Agents
                .child(item(
                    "ctx-broadcast",
                    if is_broadcast {
                        "Desactivar Broadcast"
                    } else if current_group.is_some() {
                        "Broadcast al grupo"
                    } else {
                        "Broadcast a splits"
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
                                .child("Grupo Broadcast"),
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
                    popup = popup.child(item(
                        "ctx-share-revoke",
                        "Revocar acceso a agentes (AI)",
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
                        .child(item(
                            "ctx-share-ro",
                            "Compartir · Solo lectura (15m)",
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
                        .child(item(
                            "ctx-share-rw",
                            "Compartir · Lectura y escritura",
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
            popup = popup.child(divider()).child(item(
                "ctx-close",
                "Cerrar panel",
                format_shortcut(&kb.close_pane),
                true,
                true,
                false,
                Box::new(move |this, window, cx| {
                    this.close_pane(pane_id, window, cx);
                }),
            ));
        }
    }

    div()
        .id("edda-context-backdrop")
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
