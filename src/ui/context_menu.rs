//! Elevated, high-contrast right-click context menu reusing centralized EddaApp actions
//! and dynamically displaying configured keybindings.

use gpui::{
    BoxShadow, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    Pixels, Point, SharedString, Styled, Window, div, hsla, point, px,
};

use crate::app::{BroadcastMode, EddaApp, TITLEBAR_HEIGHT, group_color};
use crate::pane::{PaneId, SplitAxis};
use crate::theme::Theme;
use crate::ui::shortcut_badge;

#[derive(Debug, Clone, Copy)]
pub struct ContextMenuState {
    pub pane_id: PaneId,
    pub position: Point<Pixels>,
}

fn format_shortcut(spec: &str) -> String {
    spec.split('+')
        .map(|part| {
            let p = part.trim();
            let mut chars = p.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
            }
        })
        .collect::<Vec<_>>()
        .join("+")
}

pub fn render(
    app: &EddaApp,
    menu: ContextMenuState,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let vp = window.viewport_size();
    let menu_w = 290.0f32;
    let menu_h = 548.0f32;
    let max_x = (f32::from(vp.width) - menu_w - 10.0).max(10.0);
    let max_y = (f32::from(vp.height) - menu_h - 10.0).max(TITLEBAR_HEIGHT + 6.0);
    let x = f32::from(menu.position.x).clamp(10.0, max_x);
    let y = f32::from(menu.position.y).clamp(TITLEBAR_HEIGHT + 6.0, max_y);

    let has_sel = app.selected_text().is_some();
    let is_broadcast = app.broadcast != BroadcastMode::Off;
    let is_broadcast_all = app.broadcast == BroadcastMode::All;
    let is_zoomed = app.tabs.get(app.active_tab).is_some_and(|tb| tb.zoomed);
    let pane_id = menu.pane_id;
    let current_group = app.pane_groups.get(&pane_id).copied();
    let kb = &app.config.keybindings;
    let mono_font: SharedString = app.config.font.family.clone().into();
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
                on_click: Box<dyn Fn(&mut EddaApp, &mut Window, &mut Context<EddaApp>)>| {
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

    let popup = div()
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
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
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
            "ctx-copy-llm",
            "Copiar para LLM (redactado)",
            format_shortcut(&kb.copy_for_llm),
            true,
            false,
            true,
            Box::new(|this, _, cx| {
                this.copy_for_llm(cx);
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
        .child(divider())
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
            true,
            Box::new(|this, _, _| {
                this.toggle_broadcast();
            }),
        ))
        .child(item(
            "ctx-broadcast-all",
            if is_broadcast_all {
                "Desactivar Broadcast total"
            } else {
                "Broadcast a toda la ventana"
            },
            String::new(),
            true,
            false,
            true,
            Box::new(|this, _, _| {
                this.toggle_broadcast_all();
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
                        .child("Grupo"),
                );

            let mut pills = div().flex().items_center().gap(px(4.0));
            // None ("—") button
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
        })
        .child(divider())
        .child(item(
            "ctx-new-tab",
            "Nueva pestaña",
            format_shortcut(&kb.new_tab),
            true,
            false,
            true,
            Box::new(|this, _, _| {
                this.new_tab();
            }),
        ))
        .child(item(
            "ctx-new-win",
            "Nueva ventana",
            format_shortcut(&kb.new_window),
            true,
            false,
            true,
            Box::new(|_, _, cx| {
                cx.defer(|cx| crate::open_window(cx));
            }),
        ))
        .child(divider())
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
        .child(item(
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

    div()
        .id("edda-context-backdrop")
        .absolute()
        .inset_0()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                this.context_menu = None;
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, _, cx| {
                this.context_menu = None;
                cx.notify();
            }),
        )
        .child(popup)
}
