//! Elevated, high-contrast right-click context menu reusing centralized EddaApp actions.

use gpui::{
    BoxShadow, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    Pixels, Point, SharedString, Styled, Window, div, hsla, point, px,
};

use crate::app::{EddaApp, TITLEBAR_HEIGHT};
use crate::pane::{PaneId, SplitAxis};
use crate::theme::Theme;

#[derive(Debug, Clone, Copy)]
pub struct ContextMenuState {
    pub pane_id: PaneId,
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
    let menu_w = 276.0f32;
    let menu_h = 412.0f32;
    let max_x = (f32::from(vp.width) - menu_w - 10.0).max(10.0);
    let max_y = (f32::from(vp.height) - menu_h - 10.0).max(TITLEBAR_HEIGHT + 6.0);
    let x = f32::from(menu.position.x).clamp(10.0, max_x);
    let y = f32::from(menu.position.y).clamp(TITLEBAR_HEIGHT + 6.0, max_y);

    let has_sel = app.selected_text().is_some();
    let active_tab = app.tabs.get(app.active_tab);
    let is_broadcast = active_tab.is_some_and(|tb| tb.broadcast);
    let is_zoomed = active_tab.is_some_and(|tb| tb.zoomed);
    let pane_id = menu.pane_id;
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
                shortcut: &'static str,
                enabled: bool,
                danger: bool,
                on_click: Box<dyn Fn(&mut EddaApp, &mut Window, &mut Context<EddaApp>)>| {
        let fg = if !enabled {
            t.fg_hsla().opacity(0.35)
        } else if danger {
            t.danger_hsla()
        } else {
            t.fg_hsla()
        };
        let shortcut_fg = if enabled {
            t.fg_hsla().opacity(0.62)
        } else {
            t.fg_hsla().opacity(0.25)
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
            row = row.child(
                div()
                    .px(px(6.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(t.bar_hsla().opacity(0.75))
                    .font_family(mono_font.clone())
                    .text_size(px(11.0))
                    .font_weight(FontWeight::NORMAL)
                    .text_color(shortcut_fg)
                    .child(shortcut),
            );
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
                        cx.notify();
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
            "Ctrl+Shift+C",
            has_sel,
            false,
            Box::new(|this, _, cx| {
                this.copy_selection_to_clipboard(cx);
            }),
        ))
        .child(item(
            "ctx-paste",
            "Pegar",
            "Ctrl+Shift+V",
            true,
            false,
            Box::new(move |this, _, cx| {
                this.paste_clipboard(pane_id, cx);
            }),
        ))
        .child(item(
            "ctx-search",
            "Buscar en scrollback",
            "Ctrl+Shift+F",
            true,
            false,
            Box::new(|this, _, cx| {
                this.open_search(cx);
            }),
        ))
        .child(divider())
        .child(item(
            "ctx-split-h",
            "Dividir a la derecha",
            "Ctrl+Shift+O",
            true,
            false,
            Box::new(|this, window, cx| {
                this.split_active(SplitAxis::Horizontal, window, cx);
            }),
        ))
        .child(item(
            "ctx-split-v",
            "Dividir abajo",
            "Ctrl+Shift+E",
            true,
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
            "Ctrl+Shift+Z",
            true,
            false,
            Box::new(|this, window, cx| {
                this.toggle_zoom(window, cx);
            }),
        ))
        .child(item(
            "ctx-broadcast",
            if is_broadcast {
                "Desactivar Broadcast"
            } else {
                "Broadcast a splits"
            },
            "Ctrl+Shift+B",
            true,
            false,
            Box::new(|this, _, _| {
                this.toggle_broadcast();
            }),
        ))
        .child(divider())
        .child(item(
            "ctx-new-tab",
            "Nueva pestaña",
            "Ctrl+Shift+T",
            true,
            false,
            Box::new(|this, _, _| {
                this.new_tab();
            }),
        ))
        .child(item(
            "ctx-new-win",
            "Nueva ventana",
            "Ctrl+Shift+N",
            true,
            false,
            Box::new(|_, _, cx| {
                cx.defer(|cx| crate::open_window(cx));
            }),
        ))
        .child(divider())
        .child(item(
            "ctx-clear",
            "Limpiar terminal",
            "",
            true,
            false,
            Box::new(move |this, _, _| {
                this.clear_pane(pane_id);
            }),
        ))
        .child(item(
            "ctx-close",
            "Cerrar panel",
            "Ctrl+Shift+W",
            true,
            true,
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
