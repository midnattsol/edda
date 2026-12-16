//! Titlebar right-side status pills and window controls.

use gpui::{
    Context, Div, InteractiveElement, ParentElement, SharedString, StatefulInteractiveElement,
    Styled, WeakEntity, div, px,
};

#[cfg(not(target_os = "macos"))]
use super::icons::{self, icon};
use super::{TitlebarSnapshot, TitlebarView};
use crate::app::{BroadcastMode, EddaApp};
#[cfg(not(target_os = "macos"))]
use gpui::{AnyElement, IntoElement, Window, WindowControlArea};

use crate::theme::Theme;
use crate::ui::ds;

pub(super) fn render_status_pills(
    snap: &TitlebarSnapshot,
    width: f32,
    app: WeakEntity<EddaApp>,
    cx: &mut Context<TitlebarView>,
) -> Div {
    let t = snap.theme;
    let en = snap.language == crate::i18n::Language::En;
    let compact = width < 900.;
    let s = crate::i18n::strings(snap.language);
    // Status pills (Failed command / Broadcast / Zoom) shown only when active
    let is_broadcast = snap.broadcast != BroadcastMode::Off;
    let is_zoomed = snap.is_zoomed;
    let failed_exit = snap.failed_exit;

    let mut status_pills = div()
        .flex_shrink_0()
        .overflow_hidden()
        .h_full()
        .flex()
        .items_center()
        .gap(ds::space::sm())
        .pr(if is_broadcast || is_zoomed || failed_exit.is_some() {
            ds::space::md()
        } else {
            px(0.)
        });

    if let Some((pid, code)) = failed_exit
        && !(compact && is_broadcast)
    {
        let lbl = if en {
            format!("✗ Exit {code} · Copy for AI")
        } else {
            format!("✗ Exit {code} · Copiar para IA")
        };
        let app_ref = app.clone();
        status_pills = status_pills.child(
            ds::button::status_pill("edda-failed-exit-pill", t.danger_hsla())
                .tooltip(ds::tooltip(lbl.clone(), t))
                .on_click(cx.listener(move |_, _, window, cx| {
                    let _ = app_ref.update(cx, |this, cx| {
                        this.copy_pane_for_llm(pid, cx);
                        window.focus(&this.focus, cx);
                    });
                }))
                .child(SharedString::from(if compact {
                    format!("✗ {code}")
                } else {
                    lbl
                })),
        );
    }

    if is_broadcast {
        let (label, color) = match snap.broadcast {
            BroadcastMode::Tab => (s.pill_broadcast_tab.to_owned(), t.danger_hsla()),
            BroadcastMode::Group(g) => (
                if en {
                    format!("BROADCAST · G{g}")
                } else {
                    format!("DIFUSIÓN · G{g}")
                },
                snap.broadcast_group_color
                    .unwrap_or_else(|| t.danger_hsla()),
            ),
            BroadcastMode::All => (s.pill_broadcast_all.to_owned(), t.danger_hsla()),
            BroadcastMode::Off => unreachable!(),
        };
        let app_ref = app.clone();
        status_pills = status_pills.child(
            ds::button::status_pill("edda-broadcast-pill", color)
                .tooltip(ds::tooltip(label.clone(), t))
                .on_click(cx.listener(move |_, _, window, cx| {
                    let _ = app_ref.update(cx, |this, cx| {
                        this.disable_broadcast(cx);
                        window.focus(&this.focus, cx);
                    });
                }))
                .child(SharedString::from(if compact {
                    if en {
                        "Broadcast".to_owned()
                    } else {
                        "Difusión".to_owned()
                    }
                } else {
                    label
                })),
        );
    }

    if is_zoomed {
        let app_ref = app;
        status_pills = status_pills.child(
            ds::button::status_pill("edda-zoom-pill", t.accent_hsla())
                .tooltip(ds::tooltip(s.pill_zoom, t))
                .on_click(cx.listener(move |_, _, window, cx| {
                    let _ = app_ref.update(cx, |this, cx| {
                        this.toggle_zoom(window, cx);
                        window.focus(&this.focus, cx);
                    });
                }))
                .child(if compact { "⤢" } else { s.pill_zoom }),
        );
    }

    status_pills
}

#[cfg(not(target_os = "macos"))]
pub(super) fn titlebar_window_controls(width: f32, t: Theme, app: WeakEntity<EddaApp>) -> Div {
    let narrow = width < 600.;
    let stroke = t.fg_hsla().opacity(0.87);
    div()
        .flex_shrink_0()
        .h_full()
        .px(if narrow {
            ds::space::xs()
        } else {
            ds::space::md()
        })
        .flex()
        .items_center()
        .gap(if narrow {
            ds::space::xxs()
        } else {
            ds::space::sm()
        })
        .child(win_btn(
            "edda-win-min",
            icon(icons::MIN, 14., stroke).into_any_element(),
            WindowControlArea::Min,
            false,
            t,
            |_, window, _| window.minimize_window(),
        ))
        .child(win_btn(
            "edda-win-max",
            icon(icons::MAX, 14., stroke).into_any_element(),
            WindowControlArea::Max,
            false,
            t,
            |_, window, _| window.zoom_window(),
        ))
        .child(win_btn(
            "edda-win-close",
            icon(icons::CLOSE, 15., stroke).into_any_element(),
            WindowControlArea::Close,
            true,
            t,
            move |_, window, cx| {
                let _ = app.update(cx, |this, cx| {
                    if this.prepare_window_close(window, cx) {
                        window.remove_window();
                    }
                });
            },
        ))
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn window_controls(width: f32, t: Theme, cx: &mut Context<EddaApp>) -> Div {
    let narrow = width < 600.;
    let stroke = t.fg_hsla().opacity(0.87);
    div()
        .flex_shrink_0()
        .h_full()
        .px(if narrow { px(4.) } else { ds::space::md() })
        .flex()
        .items_center()
        .gap(if narrow { px(2.) } else { ds::space::sm() })
        .child(win_btn(
            "edda-win-min",
            icon(icons::MIN, 14., stroke).into_any_element(),
            WindowControlArea::Min,
            false,
            t,
            cx.listener(|_, _, window, _| window.minimize_window()),
        ))
        .child(win_btn(
            "edda-win-max",
            icon(icons::MAX, 14., stroke).into_any_element(),
            WindowControlArea::Max,
            false,
            t,
            cx.listener(|_, _, window, _| window.zoom_window()),
        ))
        .child(win_btn(
            "edda-win-close",
            icon(icons::CLOSE, 15., stroke).into_any_element(),
            WindowControlArea::Close,
            true,
            t,
            cx.listener(|this, _, window, cx| {
                if this.prepare_window_close(window, cx) {
                    window.remove_window();
                }
            }),
        ))
}

#[cfg(not(target_os = "macos"))]
fn win_btn(
    id: &'static str,
    icon: AnyElement,
    area: WindowControlArea,
    danger: bool,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .w(px(26.0))
        .h(px(26.0))
        .rounded_full()
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .hover(move |s| {
            if danger {
                s.bg(t.danger_hsla().opacity(0.36))
            } else {
                s.bg(t.fg_hsla().opacity(0.1))
            }
        })
        .window_control_area(area)
        .on_click(move |event, window, cx| {
            // GPUI handles native Windows caption buttons on WM_NCLBUTTONUP.
            // Fullscreen uses client-area events instead.
            if !cfg!(windows) || window.is_fullscreen() {
                on_click(event, window, cx);
            }
        })
        .child(icon)
}
