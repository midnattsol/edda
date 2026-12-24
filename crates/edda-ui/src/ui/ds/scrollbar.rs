//! Shared scrollbar geometry and styling. Terminals measure offsets in rows,
//! while ordinary scroll areas use the pixel offsets from GPUI.
use super::{radius, space};
use crate::theme::Theme;
use gpui::{
    Bounds, DispatchPhase, Div, ElementId, HitboxBehavior, Hsla, InteractiveElement, MouseButton,
    MouseDownEvent, MouseMoveEvent, MouseUpEvent, ParentElement, ScrollHandle,
    StatefulInteractiveElement, Styled, canvas, div, fill, point, px, size,
};
use std::{cell::Cell, rc::Rc};

pub(crate) const INSET: f32 = 1.5;

pub(crate) fn metrics(view: f32, max: f32, offset: f32, track: f32) -> (f32, f32, f32) {
    if max <= 0. || track <= 0. {
        return (0., track.max(0.), 0.);
    }
    let height = (track * view / (view + max)).clamp(24_f32.min(track / 2.), track);
    let travel = track - height;
    ((offset / max).clamp(0., 1.) * travel, height, travel)
}

pub(crate) fn thumb_color(t: Theme, dragging: bool, hovered: bool, scrolled: bool) -> Hsla {
    if dragging {
        t.accent_hsla().opacity(0.75)
    } else if hovered {
        t.fg_hsla().opacity(0.50)
    } else if scrolled {
        t.fg_hsla().opacity(0.36)
    } else {
        t.fg_hsla().opacity(0.14)
    }
}

#[derive(Default, Debug, Clone)]
pub(crate) struct ScrollArea {
    pub handle: ScrollHandle,
    grab: Rc<Cell<Option<f32>>>,
}

impl ScrollArea {
    pub fn render(&self, id: impl Into<ElementId>, content: Div, t: Theme) -> Div {
        let layout = self.handle.clone();
        let handle = self.handle.clone();
        let grab = self.grab.clone();
        // Prepaint after the content so the first frame and resizes use current bounds.
        let bar = canvas(
            move |bounds, window, _| {
                (layout.max_offset().y > px(0.))
                    .then(|| window.insert_hitbox(bounds, HitboxBehavior::Normal))
            },
            move |bounds, hitbox, window, _| {
                let Some(hitbox) = hitbox else {
                    grab.set(None);
                    return;
                };
                let max = f32::from(handle.max_offset().y);
                let offset = -f32::from(handle.offset().y);
                let (top, height, travel) = metrics(
                    f32::from(handle.bounds().size.height),
                    max,
                    offset,
                    f32::from(bounds.size.height),
                );
                if travel <= 0. {
                    grab.set(None);
                    return;
                }
                let hover = hitbox.is_hovered(window);
                window.paint_quad(
                    fill(
                        Bounds::new(
                            point(bounds.left() + px(INSET), bounds.top() + px(top)),
                            size(bounds.size.width - px(INSET * 2.), px(height)),
                        ),
                        thumb_color(t, grab.get().is_some(), hover, offset > 0.),
                    )
                    .corner_radii(radius::xs()),
                );
                let origin = f32::from(bounds.top());
                let scroll_to = move |y: f32, anchor: f32| {
                    let mut off = handle.offset();
                    off.y = px(-((y - origin - anchor) / travel).clamp(0., 1.) * max);
                    handle.set_offset(off);
                };
                let press = grab.clone();
                let jump = scroll_to.clone();
                let track = hitbox.clone();
                window.on_mouse_event(move |e: &MouseDownEvent, phase, win, cx| {
                    if phase == DispatchPhase::Bubble
                        && e.button == MouseButton::Left
                        && track.is_hovered(win)
                    {
                        cx.stop_propagation();
                        let y = f32::from(e.position.y);
                        let relative = y - origin - top;
                        let anchor = if (0.0..=height).contains(&relative) {
                            relative
                        } else {
                            jump(y, height / 2.);
                            height / 2.
                        };
                        press.set(Some(anchor));
                        win.refresh();
                    }
                });
                let drag = grab.clone();
                window.on_mouse_event(move |e: &MouseMoveEvent, phase, win, cx| {
                    if phase != DispatchPhase::Capture {
                        return;
                    }
                    if let Some(anchor) = drag.get() {
                        if e.pressed_button == Some(MouseButton::Left) {
                            scroll_to(f32::from(e.position.y), anchor);
                            cx.stop_propagation();
                        } else {
                            drag.set(None);
                        }
                        win.refresh();
                    } else if hover != hitbox.is_hovered(win) {
                        win.refresh();
                    }
                });
                window.on_mouse_event(move |e: &MouseUpEvent, phase, win, _| {
                    if phase == DispatchPhase::Capture
                        && e.button == MouseButton::Left
                        && grab.take().is_some()
                    {
                        win.refresh();
                    }
                });
            },
        )
        .absolute()
        .top_0()
        .bottom_0()
        .right_0()
        .w(space::md());
        div()
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .w_full()
            .child(
                content
                    .id(id)
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .pr(space::lg())
                    .overflow_y_scroll()
                    .track_scroll(&self.handle),
            )
            .child(bar)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn thumb_tracks_both_ends_and_clamps_overscroll() {
        assert_eq!(metrics(100., 300., -1., 200.), (0., 50., 150.));
        assert_eq!(metrics(100., 300., 301., 200.), (150., 50., 150.));
        assert_eq!(metrics(100., 0., 0., 200.), (0., 200., 0.));
        assert_eq!(metrics(10., 900., 450., 20.), (5., 10., 10.));
    }
}
