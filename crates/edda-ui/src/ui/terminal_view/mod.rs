//! Recursive GPUI split-tree terminal renderer.

mod canvas;
mod decor;
mod images;
pub(crate) use images::TerminalImages;
mod lines;
mod pane;

pub use canvas::{TerminalRenderCaches, build_line_text_and_runs};

use gpui::{
    AnyElement, Context, CursorStyle, InteractiveElement, IntoElement, MouseButton, ParentElement,
    Styled, div, px, relative,
};

use crate::app::{EddaApp, SplitDragState};
use crate::pane::{PaneId, PaneNode, SplitAxis};
use crate::theme::Theme;

use pane::render_terminal_pane;

pub fn render_pane_node(
    app: &EddaApp,
    node: &PaneNode,
    focused_pane: PaneId,
    multiple_panes: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> AnyElement {
    match node {
        PaneNode::Leaf(pane_id) => render_terminal_pane(
            app,
            *pane_id,
            *pane_id == focused_pane,
            multiple_panes,
            t,
            cx,
        )
        .into_any_element(),
        PaneNode::Split {
            id: split_id,
            axis,
            ratio,
            first,
            second,
        } => {
            let is_horiz = *axis == SplitAxis::Horizontal;
            let sid = *split_id;
            let ax = *axis;
            let r1 = (*ratio).clamp(0.15, 0.85);
            let r2 = 1.0 - r1;

            let first_wrap = if is_horiz {
                div()
                    .w(relative(r1))
                    .h_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .child(render_pane_node(
                        app,
                        first,
                        focused_pane,
                        multiple_panes,
                        t,
                        cx,
                    ))
            } else {
                div()
                    .h(relative(r1))
                    .w_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .child(render_pane_node(
                        app,
                        first,
                        focused_pane,
                        multiple_panes,
                        t,
                        cx,
                    ))
            };

            let second_wrap = if is_horiz {
                div()
                    .w(relative(r2))
                    .h_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .child(render_pane_node(
                        app,
                        second,
                        focused_pane,
                        multiple_panes,
                        t,
                        cx,
                    ))
            } else {
                div()
                    .h(relative(r2))
                    .w_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .child(render_pane_node(
                        app,
                        second,
                        focused_pane,
                        multiple_panes,
                        t,
                        cx,
                    ))
            };

            // Draggable split divider (5px hit area with crisp 1px center line)
            let div_bg = t.bg_hsla().opacity(app.window_opacity());
            let divider = if is_horiz {
                div()
                    .id(("edda-split-div", sid.0))
                    .w(px(5.0))
                    .h_full()
                    .flex_shrink_0()
                    .bg(div_bg)
                    .flex()
                    .justify_center()
                    .cursor(CursorStyle::ResizeLeftRight)
                    .hover(move |s| s.bg(t.accent_hsla().opacity(0.25)))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, _| {
                            this.split_drag = Some(SplitDragState {
                                split_id: sid,
                                axis: ax,
                            });
                        }),
                    )
                    .child(div().w(px(1.0)).h_full().bg(t.border_hsla()))
            } else {
                div()
                    .id(("edda-split-div", sid.0))
                    .h(px(5.0))
                    .w_full()
                    .flex_shrink_0()
                    .bg(div_bg)
                    .flex()
                    .items_center()
                    .cursor(CursorStyle::ResizeUpDown)
                    .hover(move |s| s.bg(t.accent_hsla().opacity(0.25)))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, _| {
                            this.split_drag = Some(SplitDragState {
                                split_id: sid,
                                axis: ax,
                            });
                        }),
                    )
                    .child(div().h(px(1.0)).w_full().bg(t.border_hsla()))
            };

            let container = if is_horiz {
                div()
                    .flex_1()
                    .w_full()
                    .h_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .flex_row()
            } else {
                div()
                    .flex_1()
                    .w_full()
                    .h_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .flex_col()
            };

            container
                .child(first_wrap)
                .child(divider)
                .child(second_wrap)
                .into_any_element()
        }
    }
}
