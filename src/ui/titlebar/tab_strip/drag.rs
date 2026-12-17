use super::*;
// Preview and release use the same fixed hit areas, even while labels move.
pub(super) fn strip_target(view: &TitlebarView, x: gpui::Pixels) -> Option<TabDrop> {
    let x = x - view.tab_scroll.offset().x;
    let tabs = &view.snapshot.tabs;
    for slot in &view.rendered_slots {
        match *slot {
            RenderedStripSlot::GroupControl {
                child_idx,
                gid,
                first_tab_idx,
                ..
            } => {
                let bounds = view.tab_scroll.bounds_for_item(child_idx)?;
                if x < bounds.left() {
                    return Some(TabDrop::Gap(first_tab_idx));
                }
                if x < bounds.right() {
                    let count = tabs[first_tab_idx..]
                        .iter()
                        .take_while(|t| t.group_id == Some(gid))
                        .count();
                    return Some(TabDrop::After(first_tab_idx + count.saturating_sub(1)));
                }
            }
            RenderedStripSlot::Tab {
                child_idx,
                tab_idx,
                in_group,
            } => {
                let bounds = view.tab_scroll.bounds_for_item(child_idx)?;
                if x < bounds.left() && !in_group {
                    return Some(TabDrop::Gap(tab_idx));
                }
                if x < bounds.center().x {
                    return Some(TabDrop::Before(tab_idx));
                }
                if x < bounds.right() {
                    return Some(TabDrop::After(tab_idx));
                }
            }
        }
    }
    if let Some(first_slot) = view.rendered_slots.first() {
        let first_idx = match *first_slot {
            RenderedStripSlot::GroupControl { first_tab_idx, .. }
            | RenderedStripSlot::Tab {
                tab_idx: first_tab_idx,
                ..
            } => first_tab_idx,
        };
        if let Some(bounds) = view.tab_scroll.bounds_for_item(match *first_slot {
            RenderedStripSlot::GroupControl { child_idx, .. }
            | RenderedStripSlot::Tab { child_idx, .. } => child_idx,
        }) && x < bounds.left()
        {
            return Some(TabDrop::Gap(first_idx));
        }
    }
    Some(TabDrop::Gap(tabs.len()))
}

pub(in crate::ui::titlebar) fn drag_space_for_titlebar(
    app: gpui::WeakEntity<EddaApp>,
    cx: &mut Context<TitlebarView>,
) -> Div {
    div()
        .flex_1()
        .min_w(ds::space::xl())
        .h_full()
        .window_control_area(WindowControlArea::Drag)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |_, event: &MouseDownEvent, window, cx| {
                cx.stop_propagation();
                // Windows handles HTCAPTION clicks and double clicks in DefWindowProc.
                if cfg!(windows) {
                    return;
                }
                let click_count = event.click_count;
                let pos = event.position;
                let _ = app.update(cx, |this, _| {
                    if click_count == 2 {
                        this.titlebar_drag_origin = None;
                        window.zoom_window();
                    } else if cfg!(target_os = "macos") {
                        // AppKit expects the original mouse-down event, before mouseMoved.
                        window.start_window_move();
                    } else {
                        this.titlebar_drag_origin = Some(pos);
                    }
                });
            }),
        )
}

pub(crate) fn drag_space(cx: &mut Context<EddaApp>) -> Div {
    div()
        .flex_1()
        .min_w(ds::space::xl())
        .h_full()
        .window_control_area(WindowControlArea::Drag)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, event: &MouseDownEvent, window, cx| {
                cx.stop_propagation();
                // Windows handles HTCAPTION clicks and double clicks in DefWindowProc.
                if cfg!(windows) {
                    return;
                }
                if event.click_count == 2 {
                    this.titlebar_drag_origin = None;
                    window.zoom_window();
                } else if cfg!(target_os = "macos") {
                    // AppKit expects the original mouse-down event, before mouseMoved.
                    window.start_window_move();
                } else {
                    this.titlebar_drag_origin = Some(event.position);
                }
            }),
        )
}
