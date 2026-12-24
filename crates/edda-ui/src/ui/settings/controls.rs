//! Connect shared form controls to Settings state and keyboard navigation.

use gpui::{
    AnyElement, Context, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, deferred, div, px,
};

use crate::app::EddaApp;

use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::space;

use super::SettingsDropdown;

pub(super) fn quiet_action(id: impl Into<gpui::ElementId>, t: Theme) -> gpui::Stateful<gpui::Div> {
    ds::button::quiet_action(id, t).text_size(ds::text::xl())
}

pub(super) fn quiet_action_tone(
    id: impl Into<gpui::ElementId>,
    tone: gpui::Hsla,
) -> gpui::Stateful<gpui::Div> {
    ds::button::quiet_action_tone(id, tone).text_size(ds::text::xl())
}

pub(super) struct DropdownIds {
    pub(super) row: isize,
    pub(super) trigger_id: &'static str,
    pub(super) menu_id: &'static str,
}

pub(super) use crate::ui::ds::controls::{
    checkbox, dropdown_option, plain_label, row_shell, seg_btn, seg_group,
};
pub(super) fn dropdown_control(
    DropdownIds {
        row,
        trigger_id,
        menu_id,
    }: DropdownIds,
    state: &super::SettingsOverlayState,
    kind: SettingsDropdown,
    trigger_content: AnyElement,
    menu_items: Vec<AnyElement>,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> AnyElement {
    let open = state.open_dropdown == Some(kind);
    let mut root = div()
        .relative()
        .flex_shrink_0()
        .child(ds::controls::dropdown(
            row,
            trigger_id,
            trigger_content,
            open,
            t,
            cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.open_settings_dropdown(kind, cx);
            }),
        ));
    if open {
        const MENU_WIDTH: f32 = 224.;
        let mut menu = ds::popover_shell(menu_id, t)
            .w(px(MENU_WIDTH))
            .max_h(px(256.))
            .overflow_y_scroll()
            .track_scroll(&state.option_scroll)
            .p(space::xs())
            .gap(space::xxs());
        for (idx, content) in menu_items.into_iter().enumerate() {
            let highlighted = idx == state.highlighted;
            menu = menu.child(
                ds::picker::row((menu_id, idx))
                    .flex_shrink_0()
                    .h(px(28.))
                    .bg(if highlighted {
                        t.row_selected_hsla()
                    } else {
                        ds::backdrop::transparent()
                    })
                    .hover(move |s| s.bg(t.row_selected_hsla()))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.choose_settings_option(kind, idx, window, cx);
                        }),
                    )
                    .child(content),
            );
        }
        root = root.child(
            deferred(
                gpui::anchored()
                    .offset(gpui::point(
                        px(ds::controls::DROPDOWN_WIDTH - MENU_WIDTH),
                        px(4.),
                    ))
                    .snap_to_window_with_margin(space::md())
                    .child(ds::surface::fade_in(menu_id, menu)),
            )
            .with_priority(1),
        );
    }
    root.into_any_element()
}
