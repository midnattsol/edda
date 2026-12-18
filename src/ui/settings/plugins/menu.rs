use super::*;
use ds::space;
use gpui::{InteractiveElement, MouseButton, Stateful, anchored, deferred, point};

pub(super) fn close(app: &mut EddaApp, cx: &mut Context<EddaApp>) {
    if let Some(st) = app.settings_overlay.as_mut() {
        st.plugins_ui.menu = None;
        cx.notify();
    }
}

pub(super) fn item(
    id: SharedString,
    label: impl Into<SharedString>,
    tone: ButtonTone,
    t: Theme,
) -> Stateful<Div> {
    ds::menu_row(
        0,
        id,
        true,
        matches!(tone, ButtonTone::Danger | ButtonTone::Warning),
        t,
    )
    .child(label.into())
}

pub(super) fn trigger(
    key: String,
    items: Div,
    ui: &PluginsUiState,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let active = ui.menu.as_ref() == Some(&key);
    let id = SharedString::from(format!("plugin-more-{key}"));
    let button = ds::button::quiet_action(id, t)
        .text_size(text::heading())
        .child("⋯")
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(cx.listener(move |app, _, window, cx| {
            window.focus(&app.focus, cx);
            if let Some(st) = app.settings_overlay.as_mut() {
                st.plugins_ui.focused_setting = None;
                st.plugins_ui.menu = (!active).then(|| key.clone());
                cx.notify();
            }
        }));
    let mut anchor = div().relative().flex_shrink_0().child(button);
    if active {
        let menu = ds::popover_shell("plugin-actions", t)
            .w(px(206.))
            .px(space::xs())
            .on_mouse_down_out(cx.listener(|app, _, _, cx| close(app, cx)))
            .child(items);
        anchor = anchor.child(
            deferred(
                anchored()
                    .offset(point(px(-174.), px(2.)))
                    .snap_to_window_with_margin(space::md())
                    .child(menu),
            )
            .with_priority(2),
        );
    }
    anchor
}

pub(super) fn legacy(
    index: usize,
    path: &std::path::Path,
    ui: &PluginsUiState,
    en: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let key = format!("legacy-{index}");
    let mut items = div().flex().flex_col();
    if ui.menu.as_ref() == Some(&key) {
        let file = path.to_owned();
        let text = path.display().to_string();
        items = items
            .child(
                ds::menu_row(0, "plugin-reveal", true, false, t)
                    .child(if en {
                        "Show in folder"
                    } else {
                        "Mostrar en carpeta"
                    })
                    .on_click(cx.listener(move |app, _, _, cx| {
                        close(app, cx);
                        cx.reveal_path(&file);
                    })),
            )
            .child(
                ds::menu_row(1, "plugin-copy", true, false, t)
                    .child(if en { "Copy path" } else { "Copiar ruta" })
                    .on_click(cx.listener(move |app, _, _, cx| {
                        close(app, cx);
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(text.clone()));
                    })),
            );
    }
    trigger(key, items, ui, t, cx)
}
