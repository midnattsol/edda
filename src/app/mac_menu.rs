//! Native AppKit menu bar. Window actions follow GPUI focus and share terminal commands.
use gpui::{
    App, Context, Div, InteractiveElement, KeyBinding, Menu, MenuItem, Stateful, SystemMenuType,
    actions,
};

use super::{EddaApp, shortcuts::ShortcutAction};
use crate::i18n::{Language, strings};

actions!(
    edda,
    [
        Settings,
        Hide,
        HideOthers,
        ShowAll,
        Quit,
        NewWindow,
        NewTab,
        ReopenTab,
        ClosePane,
        CloseWindow,
        Copy,
        Paste,
        Find,
        Palette,
        SplitRight,
        SplitDown,
        ToggleZoom,
        FullScreen,
        Minimize,
        ZoomWindow,
        NextTab,
        PreviousTab
    ]
);

fn menus(lang: Language) -> Vec<Menu> {
    use MenuItem as Item;
    let s = strings(lang);
    let label = |es: &'static str, en: &'static str| if lang == Language::Es { es } else { en };
    vec![
        Menu::new("Edda").items([
            Item::action(label("Ajustes…", "Settings…"), Settings),
            Item::separator(),
            Item::os_submenu(label("Servicios", "Services"), SystemMenuType::Services),
            Item::separator(),
            Item::action(label("Ocultar Edda", "Hide Edda"), Hide),
            Item::action(label("Ocultar otras", "Hide Others"), HideOthers),
            Item::action(label("Mostrar todo", "Show All"), ShowAll),
            Item::separator(),
            Item::action(label("Salir de Edda", "Quit Edda"), Quit),
        ]),
        Menu::new(label("Archivo", "File")).items([
            Item::action(label("Nueva ventana", "New Window"), NewWindow),
            Item::action(s.ctx_new_tab, NewTab),
            Item::action(
                label("Reabrir pestaña cerrada", "Reopen Closed Tab"),
                ReopenTab,
            ),
            Item::separator(),
            Item::action(s.ctx_close_pane, ClosePane),
            Item::action(label("Cerrar ventana", "Close Window"), CloseWindow),
        ]),
        Menu::new(label("Edición", "Edit")).items([
            Item::action(s.ctx_copy, Copy),
            Item::action(s.ctx_paste, Paste),
            Item::separator(),
            Item::action(s.ctx_search_scrollback, Find),
        ]),
        Menu::new(label("Visualización", "View")).items([
            Item::action(label("Paleta de comandos…", "Command Palette…"), Palette),
            Item::separator(),
            Item::action(s.ctx_split_right, SplitRight),
            Item::action(s.ctx_split_down, SplitDown),
            Item::action(s.ctx_zoom_pane, ToggleZoom),
            Item::separator(),
            Item::action(label("Pantalla completa", "Toggle Full Screen"), FullScreen),
        ]),
        // GPUI recognizes this exact name and attaches AppKit's window list.
        Menu::new("Window").items([
            Item::action(label("Minimizar", "Minimize"), Minimize),
            Item::action(label("Ampliar", "Zoom"), ZoomWindow),
            Item::separator(),
            Item::action(label("Pestaña anterior", "Previous Tab"), PreviousTab),
            Item::action(label("Pestaña siguiente", "Next Tab"), NextTab),
        ]),
    ]
}

pub(crate) fn refresh(language: Language, cx: &App) {
    cx.set_menus(menus(language));
}

pub(crate) fn install(language: Language, cx: &mut App) {
    // Defer window updates until the action's own window has been returned to the app.
    cx.on_action(|_: &Quit, cx| cx.defer(request_quit))
        .on_action(|_: &NewWindow, cx| cx.defer(crate::open_window))
        .on_action(|_: &Hide, cx| cx.hide())
        .on_action(|_: &HideOthers, cx| cx.hide_other_apps())
        .on_action(|_: &ShowAll, cx| cx.unhide_other_apps());
    cx.bind_keys(system_bindings());
    refresh(language, cx);
}

fn system_bindings() -> [KeyBinding; 6] {
    [
        KeyBinding::new("cmd-q", Quit, None),
        KeyBinding::new("cmd-h", Hide, None),
        KeyBinding::new("cmd-alt-h", HideOthers, None),
        KeyBinding::new("cmd-m", Minimize, None),
        KeyBinding::new("ctrl-cmd-f", FullScreen, None),
        KeyBinding::new("cmd-shift-w", CloseWindow, None),
    ]
}

fn request_quit(cx: &mut App) {
    // Use the ordinary close path for each window so running jobs still get a prompt.
    let windows = cx.windows();
    if windows.is_empty() {
        cx.quit();
        return;
    }
    for handle in windows {
        if let Some(window) = handle.downcast::<EddaApp>() {
            let _ = window.update(cx, |app, window, cx| {
                if app.prepare_window_close(window, cx) {
                    window.remove_window();
                } else {
                    window.activate_window();
                }
            });
        }
    }
}

pub(super) fn can_dispatch_settings(window_active: bool, has_pending_close: bool) -> bool {
    window_active && !has_pending_close
}

pub(super) fn can_dispatch_menu_action(window_active: bool, has_active_overlay: bool) -> bool {
    window_active && !has_active_overlay
}

pub(super) fn attach(
    root: Stateful<Div>,
    app: &EddaApp,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let root = root
        .on_action(|_: &Minimize, window, _| window.minimize_window())
        .on_action(|_: &ZoomWindow, window, _| window.zoom_window())
        .on_action(|_: &FullScreen, window, _| window.toggle_fullscreen())
        .on_action(cx.listener(|app, _: &CloseWindow, window, cx| {
            if app.prepare_window_close(window, cx) {
                window.remove_window();
            }
        }));
    if app.pending_close.is_some() {
        return root;
    }
    let root = root.on_action(cx.listener(|app, _: &Settings, window, cx| {
        if can_dispatch_settings(window.is_window_active(), app.pending_close.is_some()) {
            window.focus(&app.focus, cx);
            if app.settings_overlay.is_none() {
                app.toggle_settings(cx);
            }
        }
    }));
    // In particular, never route a paste intended for a dialog to the shell.
    if app.has_active_overlay() {
        return root;
    }
    macro_rules! command {
        ($name:ident) => {
            cx.listener(|app, _: &$name, window, cx| {
                // Menu dispatch can outlive the frame that registered it.
                if can_dispatch_menu_action(window.is_window_active(), app.has_active_overlay()) {
                    app.perform_shortcut(ShortcutAction::$name, window, cx);
                }
            })
        };
    }
    root.on_action(command!(NewTab))
        .on_action(command!(ClosePane))
        .on_action(command!(Copy))
        .on_action(command!(Paste))
        .on_action(command!(SplitRight))
        .on_action(command!(SplitDown))
        .on_action(command!(ToggleZoom))
        .on_action(command!(NextTab))
        .on_action(cx.listener(|app, _: &PreviousTab, window, cx| {
            if can_dispatch_menu_action(window.is_window_active(), app.has_active_overlay()) {
                app.perform_shortcut(ShortcutAction::PrevTab, window, cx);
            }
        }))
        .on_action(cx.listener(|app, _: &ReopenTab, window, cx| {
            if can_dispatch_menu_action(window.is_window_active(), app.has_active_overlay()) {
                app.reopen_closed_tab(window, cx);
            }
        }))
        .on_action(cx.listener(|app, _: &Find, window, cx| {
            if can_dispatch_menu_action(window.is_window_active(), app.has_active_overlay()) {
                app.open_search(cx);
            }
        }))
        .on_action(cx.listener(|app, _: &Palette, window, cx| {
            if can_dispatch_menu_action(window.is_window_active(), app.has_active_overlay()) {
                app.toggle_palette(false, cx);
            }
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_shortcuts_parse() {
        let _ = system_bindings();
    }

    #[test]
    fn native_menu_has_app_and_window_menus_in_both_languages() {
        for (lang, file) in [(Language::Es, "Archivo"), (Language::En, "File")] {
            let bar = menus(lang);
            assert_eq!(bar[0].name.as_ref(), "Edda");
            assert_eq!(bar[1].name.as_ref(), file);
            assert_eq!(bar.last().unwrap().name.as_ref(), "Window");
            assert!(bar.iter().all(|menu| !menu.items.is_empty()));
        }
    }

    #[test]
    fn modal_or_inactive_window_blocks_mac_menu_actions() {
        assert!(can_dispatch_menu_action(true, false));
        assert!(!can_dispatch_menu_action(false, false));
        assert!(!can_dispatch_menu_action(true, true));
        assert!(!can_dispatch_menu_action(false, true));

        assert!(can_dispatch_settings(true, false));
        assert!(!can_dispatch_settings(true, true));
        assert!(!can_dispatch_settings(false, false));
    }
}
