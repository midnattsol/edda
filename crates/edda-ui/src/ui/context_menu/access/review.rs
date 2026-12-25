use super::*;
use crate::ui::ds::{ButtonTone, radius, text};
use gpui::{FontWeight, prelude::FluentBuilder};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Preset(InputAccess),
    Custom,
    Read(ReadAccess),
    Text,
    ControlKeys,
    Split,
    Confirm,
    Expiry(Option<u64>),
}

impl AccessEditor {
    fn change(&mut self, option: Change) {
        let draft = &mut self.draft;
        match option {
            Change::Preset(input) => {
                *draft = PaneAccess {
                    input,
                    agent: draft.agent,
                    ttl: draft.ttl,
                    ..Default::default()
                };
                self.custom = false;
            }
            Change::Custom => self.custom = true,
            Change::Read(read) => draft.read = read,
            Change::Text => {
                draft.input = if draft.input == InputAccess::None {
                    InputAccess::Text
                } else {
                    InputAccess::None
                }
            }
            Change::ControlKeys if draft.input != InputAccess::None => {
                draft.input = if draft.input == InputAccess::Full {
                    InputAccess::Text
                } else {
                    InputAccess::Full
                }
            }
            Change::ControlKeys => {}
            Change::Split => draft.split = !draft.split,
            Change::Confirm => draft.confirm = !draft.confirm,
            Change::Expiry(ttl) => draft.ttl = ttl,
        }
        draft.confirm &= draft.scope().allows_write();
    }
}

fn caption(title: &'static str, t: Theme) -> Div {
    div()
        .flex_shrink_0()
        .pt(space::xs())
        .text_size(text::base())
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(t.muted_hsla())
        .child(title)
}

fn options() -> Div {
    div().flex_shrink_0().flex().flex_wrap().gap(space::xs())
}

pub(super) fn permissions(
    app: &EddaApp,
    editor: &AccessEditor,
    compact: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = strings(app.language());
    let draft = editor.draft;
    let control = &app.config.control;
    let read = control.allow_read != ControlScope::None;
    let write = control.allow_send != ControlScope::None;
    let writable = draft.input != InputAccess::None;
    let rows = ds::surface::MenuRows::default();
    let group = |title: Option<&'static str>,
                 choices: &[(&'static str, &'static str, bool, bool, Change)]| {
        let index = rows.next();
        let mut buttons = options();
        for &(id, title, selected, enabled, change) in choices {
            let toggle = matches!(
                change,
                Change::Text | Change::ControlKeys | Change::Split | Change::Confirm
            );
            let fg = if selected {
                t.fg_hsla()
            } else {
                t.muted_hsla()
            };
            let mut row = ds::button::quiet_action(id, t)
                .h(px(if compact { 28. } else { 32. }))
                .gap(space::xs())
                .flex_grow(1.)
                .justify_center()
                .text_color(fg)
                .bg(t.bg_hsla().opacity(0.35))
                .border_color(t.border_hsla())
                .when(selected, |row| {
                    row.border_color(t.accent_hsla().opacity(0.55))
                        .bg(t.accent_hsla().opacity(0.15))
                })
                .when(toggle, |row| {
                    row.child(
                        div()
                            .size(px(14.))
                            .rounded(radius::xs())
                            .flex()
                            .items_center()
                            .justify_center()
                            .border_1()
                            .border_color(if selected {
                                t.accent_hsla()
                            } else {
                                t.muted_hsla()
                            })
                            .when(selected, |mark| {
                                mark.child(ds::controls::check_mark(t.accent_hsla()))
                            }),
                    )
                })
                .child(title);
            if enabled {
                row = row
                    .tab_index(index)
                    .focus(move |style| style.border_color(t.fg_hsla()))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(editor) = app.editor_mut() {
                            editor.change(change);
                            cx.notify();
                        }
                    }));
            } else {
                let reason = match change {
                    Change::ControlKeys if write => s.access_needs_text,
                    Change::Confirm if write => s.access_needs_write,
                    _ => s.access_blocked,
                };
                row = row
                    .cursor_default()
                    .opacity(0.45)
                    .tooltip(ds::tooltip(reason, t));
            }
            buttons = buttons.child(row);
        }
        div()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .gap(space::xs())
            .when_some(title, |section, title| section.child(caption(title, t)))
            .child(buttons)
    };

    // A scroll child and its controls share one tab index, so Tab/arrow
    // navigation can bring a whole row back into view.
    let mut body = div()
        .flex()
        .flex_col()
        .gap(if compact {
            space::xs()
        } else if editor.custom {
            space::sm()
        } else {
            space::md()
        })
        .child(group(
            (!compact).then_some(s.access_permissions),
            &[
                (
                    "ctx-ai-ro",
                    s.ctx_access_ro,
                    !editor.custom && !writable,
                    read,
                    Change::Preset(InputAccess::None),
                ),
                (
                    "ctx-ai-rw",
                    s.ctx_access_rw,
                    !editor.custom && writable,
                    read && write,
                    Change::Preset(InputAccess::Full),
                ),
                (
                    "access-custom",
                    s.access_edit,
                    editor.custom,
                    true,
                    Change::Custom,
                ),
            ],
        ));
    if editor.custom {
        body = body
            .child(group(
                Some(s.access_read),
                &[
                    (
                        "access-no-read",
                        s.access_read_none,
                        draft.read == ReadAccess::None,
                        true,
                        Change::Read(ReadAccess::None),
                    ),
                    (
                        "access-screen",
                        s.access_screen,
                        draft.read == ReadAccess::Screen,
                        read,
                        Change::Read(ReadAccess::Screen),
                    ),
                    (
                        "access-history",
                        s.access_history,
                        draft.read == ReadAccess::History,
                        read,
                        Change::Read(ReadAccess::History),
                    ),
                ],
            ))
            .child(group(
                None,
                &[
                    ("access-text", s.access_text, writable, write, Change::Text),
                    (
                        "access-keys",
                        s.access_commands,
                        draft.input == InputAccess::Full,
                        write && writable,
                        Change::ControlKeys,
                    ),
                ],
            ))
            .child(group(
                None,
                &[
                    (
                        "access-split",
                        s.access_split,
                        draft.split,
                        write && control.allow_spawn,
                        Change::Split,
                    ),
                    (
                        "access-confirm",
                        s.access_confirm,
                        draft.confirm,
                        draft.scope().allows_write(),
                        Change::Confirm,
                    ),
                ],
            ));
    } else if !compact {
        rows.next();
        body = body.child(
            div()
                .flex_shrink_0()
                .text_size(text::md())
                .text_color(if writable {
                    t.warning_hsla()
                } else {
                    t.muted_hsla()
                })
                .child(if writable {
                    s.access_write_hint
                } else {
                    s.access_read_hint
                }),
        );
    }
    let durations = [
        ("access-5", "5 min", Some(300)),
        ("access-15", "15 min", Some(900)),
        ("access-60", "60 min", Some(3600)),
        ("access-permanent", s.access_unlimited, None),
    ]
    .map(|(key, title, ttl)| (key, title, draft.ttl == ttl, true, Change::Expiry(ttl)));
    body = body.child(group((!compact).then_some(s.access_duration), &durations));
    if let Some(client) = editor.chosen() {
        let hint = if client.terminal {
            Some(s.access_local_hint)
        } else if client.fp.is_none() {
            Some(s.access_all_hint)
        } else if compact && !editor.custom {
            Some(if writable {
                s.access_write_hint
            } else {
                s.access_read_hint
            })
        } else {
            None
        };
        if let Some(hint) = hint {
            body = body.child(
                div()
                    .flex_shrink_0()
                    .text_size(text::base())
                    .text_color(if client.fp.is_none() {
                        t.warning_hsla()
                    } else {
                        t.muted_hsla()
                    })
                    .child(hint),
            );
        }
    }
    editor
        .permissions_scroll
        .render("access-permissions", body, t)
        .min_w_0()
}

pub(super) fn footer(
    panel: Stateful<Div>,
    app: &EddaApp,
    editor: &AccessEditor,
    compact: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let s = strings(app.language());
    let draft = editor.draft;
    let valid = editor.chosen().is_some() && allowed(draft, &app.config.control);
    let all = editor.chosen().is_some_and(|c| c.fp.is_none());
    let writable = draft.input != InputAccess::None;
    let note = if editor.chosen().is_none() {
        s.access_select_hint.to_owned()
    } else if draft.scope() == CapabilityScope::None {
        s.access_custom_hint.to_owned()
    } else if !valid {
        s.access_blocked.to_owned()
    } else {
        let scope = if editor.custom {
            s.access_scope_custom
        } else if writable {
            s.ctx_access_rw
        } else {
            s.ctx_access_ro
        };
        let ttl = draft.ttl.map_or_else(
            || s.access_unlimited.to_owned(),
            |ttl| format!("{} min", ttl / 60),
        );
        let target = format!("{} #{}", s.pane_label, editor.id.0);
        let recipient = editor.recipient(draft.agent, s).unwrap_or_default();
        format!(
            "{target} · {} {recipient} · {scope} · {ttl}",
            s.access_share_with
        )
    };
    let note = div()
        .flex_shrink_0()
        .when(editor.current.is_some() && !compact, |row| {
            row.min_h(px(38.))
        })
        .text_size(if compact { text::sm() } else { text::base() })
        .text_color(if all || (!valid && editor.chosen().is_some()) {
            t.warning_hsla()
        } else {
            t.fg_hsla()
        })
        .child(
            div()
                .id("access-summary")
                .truncate()
                .tooltip(ds::tooltip(note.clone(), t))
                .child(note),
        )
        .when_some(
            editor
                .current
                .filter(|old| valid && old.agent != draft.agent),
            |row, old| {
                let warning = format!(
                    "{} {}",
                    s.access_replaces,
                    editor
                        .recipient(old.agent, s)
                        .unwrap_or_else(|| client_name(app, old.agent, s))
                );
                row.child(
                    div()
                        .id("access-replace")
                        .truncate()
                        .tooltip(ds::tooltip(warning.clone(), t))
                        .text_color(t.warning_hsla())
                        .child(warning),
                )
            },
        );
    let cancel = ds::action_button("access-cancel", s.btn_cancel, ButtonTone::Neutral, t)
        .tab_index(101)
        .focus(move |st| st.border_color(t.fg_hsla()))
        .on_click(cx.listener(|app, _, window, cx| app.close_access(window, cx)));
    let mut apply = ds::action_button(
        "access-apply",
        if all {
            s.access_all_confirm
        } else {
            s.access_apply
        },
        if all {
            ButtonTone::Warning
        } else {
            ButtonTone::Accent
        },
        t,
    )
    .min_w(px(136.))
    .justify_center();
    if valid {
        apply = apply
            .tab_index(102)
            .focus(move |st| st.border_color(t.fg_hsla()))
            .on_click(cx.listener(|app, _, window, cx| app.apply_access(false, window, cx)));
    } else {
        apply = apply.cursor_default().opacity(0.4);
    }
    panel.child(ds::surface::divider(t)).child(note).child(
        div()
            .flex_shrink_0()
            .flex()
            .gap(space::md())
            .items_center()
            .justify_end()
            .when(editor.current.is_some(), |row| {
                row.child(
                    ds::compact_button("access-revoke", s.access_revoke, ButtonTone::Danger, t)
                        .tab_index(100)
                        .focus(move |st| st.border_color(t.fg_hsla()))
                        .on_click(
                            cx.listener(|app, _, window, cx| app.apply_access(true, window, cx)),
                        ),
                )
            })
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(text::xs())
                    .text_color(t.muted_hsla())
                    .child(if valid {
                        s.access_shortcut
                    } else {
                        s.access_keys_hint
                    }),
            )
            .child(cancel)
            .child(apply),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> ControlConfig {
        ControlConfig {
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn presets_keep_the_recipient_and_selected_expiry() {
        let control = config();
        let fp = ProcessFingerprint::new(515, 121);
        let mut editor = AccessEditor::new(
            PaneId(42),
            Some(PaneAccess {
                agent: Some(fp),
                ..Default::default()
            }),
            &control,
        );
        assert_eq!(editor.draft.ttl, Some(900));
        for ttl in [Some(300), Some(3600), None, Some(900)] {
            editor.change(Change::Expiry(ttl));
            editor.change(Change::Preset(InputAccess::Full));
            assert_eq!(editor.draft.scope(), CapabilityScope::ReadWrite);
            editor.change(Change::Custom);
            editor.change(Change::Split);
            editor.change(Change::Confirm);
            assert!(editor.custom && editor.draft.confirm && editor.draft.split);
            editor.change(Change::Preset(InputAccess::None));
            assert!(!editor.custom && !editor.draft.confirm && !editor.draft.split);
            assert_eq!(editor.draft.scope(), CapabilityScope::ReadOnly);
            assert_eq!(editor.draft.agent, Some(fp));
            assert_eq!(editor.draft.ttl, ttl);
        }
    }

    #[test]
    fn editing_preserves_independent_read_input_and_split_settings() {
        let control = config();
        let mut editor = AccessEditor::new(PaneId(42), None, &control);
        assert_eq!(editor.draft.scope(), CapabilityScope::ReadOnly);
        assert!(editor.chosen().is_none());
        editor.change(Change::Custom);
        editor.change(Change::Read(ReadAccess::None));
        assert!(!allowed(editor.draft, &control));
        editor.change(Change::Text);
        assert!(allowed(editor.draft, &control));
        assert_eq!(editor.draft.input, InputAccess::Text);
        editor.change(Change::ControlKeys);
        assert_eq!(editor.draft.input, InputAccess::Full);
        editor.change(Change::Confirm);
        editor.change(Change::Split);
        editor.change(Change::Text);
        assert!(editor.draft.confirm);
        editor.change(Change::Split);
        assert!(!editor.draft.confirm);
        assert_eq!(editor.draft.scope(), CapabilityScope::None);
        editor.change(Change::Read(ReadAccess::Screen));
        assert!(allowed(editor.draft, &control));
        assert_eq!(editor.draft.input, InputAccess::None);
    }

    #[test]
    fn global_limits_apply_at_open_and_at_confirmation() {
        let mut control = config();
        let mut editor = AccessEditor::new(PaneId(2), None, &control);
        editor.change(Change::Preset(InputAccess::Full));
        control.allow_send = ControlScope::None;
        assert!(!allowed(editor.draft, &control));
        let limited = AccessEditor::new(PaneId(2), Some(editor.draft), &control);
        assert_eq!(limited.draft.input, InputAccess::None);
        assert!(allowed(limited.draft, &control));
        control.allow_read = ControlScope::None;
        assert!(!allowed(limited.draft, &control));
        let none = AccessEditor::new(PaneId(2), None, &control);
        assert!(none.custom);
        assert_eq!(none.draft.scope(), CapabilityScope::None);
        control.allow_send = ControlScope::Shared;
        control.allow_spawn = false;
        editor.change(Change::Read(ReadAccess::None));
        assert!(allowed(editor.draft, &control));
        editor.change(Change::Split);
        assert!(!allowed(editor.draft, &control));
        assert!(!allowed(editor.draft, &ControlConfig::default()));
    }
}
