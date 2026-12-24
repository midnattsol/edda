use super::*;
use crate::app::pane_access::{InputAccess, PaneAccess, ReadAccess};
use crate::i18n::{UiStrings, strings};
use edda::identity::ProcessFingerprint;
use tieline::CapabilityScope;

pub(super) fn label(app: &EddaApp, id: PaneId, s: &UiStrings) -> &'static str {
    let scope = app.pane_grant_scope(id);
    if scope == CapabilityScope::None {
        return s.ctx_access_off;
    }
    if !app.pane_policies.contains_key(&id)
        && !app.pane_owners.contains_key(&id)
        && app.config.control.allow_read != crate::config::ControlScope::All
    {
        return s.access_custom;
    }
    if app.pane_policies.get(&id).is_some_and(|p| {
        p.access.read != ReadAccess::History
            || p.access.input == InputAccess::Text
            || p.access.split
            || p.access.confirm
    }) {
        return s.access_custom;
    }
    if scope.allows_write() {
        s.ctx_access_rw
    } else {
        s.ctx_access_ro
    }
}

fn read_label(read: ReadAccess, s: &UiStrings) -> &'static str {
    match read {
        ReadAccess::None => s.ctx_access_off,
        ReadAccess::Screen => s.access_screen,
        ReadAccess::History => s.access_history,
    }
}
fn client_name(app: &EddaApp, fp: Option<ProcessFingerprint>, s: &UiStrings) -> String {
    match fp {
        None => s.access_all.to_owned(),
        Some(fp) => {
            let name = app
                .control_peers
                .iter()
                .find(|(peer, _)| *peer == fp)
                .map(|(_, name)| name.as_str())
                .unwrap_or("PID");
            format!("{} · {}", name.chars().take(16).collect::<String>(), fp.pid)
        }
    }
}

pub(crate) fn tooltip(app: &EddaApp, id: PaneId) -> String {
    let s = strings(app.language());
    let mut lines = vec![format!("{} · {}", s.ctx_ai_access, label(app, id, s))];
    if let Some(policy) = app.pane_policies.get(&id) {
        let options = policy.access;
        lines.push(client_name(app, options.agent, s));
        lines.push(format!(
            "{} · {}",
            s.access_read,
            read_label(options.read, s)
        ));
        match options.input {
            InputAccess::None => {}
            InputAccess::Text => lines.push(s.access_text.to_owned()),
            InputAccess::Full => lines.push(s.access_commands.to_owned()),
        }
        if options.split {
            lines.push(s.access_split.to_owned());
        }
        if options.confirm {
            lines.push(s.access_confirm.to_owned());
        }
        lines.push(match policy.expires {
            Some(end) if end <= tieline::unix_now_secs() => s.access_expired.into(),
            Some(end) => format!(
                "{} min",
                end.saturating_sub(tieline::unix_now_secs()).div_ceil(60)
            ),
            None => s.access_unlimited.to_owned(),
        });
    } else {
        lines.push(app.pane_owner_name(id).unwrap_or(s.access_all).to_owned());

        lines.push(s.access_unlimited.to_owned());
    }
    lines.join("\n")
}

fn next_duration(ttl: Option<u64>) -> Option<u64> {
    match ttl {
        Some(300) => Some(900),
        Some(900) => Some(3600),
        Some(3600) => None,
        _ => Some(300),
    }
}

pub(super) fn render(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    id: PaneId,
    focus: Option<&FocusHandle>,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let s = strings(app.language());
    let rows = ds::surface::MenuRows::default();
    let mut draft = app
        .context_menu
        .as_ref()
        .and_then(|m| m.access_draft)
        .unwrap_or_else(|| app.access_options(id));
    let active = app.pane_grant_scope(id) != CapabilityScope::None;
    let control = &app.config.control;
    let read = control.allow_read != crate::config::ControlScope::None;
    let write = control.allow_send != crate::config::ControlScope::None;
    let checked = |on| if on { "✓" } else { "" };
    let mut first = true;
    let mut option =
        |key: &'static str, title: &'static str, value: String, enabled: bool, next: PaneAccess| {
            let mut row = ds::menu_row(rows.next(), key, enabled, false, t)
                .child(div().flex_shrink_0().child(title))
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_color(t.muted_hsla())
                        .child(value),
                );
            if enabled {
                if first && let Some(handle) = focus {
                    row = row.track_focus(handle);
                }
                first = false;
                row = row.on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(menu) = this.context_menu.as_mut() {
                        menu.access_draft = Some(next);
                    }
                    cx.notify();
                }));
            }
            row
        };
    let selected = active
        || app
            .context_menu
            .as_ref()
            .is_some_and(|m| m.access_draft.is_some());
    if !selected || !read {
        draft.read = ReadAccess::None;
    }
    let preset = selected && draft.read == ReadAccess::History && !draft.split && !draft.confirm;
    let ro = PaneAccess {
        ttl: draft.ttl,
        agent: draft.agent,
        ..Default::default()
    };
    let rw = PaneAccess {
        input: InputAccess::Full,
        ..ro
    };
    let writable = draft.input != InputAccess::None;
    let input = if writable {
        InputAccess::None
    } else {
        InputAccess::Text
    };
    let keys = if draft.input == InputAccess::Full {
        InputAccess::Text
    } else {
        InputAccess::Full
    };
    let duration = draft.ttl.map_or_else(
        || s.access_unlimited.to_owned(),
        |ttl| format!("{} min", ttl / 60),
    );
    let mut peers = app.control_peers.iter().map(|(fp, _)| *fp);
    let agent = match draft.agent {
        None => peers.next(),
        Some(current) => peers.find(|fp| *fp == current).and_then(|_| peers.next()),
    };
    popup = popup
        .child(option(
            "ctx-ai-ro",
            s.ctx_access_ro,
            checked(preset && !writable).into(),
            read,
            ro,
        ))
        .child(option(
            "ctx-ai-rw",
            s.ctx_access_rw,
            checked(preset && draft.input == InputAccess::Full).into(),
            read && write,
            rw,
        ))
        .child(rows.separator(t))
        .child(option(
            "access-history",
            s.access_read,
            format!("{}  ↻", read_label(draft.read, s)),
            read,
            PaneAccess {
                read: draft.read.next(),
                ..draft
            },
        ))
        .child(option(
            "access-text",
            s.access_text,
            checked(writable).into(),
            write,
            PaneAccess {
                input,
                confirm: draft.confirm && draft.split,
                ..draft
            },
        ))
        .child(option(
            "access-keys",
            s.access_commands,
            checked(draft.input == InputAccess::Full).into(),
            write && writable,
            PaneAccess {
                input: keys,
                ..draft
            },
        ))
        .child(option(
            "access-split",
            s.access_split,
            checked(draft.split).into(),
            write && control.allow_spawn,
            PaneAccess {
                split: !draft.split,
                confirm: draft.confirm && writable,
                ..draft
            },
        ))
        .child(option(
            "access-confirm",
            s.access_confirm,
            checked(draft.confirm).into(),
            draft.scope().allows_write(),
            PaneAccess {
                confirm: !draft.confirm,
                ..draft
            },
        ))
        .child(rows.separator(t))
        .child(option(
            "access-duration",
            s.access_duration,
            format!("{duration}  ↻"),
            true,
            PaneAccess {
                ttl: next_duration(draft.ttl),
                ..draft
            },
        ))
        .child(option(
            "access-agent",
            s.access_agent,
            if agent == draft.agent {
                client_name(app, draft.agent, s)
            } else {
                format!("{}  ↻", client_name(app, draft.agent, s))
            },
            agent != draft.agent,
            PaneAccess { agent, ..draft },
        ))
        .child(rows.separator(t));
    let enabled = draft.scope() != CapabilityScope::None
        && (!draft.scope().allows_write() || write)
        && (!draft.split || control.allow_spawn);
    for (key, title, danger, allowed, scope) in [
        (
            "access-apply",
            if enabled || draft.scope() == CapabilityScope::None {
                s.access_apply
            } else {
                s.access_blocked
            },
            false,
            enabled,
            draft.scope(),
        ),
        (
            "ctx-ai-off",
            if active {
                s.access_revoke
            } else {
                s.ctx_access_off
            },
            active,
            active,
            CapabilityScope::None,
        ),
    ] {
        popup = popup.child(menu_item(
            rows.next(),
            MenuEntry {
                id: key,
                label: title.into(),
                shortcut: if !selected && key == "ctx-ai-off" {
                    "✓".to_owned()
                } else {
                    String::new()
                },
                enabled: allowed,
                danger,
                auto_notify: true,
            },
            app.font_family.clone(),
            t,
            cx,
            Box::new(move |this, _, cx| this.set_pane_access(id, scope, draft, cx)),
        ));
    }
    popup
}

#[test]
fn duration_defaults_to_fifteen_and_cycles_through_explicit_unlimited() {
    let mut ttl = PaneAccess::default().ttl;
    for expected in [Some(3600), None, Some(300), Some(900)] {
        ttl = next_duration(ttl);
        assert_eq!(ttl, expected);
    }
}
