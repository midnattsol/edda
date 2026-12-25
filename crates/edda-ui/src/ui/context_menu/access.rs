//! The recipient list and the permission controls share one draft. Only an
//! explicit Apply changes the live grant.
use super::*;
use crate::app::pane_access::{InputAccess, PaneAccess, ReadAccess};
use crate::config::{ControlConfig, ControlScope};
use crate::i18n::{UiStrings, strings};
use crate::ui::text_input::{TextInput, TextInputOutcome};
use edda::identity::ProcessFingerprint;
use gpui::KeyDownEvent;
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
    if app
        .pane_policies
        .get(&id)
        .is_some_and(|p| is_custom(p.access))
    {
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

fn time_left(expires: Option<u64>, s: &UiStrings) -> String {
    let now = tieline::unix_now_secs();
    match expires {
        Some(end) if end <= now => s.access_expired.into(),
        Some(end) => format!("{} min", (end - now).div_ceil(60)),
        None => s.access_unlimited.to_owned(),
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
                .unwrap_or("");
            if name.is_empty() {
                format!("PID {}", fp.pid)
            } else {
                format!("{name} · PID {}", fp.pid)
            }
        }
    }
}

pub(crate) fn tooltip(app: &EddaApp, id: PaneId) -> String {
    let s = strings(app.language());
    let mut lines = vec![format!(
        "{} #{} · {}",
        s.pane_label,
        id.0,
        label(app, id, s)
    )];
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
        lines.push(time_left(policy.expires, s));
    } else {
        lines.push(app.pane_owner_name(id).unwrap_or(s.access_all).to_owned());

        lines.push(s.access_unlimited.to_owned());
    }
    lines.join("\n")
}

mod clients;
mod layout;
mod render;
mod review;
use clients::Client;
use layout::Layout;
pub(super) use render::render;

fn section_title(label: &'static str, t: Theme) -> Div {
    div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .text_size(ds::text::xl())
        .line_height(space::xxl())
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(t.fg_hsla())
        .child(label)
}

pub(super) struct AccessEditor {
    id: PaneId,
    target: String,
    current: Option<PaneAccess>,
    draft: PaneAccess,
    custom: bool,
    input: TextInput,
    clients: Vec<Client>,
    filtered: Vec<usize>,
    selected: Option<usize>,
    chosen: Option<usize>,
    loading: Option<gpui::Task<()>>,
    scroll: ds::scrollbar::ScrollArea,
    permissions_scroll: ds::scrollbar::ScrollArea,
}

fn is_custom(access: PaneAccess) -> bool {
    access.read != ReadAccess::History
        || access.input == InputAccess::Text
        || access.split
        || access.confirm
}

fn allowed(access: PaneAccess, control: &ControlConfig) -> bool {
    control.enabled
        && access.scope() != CapabilityScope::None
        && (access.read == ReadAccess::None || control.allow_read != ControlScope::None)
        && (!access.scope().allows_write() || control.allow_send != ControlScope::None)
        && (!access.split || control.allow_spawn)
}

impl AccessEditor {
    fn new(id: PaneId, current: Option<PaneAccess>, control: &ControlConfig) -> Self {
        let mut draft = current.unwrap_or_default();
        if control.allow_read == ControlScope::None {
            draft.read = ReadAccess::None;
        }
        if control.allow_send == ControlScope::None {
            draft.input = InputAccess::None;
        }
        draft.split &= control.allow_spawn && control.allow_send != ControlScope::None;
        draft.confirm &= draft.scope().allows_write();
        Self {
            id,
            target: String::new(),
            current,
            draft,
            custom: is_custom(draft),
            input: TextInput::default(),
            clients: Vec::new(),
            filtered: Vec::new(),
            selected: None,
            chosen: None,
            loading: None,
            scroll: Default::default(),
            permissions_scroll: Default::default(),
        }
    }

    fn chosen(&self) -> Option<&Client> {
        self.chosen.and_then(|index| self.clients.get(index))
    }

    fn choose(&mut self, index: usize) {
        let Some(pos) = self.filtered.iter().position(|&i| i == index) else {
            return;
        };
        let Some(client) = self.clients.get(index) else {
            return;
        };
        self.draft.agent = client.fp;
        self.chosen = Some(index);
        self.selected = Some(pos);
        self.scroll.handle.scroll_to_item(pos);
    }
}

impl EddaApp {
    fn editor_mut(&mut self) -> Option<&mut AccessEditor> {
        self.context_menu.as_mut()?.access.as_mut()
    }

    pub(crate) fn open_pane_access(
        &mut self,
        id: PaneId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.panes.contains_key(&id) {
            return;
        }
        if !self.config.control.enabled {
            self.show_toast(strings(self.language()).access_disabled.to_owned(), cx);
            return;
        }
        if self.control_socket_path().is_none() {
            self.show_toast(strings(self.language()).access_unavailable.to_owned(), cx);
            return;
        }
        let current =
            (self.pane_grant_scope(id) != CapabilityScope::None).then(|| self.access_options(id));
        let mut menu = ContextMenuState::new(ContextMenuTarget::Pane(id), Point::default());
        menu.access = Some(AccessEditor::new(id, current, &self.config.control));
        self.context_menu = Some(menu);
        window.focus(&self.focus, cx);
        self.load_access_clients(cx);
    }

    fn close_access(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.context_menu = None;
        window.focus(&self.focus, cx);
        cx.notify();
    }

    fn apply_access(&mut self, revoke: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = self.editor_mut() else {
            return;
        };
        let (id, draft) = (editor.id, editor.draft);
        let chosen = editor.chosen();
        let scope = if revoke {
            CapabilityScope::None
        } else {
            let Some(chosen) = chosen else { return };
            let terminal = chosen.terminal.then_some(chosen.pane).flatten();
            if draft.agent != chosen.fp || !allowed(draft, &self.config.control) {
                return;
            }
            let pid = draft.agent.map(|fp| fp.pid);
            let attached = terminal.is_none_or(|pane| {
                std::iter::once(&*self)
                    .chain(self.other_windows(cx).into_iter().map(|(_, view)| view))
                    .any(|app| {
                        app.control_socket_path() == self.control_socket_path()
                            && app.panes.get(&pane).and_then(|session| session.shell_pid()) == pid
                    })
            });
            if !attached || !draft.matches(pid) {
                window.focus(&self.focus, cx);
                self.load_access_clients(cx);
                self.show_toast(strings(self.language()).access_lost.to_owned(), cx);
                return;
            }
            draft.scope()
        };
        self.close_access(window, cx);
        self.set_pane_access(id, scope, draft, cx);
    }

    pub(crate) fn handle_access_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let search = self.focus.is_focused(window);
        let Some(editor) = self.editor_mut() else {
            return false;
        };
        let key = &event.keystroke;
        let mods = key.modifiers;
        let primary = mods.control || mods.platform;
        match key.key.as_str() {
            "escape" if !event.is_held => self.close_access(window, cx),
            "enter" if primary && !event.is_held => self.apply_access(false, window, cx),
            "r" if primary && !event.is_held => {
                window.focus(&self.focus, cx);
                self.load_access_clients(cx);
            }
            "f" if primary => window.focus(&self.focus, cx),
            "up" | "down" | "pageup" | "pagedown" if search => {
                let delta = match key.key.as_str() {
                    "pageup" => -5,
                    "pagedown" => 5,
                    "up" => -1,
                    _ => 1,
                };
                editor.navigate(delta);
                cx.notify();
            }
            "tab" | "left" | "up" | "right" | "down" if !search || key.key == "tab" => {
                if mods.shift || matches!(key.key.as_str(), "left" | "up") {
                    window.focus_prev(cx);
                } else {
                    window.focus_next(cx);
                }
                ds::surface::follow_focus(&editor.permissions_scroll.handle, window, cx);
            }
            _ if !search => {}
            "enter" if !event.is_held => {
                if let Some(index) = editor
                    .selected
                    .and_then(|i| editor.filtered.get(i))
                    .copied()
                {
                    editor.choose(index);
                    cx.notify();
                }
            }
            _ => {
                let result = editor.input.handle_key(event, cx);
                if result == TextInputOutcome::TextChanged {
                    editor.refilter();
                }
                if result.is_handled() {
                    cx.notify();
                }
            }
        }
        true
    }
}
