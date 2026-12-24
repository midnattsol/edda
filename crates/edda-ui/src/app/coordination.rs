//! Window-scoped presentation and explicit links to authenticated launches.
//! The operator controls the profile. A linked PTY never receives its keys.
use super::*;
use crate::ui::text_input::TextInput;
use edda::plugin_host::{AgentTurnState, adapters::TurnObserver};
use edda_coordination::{Action, Board, Runtime, Update, Workspace};
use std::sync::Weak;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProjectMode {
    Memory,
    Disk,
    Profile,
}

pub(crate) struct Link {
    pub pane: PaneId,
    monitor: Weak<dyn TurnObserver>,
    pub notify: Option<(u64, String)>,
    last: Option<(AgentTurnState, u64)>,
}

#[derive(Default)]
pub(crate) struct Coordination {
    pub runtime: Option<Runtime>,
    pub board: Board,
    pub links: HashMap<String, Link>,
    pub recipient: String,
    pub dependency: Option<String>,
    pub reference: Option<String>,
    pub draft: TextInput,
    pub feedback: String,
    pub report: Option<(String, String, Option<u64>)>,
    pub online: bool,
    pub ephemeral: bool,
    pub confirm_disconnect: bool,
    pub scroll: crate::ui::ds::scrollbar::ScrollArea,
    generation: u64,
}

enum Alert {
    Missed,
    Notify(String),
}
impl Alert {
    fn deliver(self, runtime: Option<&Runtime>, epoch: &str, role: &str) -> Option<&'static str> {
        match self {
            Self::Missed => Some("Missed turn"),
            Self::Notify(to) => {
                let sent = runtime.is_some_and(|r| r.submit(epoch, role, Action::Ping(to)));
                (!sent).then_some("Offline / busy")
            }
        }
    }
}

impl Link {
    fn take_alert(&mut self, state: AgentTurnState, id: u64) -> Option<Alert> {
        let target = self.notify.as_ref()?.0;
        if id > target {
            self.notify = None;
            return Some(Alert::Missed);
        }
        if state == AgentTurnState::Completed && id == target {
            return self.notify.take().map(|(_, to)| Alert::Notify(to));
        }
        None
    }
}
impl Coordination {
    fn workspace(&self, mode: ProjectMode, es: bool) -> Result<Workspace, &'static str> {
        let config = || crate::platform::config_dir().ok_or("Configuration directory unavailable");
        if mode == ProjectMode::Profile {
            return Ok(Workspace::Profile(config()?.join("coordination.json")));
        }
        let name = self.draft.text.trim();
        if mode == ProjectMode::Disk && name.is_empty() {
            return Err(if es {
                "Escribe el nombre del proyecto"
            } else {
                "Enter a project name"
            });
        }
        Ok(Workspace::Local {
            name: if name.is_empty() { "local" } else { name }.into(),
            runtime: crate::control::runtime_dir(),
            store: if mode == ProjectMode::Disk {
                Some(config()?.join("coordination-state"))
            } else {
                None
            },
        })
    }

    fn replace_board(&mut self, board: Board) -> Option<String> {
        let new_epoch = self.board.epoch != board.epoch;
        if new_epoch {
            self.links.clear();
        }
        if !self.online {
            self.feedback.clear();
        }
        if new_epoch || board.actor != self.board.actor {
            self.dependency = None;
            self.recipient = board
                .recipients
                .iter()
                .find(|r| **r != board.actor)
                .cloned()
                .unwrap_or_default();
            self.report = None;
            self.reference = None;
            self.feedback.clear();
            self.draft.clear();
        }
        self.validate_reports(&board);
        let notice = board.roles.iter().enumerate().find_map(|(i, r)| {
            (board.pending[i] > self.board.pending.get(i).copied().unwrap_or_default())
                .then(|| r.clone())
        });
        self.board = board;
        self.online = true;
        notice
    }
    fn validate_reports(&mut self, board: &Board) {
        let readable = |key: &str| {
            board.grants.iter().any(|g| {
                g["spec"]["resource"] == key
                    && g["status"] == "active"
                    && g["spec"]["action"] == "read"
            })
        };
        if self
            .report
            .as_ref()
            .is_some_and(|(key, _, _)| !readable(key))
        {
            self.report = None;
        }
        if self.reference.as_ref().is_some_and(|key| !readable(key)) {
            self.reference = None;
        }
    }
    fn result(&mut self, op: &str, data: &serde_json::Value) {
        match op {
            "task.enqueue" => self.dependency = None,
            "handoff" => self.reference = None,
            "resource.read" => {
                self.report = Some((
                    data["ref"].as_str().unwrap_or_default().into(),
                    edda_coordination::clean(data["text"].as_str().unwrap_or_default()),
                    if data["more"] == true {
                        data["next"].as_u64()
                    } else {
                        None
                    },
                ))
            }
            _ => {}
        }
        self.feedback = format!("✓ {} · {op}", self.board.actor);
    }
}
impl EddaApp {
    pub(crate) fn participant_for(&self, pane: PaneId) -> Option<String> {
        self.coordination
            .links
            .iter()
            .find(|(role, l)| l.pane == pane && self.linked_monitor(role).is_some())
            .map(|(role, _)| role.clone())
    }
    pub(crate) fn open_pane_coordination(&mut self, pane: PaneId, cx: &mut Context<Self>) {
        self.open_coordination(cx);
        if let Some(role) = self.participant_for(pane) {
            self.coordinate(Action::Select(role));
        }
    }
    pub(crate) fn open_coordination(&mut self, cx: &mut Context<Self>) {
        self.coordination.confirm_disconnect = false;
        if self.mission_control.is_none() {
            self.toggle_mission_control(cx);
        }
        if let Some(mc) = &mut self.mission_control {
            mc.exit_live();
            mc.card_menu = None;
            mc.show_shortcuts = false;
            mc.more_open = false;
            mc.coordinating = true;
        }
        cx.notify();
    }

    pub(crate) fn start_coordination(&mut self, mode: ProjectMode, cx: &mut Context<Self>) {
        if self.coordination.runtime.is_some() {
            return;
        }
        let workspace = match self
            .coordination
            .workspace(mode, self.language() == Language::Es)
        {
            Ok(w) => w,
            Err(error) => {
                self.coordination.feedback = error.into();
                return;
            }
        };
        let (runtime, rx) = Runtime::start(workspace);
        let generation = self.coordination.generation.wrapping_add(1);
        self.coordination = Coordination {
            generation,
            runtime: Some(runtime),
            ephemeral: mode == ProjectMode::Memory,
            ..Default::default()
        };
        cx.spawn(async move |this, cx| {
            while let Ok(update) = rx.recv().await {
                if this
                    .update(cx, |app, cx| {
                        if app.coordination.generation != generation {
                            return false;
                        }
                        app.receive_coordination(update, cx);
                        true
                    })
                    .ok()
                    != Some(true)
                {
                    break;
                }
            }
            let _ = this.update(cx, |app, cx| {
                if app.coordination.generation == generation {
                    app.coordination.runtime = None;
                    app.coordination.online = false;
                    app.coordination.report = None;
                    app.coordination.links.clear();
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn stop_coordination(&mut self) {
        self.coordination = Coordination {
            generation: self.coordination.generation.wrapping_add(1),
            ..Default::default()
        };
    }

    fn receive_coordination(&mut self, update: Update, cx: &mut Context<Self>) {
        let es = self.language() == Language::Es;
        let c = &mut self.coordination;
        match update {
            Update::State(board) => {
                if let Some(role) = c.replace_board(*board) {
                    self.show_toast(
                        if es {
                            format!("Nuevo aviso para {role}")
                        } else {
                            format!("New item for {role}")
                        },
                        cx,
                    );
                }
            }
            Update::Error(err) => {
                c.report = None;
                if err == "offline" {
                    c.online = false;
                }
                c.feedback = if es && err == "offline" {
                    "Sin conexión".into()
                } else {
                    err
                };
            }
            Update::Rejected { actor, error } => {
                c.report = None;
                let message = match (error.reason.as_deref(), es) {
                    (Some("sender_quota"), true) => {
                        "Cuota del remitente agotada. Los mensajes confirmados siguen contando."
                    }
                    (Some("sender_quota"), false) => {
                        "Sender quota reached. Acknowledged messages still count."
                    }
                    (Some("session_capacity"), true) => {
                        "Proyecto sin espacio para mensajes. Revisa los mensajes conservados y las respuestas reservadas."
                    }
                    (Some("session_capacity"), false) => {
                        "Project message limit reached. Check retained messages and reserved replies."
                    }
                    _ => &error.to_string(),
                };
                c.feedback = format!("{actor} · {message}");
            }
            Update::Result { actor, op, data } => {
                if actor == c.board.actor {
                    c.result(&op, &data);
                }
                self.record_agent_audit(None, "coord", format!("{actor} · {op}"));
            }
        }
        cx.notify();
    }

    pub(crate) fn coordinate(&mut self, action: Action) {
        let c = &mut self.coordination;
        if !c
            .runtime
            .as_ref()
            .is_some_and(|rt| rt.submit(&c.board.epoch, &c.board.actor, action))
        {
            c.feedback = "Offline / busy".into();
        }
    }

    pub(crate) fn linked_monitor(&self, role: &str) -> Option<&Arc<dyn TurnObserver>> {
        let link = self.coordination.links.get(role)?;
        let p = self.panes.get(&link.pane)?;
        let m = p.turn_monitor.as_ref()?;
        (!p.is_exited()
            && link.monitor.ptr_eq(&Arc::downgrade(m))
            && m.adapter().is_some()
            && m.current() != Some(AgentTurnState::Closed))
        .then_some(m)
    }

    pub(crate) fn link_participant(&mut self, pane: PaneId, expected: &Weak<dyn TurnObserver>) {
        let Some(p) = self.panes.get(&pane) else {
            return;
        };
        let Some(m) = p.turn_monitor.as_ref().filter(|m| {
            !p.is_exited()
                && m.adapter().is_some()
                && expected.ptr_eq(&Arc::downgrade(m))
                && m.current() != Some(AgentTurnState::Closed)
        }) else {
            return;
        };
        let c = &mut self.coordination;
        c.links.retain(|_, l| l.pane != pane);
        c.links.insert(
            c.board.actor.clone(),
            Link {
                pane,
                monitor: expected.clone(),
                notify: None,
                last: m.observation(),
            },
        );
        self.record_agent_audit(
            None,
            "coord.link",
            format!("{} · {}", self.coordination.board.actor, pane.0),
        );
    }

    pub(crate) fn arm_turn_notification(&mut self) {
        let role = self.coordination.board.actor.clone();
        let Some((state, id)) = self.linked_monitor(&role).and_then(|m| m.observation()) else {
            return;
        };
        let c = &mut self.coordination;
        let link = c.links.get_mut(&role).unwrap();
        if link.notify.take().is_none() && !c.recipient.is_empty() {
            let target = notification_turn(state, id);
            link.notify = Some((target, c.recipient.clone()));
        }
    }

    pub(super) fn observe_participants(&mut self, cx: &mut Context<Self>) {
        if self.coordination.links.is_empty() {
            return;
        }
        let mut changed = false;
        let c = &mut self.coordination;
        c.links.retain(|role, link| {
            let monitor = self
                .panes
                .get(&link.pane)
                .filter(|p| !p.is_exited())
                .and_then(|p| p.turn_monitor.as_ref())
                .filter(|m| link.monitor.ptr_eq(&Arc::downgrade(m)) && m.adapter().is_some());
            let Some(m) = monitor else {
                changed = true;
                return false;
            };
            let now = m.observation();
            if link.last == now {
                return true;
            }
            changed = true;
            link.last = now;
            if let Some((state, id)) = now {
                if state == AgentTurnState::Closed {
                    return false;
                }
                if let Some(error) = link
                    .take_alert(state, id)
                    .and_then(|a| a.deliver(c.runtime.as_ref(), &c.board.epoch, role))
                {
                    c.feedback = error.into();
                }
            }
            true
        });
        if changed {
            cx.notify()
        }
    }

    // Only the operator can paste a reviewed draft. Never synthesize Enter,
    // execute an incoming event, or trust a reused pane number.
    pub(crate) fn paste_coordination_draft(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let c = &self.coordination;
        let role = &c.board.actor;
        let Some(m) = self.linked_monitor(role) else {
            return;
        };
        if !matches!(
            m.current(),
            Some(AgentTurnState::Ready | AgentTurnState::Completed | AgentTurnState::Waiting)
        ) {
            return;
        }
        let pane = c.links[role].pane;
        let Some(index) = self.tabs.iter().position(|tab| tab.root.contains(pane)) else {
            return;
        };
        let text = edda_coordination::clean(&c.draft.text);
        if text.trim().is_empty() || text.len() > 8192 || text.chars().any(char::is_control) {
            return;
        }
        self.mission_control = None;
        self.focus_tab_and_pane(index, pane, window, cx);
        self.gate_write_operation(
            vec![pane],
            text,
            false,
            edda::policy::WriteSource::AgentProposal,
            false,
            cx,
        );
    }
}

fn notification_turn(state: AgentTurnState, id: u64) -> u64 {
    if id > 0
        && matches!(
            state,
            AgentTurnState::Working | AgentTurnState::Blocked | AgentTurnState::Waiting
        )
    {
        id
    } else {
        id.saturating_add(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn epoch_change_drops_drafts_and_report_references_even_for_same_actor() {
        let mut c = Coordination::default();
        c.board.actor = "builder".into();
        c.board.epoch = "old".into();
        c.draft = TextInput::new("private", false);
        c.reference = Some("report".into());
        c.report = Some(("report".into(), "data".into(), None));
        c.replace_board(Board {
            epoch: "new".into(),
            actor: "builder".into(),
            ..Default::default()
        });
        assert!(c.draft.text.is_empty() && c.report.is_none() && c.reference.is_none());
    }
    #[test]
    fn revoked_grant_clears_display_and_attachment() {
        let mut c = Coordination {
            report: Some(("r".into(), "data".into(), None)),
            reference: Some("r".into()),
            ..Default::default()
        };
        let mut board = Board::default();
        board
            .grants
            .push(serde_json::json!({"spec":{"resource":"r","action":"read"},"status":"active"}));
        c.validate_reports(&board);
        assert!(c.report.is_some() && c.reference.is_some());
        board.grants[0]["status"] = "revoked".into();
        c.validate_reports(&board);
        assert!(c.report.is_none() && c.reference.is_none());
    }
    #[test]
    fn notification_consumes_only_its_turn_once() {
        use AgentTurnState::*;
        let mut link = Link {
            pane: PaneId(1),
            monitor: Weak::<edda::plugin_host::adapter_bridge::TurnMonitor>::new(),
            notify: Some((7, "tester".into())),
            last: None,
        };
        assert!(link.take_alert(Completed, 6).is_none());
        assert!(link.take_alert(Waiting, 7).is_none());
        assert!(matches!(link.take_alert(Completed,7),Some(Alert::Notify(to)) if to=="tester"));
        assert!(link.take_alert(Completed, 7).is_none());
        link.notify = Some((8, "tester".into()));
        assert!(matches!(link.take_alert(Working, 9), Some(Alert::Missed)));
        assert!(link.notify.is_none());
    }
    #[test]
    fn only_a_live_turn_can_be_armed_for_its_own_completion() {
        use AgentTurnState::*;
        for state in [Working, Blocked, Waiting] {
            assert_eq!(notification_turn(state, 7), 7);
            assert_eq!(notification_turn(state, 0), 1);
        }
        for state in [Ready, Completed] {
            assert_eq!(notification_turn(state, 7), 8);
        }
    }
}
