//! Mission Control renders immutable worker snapshots. Buttons enqueue intents.
use super::*;
use crate::ui::{ds::ButtonTone::*, text_input::TextInput};
use edda_coordination::{Action, clean};
use gpui::{Div, StatefulInteractiveElement};
use serde_json::Value;

fn row() -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(ds::space::sm())
        .flex_shrink_0()
}
fn section(t: Theme, title: impl Into<String>) -> Div {
    div()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .gap(ds::space::md())
        .rounded(ds::radius::lg())
        .bg(t.bar_hsla())
        .p(ds::space::lg())
        .child(
            div()
                .text_size(ds::text::md())
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
}
fn str_val(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

struct View<'a, 'b> {
    app: &'a EddaApp,
    cx: &'a mut Context<'b, EddaApp>,
    t: Theme,
    es: bool,
    button_id: u64,
}

pub(super) fn render(app: &EddaApp, t: Theme, cx: &mut Context<EddaApp>) -> gpui::Stateful<Div> {
    let es = app.language() == crate::i18n::Language::Es;

    View {
        app,
        cx,
        t,
        es,
        button_id: 0,
    }
    .render()
}
impl View<'_, '_> {
    fn tr(&self, en: &'static str, sp: &'static str) -> &'static str {
        if self.es { sp } else { en }
    }
    fn btn(
        &mut self,
        label: impl ToString,
        tone: ds::ButtonTone,
        action: impl Fn(&mut EddaApp, &mut Window, &mut Context<EddaApp>) + 'static,
    ) -> gpui::Stateful<Div> {
        self.button_id += 1;
        let board = &self.app.coordination.board;
        let actor = board.actor.clone();
        let cursor = board.cursor;
        let page = board.page;
        let epoch = board.epoch.clone();
        ds::compact_button(
            ("coord-action", self.button_id),
            label.to_string(),
            tone,
            self.t,
        )
        .on_click(self.cx.listener(move |app, _, w, cx| {
            cx.stop_propagation();
            let current = &app.coordination.board;
            if current.actor == actor
                && current.epoch == epoch
                && current.page == page
                && current.cursor == cursor
            {
                action(app, w, cx);
                cx.notify();
            }
        }))
    }
    fn send(
        &mut self,
        label: impl ToString,
        tone: ds::ButtonTone,
        action: Action,
    ) -> gpui::Stateful<Div> {
        self.btn(label, tone, move |a, _, _| a.coordinate(action.clone()))
    }
    fn draft(&self, label: &'static str) -> Div {
        let t = self.t;
        let c = &self.app.coordination;
        div()
            .p(ds::space::md())
            .bg(t.bg_hsla())
            .rounded(ds::radius::md())
            .child(
                c.draft
                    .render_scrollable("coord-draft", Some(label), true, t),
            )
    }
    fn header(&mut self) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let actor = &board.actor;
        let mut head = row()
            .child(self.btn("‹ Mission Control", Neutral, |a, _, _| {
                if let Some(mc) = &mut a.mission_control {
                    mc.coordinating = false;
                }
            }))
            .child(
                div()
                    .text_size(ds::text::xl())
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.tr("Agent coordination", "Coordinación de agentes")),
            )
            .child(div().flex_1());
        if c.runtime.is_some() {
            if !board.actor.is_empty() {
                head = head
                    .child(format!("{} / {}", board.project, actor))
                    .child(self.send(self.tr("Refresh", "Actualizar"), Neutral, Action::Refresh));
            }
            if c.confirm_disconnect {
                head = head
                    .child(self.btn(self.tr("Cancel", "Cancelar"), Neutral, |a, _, _| {
                        a.coordination.confirm_disconnect = false
                    }))
                    .child(self.btn(
                        self.tr("Discard project", "Descartar proyecto"),
                        Danger,
                        |a, _, _| a.stop_coordination(),
                    ));
            } else {
                head = head.child(self.btn(
                    self.tr("Disconnect", "Desconectar"),
                    Danger,
                    |a, _, _| {
                        if a.coordination.ephemeral {
                            a.coordination.confirm_disconnect = true;
                        } else {
                            a.stop_coordination();
                        }
                    },
                ));
            }
        }
        head
    }
    fn render(&mut self) -> gpui::Stateful<Div> {
        let app = self.app;
        let c = &app.coordination;
        let t = self.t;
        let head = self.header();
        let root = div()
            .id("mc-coordination")
            .occlude()
            .absolute()
            .inset_0()
            .flex()
            .flex_col()
            .p(ds::space::xl())
            .gap(ds::space::md())
            .bg(t.bg_hsla())
            .text_color(t.fg_hsla())
            .text_size(ds::text::sm())
            .child(head);
        let mut body = div().flex().flex_col().gap(ds::space::md());
        let finish = |body: Div| root.child(c.scroll.render("coord-body", body, t));
        if !c.feedback.is_empty() {
            body = body.child(
                div()
                    .flex_shrink_0()
                    .text_color(if c.feedback.starts_with('✓') {
                        t.accent_hsla()
                    } else {
                        t.warning_hsla()
                    })
                    .child(c.feedback.clone()),
            );
        }
        if c.runtime.is_none() {
            return finish(body.child(self.setup()));
        }
        if !c.online {
            return finish(body.child(self.tr("Waiting for a connection…", "Esperando conexión…")));
        }

        finish(
            body.child(self.people())
                .child(self.compose())
                .child(self.tasks())
                .child(self.inbox())
                .child(self.access())
                .child(self.pages()),
        )
    }
    fn setup(&mut self) -> Div {
        use crate::app::ProjectMode;
        let intro=self.tr(
            "Start a private coordinator for this window. You control lead, builder, reviewer and tester. Panels receive no credentials.",
            "Inicia un coordinador privado para esta ventana. Controlas lead, builder, reviewer y tester. Los paneles no reciben credenciales.",
        );
        let storage=self.tr(
            "Disk mode stores reports and messages in plain text by project name. Disconnecting discards in-memory projects. External connections use coordination.json in Edda settings.",
            "El modo en disco guarda informes y mensajes en texto plano por nombre de proyecto. Al desconectar se pierden los proyectos en memoria. Las conexiones externas usan coordination.json en la configuración de Edda.",
        );
        let modes = [
            (
                ProjectMode::Memory,
                Accent,
                self.tr("Start in memory", "Iniciar en memoria"),
            ),
            (
                ProjectMode::Disk,
                Neutral,
                self.tr("Save or resume locally", "Guardar o recuperar en disco"),
            ),
            (
                ProjectMode::Profile,
                Neutral,
                self.tr("Connect with profile", "Conectar con perfil"),
            ),
        ];
        let buttons = row().children(modes.into_iter().map(|(mode, tone, label)| {
            self.btn(label, tone, move |a, _, cx| a.start_coordination(mode, cx))
        }));
        section(self.t, self.tr("Open a project", "Abrir un proyecto"))
            .child(intro)
            .child(self.draft(self.tr("Project name", "Nombre del proyecto")))
            .child(buttons)
            .child(div().text_color(self.t.muted_hsla()).child(storage))
    }

    fn people(&mut self) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let to = &c.recipient;
        let actor = &board.actor;
        let t = self.t;
        let mut roles = row().child(self.tr("Act as", "Actuar como"));
        let mut recipients = row().child(self.tr("Recipient", "Destinatario"));
        for (i, name) in board.roles.iter().enumerate() {
            let label = if board.pending[i] > 0 {
                format!("{name} · {}", board.pending[i])
            } else {
                name.clone()
            };
            roles = roles.child(self.send(
                label,
                if name == actor { Accent } else { Neutral },
                Action::Select(name.clone()),
            ));
        }
        for name in &board.recipients {
            if name != actor {
                let target = name.clone();
                recipients = recipients.child(self.btn(
                    name,
                    if name == to { Accent } else { Neutral },
                    move |a, _, _| a.coordination.recipient = target.clone(),
                ));
            }
        }
        let mut people = section(t, self.tr("Participants", "Participantes")).child(roles);
        if !to.is_empty() {
            people = people.child(recipients);
        }
        people.child(self.panes()).child(self.alert())
    }
    fn panes(&mut self) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let actor = &board.actor;
        let mut panes = row();
        for (id, pane) in &app.panes {
            let Some(m) = pane.turn_monitor.as_ref().filter(|_| !pane.is_exited()) else {
                continue;
            };
            let Some(adapter) = m.adapter() else { continue };
            let pane_id = *id;
            let weak = std::sync::Arc::downgrade(m);
            let role = c
                .links
                .iter()
                .find(|(_, l)| l.pane == pane_id)
                .map(|(r, _)| r.as_str());
            let status = m
                .observation()
                .map(|(s, n)| format!(" · {s:?} #{n}"))
                .unwrap_or_default();
            let label = format!("{} · {adapter}{status}", pane_id.0);
            if role == Some(actor.as_str()) {
                panes = panes.child(self.btn(
                    format!("{label} · {}", self.tr("Unlink", "Desvincular")),
                    Warning,
                    |a, _, _| {
                        a.coordination.links.remove(&a.coordination.board.actor);
                    },
                ));
            } else if let Some(role) = role {
                panes = panes.child(format!("{role} → {label}"));
            } else {
                panes = panes.child(self.btn(
                    format!("{} {label}", self.tr("Link", "Vincular")),
                    Neutral,
                    move |a, _, _| a.link_participant(pane_id, &weak),
                ));
            }
        }
        panes
    }
    fn alert(&mut self) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let to = &c.recipient;
        let actor = &board.actor;
        let t = self.t;
        let mut people = row();
        if let Some(m) = app.linked_monitor(actor) {
            if let Some((turn, target)) = &c.links[actor].notify {
                people = people.child(row().child(format!("#{turn} → {target}")).child(self.btn(
                    self.tr("Cancel alert", "Cancelar aviso"),
                    Warning,
                    |a, _, _| a.arm_turn_notification(),
                )));
            } else if !to.is_empty() && m.current().is_some() {
                people = people.child(row().child(self.btn(
                    format!(
                        "{} {to}",
                        self.tr("On completion notify", "Al terminar avisar a")
                    ),
                    Neutral,
                    |a, _, _| a.arm_turn_notification(),
                )));
            }
        } else {
            let hint=self.tr(
                "Link a consented adapter launch for turn alerts and reviewed drafts.",
                "Vincula una sesión de adaptador autorizada para recibir avisos y pegar borradores.",
            );
            people = people.child(div().text_color(t.muted_hsla()).child(hint));
        }
        people
    }
    fn compose(&mut self) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let to = &c.recipient;
        let actor = &board.actor;
        let t = self.t;
        let text = c.draft.text.trim();
        let compose = section(t, self.tr("Draft", "Borrador")).child(self.draft(self.tr(
            "Task objective, report or handoff context",
            "Objetivo, informe o contexto para transferir",
        )));
        let mut actions = row();
        if !to.is_empty() {
            actions = actions.child(self.send(
                format!("{} {to}", self.tr("Notify", "Avisar a")),
                Neutral,
                Action::Ping(to.clone()),
            ));
            if !text.is_empty() {
                actions = actions
                    .child(self.send(
                        format!("{} {to}", self.tr("Delegate to", "Delegar a")),
                        Accent,
                        Action::Enqueue {
                            to: to.clone(),
                            objective: text.into(),
                            depends: c.dependency.iter().cloned().collect(),
                        },
                    ))
                    .child(self.send(
                        format!("{} {to} · 5 min", self.tr("Share with", "Compartir con")),
                        Neutral,
                        Action::Share {
                            to: to.clone(),
                            text: text.into(),
                            ttl_ms: 300000,
                        },
                    ));
            }
        }
        if !text.is_empty() {
            actions = actions.child(self.send(
                self.tr("Save shared context", "Guardar contexto compartido"),
                Neutral,
                Action::Context(text.into()),
            ));
            if app.linked_monitor(actor).is_some() {
                actions = actions.child(self.btn(
                    self.tr(
                        "Paste in linked pane without Enter",
                        "Pegar en panel vinculado sin Intro",
                    ),
                    Warning,
                    |a, w, cx| a.paste_coordination_draft(w, cx),
                ));
            }
            actions = actions.child(self.btn(self.tr("Clear", "Limpiar"), Neutral, |a, _, _| {
                a.coordination.draft.clear();
            }));
        }
        if let Some(dep) = &c.dependency {
            actions = actions.child(self.btn(
                format!("{} {dep} ×", self.tr("Depends on", "Depende de")),
                Warning,
                |a, _, _| a.coordination.dependency = None,
            ));
        }
        let hint=self.tr(
            "Tasks and context are visible to the project. Only a validated result releases dependencies.",
            "El proyecto puede ver las tareas y el contexto. Solo un resultado validado desbloquea las dependencias.",
        );
        compose
            .child(actions)
            .child(div().text_color(t.muted_hsla()).child(hint))
    }
    fn tasks(&mut self) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let t = self.t;
        let mut tasks = section(t, self.tr("Work queue", "Cola de tareas"));
        if board.jobs.is_empty() {
            tasks = tasks.child(self.tr("No queued work", "No hay tareas en cola"));
        }
        for job in &board.jobs {
            tasks = tasks.child(self.job(job));
        }
        tasks
    }
    fn job(&mut self, job: &Value) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let actor = &board.actor;
        let es = self.es;
        let t = self.t;
        let spec = &job["spec"];
        let id = str_val(&spec["id"]);
        let status = str_val(&job["state"]);
        let target = str_val(&spec["capabilities"][0])
            .strip_prefix("role_")
            .unwrap_or("");
        let objective = str_val(&spec["objective"]).to_string();
        let dep = spec["depends"]
            .as_array()
            .into_iter()
            .flatten()
            .map(str_val)
            .collect::<Vec<_>>()
            .join(", ");
        let mut controls = row().child(format!(
            "{id} · {} · {} → {target}",
            status_label(status, es),
            str_val(&job["creator"])
        ));
        if !dep.is_empty() {
            controls = controls.child(format!("{} {dep}", self.tr("Depends on", "Depende de")));
        }
        if status == "queued" && (target.is_empty() || actor == target) {
            controls = controls.child(self.send(
                self.tr("Claim", "Aceptar tarea"),
                Accent,
                Action::Claim(id.into()),
            ));
        }
        if status == "running" && job["worker"] == *actor {
            let fence = job["fence"].to_string();
            let copy = objective.clone();
            controls = controls
                .child(self.btn(
                    self.tr("Review draft", "Revisar borrador"),
                    Neutral,
                    move |a, _, _| a.coordination.draft = TextInput::new(copy.clone(), false),
                ))
                .child(self.send(
                    self.tr("Validate result", "Validar resultado"),
                    Success,
                    Action::op(&["task", "complete", id, &fence]),
                ))
                .child(self.send(
                    self.tr("Fail attempt", "Marcar fallo"),
                    Danger,
                    Action::op(&["task", "fail", id, &fence]),
                ));
        }
        if status == "dead" && job["creator"] == *actor {
            controls = controls.child(self.send(
                self.tr("Retry", "Reintentar"),
                Warning,
                Action::op(&["task", "retry", id]),
            ));
        }
        let dependency = id.to_string();
        controls = controls.child(self.btn(
            self.tr("Use as dependency", "Usar como dependencia"),
            Neutral,
            move |a, _, _| a.coordination.dependency = Some(dependency.clone()),
        ));

        div()
            .flex_shrink_0()
            .border_t_1()
            .border_color(t.border_hsla())
            .pt(ds::space::md())
            .child(objective)
            .child(controls)
    }
    fn inbox(&mut self) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let to = &c.recipient;
        let actor = &board.actor;
        let t = self.t;
        let mut inbox = section(t, self.tr("Inbox and transfers", "Buzón y transferencias"));
        for msg in &board.messages {
            let data = &msg["message"];
            inbox = inbox.child(
                row()
                    .child(format!(
                        "{} · {} · {}",
                        str_val(&data["from"]),
                        str_val(&data["kind"]),
                        str_val(&data["text"])
                    ))
                    .child(self.send(
                        self.tr("Acknowledge", "Acusar recibo"),
                        Neutral,
                        Action::op(&["ack", str_val(&data["id"])]),
                    )),
            );
        }
        for offer in &board.offers {
            let p = &offer["proposal"];
            let id = str_val(&p["id"]);
            inbox = inbox.child(
                row()
                    .child(format!(
                        "{} → {actor} · {} · {}",
                        str_val(&offer["from"]),
                        str_val(&p["objective"]),
                        p["refs"]
                    ))
                    .child(self.send(
                        self.tr("Accept transfer", "Aceptar transferencia"),
                        Accent,
                        Action::op(&["handoff", "accept", id]),
                    ))
                    .child(self.send(
                        self.tr("Decline", "Rechazar"),
                        Neutral,
                        Action::op(&["handoff", "decline", id]),
                    )),
            );
        }
        for ctx in &board.contexts {
            let task = &ctx["task"];
            let objective = str_val(&task["progress"]).to_owned();
            let copy = objective.clone();
            let mut context = row()
                .child(format!("{} · {}", str_val(&ctx["owner"]), objective))
                .child(self.btn(
                    self.tr("Load draft", "Cargar borrador"),
                    Neutral,
                    move |a, _, _| a.coordination.draft = TextInput::new(copy.clone(), false),
                ));
            if ctx["owner"] == *actor && !to.is_empty() {
                context = context.child(self.send(
                    format!("{} {to}", self.tr("Offer to", "Ofrecer a")),
                    Neutral,
                    Action::Offer {
                        task: str_val(&task["id"]).into(),
                        revision: task["revision"].as_u64().unwrap_or_default(),
                        to: to.clone(),
                        objective,
                        refs: c.reference.iter().cloned().collect(),
                    },
                ));
            }
            inbox = inbox.child(context);
        }
        if let Some(key) = &c.reference {
            inbox = inbox.child(
                row().child(self.btn(format!("{key} ×"), Warning, |a, _, _| {
                    a.coordination.reference = None
                })),
            );
        }
        inbox
    }
    fn access(&mut self) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let t = self.t;
        let mut access = section(
            t,
            self.tr("Reports and temporary access", "Informes y acceso temporal"),
        );
        for grant in &board.grants {
            access = access.child(self.grant(grant));
        }
        if let Some((key, text, next)) = &c.report {
            access = access.child(div().flex_shrink_0().child(clean(text)));
            if let Some(cursor) = next {
                access = access.child(row().child(self.send(
                    self.tr("Next page", "Página siguiente"),
                    Neutral,
                    Action::op(&["read", key, &cursor.to_string()]),
                )));
            }
        }
        access
    }
    fn grant(&mut self, grant: &Value) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let actor = &board.actor;
        let es = self.es;
        let spec = &grant["spec"];
        let key = str_val(&spec["resource"]);
        let owner = str_val(&grant["owner"]);
        let subject = str_val(&grant["subject"]);
        let status = str_val(&grant["status"]);
        let decision = |op| {
            Action::op(&[
                "access",
                op,
                str_val(&spec["id"]),
                str_val(&grant["revision"]),
            ])
        };
        let mut controls = row().child(format!(
            "{owner} → {subject} · {} · {key} · {} · {} ms",
            str_val(&spec["action"]),
            status_label(status, es),
            spec["ttl_ms"]
        ));
        if owner == actor && status == "pending" {
            controls = controls
                .child(self.send(self.tr("Approve", "Autorizar"), Accent, decision("approve")))
                .child(self.send(self.tr("Deny", "Denegar"), Danger, decision("deny")));
        }
        if owner == actor && matches!(status, "active" | "policy") {
            controls =
                controls.child(self.send(self.tr("Revoke", "Revocar"), Danger, decision("revoke")));
        }
        if status == "active" && spec["action"] == "read" && key.starts_with("tieline://") {
            controls = controls.child(self.send(
                self.tr("Read", "Leer"),
                Neutral,
                Action::op(&["read", key]),
            ));
            let reference = key.to_owned();
            controls = controls.child(self.btn(
                self.tr("Attach to transfer", "Adjuntar a transferencia"),
                Neutral,
                move |a, _, _| a.coordination.reference = Some(reference.clone()),
            ));
        }
        controls
    }
    fn pages(&mut self) -> Div {
        let app = self.app;
        let c = &app.coordination;
        let board = &c.board;
        let mut pages = row();
        if board.page > 0 {
            pages = pages.child(self.send(
                self.tr("Previous", "Anterior"),
                Neutral,
                Action::Page(board.page - 1),
            ));
        }
        if board.more {
            pages = pages.child(self.send(
                self.tr("More", "Más"),
                Neutral,
                Action::Page(board.page + 1),
            ));
        }
        pages
    }
}
fn status_label(status: &str, es: bool) -> &str {
    if !es {
        return status;
    }
    const LABELS: &[(&str, &str)] = &[
        ("queued", "en cola"),
        ("running", "en curso"),
        ("done", "validada"),
        ("dead", "fallida"),
        ("delayed", "aplazada"),
        ("pending", "pendiente"),
        ("active", "activo"),
        ("expired", "caducado"),
        ("revoked", "revocado"),
        ("denied", "denegado"),
    ];
    LABELS
        .iter()
        .find(|(key, _)| *key == status)
        .map_or(status, |(_, label)| *label)
}
