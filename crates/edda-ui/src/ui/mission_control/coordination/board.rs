use super::*;

impl View<'_, '_> {
    pub(super) fn tasks(&mut self) -> Div {
        let board = &self.app.coordination.board;
        let t = self.t;
        let mut tasks = section(t, self.tr("Work queue", "Cola de tareas"));
        if board.jobs.is_empty() {
            return tasks.child(self.tr("No queued work", "No hay tareas en cola"));
        }
        if board.jobs.iter().any(|job| {
            job["state"] == "queued"
                && job["spec"]["capabilities"]
                    .as_array()
                    .is_some_and(|c| !c.is_empty())
        }) {
            let hint = if board.capabilities.is_empty() {
                self.tr(
                    "Register the required capabilities with the coordinator, then refresh.",
                    "Registra las capacidades necesarias en el coordinador y pulsa Actualizar.",
                )
                .to_owned()
            } else {
                format!(
                    "{} · {} · {}",
                    self.tr("Capabilities", "Capacidades"),
                    board.actor,
                    board.capabilities.join(", ")
                )
            };
            tasks = tasks.child(div().text_color(t.muted_hsla()).child(hint));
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
        let required = spec["capabilities"]
            .as_array()
            .into_iter()
            .flatten()
            .map(str_val)
            .collect::<Vec<_>>();
        let eligible = required
            .iter()
            .all(|cap| board.capabilities.iter().any(|c| c == cap));
        let objective = clean(str_val(&spec["objective"]));
        let dep = spec["depends"]
            .as_array()
            .into_iter()
            .flatten()
            .map(str_val)
            .collect::<Vec<_>>()
            .join(", ");
        let mut controls = row().child(format!(
            "{id} · {} · {}",
            status_label(status, es),
            str_val(&job["creator"])
        ));
        if !required.is_empty() {
            controls = controls.child(format!(
                "{} {}",
                self.tr("Requires", "Requiere"),
                required.join(", ")
            ));
        }
        if !dep.is_empty() {
            controls = controls.child(format!("{} {dep}", self.tr("Depends on", "Depende de")));
        }
        if status == "queued" && eligible {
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
    fn message(&mut self, data: &Value) -> Div {
        let from = str_val(&data["from"]);
        let kind = str_val(&data["kind"]);
        let id = str_val(&data["id"]);
        let label = match kind {
            "question" => self.tr("Question", "Pregunta"),
            "answer" => self.tr("Answer", "Respuesta"),
            "ping" => self.tr("Notification", "Aviso"),
            _ => kind,
        };
        let mut line = row().child(format!("{from} · {label} · {id}"));
        if let Some(question) = data["reply_to"].as_str() {
            line = line.child(format!("↪ {question}"));
        }
        if let Some(text) = data["text"].as_str().filter(|s| !s.is_empty()) {
            line = line.child(clean(text));
        }
        let Some(generation) = data["generation"].as_str() else {
            return line.child(self.tr(
                "Update the coordinator to act",
                "Actualiza el coordinador para actuar",
            ));
        };
        if kind == "question" {
            let text = self.app.coordination.draft.text.trim();
            if text.is_empty() {
                return line.child(self.tr(
                    "Write your reply in Draft",
                    "Escribe la respuesta en Borrador",
                ));
            }
            return line.child(self.send(
                format!(
                    "{} {from}",
                    self.tr("Send draft as reply to", "Responder con el borrador a")
                ),
                Accent,
                Action::Answer {
                    to: from.into(),
                    question: id.into(),
                    generation: generation.into(),
                    text: text.into(),
                },
            ));
        }
        line.child(self.send(
            self.tr("Acknowledge", "Acusar recibo"),
            Neutral,
            Action::op(&["ack", id, generation]),
        ))
    }
    fn transfer(&mut self, offer: &Value) -> Div {
        let p = &offer["proposal"];
        let id = str_val(&p["id"]);
        let mut details = div()
            .flex()
            .flex_col()
            .flex_shrink_0()
            .gap(ds::space::sm())
            .child(format!(
                "{} → {} · {} · {} {}",
                str_val(&offer["from"]),
                str_val(&p["to"]),
                str_val(&p["task"]),
                self.tr("Revision", "Revisión"),
                p["revision"]
            ))
            .child(clean(str_val(&p["objective"])));
        for (field, label) in [
            ("completed", self.tr("Completed", "Completado")),
            ("decisions", self.tr("Decisions", "Decisiones")),
            ("pending", self.tr("Pending", "Pendiente")),
            ("refs", self.tr("References", "Referencias")),
        ] {
            if let Some(items) = p[field].as_array().filter(|items| !items.is_empty()) {
                let text = items.iter().map(str_val).collect::<Vec<_>>().join(" · ");
                details = details.child(format!("{label} · {}", clean(&text)));
            }
        }
        details = details.child(div().text_color(self.t.muted_hsla()).child(self.tr(
            "Accepting replaces the task notes with this proposal.",
            "Al aceptar, esta propuesta sustituirá las notas de la tarea.",
        )));
        let Some(generation) = offer["generation"].as_str() else {
            return details.child(self.tr(
                "Update the coordinator to act",
                "Actualiza el coordinador para actuar",
            ));
        };
        let decision = |op| Action::op(&["handoff", op, id, generation]);
        details.child(
            row()
                .child(self.send(
                    self.tr("Accept transfer", "Aceptar transferencia"),
                    Accent,
                    decision("accept"),
                ))
                .child(self.send(self.tr("Decline", "Rechazar"), Neutral, decision("decline"))),
        )
    }
    pub(super) fn inbox(&mut self) -> Div {
        let c = &self.app.coordination;
        let board = &c.board;
        let to = &c.recipient;
        let actor = &board.actor;
        let mut inbox = section(
            self.t,
            self.tr("Inbox and transfers", "Buzón y transferencias"),
        );
        let cap = &board.capacity;
        if let (Some(sent), Some(limit), Some(total), Some(max)) = (
            cap["sender_messages"].as_u64(),
            cap["sender_limit"].as_u64(),
            cap["messages"].as_u64(),
            cap["per_collection"].as_u64(),
        ) {
            let reserved = cap["answers_reserved"].as_u64().unwrap_or_default();
            let archived = cap["archived_messages"].as_u64().unwrap_or_default();
            let used = total.saturating_add(reserved);
            let usage = if self.es {
                format!(
                    "Mensajes · {actor} {sent}/{limit} · proyecto {used}/{max} · reservas {reserved} · archivados {archived}"
                )
            } else {
                format!(
                    "Messages · {actor} {sent}/{limit} · project {used}/{max} · reserved replies {reserved} · archived {archived}"
                )
            };
            let full = sent >= limit || used >= max;
            let color = if full {
                self.t.warning_hsla()
            } else {
                self.t.muted_hsla()
            };
            inbox = inbox.child(div().text_color(color).child(usage));
        }
        for msg in &board.messages {
            inbox = inbox.child(self.message(&msg["message"]));
        }
        for offer in &board.offers {
            inbox = inbox.child(self.transfer(offer));
        }
        if board.contexts.iter().any(|ctx| ctx["owner"] == *actor) && !to.is_empty() {
            inbox = inbox.child(self.tr(
                "Offers include the objective and attached reference only. Accepting replaces the owner's notes.",
                "Las ofertas solo incluyen el objetivo y la referencia adjunta. Aceptar sustituye las notas del titular."
            ));
        }
        for ctx in &board.contexts {
            let task = &ctx["task"];
            let objective = clean(str_val(&task["progress"]));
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
    pub(super) fn access(&mut self) -> Div {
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
    pub(super) fn pages(&mut self) -> Div {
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
