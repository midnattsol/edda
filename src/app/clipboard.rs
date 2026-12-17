use super::*;

impl EddaApp {
    /// Copies the active selection (or the last command + output block) formatted as Markdown
    /// with Secret Shield redaction, ready to paste into an LLM.
    pub fn copy_for_llm(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        if let Some(sel) = self.selected_text() {
            self.selection = None;
            self.write_llm_clipboard(pane_id, &sel, cx);
            return;
        }
        self.copy_pane_for_llm(pane_id, cx);
    }

    /// Copies the last command + output block of any specific `pane_id` formatted as Markdown
    /// with Secret Shield redaction.
    pub fn copy_pane_for_llm(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let Some(raw) = self
            .panes
            .get(&pane_id)
            .map(PtySession::capture_last_command_block)
        else {
            return;
        };
        self.write_llm_clipboard(pane_id, &raw, cx);
    }

    pub(super) fn write_llm_clipboard(
        &mut self,
        pane_id: PaneId,
        raw: &str,
        cx: &mut Context<Self>,
    ) {
        let s = strings(self.language());
        if raw.trim().is_empty() {
            self.show_toast(s.toast_nothing_to_copy.to_owned(), cx);
            return;
        }
        let cwd = self.panes.get(&pane_id).and_then(PtySession::current_cwd);
        let line_count = raw.lines().count();
        let (md, redacted) = format_for_llm(cwd.as_deref(), raw);
        cx.write_to_clipboard(ClipboardItem::new_string(md));
        let msg = if redacted > 0 {
            format!(
                "{} · {line_count} {} · {redacted} {}",
                s.toast_copied_llm, s.toast_lines_word, s.toast_secrets_redacted
            )
        } else {
            format!(
                "{} · {line_count} {}",
                s.toast_copied_llm, s.toast_lines_word
            )
        };
        self.show_toast(msg, cx);
    }

    pub(super) fn write_paste_to_active_targets(&mut self, text: &str, cx: &mut Context<Self>) {
        self.write_paste_or_execute_to_active_targets(
            text,
            false,
            edda::policy::WriteSource::Paste,
            cx,
        );
    }

    pub(crate) fn write_paste_or_execute_to_active_targets(
        &mut self,
        text: &str,
        send_cr: bool,
        source: edda::policy::WriteSource,
        cx: &mut Context<Self>,
    ) {
        self.write_paste_or_execute_to_active_targets_with_followup(
            text,
            send_cr,
            source,
            WriteFollowUp::default(),
            cx,
        );
    }

    pub(crate) fn write_paste_or_execute_to_active_targets_with_followup(
        &mut self,
        text: &str,
        send_cr: bool,
        source: edda::policy::WriteSource,
        follow_up: WriteFollowUp,
        cx: &mut Context<Self>,
    ) {
        let (targets, is_broadcast) = match self.broadcast {
            BroadcastMode::Off => (self.active_pane_id().into_iter().collect::<Vec<_>>(), false),
            BroadcastMode::Tab | BroadcastMode::Group(_) | BroadcastMode::All => (
                self.panes
                    .keys()
                    .copied()
                    .filter(|&id| self.is_pane_broadcast_target(id))
                    .collect(),
                true,
            ),
        };
        if targets.is_empty() {
            return;
        }
        let _ = self.gate_write_operation_with_followup(
            targets,
            text.to_owned(),
            WriteGateOptions {
                send_cr,
                as_paste: true,
                source,
                is_broadcast,
            },
            follow_up,
            cx,
        );
    }

    pub fn selected_text(&self) -> Option<String> {
        let sel = self.selection?;
        let snap = self.snapshots.get(&sel.pane_id)?;
        sel.extract_text(snap)
    }

    pub fn commit_primary_selection(&mut self, cx: &mut Context<Self>) {
        if let Some(text) = self.selected_text() {
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            cx.write_to_primary(ClipboardItem::new_string(text.clone()));
            #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
            let _ = cx;
            self.last_primary = Some(text);
        }
    }

    pub fn copy_selection_to_clipboard(&mut self, cx: &mut Context<Self>) -> bool {
        if let Some(text) = self.selected_text() {
            cx.write_to_clipboard(ClipboardItem::new_string(text.clone()));
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            cx.write_to_primary(ClipboardItem::new_string(text.clone()));
            self.last_primary = Some(text);
            self.selection = None;
            return true;
        }
        false
    }

    pub(super) fn paste_text_to_pane(
        &mut self,
        pane_id: PaneId,
        text: &str,
        cx: &mut Context<Self>,
    ) {
        if self.mission_control.is_none() && self.is_pane_broadcast_target(pane_id) {
            self.write_paste_to_active_targets(text, cx);
        } else {
            self.gate_write_operation(
                vec![pane_id],
                text.to_owned(),
                false,
                edda::policy::WriteSource::Paste,
                false,
                cx,
            );
        }
    }

    pub fn paste_primary(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        let primary = cx
            .read_from_primary()
            .and_then(|item| item.text())
            .filter(|s| !s.is_empty());
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        let primary: Option<String> = None;

        let text = primary
            .or_else(|| self.last_primary.clone())
            .or_else(|| cx.read_from_clipboard().and_then(|item| item.text()));
        if let Some(text) = text {
            self.paste_text_to_pane(pane_id, &text, cx);
        }
    }

    pub fn paste_clipboard(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        if let Some(item) = cx.read_from_clipboard()
            && let Some(text) = item.text()
        {
            self.paste_text_to_pane(pane_id, &text, cx);
        }
    }

    /// Pastes from clipboard after running Secret Shield redaction (works for any clipboard source).
    pub fn paste_redacted(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        if let Some(item) = cx.read_from_clipboard()
            && let Some(text) = item.text()
            && !text.is_empty()
        {
            let s = strings(self.language());
            let (redacted, count) = redact_secrets(&text);
            let msg = if count > 0 {
                format!("{} · {count} {}", s.toast_pasted, s.toast_secrets_redacted)
            } else {
                s.toast_pasted_no_secrets.to_owned()
            };
            let follow_up = WriteFollowUp {
                toast: Some(msg),
                ..Default::default()
            };
            if self.mission_control.is_none() && self.is_pane_broadcast_target(pane_id) {
                self.write_paste_or_execute_to_active_targets_with_followup(
                    &redacted,
                    false,
                    edda::policy::WriteSource::Paste,
                    follow_up,
                    cx,
                );
            } else {
                let _ = self.gate_write_operation_with_followup(
                    vec![pane_id],
                    redacted,
                    WriteGateOptions {
                        send_cr: false,
                        as_paste: true,
                        source: edda::policy::WriteSource::Paste,
                        is_broadcast: false,
                    },
                    follow_up,
                    cx,
                );
            }
        }
    }
}
