use super::*;

/// Copy the rendered view. A filter may hide most of the PTY, and a newer
/// synchronized update may still be waiting for its first paint.
fn visible_text(snap: &TermSnapshot, filter: Option<&LiveFilterState>) -> String {
    let lines = if let Some(filter) = filter {
        &filter.matched_lines[filter.visible_range(snap.lines.len())]
    } else {
        &snap.lines
    };
    plain_lines(lines, filter.is_none())
}

fn plain_lines(lines: &[crate::pty::TermLine], join_wraps: bool) -> String {
    let mut text = String::new();
    for line in lines {
        if line.wrapped && join_wraps {
            text.push_str(&line.plain_text());
        } else {
            text.push_str(line.plain_text().trim_end_matches(' '));
            text.push('\n');
        }
    }
    text.truncate(text.trim_end_matches('\n').len());
    text
}

impl EddaApp {
    pub(crate) fn copy_pane_id(&mut self, pane: PaneId, cx: &mut Context<Self>) {
        if self.panes.contains_key(&pane) {
            cx.write_to_clipboard(ClipboardItem::new_string(pane.0.to_string()));
            self.show_toast(
                format!(
                    "{} · {}",
                    self.ui_strings().copied_pane_id,
                    self.pane_hint(pane)
                ),
                cx,
            );
        }
    }

    pub(crate) fn copy_pane_reference(&mut self, pane: PaneId, cx: &mut Context<Self>) {
        if self.panes.contains_key(&pane) {
            let reference = serde_json::json!({
                "service_id": crate::control::service_id(std::process::id()),
                "window_id": self.window_id,
                "pane_id": pane.0,
            });
            cx.write_to_clipboard(ClipboardItem::new_string(reference.to_string()));
            self.show_toast(self.ui_strings().copied_pane_ref.to_owned(), cx);
        }
    }

    /// Copies the active selection (or the last command + output block) formatted as Markdown
    /// with Secret Shield redaction, ready to paste into an LLM.
    pub fn copy_for_llm(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        if let Some(sel) = self.selected_text(pane_id) {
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

    pub(super) fn set_primary(&mut self, text: Arc<str>, cx: &mut Context<Self>) {
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        cx.write_to_primary(ClipboardItem::new_string(text.to_string()));
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        let _ = cx;
        self.last_primary = Some(text);
    }

    /// Menu, palette and keyboard all copy plain text from the requested pane.
    pub(crate) fn copy_plain_text(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let selected = self.mission_control.is_none() && self.has_selection(pane_id);
        let text = if let Some(mc) = &self.mission_control {
            self.snapshots
                .get(&pane_id)
                .map(|snap| plain_lines(mc.preview_for_copy(pane_id, snap), true))
        } else if selected {
            // Never replace a blank or unavailable selection with the whole screen.
            self.selected_text(pane_id)
        } else {
            self.snapshots
                .get(&pane_id)
                .map(|snap| visible_text(snap, self.active_filter(pane_id)))
        };
        let Some(text) = text.filter(|s| !s.is_empty()) else {
            self.show_toast(self.ui_strings().toast_nothing_to_copy.to_owned(), cx);
            return;
        };
        if selected {
            // Mouse-up already set the primary selection. A shortcut can also
            // copy an in-progress drag before the button is released.
            if self.selection.as_ref().is_some_and(|s| s.is_dragging()) {
                self.set_primary(Arc::from(text.as_str()), cx);
            }
            self.selection = None;
            cx.notify();
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text));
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
            .or_else(|| self.last_primary.as_ref().map(ToString::to_string))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::dummy_snapshot;
    use crate::pty::{TermCursorShape, TermLine, TermSpan};

    fn line(text: &str, wrapped: bool) -> TermLine {
        TermLine {
            spans: [TermSpan {
                text: text.into(),
                ..Default::default()
            }]
            .into(),
            wrapped,
        }
    }

    #[test]
    fn plain_copy_uses_the_rendered_view_and_respects_the_filter_scroll_position() {
        let mut snap = dummy_snapshot(false, TermCursorShape::Block, false);
        snap.lines = vec![
            line("long ", true),
            line("command   ", false),
            TermLine::default(),
        ];
        assert_eq!(visible_text(&snap, None), "long command");
        let mut filter = LiveFilterState::new(PaneId(1));
        assert!(visible_text(&snap, Some(&filter)).is_empty());
        filter.matched_lines = (0..5)
            .map(|i| line(&i.to_string(), false))
            .collect::<Vec<_>>()
            .into();
        assert_eq!(visible_text(&snap, Some(&filter)), "2\n3\n4");
        assert!(filter.scroll(1, snap.lines.len()));
        assert_eq!(visible_text(&snap, Some(&filter)), "1\n2\n3");
    }
}
