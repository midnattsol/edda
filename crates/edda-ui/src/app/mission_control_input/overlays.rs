use super::*;

impl EddaApp {
    pub(super) fn coordination_key(
        &mut self,
        event: &KeyDownEvent,
        cx: &mut Context<Self>,
    ) -> bool {
        let key = event.keystroke.key.as_str();
        if let Some(mc) = self.mission_control.as_mut()
            && mc.coordinating
        {
            if key == "escape" {
                mc.coordinating = false;
            } else if matches!(key, "pageup" | "pagedown") {
                let handle = &self.coordination.scroll.handle;
                let mut pos = handle.offset();
                let amount = handle.bounds().size.height * 0.8;
                pos.y = (pos.y + if key == "pageup" { amount } else { -amount })
                    .clamp(-handle.max_offset().y, gpui::px(0.));
                handle.set_offset(pos);
            } else if key != "enter" {
                self.coordination.draft.handle_key(event, cx);
            }
            cx.notify();
            return true;
        }
        false
    }
    pub(super) fn dismiss_mission_overlay(
        &mut self,
        event: &KeyDownEvent,
        cx: &mut Context<Self>,
    ) -> bool {
        let key = event.keystroke.key.as_str();
        if let Some(mc) = &mut self.mission_control
            && std::mem::take(&mut mc.show_shortcuts)
        {
            // A key dismissing help must never leak into a live terminal.
            let live = mc.interactive_pane.is_some();
            cx.notify();
            if live
                || matches!(key, "escape" | "?")
                || event.keystroke.key_char.as_deref() == Some("?")
            {
                return true;
            }
        }
        if key == "escape"
            && let Some(mc) = &mut self.mission_control
            && std::mem::take(&mut mc.more_open)
        {
            cx.notify();
            return true;
        }

        false
    }
}
