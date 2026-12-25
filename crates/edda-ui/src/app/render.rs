//! Root GPUI `Render` implementation for `EddaApp`.

use gpui::{
    Context, DispatchPhase, ExternalPaths, FontWeight, InteractiveElement, IntoElement,
    ModifiersChangedEvent, MouseButton, MouseMoveEvent, MouseUpEvent, ParentElement, Render,
    SharedString, Styled, Window, canvas, div,
};

use crate::pane::{PaneId, PaneNode, SplitAxis};
use crate::ui::ds;
use crate::ui::mission_control::render_mission_control;
use crate::ui::modals::{
    render_close_confirm, render_diff_modal, render_proposal_bar, render_protection_confirm,
};
use crate::ui::settings::render_settings_overlay;
use crate::ui::ssh::render_ssh_overlay;

use super::{EddaApp, TITLEBAR_DRAG_SLOP};

impl Render for EddaApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Free replaced/evicted and closed-pane Kitty/Sixel textures from GPUI's GPU sprite atlas.
        for image in self.pending_dropped_images.drain(..).chain(
            self.panes
                .values()
                .flat_map(|pane| pane.drain_retired_textures()),
        ) {
            if let Some(rendered) = self.terminal_images.retire(&image) {
                let _ = window.drop_image(rendered);
            }
        }
        self.window_active = window.is_window_active();
        if self.has_exited_panes_to_prune() {
            cx.defer_in(window, |app, window, cx| {
                app.prune_exited_panes(window, cx);
            });
        }
        if std::mem::take(&mut self.needs_focus_on_render) && !self.has_active_overlay() {
            window.focus(&self.focus, cx);
        }
        if self
            .live_filter
            .as_ref()
            .is_some_and(|f| !self.panes.contains_key(&f.pane_id))
        {
            self.retarget_live_filter(cx);
        }
        if self.has_active_overlay() {
            self.hovered_link = None;
        }
        if should_sync_cursor_blink_task(
            self.cursor_blink_task_active,
            self.active_cursor_blinking(),
        ) {
            self.ensure_cursor_blink_task(cx);
        }
        self.sync_pane_sizes(window);
        let t = self.theme();
        let op = self.window_opacity();
        let viewport = window.viewport_size();

        let body = if self.settings_overlay.is_some() || self.mission_control.is_some() {
            div().flex_1().into_any_element()
        } else if let Some(tab) = self.tabs.get(self.active_tab) {
            // Returning from Mission Control can expose a dirty pane whose
            // original wake was consumed while its card was offscreen.
            let mut wake_if_dirty = |id| {
                if self.panes.get(&id).is_some_and(|s| s.is_dirty()) {
                    let _ = self.wake_tx.try_send(());
                }
            };
            if tab.zoomed {
                wake_if_dirty(tab.focused_pane);
            } else {
                tab.root.for_each_leaf(&mut wake_if_dirty);
            }
            if tab.zoomed {
                let single = PaneNode::Leaf(tab.focused_pane);
                crate::ui::terminal_view::render_pane_node(
                    self,
                    &single,
                    tab.focused_pane,
                    false,
                    t,
                    cx,
                )
            } else {
                let multiple = matches!(tab.root, PaneNode::Split { .. });
                crate::ui::terminal_view::render_pane_node(
                    self,
                    &tab.root,
                    tab.focused_pane,
                    multiple,
                    t,
                    cx,
                )
            }
        } else if self.tabs.is_empty() {
            crate::ui::mission_control::render_empty(self, t, cx).into_any_element()
        } else {
            div()
                .flex_1()
                .bg(t.bg_hsla().opacity(op))
                .into_any_element()
        };

        let mut root = div()
            .id("edda-root")
            .font_family(".SystemUIFont")
            .relative()
            .track_focus(&self.focus)
            .size_full()
            .text_color(t.fg_hsla())
            .flex()
            .flex_col()
            .overflow_hidden();

        #[cfg(any(target_os = "macos", test))]
        {
            root = super::mac_menu::attach(root, self, cx);
        }

        if op >= 1.0 {
            root = root.bg(t.bg_hsla());
        }

        if !window.is_maximized() {
            root = root.border_1().border_color(t.border_hsla().opacity(0.7));
        }

        let selecting = self.selection.as_ref().is_some_and(|s| s.is_dragging());
        let mut root = root
            .capture_any_mouse_down(cx.listener(|this, _, _, _| {
                this.clicked_tab_id = None;
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.commit_rename(cx);
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.commit_rename(cx);
                }),
            )
            .on_key_down(cx.listener(Self::handle_key_down))
            .on_key_up(cx.listener(Self::handle_key_up))
            .on_modifiers_changed(
                cx.listener(|this, event: &ModifiersChangedEvent, window, cx| {
                    this.update_hovered_link(
                        window.mouse_position(),
                        super::is_primary_cmd_modifier(&event.modifiers),
                        cx,
                    );
                }),
            )
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| {
                this.handle_external_drop(paths.paths(), cx);
            }))
            .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, win, cx| {
                if let Some((pane_id, btn)) = this.tui_mouse_down {
                    if event.pressed_button != Some(tui_drag_button(btn)) {
                        this.tui_mouse_down = None;
                        this.last_tui_drag = None;
                        if let Some(session) = this.panes.get(&pane_id) {
                            let (row, col) = this
                                .point_to_cell_click(pane_id, event.position)
                                .unwrap_or((0, 0));
                            session.send_mouse_event(
                                btn,
                                col,
                                row,
                                false,
                                false,
                                crate::pty::MouseModifiers {
                                    shift: event.modifiers.shift,
                                    alt: event.modifiers.alt,
                                    ctrl: event.modifiers.control,
                                },
                            );
                        }
                    } else if let Some(session) = this.panes.get(&pane_id)
                        && session.mouse_drag_active()
                        && let Some((row, col)) = this.point_to_cell_click(pane_id, event.position)
                    {
                        let mod_bits = tui_drag_mod_bits(
                            event.modifiers.shift,
                            event.modifiers.alt,
                            event.modifiers.control,
                        );
                        if matches!(
                            tui_drag_dedup(
                                &mut this.last_tui_drag,
                                event.pressed_button,
                                pane_id,
                                row,
                                col,
                                btn,
                                mod_bits,
                            ),
                            Ok(true)
                        ) {
                            session.send_mouse_event(
                                btn,
                                col,
                                row,
                                true,
                                true,
                                crate::pty::MouseModifiers {
                                    shift: event.modifiers.shift,
                                    alt: event.modifiers.alt,
                                    ctrl: event.modifiers.control,
                                },
                            );
                        }
                    }
                }
                if let Some(origin) = this.titlebar_drag_origin {
                    if event.pressed_button != Some(MouseButton::Left) {
                        this.titlebar_drag_origin = None;
                    } else if (f32::from(event.position.x - origin.x)).abs() >= TITLEBAR_DRAG_SLOP
                        || (f32::from(event.position.y - origin.y)).abs() >= TITLEBAR_DRAG_SLOP
                    {
                        this.titlebar_drag_origin = None;
                        win.start_window_move();
                    }
                }
                if let Some(drag) = this.split_drag {
                    if event.pressed_button != Some(MouseButton::Left) {
                        this.split_drag = None;
                    } else if let Some(&(sx, sy, sw, sh)) = this.split_rects.get(&drag.split_id) {
                        let ratio = match drag.axis {
                            SplitAxis::Horizontal => {
                                (f32::from(event.position.x) - sx) / sw.max(1.0)
                            }
                            SplitAxis::Vertical => (f32::from(event.position.y) - sy) / sh.max(1.0),
                        };
                        if let Some(tab) = this.tabs.get_mut(this.active_tab)
                            && tab.root.set_ratio(drag.split_id, ratio)
                        {
                            this.bump_layout_version();
                            cx.notify();
                        }
                    }
                }
                // A quick drag can finish before the first frame with capture.
                if !selecting {
                    this.move_selection(event, cx);
                }
                this.update_hovered_link(
                    event.position,
                    super::is_primary_cmd_modifier(&event.modifiers),
                    cx,
                );
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, event: &MouseUpEvent, _, cx| {
                    this.finish_tui_mouse_up(event);
                    this.titlebar_drag_origin = None;
                    this.split_drag = None;
                    let sb_ended = this.scrollbar_drag.take().is_some();
                    this.finish_selection(true, cx);
                    if sb_ended {
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, event: &MouseUpEvent, _, cx| {
                    this.finish_tui_mouse_up(event);
                    this.finish_selection(false, cx);
                }),
            )
            .on_mouse_up(
                MouseButton::Right,
                cx.listener(|this, event: &MouseUpEvent, _, _| {
                    this.finish_tui_mouse_up(event);
                }),
            )
            .on_mouse_up(
                MouseButton::Middle,
                cx.listener(|this, event: &MouseUpEvent, _, _| {
                    this.finish_tui_mouse_up(event);
                }),
            )
            .children(
                self.mission_control
                    .is_none()
                    .then(|| self.titlebar.clone()),
            )
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .flex()
                    .overflow_hidden()
                    .child(body),
            );

        let lang = self.language();
        let height = f32::from(viewport.height);
        if let Some(search) = &self.search {
            root = root.child(crate::ui::search_bar::render(search, lang, t, cx));
        }

        if self.mission_control.is_none()
            && let Some(active_id) = self.active_pane_id()
            && let Some(proposal) = self.pending_proposals.get(&active_id)
        {
            let cov = crate::ui::titlebar::pane_coverage_summary(self, Some(active_id));
            root = root.child(render_proposal_bar(
                active_id,
                proposal,
                cov.headline,
                self.font_family.clone(),
                lang,
                t,
                cx,
            ));
        }

        if let Some(filter) = &self.live_filter {
            root = root.child(crate::ui::search_bar::render_live_filter(
                filter, lang, t, cx,
            ));
        }

        if let Some(palette) = &self.palette {
            root = root.child(crate::ui::palette::render(self, palette, height, t, cx));
        }

        if let Some(history) = &self.history {
            root = root.child(crate::ui::history::render(self, history, height, t, cx));
        }

        if let Some(audit) = &self.audit_history {
            root = root.child(crate::ui::audit_history::render(self, audit, height, t, cx));
        }

        if let Some(diff) = &mut self.diff_modal {
            diff.visible_rows =
                ds::surface::visible_rows(height, 145., 23., super::DIFF_MODAL_VISIBLE_ROWS);
            diff.scroll_offset = diff.scroll_offset.min(diff.max_scroll());
            root = root.child(render_diff_modal(
                diff,
                self.font_family.clone(),
                lang,
                t,
                cx,
            ));
        }

        root = root.children(render_mission_control(self, t, window, cx));
        if let Some(menu) = &self.context_menu {
            root = root.child(crate::ui::context_menu::render(self, menu, t, window, cx));
        }

        if let Some(settings) = &self.settings_overlay {
            root = root.child(render_settings_overlay(
                self,
                settings,
                viewport.width.into(),
                t,
                cx,
            ));
        }

        if let Some(ssh) = &self.ssh_overlay {
            root = root.child(render_ssh_overlay(ssh, lang, height, t, cx));
        }

        let modal_open = self.pending_protection_confirm.is_some() || self.pending_close.is_some();
        if !modal_open && let Some((msg, _)) = &self.toast {
            root = root.child(
                div()
                    .absolute()
                    .bottom(ds::space::lg())
                    .right(ds::space::xl())
                    .px(ds::space::lg())
                    .py(ds::space::sm())
                    .rounded(ds::radius::md())
                    .bg(t.tab_active_hsla())
                    .border_1()
                    .border_color(t.accent_hsla().opacity(0.75))
                    .shadow(ds::shadow::toast())
                    .text_size(ds::text::base())
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(t.fg_hsla())
                    .child(SharedString::from(msg.clone())),
            );
        }

        if !self.plugin_notifications.is_empty() {
            let weak = cx.weak_entity();
            cx.defer(move |cx| {
                let _ = weak.update(cx, |app, cx| {
                    let drained = app.drain_plugin_notifications();
                    if let Some(last) = drained.last() {
                        let msg = if last.body.trim().is_empty() {
                            format!("[{}] {}", last.plugin_name, last.title)
                        } else {
                            format!("[{}] {}: {}", last.plugin_name, last.title, last.body)
                        };
                        app.show_toast(msg, cx);
                    }
                });
            });
        }

        if let Some((pending, procs)) = &self.pending_close {
            root = root.child(render_close_confirm(self, pending, procs, t, cx));
        }

        if let Some(pending) = &self.pending_protection_confirm {
            root = root.child(render_protection_confirm(
                self,
                pending,
                (viewport.width.into(), height),
                t,
                cx,
            ));
        }

        // Keep tracking an active drag over the frame, other panes and outside
        // the root hitbox while the platform still owns the button grab.
        if selecting || self.scrollbar_drag.is_some() {
            let scrollbar = self.scrollbar_drag;
            let entity = cx.entity().downgrade();
            root = root.child(
                canvas(
                    |_, _, _| {},
                    move |_, _, window, _| {
                        let entity_move = entity.clone();
                        window.on_mouse_event(move |event: &MouseMoveEvent, phase, _, cx| {
                            if selecting && phase == DispatchPhase::Capture {
                                let _ = entity_move
                                    .update(cx, |this, cx| this.move_selection(event, cx));
                            }
                            let Some(sb) = scrollbar else { return };
                            if phase != DispatchPhase::Bubble {
                                return;
                            }
                            let _ = entity_move.update(cx, |this, cx| {
                                if event.pressed_button != Some(MouseButton::Left) {
                                    this.scrollbar_drag = None;
                                    cx.notify();
                                } else {
                                    this.drag_scrollbar_to(
                                        sb.pane_id,
                                        f32::from(event.position.y),
                                        sb.grab_offset_px,
                                        cx,
                                    );
                                }
                            });
                        });
                        if scrollbar.is_none() {
                            return;
                        }
                        let entity_up = entity.clone();
                        window.on_mouse_event(move |event: &MouseUpEvent, phase, _, cx| {
                            if phase == DispatchPhase::Bubble && event.button == MouseButton::Left {
                                let _ = entity_up.update(cx, |this, cx| {
                                    if this.scrollbar_drag.take().is_some() {
                                        cx.notify();
                                    }
                                });
                            }
                        });
                    },
                )
                .absolute()
                .size_0(),
            );
        }

        root
    }
}

pub(super) fn should_sync_cursor_blink_task(task_active: bool, blink_active: bool) -> bool {
    task_active != blink_active
}

pub(super) fn tui_drag_button(btn: u8) -> MouseButton {
    match btn {
        1 => MouseButton::Middle,
        2 => MouseButton::Right,
        _ => MouseButton::Left,
    }
}

pub(super) fn tui_drag_mod_bits(shift: bool, alt: bool, control: bool) -> u8 {
    u8::from(shift) | (u8::from(alt) << 1) | (u8::from(control) << 2)
}

pub(super) fn tui_drag_dedup(
    last_drag: &mut Option<(PaneId, usize, usize, u8, u8)>,
    pressed_button: Option<MouseButton>,
    pane_id: PaneId,
    row: usize,
    col: usize,
    btn: u8,
    mod_bits: u8,
) -> Result<bool, ()> {
    if pressed_button != Some(tui_drag_button(btn)) {
        *last_drag = None;
        return Err(());
    }
    let key = (pane_id, row, col, btn, mod_bits);
    if *last_drag == Some(key) {
        Ok(false)
    } else {
        *last_drag = Some(key);
        Ok(true)
    }
}

pub(super) fn shell_escape_path(path: &str) -> String {
    if path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ':'))
    {
        path.to_owned()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}
