//! Persistent daemon-backed `PtySession` constructors (`spawn_persistent` and `attach_daemon`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
#[cfg(test)]
use std::time::Instant;

use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::Crosswords;
use rio_vt::event::WindowId;
use rio_vt::performer::handler::Processor;

use super::reader::{TmuxFilter, feed_osc};
use edda_daemon::client::{
    DaemonAttachment, DaemonPtyWriter, attach_on_daemon, connect_for_spawn, submit_spawn,
};
use edda_daemon::protocol::{ClientReq, DaemonResp};

use super::extract::{make_crosswords_size, normalize_size};
use super::listener::EddaEventListener;
use super::osc133::{Osc133State, OscStreamScanner};
use super::radar::SyncTiming;
use super::session::{DaemonHandle, PtySandboxMetadata, PtySession};
use super::shell_integration::{
    ShellCapabilityMatrix, prepare_shell_launch, shell_capability_matrix_for_program,
};

pub(super) struct AttachmentSize {
    pub(super) cols: u16,
    pub(super) rows: u16,
    pub(super) cell_w: u16,
    pub(super) cell_h: u16,
    pub(super) width_px: u16,
    pub(super) height_px: u16,
}
mod spawn;

impl PtySession {
    /// Re-attaches to an existing live PTY on `edda daemon` and replays its recent VT ring buffer.
    pub fn attach_daemon(
        daemon_pane_id: u64,
        crate::pty::TerminalSize {
            cols,
            rows,
            cell_w,
            cell_h,
        }: crate::pty::TerminalSize,
        scrollback_lines: usize,
        events: impl Into<crate::pty::PtyEvents>,
    ) -> Result<Self, String> {
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);
        let attachment = attach_on_daemon(daemon_pane_id, cols, rows, width_px, height_px)?;
        if !attachment.alive {
            return Err(format!("daemon pane {daemon_pane_id} already exited"));
        }
        Self::from_daemon_attachment(
            "shell".to_owned(),
            attachment,
            AttachmentSize {
                cols,
                rows,
                cell_w,
                cell_h,
                width_px,
                height_px,
            },
            scrollback_lines,
            events,
        )
    }

    fn from_daemon_attachment(
        title: String,
        attachment: DaemonAttachment,
        AttachmentSize {
            cols,
            rows,
            cell_w,
            cell_h,
            width_px,
            height_px,
        }: AttachmentSize,
        scrollback_lines: usize,
        events: impl Into<crate::pty::PtyEvents>,
    ) -> Result<Self, String> {
        Self::from_daemon_attachment_with(
            title,
            attachment,
            AttachmentSize {
                cols,
                rows,
                cell_w,
                cell_h,
                width_px,
                height_px,
            },
            scrollback_lines,
            events,
            attach_on_daemon,
        )
    }

    fn from_daemon_attachment_with<F>(
        title: String,
        attachment: DaemonAttachment,
        AttachmentSize {
            cols,
            rows,
            cell_w,
            cell_h,
            width_px,
            height_px,
        }: AttachmentSize,
        scrollback_lines: usize,
        events: impl Into<crate::pty::PtyEvents>,
        reattach_fn: F,
    ) -> Result<Self, String>
    where
        F: Fn(u64, u16, u16, u16, u16) -> Result<DaemonAttachment, String> + Send + 'static,
    {
        let crate::pty::PtyEvents { wake_tx, palette } = events.into();
        let writer = super::writer::PtyWriter::for_remote(
            Box::new(DaemonPtyWriter::new(Arc::clone(&attachment.writer))),
            wake_tx.clone(),
            attachment.device_replies.then(|| attachment.writer.clone()),
        )?;
        let dirty = Arc::new(AtomicBool::new(true));
        let bell = Arc::new(AtomicBool::new(false));
        let osc52_clipboard = Arc::new(Mutex::new(None));
        let exited = Arc::new(AtomicBool::new(!attachment.alive));
        let timing = Arc::new(Mutex::new(SyncTiming::default()));
        let mut initial_osc133 = Osc133State::with_capability(ShellCapabilityMatrix::default());
        initial_osc133.daemon_protection = Some((
            attachment.protection_override,
            attachment.protection_origin,
            attachment.effective_protected,
        ));
        initial_osc133.daemon_coverage = attachment.coverage.clone();
        let osc133 = Arc::new(Mutex::new(initial_osc133));
        let progress = Arc::new(Mutex::new(None));
        let osc7 = Arc::new(Mutex::new(None));
        let local_host = edda_platform::local_hostname();
        let tmux_events = Arc::new(Mutex::new(Vec::new()));
        let has_tmux_events = Arc::new(AtomicBool::new(false));
        let textures = Arc::new(Mutex::new(HashMap::new()));
        let retired_textures = Arc::new(Mutex::new(Vec::new()));
        let has_retired_textures = Arc::new(AtomicBool::new(false));
        let detach_on_drop = Arc::new(AtomicBool::new(false));
        let killed_on_drop = Arc::new(AtomicBool::new(false));
        let history_epoch = Arc::new(AtomicU64::new(0));
        let replaying = Arc::new(AtomicBool::new(!attachment.replay.is_empty()));
        let sandbox_meta = Arc::new(Mutex::new(PtySandboxMetadata {
            session_id: attachment.session_id.clone(),
            sandbox_report: attachment.sandbox_applied.clone(),
            process_registration: attachment.process_registration.clone(),
            coverage_registry: None,
        }));

        let listener = EddaEventListener {
            device: crate::pty::device::Device::new(palette, cols, rows, width_px, height_px),
            writer: writer.clone(),
            textures: Arc::clone(&textures),
            retired_textures: Arc::clone(&retired_textures),
            has_retired_textures: Arc::clone(&has_retired_textures),
            dirty: Arc::clone(&dirty),
            bell: Arc::clone(&bell),
            replaying: Arc::clone(&replaying),
            osc52_clipboard: Arc::clone(&osc52_clipboard),
            wake_tx: wake_tx.clone(),
            pending_pty_writes: Arc::new(Mutex::new(Vec::new())),
            pending_graphics: Arc::new(Mutex::new(Vec::new())),
        };
        let listener_bg = listener.clone();
        let listener_session = listener.clone();

        let cw_size = make_crosswords_size(cols, rows, width_px, height_px, cell_w, cell_h);
        let mut cw = Crosswords::new(
            cw_size,
            CursorShape::Block,
            listener,
            WindowId::from(0),
            0,
            scrollback_lines,
        );

        let mut parser = Processor::default();
        let mut osc_scanner = OscStreamScanner::default();
        if !attachment.replay.is_empty() {
            feed_osc(
                &mut osc_scanner,
                &attachment.replay,
                &osc133,
                &progress,
                &osc7,
                local_host.as_deref(),
            );
            parser.advance(&mut cw, &attachment.replay);
            cw.send_graphics_updates();
            listener_session.flush_deferred();
            replaying.store(false, Ordering::Release);
        }
        let cached_mode = Arc::new(AtomicU32::new(cw.mode().bits()));
        let term = Arc::new(Mutex::new(cw));

        let term_bg = Arc::clone(&term);
        let cached_mode_bg = Arc::clone(&cached_mode);
        let history_epoch_bg = Arc::clone(&history_epoch);
        let dirty_bg = Arc::clone(&dirty);
        let exited_bg = Arc::clone(&exited);
        let timing_bg = Arc::clone(&timing);
        let osc133_bg = Arc::clone(&osc133);
        let progress_bg = Arc::clone(&progress);
        let osc7_bg = Arc::clone(&osc7);
        let local_host_bg = local_host.clone();
        let tmux_bg = Arc::clone(&tmux_events);
        let has_tmux_bg = Arc::clone(&has_tmux_events);
        let wake_bg = wake_tx.clone();
        let replaying_bg = Arc::clone(&replaying);
        let daemon_pane_id = attachment.daemon_pane_id;
        let shared_writer = Arc::clone(&attachment.writer);
        let writer_bg = writer.clone();
        let sandbox_meta_bg = Arc::clone(&sandbox_meta);
        let session_alive = Arc::downgrade(&detach_on_drop);
        let mut reader = attachment.reader;
        let mut consumed = attachment.replay_end;
        let mut pending_replay = None;
        let mut exit_after_replay = false;

        if attachment.alive {
            let read_stream = move || {
                let mut tmux_filter = TmuxFilter::default();
                let mut frame_buf = Vec::with_capacity(32 * 1024);
                let mut clean_exit = false;
                let mut pane_gone = false;
                loop {
                    let frame = if let Some(bytes) = pending_replay.take() {
                        frame_buf = bytes;
                        replaying_bg.store(true, Ordering::Release);
                        Ok(edda_daemon::protocol::FrameTag::Data)
                    } else {
                        replaying_bg.store(false, Ordering::Release);
                        if exit_after_replay {
                            clean_exit = true;
                            break;
                        }
                        edda_daemon::protocol::read_frame_into(&mut reader, &mut frame_buf)
                    };
                    match frame {
                        Ok(edda_daemon::protocol::FrameTag::Data) => {
                            if let Some(offset) = &mut consumed {
                                *offset += frame_buf.len() as u64;
                            }
                            let bytes_slice =
                                tmux_filter.filter(&frame_buf, &tmux_bg, &has_tmux_bg, &wake_bg);
                            if !bytes_slice.is_empty() {
                                let osc_fed = feed_osc(
                                    &mut osc_scanner,
                                    bytes_slice,
                                    &osc133_bg,
                                    &progress_bg,
                                    &osc7_bg,
                                    local_host_bg.as_deref(),
                                );
                                let new_burst = super::reader::advance_terminal(
                                    &term_bg,
                                    &mut parser,
                                    bytes_slice,
                                    &history_epoch_bg,
                                    &cached_mode_bg,
                                    &timing_bg,
                                );
                                listener_bg.flush_deferred();
                                if !dirty_bg.swap(true, Ordering::AcqRel) || new_burst || osc_fed {
                                    let _ = wake_bg.try_send(());
                                }
                            }
                        }
                        Ok(edda_daemon::protocol::FrameTag::Json) => {
                            if matches!(
                                serde_json::from_slice::<DaemonResp>(&frame_buf),
                                Ok(DaemonResp::Exited { .. } | DaemonResp::Ok)
                            ) {
                                clean_exit = true;
                                break;
                            }
                        }
                        Ok(edda_daemon::protocol::FrameTag::Resize) => {}
                        Err(err) => {
                            if session_alive.strong_count() == 0 {
                                break;
                            }
                            if let Ok(s) = shared_writer.try_lock() {
                                let _ = s.shutdown(std::net::Shutdown::Both);
                            }
                            let (cur_cols, cur_rows) = {
                                let guard = term_bg
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                (
                                    guard.columns().clamp(10, 500) as u16,
                                    guard.screen_lines().clamp(4, 200) as u16,
                                )
                            };
                            let width_px = cur_cols.saturating_mul(cell_w);
                            let height_px = cur_rows.saturating_mul(cell_h);

                            let mut reattached = None;
                            let mut last_err = err.to_string();
                            for attempt in 0..2 {
                                if attempt > 0 {
                                    thread::sleep(std::time::Duration::from_millis(50));
                                }
                                if session_alive.strong_count() == 0 {
                                    break;
                                }
                                match reattach_fn(
                                    daemon_pane_id,
                                    cur_cols,
                                    cur_rows,
                                    width_px,
                                    height_px,
                                ) {
                                    Ok(new_att) => {
                                        reattached = Some(new_att);
                                        break;
                                    }
                                    Err(e) => {
                                        let gone = e.contains("not found") || e.contains("exited");
                                        last_err = e;
                                        if gone {
                                            pane_gone = true;
                                            break;
                                        }
                                    }
                                }
                            }

                            if let Some(new_att) = reattached {
                                if let Ok(mut st) = osc133_bg.lock() {
                                    st.daemon_protection = Some((
                                        new_att.protection_override,
                                        new_att.protection_origin,
                                        new_att.effective_protected,
                                    ));
                                    st.daemon_coverage = new_att.coverage.clone();
                                }
                                if let Ok(mut meta) = sandbox_meta_bg.lock() {
                                    let canonical_sid = if meta.coverage_registry.is_some() {
                                        meta.session_id.clone().or(new_att.session_id.clone())
                                    } else {
                                        new_att
                                            .session_id
                                            .clone()
                                            .or_else(|| meta.session_id.clone())
                                    };
                                    meta.session_id = canonical_sid.clone();
                                    if let Some(mut report) = new_att.sandbox_applied {
                                        if let Some(ref sid) = canonical_sid {
                                            report.session_id = sid.clone();
                                        }
                                        meta.sandbox_report = Some(report);
                                    }
                                    if let Some(mut reg) = new_att.process_registration {
                                        if let Some(ref sid) = canonical_sid {
                                            reg.session_id = sid.clone();
                                        }
                                        meta.process_registration = Some(reg);
                                    }
                                }
                                if let (Ok(mut dst), Ok(mut src)) =
                                    (shared_writer.lock(), new_att.writer.lock())
                                {
                                    std::mem::swap(&mut *dst, &mut *src);
                                }
                                writer_bg.clear_failure();

                                // A reconnect continues the existing VT stream. Keep local history,
                                // alternate screen and partial parser state across the transport break.
                                let mut bytes = new_att.replay;
                                let skip = match (consumed, new_att.replay_end) {
                                    (Some(pos), Some(end)) => {
                                        let start = end.saturating_sub(bytes.len() as u64);
                                        if pos < start {
                                            eprintln!(
                                                "edda: pane {daemon_pane_id} missed {} bytes beyond daemon history",
                                                start - pos
                                            );
                                            parser = Processor::default();
                                            osc_scanner = OscStreamScanner::default();
                                            tmux_filter = TmuxFilter::default();
                                        }
                                        pos.saturating_sub(start).min(bytes.len() as u64) as usize
                                    }
                                    // Legacy daemons lack offsets. Prefer keeping the local history.
                                    _ => bytes.len(),
                                };
                                bytes.drain(..skip);
                                consumed = new_att
                                    .replay_end
                                    .map(|end| end.saturating_sub(bytes.len() as u64));
                                pending_replay = (!bytes.is_empty()).then_some(bytes);
                                exit_after_replay = !new_att.alive;
                                reader = new_att.reader;
                                continue;
                            }

                            if !pane_gone && session_alive.strong_count() > 0 {
                                eprintln!(
                                    "edda: daemon transport disconnected for pane {daemon_pane_id}: {last_err}"
                                );
                            }
                            break;
                        }
                    }
                }
                writer_bg.close_remote();
                if clean_exit || pane_gone {
                    exited_bg.store(true, Ordering::Release);
                }
                dirty_bg.store(true, Ordering::Release);
                let _ = wake_bg.try_send(());
            };
            thread::Builder::new()
                .name(format!("edda-daemon-reader-{daemon_pane_id}"))
                .spawn(read_stream)
                .map_err(|e| format!("spawn daemon reader thread failed: {e}"))?;
        }

        Ok(Self {
            turn_monitor: None,
            title,
            term,
            listener: listener_session,
            cached_mode,
            history_epoch,
            textures,
            retired_textures,
            has_retired_textures,
            dirty,
            bell,
            osc52_clipboard,
            exited,
            timing,
            osc133,
            progress,
            osc7,
            local_host,
            tmux_events,
            has_tmux_events,
            tmux_cmd_queue: crate::tmux::TmuxCmdQueue::new(),
            tmux_gateway_sink: OnceLock::new(),
            virtual_parser: None,
            wake_tx,
            writer,
            master: None,
            child: None,
            daemon_handle: Some(DaemonHandle {
                id: attachment.daemon_pane_id,
                stream: attachment.writer,
                detach: detach_on_drop,
                killed: killed_on_drop,
                #[cfg(test)]
                kill_sync_hook: None,
            }),
            last_size: (cols, rows, cell_w, cell_h),
            shell_pid: attachment.shell_pid,
            profile: attachment.profile,
            direct_command: attachment.direct_command,
            wsl_distro: None,
            sandbox_meta,
        })
    }
}

#[cfg(test)]
mod tests;
