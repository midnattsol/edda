//! `PtySession` lifecycle: spawning real/virtual PTYs, reader thread, I/O, resize, and activity.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
#[cfg(unix)]
use std::time::Duration;
use std::time::Instant;

use super::TerminalImage;
use portable_pty::{Child, MasterPty, PtySize};
use rio_vt::ansi::mode::{NamedPrivateMode, PrivateMode};
use rio_vt::crosswords::grid::row::SemanticPrompt;
use rio_vt::crosswords::pos::{Column, Line};
use rio_vt::crosswords::square::Square;
use rio_vt::crosswords::{Crosswords, Mode};
use rio_vt::performer::handler::{Handler, Processor};

use crate::tmux::TmuxEvent;

use super::extract::{make_crosswords_size, normalize_size};
use super::listener::{EddaEventListener, TextureMap};
use super::osc133::{Osc133State, OscCommitCtx, OscStreamScanner, PtyTelemetryEvent};
use super::query::{
    extract_last_command_block_from_lines, extract_plain_line, recent_plain_text_locked,
};
use super::radar::SyncTiming;
use super::shell_integration::ShellCapabilityMatrix;
use super::{CwdLocation, ProgressStatus, TermLine};

#[cfg(unix)]
pub(super) struct DaemonHandle {
    pub(super) id: u64,
    pub(super) stream: Arc<Mutex<std::os::unix::net::UnixStream>>,
    pub(super) detach: Arc<AtomicBool>,
    pub(super) killed: Arc<AtomicBool>,
    #[cfg(test)]
    pub(super) kill_sync_hook: Option<Arc<dyn Fn(u64, Duration) + Send + Sync>>,
}

#[cfg(unix)]
fn run_kill_sync(
    id: u64,
    timeout: Duration,
    #[cfg(test)] hook: Option<&Arc<dyn Fn(u64, Duration) + Send + Sync>>,
) {
    #[cfg(test)]
    if let Some(f) = hook {
        f(id, timeout);
        return;
    }
    edda_daemon::client::kill_pane_sync(id, timeout);
}

#[derive(Default)]
pub(super) struct PtySandboxMetadata {
    pub(super) session_id: Option<edda_security_core::execution::ExecutionSessionId>,
    pub(super) sandbox_report: Option<edda_exec_runtime::sandbox::SandboxAppliedReport>,
    pub(super) process_registration:
        Option<edda_exec_runtime::process_supervision::ProcessRegistration>,
    pub(super) coverage_registry: Option<Arc<edda_security_core::execution::CoverageRegistry>>,
}

pub struct PtySession {
    pub turn_monitor: Option<Arc<dyn edda_plugin_host::adapters::TurnObserver>>,
    pub profile: Option<String>,
    pub(super) title: String,
    pub(super) term: Arc<Mutex<Crosswords<EddaEventListener>>>,
    pub(super) listener: EddaEventListener,
    pub(super) cached_mode: Arc<AtomicU32>,
    pub(super) history_epoch: Arc<AtomicU64>,
    pub(super) textures: TextureMap,
    pub(super) retired_textures: Arc<Mutex<Vec<Arc<TerminalImage>>>>,
    pub(super) has_retired_textures: Arc<AtomicBool>,
    pub(super) dirty: Arc<AtomicBool>,
    pub(super) bell: Arc<AtomicBool>,
    pub(super) osc52_clipboard: Arc<Mutex<Option<String>>>,
    pub(super) exited: Arc<AtomicBool>,
    pub(super) timing: Arc<Mutex<SyncTiming>>,
    pub(super) osc133: Arc<Mutex<Osc133State>>,
    pub(super) progress: Arc<Mutex<Option<ProgressStatus>>>,
    pub(super) osc7: Arc<Mutex<Option<CwdLocation>>>,
    pub(super) local_host: Option<String>,
    pub(super) tmux_events: Arc<Mutex<Vec<TmuxEvent>>>,
    pub(super) has_tmux_events: Arc<AtomicBool>,
    pub(super) tmux_cmd_queue: crate::tmux::TmuxCmdQueue,
    pub(super) tmux_gateway_sink: OnceLock<Arc<Mutex<crate::tmux::TmuxGatewaySink>>>,
    pub(super) virtual_parser: Option<Mutex<(Processor, OscStreamScanner)>>,
    pub(super) wake_tx: async_channel::Sender<()>,
    pub(super) writer: super::writer::PtyWriter,
    pub(super) master: Option<Arc<Mutex<Box<dyn MasterPty + Send>>>>,
    pub(super) child: Option<Arc<Mutex<Box<dyn Child + Send + Sync>>>>,
    #[cfg(unix)]
    pub(super) daemon_handle: Option<DaemonHandle>,
    pub(super) last_size: (u16, u16, u16, u16),
    pub(super) shell_pid: Option<u32>,
    pub(super) direct_command: bool,
    pub(super) wsl_distro: Option<String>,
    pub(super) sandbox_meta: Arc<Mutex<PtySandboxMetadata>>,
}

/// Cloneable handle to a pane's terminal state for off-main-thread scrollback search / live filter.
#[derive(Clone)]
pub struct PtyTermHandle {
    request: std::sync::Weak<()>,
    term: Arc<Mutex<Crosswords<EddaEventListener>>>,
    history_epoch: Arc<AtomicU64>,
}

impl PtyTermHandle {
    pub fn update_filter(
        &self,
        cache: &mut super::FilterCache,
        query: &str,
        regex: Option<&regex::Regex>,
        max_lines: usize,
    ) -> (Vec<TermLine>, usize) {
        cache.update_with_epoch(
            &self.term,
            &self.history_epoch,
            query,
            regex,
            max_lines,
            || self.request.strong_count() == 0,
        )
    }

    #[cfg(test)]
    pub fn filter_lines(
        &self,
        query: &str,
        regex: Option<&regex::Regex>,
        max_lines: usize,
    ) -> (Vec<TermLine>, usize) {
        super::query::filter_lines(&self.term, query, regex, max_lines, || {
            self.request.strong_count() == 0
        })
    }

    pub fn search_all(
        &self,
        query: &str,
        case_sensitive: bool,
        regex: Option<&regex::Regex>,
    ) -> Vec<super::SearchMatch> {
        super::query::search_all(&self.term, query, case_sensitive, regex, || {
            self.request.strong_count() == 0
        })
    }
}

#[derive(Clone)]
pub struct PtyIoHandle {
    term: Arc<Mutex<Crosswords<EddaEventListener>>>,
    cached_mode: Arc<AtomicU32>,
    exited: Arc<AtomicBool>,
    writer: super::writer::PtyWriter,
}

impl PtyIoHandle {
    pub fn recent_plain_text(&self, max_lines: usize) -> String {
        let guard = self
            .term
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        recent_plain_text_locked(&guard, max_lines)
    }

    pub fn try_write_paste(&self, text: &str) -> std::io::Result<()> {
        if self.exited.load(Ordering::Acquire) {
            return Err(std::io::Error::other("PTY has exited"));
        }
        if text.is_empty() {
            return Ok(());
        }
        let mode = Mode::from_bits_truncate(self.cached_mode.load(Ordering::Acquire));
        if mode.contains(Mode::BRACKETED_PASTE) {
            let mut buf = Vec::with_capacity(text.len() + 12);
            buf.extend_from_slice(b"\x1b[200~");
            super::input::sanitize_bracketed_paste_into(text, &mut buf);
            buf.extend_from_slice(b"\x1b[201~");
            self.writer.input(Arc::from(buf))
        } else {
            self.writer.input(Arc::from(text.as_bytes()))
        }
    }
}

impl PtySession {
    pub fn io_handle(&self) -> PtyIoHandle {
        PtyIoHandle {
            term: Arc::clone(&self.term),
            cached_mode: Arc::clone(&self.cached_mode),
            exited: Arc::clone(&self.exited),
            writer: self.writer.clone(),
        }
    }

    pub fn term_handle(&self, request: &Arc<()>) -> PtyTermHandle {
        PtyTermHandle {
            request: Arc::downgrade(request),
            term: Arc::clone(&self.term),
            history_epoch: Arc::clone(&self.history_epoch),
        }
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(handle) = &self.daemon_handle {
            if handle.killed.load(Ordering::Acquire) {
                return;
            }
            let id = handle.id;
            let stream = handle.stream.clone();
            let detach = handle.detach.load(Ordering::Acquire);
            #[cfg(test)]
            let hook = handle.kill_sync_hook.clone();
            if !detach && stream.try_lock().is_err() {
                run_kill_sync(
                    id,
                    Duration::from_millis(200),
                    #[cfg(test)]
                    hook.as_ref(),
                );
                return;
            }
            let stream_bg = stream.clone();
            #[cfg(test)]
            let hook_bg = hook.clone();
            let enqueued = self.writer.control(move || {
                if detach {
                    edda_daemon::client::send_daemon_detach(&stream_bg, id);
                } else {
                    edda_daemon::client::send_daemon_kill(&stream_bg, id);
                    let broken = stream_bg.lock().ok().is_none_or(|s| s.peer_addr().is_err());
                    if broken {
                        run_kill_sync(
                            id,
                            Duration::from_millis(200),
                            #[cfg(test)]
                            hook_bg.as_ref(),
                        );
                    }
                }
            });
            if !enqueued && !detach {
                run_kill_sync(
                    id,
                    Duration::from_millis(200),
                    #[cfg(test)]
                    hook.as_ref(),
                );
            }
            return;
        }
        let master = self.master.take();
        if let Some(child) = self.child.take() {
            // portable-pty may wait for SIGHUP before escalating to kill.
            // Keep that grace period and the final wait off the UI thread.
            let worker_child = Arc::clone(&child);
            if std::thread::Builder::new()
                .name("edda-pty-reaper".to_owned())
                .spawn(move || {
                    drop(master);
                    terminate_and_reap(&worker_child);
                })
                .is_err()
            {
                // Thread exhaustion must not leave the child running or unreaped.
                terminate_and_reap(&child);
            }
        }
    }
}

pub(super) fn terminate_and_reap(child: &Mutex<Box<dyn Child + Send + Sync>>) {
    let mut child = child
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if matches!(child.try_wait(), Ok(None)) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl PtySession {
    pub fn is_virtual(&self) -> bool {
        self.virtual_parser.is_some()
    }

    /// Returns the persistent daemon PTY id if this session is hosted on `edda daemon`.
    pub fn daemon_pane_id(&self) -> Option<u64> {
        #[cfg(unix)]
        {
            self.daemon_handle.as_ref().map(|h| h.id)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Marks this session to detach (keeping its shell/agent alive in `edda daemon`) when dropped.
    pub fn mark_detach_on_drop(&self) {
        #[cfg(unix)]
        if let Some(h) = &self.daemon_handle {
            h.detach.store(true, Ordering::Release);
        }
    }

    /// Marks this session as already killed synchronously (so `Drop` skips sending `Kill`/`Detach`).
    #[cfg(unix)]
    pub fn mark_killed_on_drop(&self) {
        if let Some(h) = &self.daemon_handle {
            h.killed.store(true, Ordering::Release);
        }
    }

    #[cfg(unix)]
    pub fn claim_reattached_session(&self) {
        if let Some(h) = &self.daemon_handle {
            h.detach.store(false, Ordering::Release);
            h.killed.store(false, Ordering::Release);
        }
    }

    /// Returns the WSL distro name if this pane was launched via `wsl.exe` / `wsl:<distro>`.
    pub fn wsl_distro(&self) -> Option<&str> {
        self.wsl_distro.as_deref()
    }

    /// Returns the live Linux CWD reported via OSC 7 when running inside a WSL pane.
    pub fn wsl_linux_cwd(&self) -> Option<String> {
        self.wsl_distro.as_ref()?;
        self.osc7_location()
            .map(|loc| loc.path)
            .filter(|p| p.starts_with('/'))
    }

    pub fn tmux_cmd_queue(&self) -> crate::tmux::TmuxCmdQueue {
        self.tmux_cmd_queue.clone()
    }

    pub fn tmux_gateway_sink(&self) -> Arc<Mutex<crate::tmux::TmuxGatewaySink>> {
        Arc::clone(self.tmux_gateway_sink.get_or_init(|| {
            Arc::new(Mutex::new(crate::tmux::TmuxGatewaySink::new(
                Box::new(self.writer.clone()),
                self.tmux_cmd_queue.clone(),
            )))
        }))
    }

    /// Drains replaced/evicted `TerminalImage` handles that are no longer referenced by any live
    /// snapshot, so the renderer can free them from its GPU atlas without dropping an active frame.
    pub fn drain_retired_textures(&self) -> Vec<Arc<TerminalImage>> {
        if !self.has_retired_textures.load(Ordering::Acquire) {
            return Vec::new();
        }
        let Ok(mut slot) = self.retired_textures.lock() else {
            return Vec::new();
        };
        let mut ready = Vec::new();
        let mut still_in_use = Vec::new();
        for img in slot.drain(..) {
            if Arc::strong_count(&img) == 1 {
                ready.push(img);
            } else {
                still_in_use.push(img);
            }
        }
        *slot = still_in_use;
        if slot.is_empty() {
            self.has_retired_textures.store(false, Ordering::Release);
        }
        ready
    }

    /// Drains all live and retired `TerminalImage` handles when a pane is closed so a renderer can free
    /// their GPU sprite-atlas entries and avoid VRAM leaks.
    pub fn drain_all_textures(&self) -> Vec<Arc<TerminalImage>> {
        let mut all = Vec::new();
        if let Ok(mut live) = self.textures.lock() {
            all.extend(
                live.drain()
                    .filter_map(|(_, (img, exposed))| exposed.then_some(img)),
            );
        }
        if let Ok(mut retired) = self.retired_textures.lock() {
            all.extend(retired.drain(..));
        }
        self.has_retired_textures.store(false, Ordering::Release);
        all
    }

    pub fn has_pending_tmux_events(&self) -> bool {
        self.has_tmux_events.load(Ordering::Acquire)
    }

    pub fn drain_tmux_events(&self) -> Vec<TmuxEvent> {
        if !self.has_tmux_events.swap(false, Ordering::AcqRel) {
            return Vec::new();
        }
        self.tmux_events
            .lock()
            .map(|mut q| {
                if q.is_empty() {
                    Vec::new()
                } else {
                    std::mem::take(&mut *q)
                }
            })
            .unwrap_or_default()
    }

    pub fn shell_capability_matrix(&self) -> ShellCapabilityMatrix {
        self.osc133
            .lock()
            .map(|s| s.shell_capability)
            .unwrap_or_default()
    }

    #[cfg(unix)]
    pub fn daemon_protection(
        &self,
    ) -> Option<(
        edda_security_core::protection::ProtectionOverride,
        edda_security_core::protection::ProtectionOrigin,
        bool,
    )> {
        self.osc133.lock().ok().and_then(|s| s.daemon_protection)
    }

    #[cfg(unix)]
    pub fn daemon_coverage(
        &self,
    ) -> Option<edda_security_core::execution::SessionCoverageSnapshot> {
        self.osc133
            .lock()
            .ok()
            .and_then(|s| s.daemon_coverage.clone())
    }

    pub fn sandbox_applied_report(
        &self,
    ) -> Option<edda_exec_runtime::sandbox::SandboxAppliedReport> {
        self.sandbox_meta
            .lock()
            .ok()
            .and_then(|meta| meta.sandbox_report.clone())
    }

    pub fn daemon_process_registration(
        &self,
    ) -> Option<edda_exec_runtime::process_supervision::ProcessRegistration> {
        self.sandbox_meta
            .lock()
            .ok()
            .and_then(|meta| meta.process_registration.clone())
    }

    pub fn execution_session_id(
        &self,
    ) -> Option<edda_security_core::execution::ExecutionSessionId> {
        self.sandbox_meta
            .lock()
            .ok()
            .and_then(|meta| meta.session_id.clone())
    }

    pub fn attach_coverage_registry(
        &self,
        registry: Arc<edda_security_core::execution::CoverageRegistry>,
        session_id: edda_security_core::execution::ExecutionSessionId,
    ) {
        if let Ok(mut meta) = self.sandbox_meta.lock() {
            if let Some(old_sid) = meta.session_id.as_ref()
                && old_sid != &session_id
            {
                registry.remove_session(old_sid);
            }
            meta.session_id = Some(session_id.clone());
            if let Some(report) = meta.sandbox_report.as_mut() {
                report.session_id = session_id.clone();
            }
            if let Some(reg) = meta.process_registration.as_mut() {
                reg.session_id = session_id.clone();
            }
            if let Some(report) = meta.sandbox_report.as_ref()
                && registry.snapshot(&session_id).domains.is_empty()
                && !report.coverage.domains.is_empty()
            {
                registry.set_session_snapshot(session_id, report.coverage.clone());
            }
            meta.coverage_registry = Some(registry);
        }
    }

    /// Returns the honest per-domain `SessionCoverageSnapshot` for this PTY pane.
    pub fn execution_coverage_snapshot(
        &self,
    ) -> edda_security_core::execution::SessionCoverageSnapshot {
        if let Ok(meta) = self.sandbox_meta.lock() {
            if let (Some(reg), Some(sid)) = (&meta.coverage_registry, &meta.session_id) {
                let live = reg.snapshot(sid);
                if !live.domains.is_empty() {
                    return live;
                }
            }
            if let Some(report) = &meta.sandbox_report
                && !report.coverage.domains.is_empty()
            {
                return report.coverage.clone();
            }
        }
        #[cfg(unix)]
        if let Some(cov) = self.daemon_coverage() {
            return cov;
        }
        let mut matrix = self.shell_capability_matrix();
        if self.is_virtual() {
            matrix.transport = super::shell_integration::ShellTransport::Tmux;
        }
        #[cfg(unix)]
        let daemon_backed = self.daemon_handle.is_some();
        #[cfg(not(unix))]
        let daemon_backed = false;
        matrix.execution_coverage_snapshot(daemon_backed)
    }

    pub fn set_shell_capability_matrix(&self, matrix: ShellCapabilityMatrix) {
        if let Ok(mut s) = self.osc133.lock() {
            s.shell_capability = matrix;
        }
    }

    pub fn drain_telemetry_events(&self) -> Vec<PtyTelemetryEvent> {
        let bus = edda_plugin_host::global_plugin_host().event_bus();
        if !bus.has_subscribers(edda_plugin_host::PluginEventKind::TerminalCommandLifecycle)
            && !bus.has_subscribers(edda_plugin_host::PluginEventKind::TerminalCwdChanged)
        {
            return Vec::new();
        }
        self.osc133
            .lock()
            .map(|mut s| {
                if s.telemetry_events.is_empty() {
                    Vec::new()
                } else {
                    std::mem::take(&mut s.telemetry_events)
                }
            })
            .unwrap_or_default()
    }
}

mod io;
