//! Event-driven recovery snapshots for opt-in session restoration.

use super::{EddaApp, SavedWindow};
use crate::session;
use edda::process_supervision::ProcessSupervisor;
use gpui::Context;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub(in crate::app) struct WorkspaceCheckpoint {
    wake: async_channel::Sender<()>,
    valid: Arc<AtomicBool>,
}

impl WorkspaceCheckpoint {
    pub(in crate::app) fn new(cx: &mut Context<EddaApp>) -> Self {
        let (wake, rx) = async_channel::bounded(1);
        cx.spawn(async move |this, cx| {
            let mut last: Option<(Arc<AtomicBool>, SavedWindow)> = None;
            let mut owner = None;
            while rx.recv().await.is_ok() {
                // Coalesce bursts such as dragging a divider. A continuous drag
                // still gets a recovery point, with no timer running when idle.
                cx.background_executor()
                    .timer(Duration::from_millis(300))
                    .await;
                let _ = rx.try_recv();
                let Ok(next) = this.update(cx, |app, _| {
                    if !app.config.window.restore_session
                        || !app.checkpoint.valid.load(Ordering::Acquire)
                    {
                        return None;
                    }
                    let snapshot = app.capture_workspace(true)?;
                    Some((
                        Arc::clone(&app.checkpoint.valid),
                        snapshot,
                        app.restored_session.clone(),
                    ))
                }) else {
                    break;
                };
                let Some((valid, mut window, restored)) = next else {
                    last = None;
                    continue;
                };
                if owner.is_none() {
                    owner = cx
                        .background_executor()
                        .spawn(async { ProcessSupervisor::read_fingerprint(std::process::id()) })
                        .await;
                    if owner.is_none() {
                        continue;
                    }
                }
                window.checkpoint_owner = owner;
                if last
                    .as_ref()
                    .is_some_and(|(token, saved)| Arc::ptr_eq(token, &valid) && saved == &window)
                {
                    continue;
                }
                last = cx
                    .background_executor()
                    .spawn(async move {
                        let path = session::session_file_path()?;
                        if let Err(err) =
                            session::save_checkpoint_to(&path, &window, restored.as_deref(), &valid)
                        {
                            eprintln!("edda: failed to save workspace recovery snapshot: {err}");
                            return None;
                        }
                        Some((valid, window))
                    })
                    .await;
            }
        })
        .detach();
        Self {
            wake,
            valid: Arc::new(AtomicBool::new(true)),
        }
    }

    pub(super) fn cancel(&self) {
        self.valid.store(false, Ordering::Release);
    }
}

impl EddaApp {
    pub(in crate::app) fn request_workspace_checkpoint(&self) {
        if self.config.window.restore_session && !self.tabs.is_empty() {
            let _ = self.checkpoint.wake.try_send(());
        }
    }

    // Closing the last tab and explicitly opting out both supersede any queued save.
    pub(in crate::app) fn clear_workspace_checkpoint(&mut self) {
        self.checkpoint.cancel();
        session::clear_window(
            self.session_meta.window_id,
            self.restored_session.take().as_deref(),
        );
        self.checkpoint.valid = Arc::new(AtomicBool::new(true));
        let _ = self.checkpoint.wake.try_send(());
    }
}
