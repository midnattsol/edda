//! Agent Radar activity heuristics, interactive prompt detection, and `rio-vt` event listener.

use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui::RenderImage;
use image::{Frame, RgbaImage};
use rio_graphics::{ColorType, GraphicData, atlas_image_key, kitty_image_key};
use rio_vt::event::{EventListener, RioEvent, WindowId};
use smallvec::smallvec;

use super::{SUBSTANTIAL_WORK_MS, TermLine, WORKING_WINDOW_MS};

pub fn detect_needs_input(lines: &[TermLine]) -> Option<&'static str> {
    let mut checked = 0usize;
    for line in lines.iter().rev() {
        let plain = line.plain_text();
        let trimmed = plain.trim();
        if trimmed.is_empty() {
            continue;
        }
        checked += 1;
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("password:")
            || lower.contains("passphrase")
            || lower.contains("enter pin")
            || lower.contains("otp:")
            || lower.contains("[sudo]")
        {
            return Some("Esperando contraseña");
        }
        if lower.contains("[y/n]")
            || lower.contains("(y/n)")
            || lower.contains("[yes/no]")
            || lower.contains("(yes/no)")
            || lower.contains("y/n?")
            || lower.contains("allow once")
            || lower.contains("allow always")
            || lower.contains("approve")
            || lower.contains("do you want to")
            || lower.contains("proceed?")
            || lower.contains("continue?")
            || lower.contains("press enter")
            || lower.contains("waiting for input")
            || lower.contains("waiting for approval")
        {
            return Some("Esperando confirmación");
        }
        if checked >= 4 {
            break;
        }
    }
    None
}

#[derive(Default)]
pub(super) struct SyncTiming {
    pub(super) first_dirty_at: Option<Instant>,
    pub(super) last_write_at: Option<Instant>,
    pub(super) hold_until: Option<Instant>,
    pub(super) bytes_since_publish: usize,
    pub(super) work_started_at: Option<Instant>,
    pub(super) last_activity_at: Option<Instant>,
    pub(super) substantial_work: bool,
    pub(super) cached_has_child: Option<(Instant, bool)>,
}

impl SyncTiming {
    pub(super) fn record_output(&mut self, now: Instant, bytes: usize) {
        self.first_dirty_at.get_or_insert(now);
        self.last_write_at = Some(now);
        self.bytes_since_publish = self.bytes_since_publish.saturating_add(bytes);
        let restart_burst = self.work_started_at.is_none()
            || self.last_activity_at.is_none_or(|prev| {
                now.saturating_duration_since(prev) > Duration::from_millis(WORKING_WINDOW_MS)
            });
        if restart_burst {
            self.work_started_at = Some(now);
            self.substantial_work = false;
        } else if self.work_started_at.is_some_and(|start| {
            now.saturating_duration_since(start) >= Duration::from_millis(SUBSTANTIAL_WORK_MS)
        }) {
            self.substantial_work = true;
        }
        self.last_activity_at = Some(now);
    }

    pub(super) fn last_work_duration_secs(&self) -> u64 {
        match (self.work_started_at, self.last_activity_at) {
            (Some(start), Some(end)) => end.saturating_duration_since(start).as_secs(),
            _ => 0,
        }
    }

    pub(super) fn acknowledge(&mut self) {
        self.substantial_work = false;
        self.work_started_at = None;
    }
}

/// Bridges `rio-vt` protocol events (`PtyWrite`, `UpdateGraphics`, `Bell`, `ClipboardStore`) to Edda.
#[derive(Clone)]
pub(super) struct EddaEventListener {
    pub(super) writer: Arc<Mutex<Box<dyn Write + Send>>>,
    pub(super) textures: Arc<Mutex<HashMap<u64, Arc<RenderImage>>>>,
    pub(super) dirty: Arc<AtomicBool>,
    pub(super) bell: Arc<AtomicBool>,
    pub(super) osc52_clipboard: Arc<Mutex<Option<String>>>,
    pub(super) wake_tx: async_channel::Sender<()>,
}

impl EventListener for EddaEventListener {
    fn send_event(&self, event: RioEvent, _window: WindowId) {
        match event {
            RioEvent::PtyWrite(_route, text) => {
                if let Ok(mut w) = self.writer.lock() {
                    let _ = w.write_all(text.as_bytes());
                    let _ = w.flush();
                }
            }
            RioEvent::Bell(_) => {
                self.bell.store(true, Ordering::Release);
                let _ = self.wake_tx.try_send(());
            }
            RioEvent::ClipboardStore(_cb_type, text) => {
                // OSC 52: allow remote SSH / tmux / nvim to write local clipboard (capped at 1 MiB).
                if !text.is_empty() && text.len() <= 1_048_576 {
                    if let Ok(mut slot) = self.osc52_clipboard.lock() {
                        *slot = Some(text);
                    }
                    let _ = self.wake_tx.try_send(());
                }
            }
            RioEvent::UpdateGraphics { queues, .. } => {
                // Convert pixel buffers before locking `textures` so we don't block UI snapshots.
                let mut updates =
                    Vec::with_capacity(queues.pending_images.len() + queues.pending.len());
                for (image_id, data) in &queues.pending_images {
                    if let Some(img) = graphic_to_render_image(data) {
                        updates.push((kitty_image_key(*image_id), img));
                    }
                }
                for data in &queues.pending {
                    if let Some(img) = graphic_to_render_image(data) {
                        updates.push((atlas_image_key(data.id.0), img));
                    }
                }
                if let Ok(mut map) = self.textures.lock() {
                    for key in &queues.remove_queue {
                        map.remove(key);
                    }
                    for (key, img) in updates {
                        map.insert(key, img);
                    }
                }
                self.dirty.store(true, Ordering::Release);
                let _ = self.wake_tx.try_send(());
            }
            _ => {}
        }
    }
}

pub(super) fn graphic_to_render_image(data: &GraphicData) -> Option<Arc<RenderImage>> {
    let w = u32::try_from(data.width).ok()?;
    let h = u32::try_from(data.height).ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    // GPUI's RenderImage expects BGRA8 pixel order.
    let mut bgra = Vec::with_capacity((w as usize).checked_mul(h as usize)?.checked_mul(4)?);
    match data.color_type {
        ColorType::Rgba => {
            for px in data.pixels.as_chunks::<4>().0 {
                bgra.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
            }
        }
        ColorType::Rgb => {
            for px in data.pixels.as_chunks::<3>().0 {
                bgra.extend_from_slice(&[px[2], px[1], px[0], 255]);
            }
        }
    }
    let rgba_img = RgbaImage::from_raw(w, h, bgra)?;
    Some(Arc::new(RenderImage::new(smallvec![Frame::new(rgba_img)])))
}

