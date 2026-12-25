//! Terminal events and graphics processing, deferred until the emulator lock is released.
use super::TerminalImage;
use image::RgbaImage;
use rio_graphics::{ColorType, GraphicData, atlas_image_key, kitty_image_key};
use rio_vt::ansi::graphics::UpdateQueues;
use rio_vt::event::{EventListener, RioEvent, WindowId};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
pub(super) type TextureMap = Arc<Mutex<HashMap<u64, (Arc<TerminalImage>, bool)>>>;

pub(super) struct PendingWrite {
    text: String,
    device_reply: bool,
}

/// Bridges `rio-vt` protocol events (`PtyWrite`, `UpdateGraphics`, `Bell`, `ClipboardStore`) to Edda.
/// Heavy graphics pixel conversion and blocking `PtyWrite` I/O are staged during `parser.advance()`
/// and executed via `flush_deferred()` immediately after releasing the `term` mutex.
#[derive(Clone)]
pub(super) struct EddaEventListener {
    pub(super) writer: super::writer::PtyWriter,
    pub(super) device: super::device::Device,
    /// Maps graphic key -> `(image, exposed_to_ui)`. Unexposed replaced images are dropped
    /// immediately on the reader thread instead of accumulating in `retired_textures`.
    pub(super) textures: TextureMap,
    pub(super) retired_textures: Arc<Mutex<Vec<Arc<TerminalImage>>>>,
    pub(super) has_retired_textures: Arc<AtomicBool>,
    pub(super) dirty: Arc<AtomicBool>,
    pub(super) bell: Arc<AtomicBool>,
    pub(super) replaying: Arc<AtomicBool>,
    pub(super) osc52_clipboard: Arc<Mutex<Option<String>>>,
    pub(super) wake_tx: async_channel::Sender<()>,
    pub(super) pending_pty_writes: Arc<Mutex<Vec<PendingWrite>>>,
    pub(super) pending_graphics: Arc<Mutex<Vec<UpdateQueues>>>,
}

fn is_device_reply(text: &str) -> bool {
    (text.ends_with('c') && (text.starts_with("\x1b[?") || text.starts_with("\x1b[>")))
        || (text.starts_with("\x1b[") && text.ends_with("$y"))
        || (text.starts_with("\x1b[?") && text.ends_with('u'))
        || text.starts_with("\x1bP>|")
        || text.starts_with("\x1b]10;")
        || text.starts_with("\x1b]11;")
}

impl EddaEventListener {
    /// Executes staged `PtyWrite` responses and `UpdateGraphics` pixel conversions outside the
    /// `term` mutex so UI snapshots/resizes are never blocked by RGBA->BGRA swizzling or PTY writes.
    pub(super) fn flush_deferred(&self) {
        let writes = self
            .pending_pty_writes
            .lock()
            .map(|mut q| {
                if q.is_empty() {
                    Vec::new()
                } else {
                    std::mem::take(&mut *q)
                }
            })
            .unwrap_or_default();
        for PendingWrite { text, device_reply } in writes {
            // Keep device query replies distinct from keyboard/paste data until PTY delivery
            // so stale replies are suppressed if a TUI exited and restored shell ECHO.
            if device_reply {
                let _ = self.writer.device_reply(text.as_bytes().into());
            } else {
                let _ = self.writer.input(text.as_bytes().into());
            }
        }

        let graphics = self
            .pending_graphics
            .lock()
            .map(|mut q| {
                if q.is_empty() {
                    Vec::new()
                } else {
                    std::mem::take(&mut *q)
                }
            })
            .unwrap_or_default();
        if graphics.is_empty() {
            return;
        }
        let mut any_applied = false;
        for queues in graphics {
            let mut updates =
                Vec::with_capacity(queues.pending_images.len() + queues.pending.len());
            for (image_id, data) in &queues.pending_images {
                if let Some(img) = graphic_to_terminal_image(data) {
                    updates.push((kitty_image_key(*image_id), img));
                }
            }
            for data in &queues.pending {
                if let Some(img) = graphic_to_terminal_image(data) {
                    updates.push((atlas_image_key(data.id.0), img));
                }
            }
            let mut retired = Vec::new();
            if let Ok(mut map) = self.textures.lock() {
                for key in &queues.remove_queue {
                    if let Some((old, exposed)) = map.remove(key)
                        && exposed
                    {
                        retired.push(old);
                    }
                }
                for (key, img) in updates {
                    if let Some((old, exposed)) = map.insert(key, (img, false))
                        && exposed
                    {
                        retired.push(old);
                    }
                }
            }
            if !retired.is_empty() {
                if let Ok(mut slot) = self.retired_textures.lock() {
                    slot.extend(retired);
                }
                self.has_retired_textures.store(true, Ordering::Release);
            }
            any_applied = true;
        }
        if any_applied && !self.dirty.swap(true, Ordering::AcqRel) {
            let _ = self.wake_tx.try_send(());
        }
    }
}

impl EventListener for EddaEventListener {
    fn send_event(&self, event: RioEvent, _window: WindowId) {
        match event {
            RioEvent::ColorChange(_, index, color) => self.device.set_color(index, color),
            RioEvent::ColorRequest(_, index, reply) => {
                if !self.replaying.load(Ordering::Acquire)
                    && let Some(color) = self.device.color(index)
                    && let Ok(mut q) = self.pending_pty_writes.lock()
                {
                    q.push(PendingWrite {
                        text: reply(color),
                        device_reply: true,
                    });
                }
            }
            RioEvent::TextAreaSizeRequest(_, reply) => {
                if !self.replaying.load(Ordering::Acquire)
                    && let Ok(mut q) = self.pending_pty_writes.lock()
                {
                    q.push(PendingWrite {
                        text: reply(self.device.size()),
                        device_reply: true,
                    });
                }
            }
            RioEvent::PtyWrite(_, text) => {
                if !self.replaying.load(Ordering::Acquire)
                    && let Ok(mut q) = self.pending_pty_writes.lock()
                {
                    let device_reply = is_device_reply(&text);
                    q.push(PendingWrite { text, device_reply });
                }
            }
            RioEvent::Bell(_) => {
                if self.replaying.load(Ordering::Acquire) {
                    return;
                }
                self.bell.store(true, Ordering::Release);
                let _ = self.wake_tx.try_send(());
            }
            RioEvent::ClipboardStore(_cb_type, text) => {
                if self.replaying.load(Ordering::Acquire) {
                    return;
                }
                // OSC 52: allow remote SSH / tmux / nvim to write local clipboard (capped at 1 MiB).
                if !text.is_empty() && text.len() <= 1_048_576 {
                    if let Ok(mut slot) = self.osc52_clipboard.lock() {
                        *slot = Some(text);
                    }
                    let _ = self.wake_tx.try_send(());
                }
            }
            RioEvent::UpdateGraphics { queues, .. } => {
                if let Ok(mut q) = self.pending_graphics.lock() {
                    q.push(queues);
                }
            }
            _ => {}
        }
    }
}

pub(super) fn graphic_to_terminal_image(data: &GraphicData) -> Option<Arc<TerminalImage>> {
    let w = u32::try_from(data.width).ok()?;
    let h = u32::try_from(data.height).ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    let pixels = (w as usize).checked_mul(h as usize)?;
    let bpp = match data.color_type {
        ColorType::Rgba => 4,
        ColorType::Rgb => 3,
    };
    let expected_len = pixels.checked_mul(bpp)?;
    if data.pixels.len() != expected_len {
        return None;
    }
    let bgra_len = pixels.checked_mul(4)?;
    // Produce BGRA8 on the reader thread, outside the terminal lock.
    let mut bgra = Vec::with_capacity(bgra_len);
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
    Some(Arc::new(TerminalImage::new(rgba_img)))
}

#[cfg(test)]
mod tests {
    use super::is_device_reply;

    #[test]
    fn device_reply_classifier_covers_all_query_responses_and_skips_cpr() {
        assert!(is_device_reply("\x1b[?62;4c"));
        assert!(is_device_reply("\x1b[>0;100;1c"));
        assert!(is_device_reply("\x1b[?2026;2$y"));
        assert!(is_device_reply("\x1b[20;2$y"));
        assert!(is_device_reply("\x1b[?3u"));
        assert!(is_device_reply("\x1bP>|Rio 0.5.32\x1b\\"));
        assert!(is_device_reply("\x1b]10;rgb:ffff/ffff/ffff\x07"));
        assert!(is_device_reply("\x1b]11;rgb:0000/0000/0000\x1b\\"));
        assert!(!is_device_reply("\x1b[12;34R"));
    }
}
