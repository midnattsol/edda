//! The decoder owns the pixels until the renderer first displays this image.
//! Snapshots and the retirement queue share the same identity across redraws.
use image::RgbaImage;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct TerminalImage {
    pub id: u64,
    bgra: Mutex<Option<RgbaImage>>,
}

impl TerminalImage {
    pub(super) fn new(pixels: RgbaImage) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            bgra: Mutex::new(Some(pixels)),
        }
    }

    /// Transfer the BGRA8 allocation to the owning renderer once, without
    /// retaining a duplicate of large Sixel or Kitty images in the PTY.
    pub fn take_bgra(&self) -> Option<RgbaImage> {
        self.bgra.lock().ok()?.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn renderer_takes_original_pixels_only_once() {
        let pixels = RgbaImage::from_raw(1, 1, vec![1, 2, 3, 255]).unwrap();
        let data = pixels.as_ptr();
        let frame = TerminalImage::new(pixels);
        let first = frame.take_bgra().unwrap();
        assert_eq!(first.as_ptr(), data);
        assert!(frame.take_bgra().is_none());
        assert_ne!(frame.id, TerminalImage::new(first).id);
    }
}
