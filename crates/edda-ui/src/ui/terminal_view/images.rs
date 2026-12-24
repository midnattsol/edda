//! Window-owned images. The PTY keeps identifiers until the last snapshot expires.
use edda_terminal_core::pty::TerminalImage;
use gpui::RenderImage;
use image::Frame;
use smallvec::smallvec;
use std::cell::RefCell;
use std::collections::{HashMap, hash_map::Entry};
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct TerminalImages(RefCell<HashMap<u64, Arc<RenderImage>>>);

impl TerminalImages {
    pub(crate) fn resolve(&self, image: &TerminalImage) -> Option<Arc<RenderImage>> {
        let mut images = self.0.borrow_mut();
        match images.entry(image.id) {
            Entry::Occupied(item) => Some(Arc::clone(item.get())),
            Entry::Vacant(slot) => {
                let frame = Frame::new(image.take_bgra()?);
                let rendered = Arc::new(RenderImage::new(smallvec![frame]));
                Some(Arc::clone(slot.insert(rendered)))
            }
        }
    }

    pub(crate) fn retire(&mut self, image: &TerminalImage) -> Option<Arc<RenderImage>> {
        self.0.get_mut().remove(&image.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edda_terminal_core::pty::{PtySession, TerminalSize};

    #[test]
    fn kitty_images_reuse_the_same_frame_and_retire_only_after_the_last_snapshot() {
        let (wake, _rx) = async_channel::bounded(8);
        let session = PtySession::spawn_virtual(
            "graphics".into(),
            TerminalSize {
                cols: 40,
                rows: 10,
                cell_w: 8,
                cell_h: 16,
            },
            100,
            Box::new(std::io::sink()),
            wake,
        )
        .unwrap();
        let mut cache = TerminalImages::default();
        let frame = |rgb: &str| {
            session.feed_output(
                format!("\x1b_Ga=T,f=24,s=1,v=1,c=1,r=1,C=1,i=1,p=1,q=2,m=0;{rgb}\x1b\\")
                    .as_bytes(),
            );
            session.snapshot()
        };
        let first = frame("AQID");
        let original = &first.images[0].image;
        let rendered = cache.resolve(original).unwrap();
        assert!(Arc::ptr_eq(&rendered, &cache.resolve(original).unwrap()));
        assert!(original.take_bgra().is_none());

        let second = frame("BAUG");
        let replacement = cache.resolve(&second.images[0].image).unwrap();
        assert!(!Arc::ptr_eq(&rendered, &replacement));
        assert!(session.drain_retired_textures().is_empty());
        drop(first);
        let retired = session.drain_retired_textures();
        assert_eq!(retired.len(), 1);
        assert!(Arc::ptr_eq(&rendered, &cache.retire(&retired[0]).unwrap()));
        assert!(cache.retire(&retired[0]).is_none());
        for image in session.drain_all_textures() {
            assert!(cache.retire(&image).is_some());
        }
        assert!(cache.0.into_inner().is_empty());
    }
}
