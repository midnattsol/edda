#![cfg(any(target_os = "linux", target_os = "freebsd"))]
mod linux;

pub use linux::{current_platform, linux_platform};

#[cfg(feature = "wayland")]
thread_local! {
    static BLUR_AVAILABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the Wayland compositor on this event loop advertises background blur.
#[cfg(feature = "wayland")]
pub fn background_blur_available() -> bool {
    BLUR_AVAILABLE.get()
}
