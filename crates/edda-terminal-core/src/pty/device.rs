//! Per-window theme and per-pane VT device queries. The parser calls these
//! synchronously. Writes are deferred until after the terminal lock is released.

use rio_vt::config::colors::term::TermColors;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use rio_vt::config::colors::{ColorRgb, NamedColor};
use rio_vt::event::WindowSize;

const COLOR_COUNT: usize = NamedColor::Cursor as usize + 1;
type Colors = [u32; COLOR_COUNT];

/// Shared by a window's PTYs, including panes being attached in the background.
/// No GUI types or global active theme are needed in the terminal core.
#[derive(Clone, Default)]
pub struct TerminalPalette(Arc<RwLock<Option<Box<Colors>>>>);

impl TerminalPalette {
    pub fn update(&self, fg: u32, bg: u32, cursor: u32, indexed: impl Fn(u8) -> u32) {
        let values = std::array::from_fn(|i| match i {
            0..=255 => indexed(i as u8),
            i if i == NamedColor::Foreground as usize => fg,
            i if i == NamedColor::Background as usize => bg,
            _ => cursor,
        });
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(values));
    }

    fn color(&self, index: usize) -> Option<ColorRgb> {
        let guard = self.0.read().ok()?;
        let &rgb = guard.as_ref()?.get(index)?;
        Some(ColorRgb {
            r: (rgb >> 16) as u8,
            g: (rgb >> 8) as u8,
            b: rgb as u8,
        })
    }
}

#[derive(Clone)]
pub struct PtyEvents {
    pub wake_tx: async_channel::Sender<()>,
    pub palette: TerminalPalette,
}

impl From<async_channel::Sender<()>> for PtyEvents {
    fn from(wake_tx: async_channel::Sender<()>) -> Self {
        Self {
            wake_tx,
            palette: TerminalPalette::default(),
        }
    }
}

/// Per-pane defaults set by OSC 10/11/12. Absent entries follow subsequent theme changes.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct TerminalDefaults {
    pub fg: Option<u32>,
    pub bg: Option<u32>,
    pub cursor: Option<u32>,
}

impl TerminalDefaults {
    pub(super) fn from_colors(colors: &TermColors) -> Self {
        let color = |index: NamedColor| {
            let ColorRgb { r, g, b } = ColorRgb::from_color_arr(colors[index]?);
            Some(u32::from_be_bytes([0, r, g, b]))
        };
        Self {
            fg: color(NamedColor::Foreground),
            bg: color(NamedColor::Background),
            cursor: color(NamedColor::Cursor),
        }
    }
}

#[derive(Clone)]
pub(super) struct Device(Arc<DeviceState>);

struct DeviceState {
    palette: TerminalPalette,
    overrides: Mutex<HashMap<usize, ColorRgb>>,
    indexed_dirty: AtomicBool,
    size: Mutex<WindowSize>,
}

impl Device {
    pub(super) fn new(
        palette: TerminalPalette,
        cols: u16,
        rows: u16,
        width: u16,
        height: u16,
    ) -> Self {
        Self(Arc::new(DeviceState {
            palette,
            overrides: Default::default(),
            indexed_dirty: AtomicBool::new(false),
            size: Mutex::new(WindowSize {
                cols,
                rows,
                width,
                height,
            }),
        }))
    }

    pub(super) fn resize(&self, cols: u16, rows: u16, width: u16, height: u16) {
        *self
            .0
            .size
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = WindowSize {
            cols,
            rows,
            width,
            height,
        };
    }

    pub(super) fn size(&self) -> WindowSize {
        *self
            .0
            .size
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn set_color(&self, index: usize, color: Option<ColorRgb>) {
        if index < COLOR_COUNT
            && let Ok(mut colors) = self.0.overrides.lock()
        {
            if index < 256 {
                self.0.indexed_dirty.store(true, Ordering::Release);
            }
            if let Some(rgb) = color {
                colors.insert(index, rgb);
            } else {
                colors.remove(&index);
            }
        }
    }

    pub(super) fn take_indexed_damage(&self) -> bool {
        self.0.indexed_dirty.load(Ordering::Acquire)
            && self.0.indexed_dirty.swap(false, Ordering::AcqRel)
    }

    pub(super) fn color(&self, index: usize) -> Option<ColorRgb> {
        self.0
            .overrides
            .lock()
            .ok()?
            .get(&index)
            .copied()
            .or_else(|| self.0.palette.color(index))
    }
}
