//! Shared UI components. Define palette values and derived colors on `Theme`
//! in `src/theme.rs`. Keep spacing, radii, type sizes and shadows in `tokens`.
//!
//! Use `surface` for dialogs, menus and floating bars, and `picker` for searchable
//! lists. Form rows and fields live in `controls`, actions in `button`, filters
//! and toggles in `toolbar`, and keycaps and status indicators in `badge`.
//! Views own content, event handlers and layout tied to their data or viewport.
//! Terminal cell geometry and ANSI colors follow the terminal renderer.

pub mod badge;
pub mod button;
pub mod controls;
pub mod picker;
pub mod scrollbar;
pub mod surface;
pub mod tokens;
pub mod toolbar;

pub use badge::{
    ShieldVariant, shield_badge, shield_indicator, shortcut_badge, status_dot, subtle_badge,
    tinted_badge,
};
pub use button::{ButtonTone, action_button, compact_button};
pub use surface::{menu_row, modal_backdrop, modal_shell, popover_shell, submenu_row, tooltip};
pub use tokens::{TITLEBAR_HEIGHT, backdrop, radius, shadow, space, text};
