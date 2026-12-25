//! Monochrome titlebar symbols, drawn on a common 20-unit grid.
use gpui::{Hsla, Styled, Svg, px, svg};

macro_rules! outline {
    ($path:literal) => {
        concat!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="black" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d=""#,
            $path,
            r#""/></svg>"#
        ).as_bytes()
    };
}

pub const COPY: &[u8] = outline!("M7 6.5h9.5V17H7zM3.5 13.5V3H13");
pub const KEEP_ALIVE: &[u8] = outline!(
    "M10 10C7.5 6.5 6.5 5.5 4.8 5.5a4.5 4.5 0 0 0 0 9C8.5 14.5 11.5 5.5 15.2 5.5a4.5 4.5 0 0 1 0 9C13.5 14.5 12.5 13.5 10 10Z"
);
pub const SHIELD_ENFORCED: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path fill="black" fill-opacity="0.22" d="M12 2 3.8 5.7V11Q4 18 12 22Q20 18 20.2 11V5.7Z"/><path d="M8.5 12.2 10.8 14.5 15.6 9.3"/></svg>"#;
pub const SHIELD_COOPERATIVE: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 3.8 5.7V11Q4 18 12 22Q20 18 20.2 11V5.7Z"/><path d="M9.5 12h5"/><circle cx="8" cy="12" r="1.4"/><circle cx="16" cy="12" r="1.4"/></svg>"#;
pub const SHIELD_OBSERVED: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path stroke-dasharray="3 2" d="M12 2 3.8 5.7V11Q4 18 12 22Q20 18 20.2 11V5.7Z"/><path d="M7.2 12s1.9-2.8 4.8-2.8 4.8 2.8 4.8 2.8-1.9 2.8-4.8 2.8S7.2 12 7.2 12Z"/><circle cx="12" cy="12" r="1"/></svg>"#;
pub const SHIELD_DEGRADED: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 3.8 5.7V11Q4 18 12 22Q20 18 20.2 11V5.7Z"/><path d="M12 7.5v4.5m0 3.3h.01M6.6 17.4 17.4 6.6"/></svg>"#;
pub const SHIELD_UNAVAILABLE: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path stroke-dasharray="2 2" d="M12 2 3.8 5.7V11Q4 18 12 22Q20 18 20.2 11V5.7Z"/><path d="M9.2 9.2 14.8 14.8M14.8 9.2 9.2 14.8"/></svg>"#;
pub const SHIELD_OFF: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><path stroke-dasharray="1.5 2.5" d="M12 2.5 4.2 6V11Q4.4 17.5 12 21.5Q19.6 17.5 19.8 11V6Z"/></svg>"#;
// Concave corners where the selected tab meets the terminal.
pub const TAB_LEFT: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 7 7"><path d="M0 7Q7 7 7 0V7Z"/></svg>"#;
pub const TAB_RIGHT: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 7 7"><path d="M0 0Q0 7 7 7H0Z"/></svg>"#;
// The outside edge follows the tab shoulder and flares into the gap at its foot.
// Mirror the same tapered profile so both ends meet the top stroke identically.
macro_rules! group_edge {
    ($transform:literal) => {
        concat!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36"><path transform=""#,
            $transform,
            r#"" d="M36 0H14C8 0 3 4.9 3 11L3.4 30Q3.4 34 0 35.5Q4.6 35 4.6 30L5 11C5 6 9 2 14 2H36Z"/></svg>"#
        ).as_bytes()
    };
}

pub const GROUP_LEFT: &[u8] = group_edge!("translate(0 0)");
pub const GROUP_RIGHT: &[u8] = group_edge!("translate(36 0) scale(-1 1)");
pub const GROUP_OPEN: &[u8] = outline!("M5 8l5 5 5-5");
pub const GROUP_CLOSED: &[u8] = outline!("M8 5l5 5-5 5");
pub const EYE: &[u8] =
    outline!("M1.5 10Q10-2.5 18.5 10Q10 22.5 1.5 10ZM13 10a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z");
pub const PENCIL: &[u8] = outline!("M3 17l1-4L14 3q1-1 2 0l1 1q1 1 0 2L7 16ZM12 5l3 3");
pub const SEARCH: &[u8] =
    outline!("M14 8.5a5.5 5.5 0 1 1-11 0 5.5 5.5 0 1 1 11 0ZM12.5 12.5l4.5 4.5");
pub const BACK: &[u8] = outline!("M16 10H4M10 4l-6 6 6 6");
pub const INFO: &[u8] = outline!("M17.5 10a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0ZM10 9v5M10 6v.4");
pub const RELOAD: &[u8] = outline!("M16.5 8a6.7 6.7 0 1 0 0 4M16.5 3.5V8H12");
pub const ADD: &[u8] = outline!("M10 3.5v13M3.5 10h13");
pub const CLOSE: &[u8] = outline!("M4 4l12 12M4 16L16 4");
#[cfg(not(target_os = "macos"))]
pub const MIN: &[u8] = outline!("M3 10h14");
#[cfg(not(target_os = "macos"))]
pub const MAX: &[u8] =
    outline!("M5 3.5h10q1.5 0 1.5 1.5v10q0 1.5-1.5 1.5H5q-1.5 0-1.5-1.5V5q0-1.5 1.5-1.5Z");

pub fn icon(data: &'static [u8], size: f32, color: Hsla) -> Svg {
    svg()
        .data(data)
        .size(px(size))
        .flex_shrink_0()
        .text_color(color)
}
