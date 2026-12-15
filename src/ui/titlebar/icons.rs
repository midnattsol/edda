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

pub const PALETTE: &[u8] =
    outline!("M4 3.5h12q2 0 2 2v9q0 2-2 2H4q-2 0-2-2v-9q0-2 2-2ZM5.5 8l2.5 2-2.5 2m5.5 0h3");
pub const GRID: &[u8] = outline!(
    "M4 2.5h3Q8.5 2.5 8.5 4v3Q8.5 8.5 7 8.5H4Q2.5 8.5 2.5 7V4Q2.5 2.5 4 2.5Z
     M13 2.5h3Q17.5 2.5 17.5 4v3Q17.5 8.5 16 8.5h-3Q11.5 8.5 11.5 7V4Q11.5 2.5 13 2.5Z
     M4 11.5h3Q8.5 11.5 8.5 13v3Q8.5 17.5 7 17.5H4Q2.5 17.5 2.5 16v-3Q2.5 11.5 4 11.5Z
     M13 11.5h3Q17.5 11.5 17.5 13v3Q17.5 17.5 16 17.5h-3Q11.5 17.5 11.5 16v-3Q11.5 11.5 13 11.5Z"
);
pub const SETTINGS: &[u8] = outline!(
    "M3 6h3m4 0h7M3 14h7m4 0h3M10 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0M14 14a2 2 0 1 1-4 0 2 2 0 1 1 4 0"
);
pub const COLUMNS: &[u8] = outline!("M4 3h12q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V5q0-2 2-2ZM10 3v14");
pub const ROWS: &[u8] = outline!("M4 3h12q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V5q0-2 2-2ZM2 10h16");
pub const KEEP_ALIVE: &[u8] = outline!(
    "M10 10C7.5 6.5 6.5 5.5 4.8 5.5a4.5 4.5 0 0 0 0 9C8.5 14.5 11.5 5.5 15.2 5.5a4.5 4.5 0 0 1 0 9C13.5 14.5 12.5 13.5 10 10Z"
);
// Concave corners where the selected tab meets the terminal.
pub const TAB_LEFT: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 7 7"><path d="M0 7Q7 7 7 0V7Z"/></svg>"#;
pub const TAB_RIGHT: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 7 7"><path d="M0 0Q0 7 7 7H0Z"/></svg>"#;
pub const GROUP_OPEN: &[u8] = outline!("M5 8l5 5 5-5");
pub const GROUP_CLOSED: &[u8] = outline!("M8 5l5 5-5 5");
pub const ADD: &[u8] = outline!("M10 3.5v13M3.5 10h13");
pub const CLOSE: &[u8] = outline!("M4 4l12 12M4 16L16 4");
pub const MIN: &[u8] = outline!("M3 10h14");
pub const MAX: &[u8] =
    outline!("M5 3.5h10q1.5 0 1.5 1.5v10q0 1.5-1.5 1.5H5q-1.5 0-1.5-1.5V5q0-1.5 1.5-1.5Z");

pub fn icon(data: &'static [u8], size: f32, color: Hsla) -> Svg {
    svg()
        .data(data)
        .size(px(size))
        .flex_shrink_0()
        .text_color(color)
}
