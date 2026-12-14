//! Terminal canvas overlay decorations: dotted/dashed/double underlines, hover links, and cursor shapes.

use gpui::{BorderStyle, Bounds, Edges, Hsla, Pixels, Point, Window, fill, outline, point, px, size};

use crate::pty::{TermCursorShape, TermUnderline};

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum DecorKind {
    Underline(TermUnderline),
    Horizontal,
    Vertical,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct LineDecor {
    pub start_col: usize,
    pub end_col: usize,
    pub kind: DecorKind,
    pub color: Hsla,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CursorPaintKind {
    /// Solid inverted block (painted via cell fg/bg inversion in `lines.rs`).
    Block,
    /// 1.5px hollow outline block for unfocused panes.
    HollowBlock,
    /// 2px vertical bar on the left edge of the cell.
    Beam,
    /// 2px horizontal bar on the bottom edge of the cell.
    Underline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CursorPaintSpec {
    pub row: usize,
    pub col: usize,
    pub kind: CursorPaintKind,
}

pub(super) fn resolve_cursor_paint_spec(
    cursor_visible: bool,
    is_focused: bool,
    shape: TermCursorShape,
    blink_visible: bool,
    row: usize,
    col: usize,
) -> Option<CursorPaintSpec> {
    if !cursor_visible || shape == TermCursorShape::Hidden {
        return None;
    }
    if !is_focused {
        return Some(CursorPaintSpec {
            row,
            col,
            kind: CursorPaintKind::HollowBlock,
        });
    }
    if !blink_visible {
        return None;
    }
    let kind = match shape {
        TermCursorShape::Block => CursorPaintKind::Block,
        TermCursorShape::Beam => CursorPaintKind::Beam,
        TermCursorShape::Underline => CursorPaintKind::Underline,
        TermCursorShape::Hidden => return None,
    };
    Some(CursorPaintSpec { row, col, kind })
}

pub(super) fn paint_line_decors(
    row_origin: Point<Pixels>,
    max_x: f32,
    cell_w: f32,
    line_h: f32,
    decors: &[LineDecor],
    window: &mut Window,
) {
    let origin_x = f32::from(row_origin.x);
    let y_single = row_origin.y + px((line_h - 2.0).max(0.0));
    for decor in decors {
        if decor.end_col <= decor.start_col {
            continue;
        }
        let x_start = origin_x + decor.start_col as f32 * cell_w;
        if x_start >= max_x {
            continue;
        }
        let x_end = (origin_x + decor.end_col as f32 * cell_w).min(max_x);
        let width = (x_end - x_start).max(0.0);
        if width <= 0.0 {
            continue;
        }
        match decor.kind {
            DecorKind::Horizontal => {
                let y = row_origin.y + px(((line_h - 1.) * 0.5).round());
                window.paint_quad(fill(
                    Bounds::new(point(px(x_start), y), size(px(width), px(1.))),
                    decor.color,
                ));
            }
            DecorKind::Vertical => {
                let x = px(x_start + ((cell_w - 1.) * 0.5).round());
                window.paint_quad(fill(
                    Bounds::new(point(x, row_origin.y), size(px(1.), px(line_h))),
                    decor.color,
                ));
            }
            DecorKind::Underline(TermUnderline::Dotted) => {
                // Single dashed-border quad instead of emitting 1 quad per dot.
                let bounds = Bounds::new(point(px(x_start), y_single), size(px(width), px(1.0)));
                window.paint_quad(
                    outline(bounds, decor.color, BorderStyle::Dashed).border_widths(Edges {
                        top: px(0.0),
                        right: px(0.0),
                        bottom: px(1.0),
                        left: px(0.0),
                    }),
                );
            }
            DecorKind::Underline(TermUnderline::Dashed) => {
                let bounds = Bounds::new(point(px(x_start), y_single), size(px(width), px(1.5)));
                window.paint_quad(
                    outline(bounds, decor.color, BorderStyle::Dashed).border_widths(Edges {
                        top: px(0.0),
                        right: px(0.0),
                        bottom: px(1.5),
                        left: px(0.0),
                    }),
                );
            }
            DecorKind::Underline(TermUnderline::Double) => {
                let width_px = px(width);
                let y1 = row_origin.y + px((line_h - 3.5).max(0.0));
                let y2 = row_origin.y + px((line_h - 1.5).max(0.0));
                window.paint_quad(fill(
                    Bounds::new(point(px(x_start), y1), size(width_px, px(1.0))),
                    decor.color,
                ));
                window.paint_quad(fill(
                    Bounds::new(point(px(x_start), y2), size(width_px, px(1.0))),
                    decor.color,
                ));
            }
            DecorKind::Underline(_) => {}
        }
    }
}

pub(super) fn paint_hover_underline(
    row_origin: Point<Pixels>,
    cell_w: f32,
    line_h: f32,
    start_col: usize,
    end_col: usize,
    color: Hsla,
    window: &mut Window,
) {
    if end_col <= start_col {
        return;
    }
    let x = row_origin.x + px(start_col as f32 * cell_w);
    let y = row_origin.y + px((line_h - 2.0).max(0.0));
    let width = px((end_col - start_col) as f32 * cell_w);
    window.paint_quad(fill(
        Bounds::new(point(x, y), size(width, px(1.0))),
        color,
    ));
}

pub(super) fn paint_cursor(
    row_origin: Point<Pixels>,
    cell_w: f32,
    width_cells: usize,
    line_h: f32,
    spec: CursorPaintSpec,
    color: Hsla,
    window: &mut Window,
) {
    let x = row_origin.x + px(spec.col as f32 * cell_w);
    let y = row_origin.y;
    let w = cell_w * width_cells.max(1) as f32;
    match spec.kind {
        CursorPaintKind::Block => {
            window.paint_quad(fill(
                Bounds::new(point(x, y), size(px(w), px(line_h))),
                color,
            ));
        }
        CursorPaintKind::Beam => {
            window.paint_quad(fill(
                Bounds::new(point(x, y), size(px(2.0), px(line_h))),
                color,
            ));
        }
        CursorPaintKind::Underline => {
            let uy = y + px((line_h - 2.0).max(0.0));
            window.paint_quad(fill(
                Bounds::new(point(x, uy), size(px(w), px(2.0))),
                color,
            ));
        }
        CursorPaintKind::HollowBlock => {
            let bounds = Bounds::new(point(x, y), size(px(w), px(line_h)));
            window.paint_quad(
                outline(bounds, color, BorderStyle::Solid).border_widths(Edges::all(px(1.5))),
            );
        }
    }
}
