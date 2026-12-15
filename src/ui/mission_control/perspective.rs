//! Project non-interactive neighbouring previews without rasterising terminal screenshots.
use crate::{pty::TermLine, theme::Theme, ui::terminal_view::build_line_text_and_runs};
use gpui::{
    Bounds, Hsla, PathBuilder, Pixels, SharedString, Styled, TextRun, canvas, font, point, px,
};

pub(super) fn side(
    (tilt, overlap): (f32, f32),
    title: String,
    lines: Vec<TermLine>,
    family: SharedString,
    t: Theme,
) -> impl gpui::IntoElement + use<> {
    canvas(
        move |bounds: Bounds<Pixels>, window, _| {
            let base = font(family.clone());
            let mut rows = Vec::new();
            let mut shape = |text: String, runs: Vec<TextRun>, y: f32| {
                let line = window
                    .text_system()
                    .shape_line(text.into(), px(12.), &runs, None);
                let mut end = 0;
                let colors = runs
                    .into_iter()
                    .map(|run| {
                        end += run.len;
                        (end, run.color)
                    })
                    .collect::<Vec<_>>();
                rows.push((y, line, colors));
            };
            let run = TextRun {
                len: title.len(),
                font: base.clone(),
                color: t.fg_hsla(),
                background_color: None,
                underline: None,
                strikethrough: None,
            };
            shape(title, vec![run], 24.);
            let count = ((f32::from(bounds.size.height) - 60.) / 19.) as usize;
            let skip = super::state::preview_start(lines.len(), count, None);
            for (i, line) in lines.iter().skip(skip).take(count).enumerate() {
                if line.spans.is_empty() {
                    continue;
                }
                let (text, runs) = build_line_text_and_runs(line, None, None, &[], None, &base, t);
                shape(text, runs, 65. + i as f32 * 19.);
            }
            rows
        },
        move |bounds, rows, window, _| {
            let w = f32::from(bounds.size.width);
            let h = f32::from(bounds.size.height);
            if w < 32. || h < 42. {
                return;
            }
            // The projected vertical scale varies linearly across screen space.
            let slope = tilt * 19_f32.to_radians().tan() / 1500.;
            let project = |x: f32, y: f32| {
                let scale = 1. - slope.abs() * w * 0.5 + slope * (x - w * 0.5);
                bounds.origin + point(px(x), px(h * 0.5 + (y - h * 0.5) * scale))
            };
            let mut surface = |inset: f32, bottom: f32, color: Hsla| {
                let mut path = PathBuilder::fill();
                let (a, b, c, d, r) = (inset, w - inset, inset, bottom - inset, 10.);
                path.move_to(project(a + r, c));
                path.line_to(project(b - r, c));
                path.curve_to(project(b, c + r), project(b, c));
                path.line_to(project(b, d - r));
                path.curve_to(project(b - r, d), project(b, d));
                path.line_to(project(a + r, d));
                path.curve_to(project(a, d - r), project(a, d));
                path.line_to(project(a, c + r));
                path.curve_to(project(a + r, c), project(a, c));
                path.close();
                if let Ok(p) = path.build() {
                    window.paint_path(p, color);
                }
            };
            surface(0., h, t.fg_hsla().opacity(0.13));
            surface(1., h, t.bar_hsla());
            surface(1., 39., t.fg_hsla().opacity(0.045));
            // The right neighbour starts underneath the centre card.
            let inset = f32::from(window.viewport_size().width) * overlap;
            for (y, line, colors) in rows {
                for run in &line.runs {
                    for glyph in &run.glyphs {
                        let x = 18. + inset + f32::from(glyph.position.x);
                        if x > w - 22. {
                            continue;
                        }
                        let pos = project(x, y + f32::from(glyph.position.y));
                        if pos.x < px(-16.) || pos.x > window.viewport_size().width {
                            continue;
                        }
                        let index = colors.partition_point(|(end, _)| *end <= glyph.index);
                        let color = colors.get(index).map_or(t.muted_hsla(), |c| c.1);
                        if glyph.is_emoji {
                            let _ = window.paint_emoji(pos, run.font_id, glyph.id, line.font_size);
                        } else {
                            let _ = window.paint_glyph(
                                pos,
                                run.font_id,
                                glyph.id,
                                line.font_size,
                                color.opacity(0.68),
                            );
                        }
                    }
                }
            }
        },
    )
    .size_full()
}
