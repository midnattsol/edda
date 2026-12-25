use super::*;

/// All measurements depend on the viewport, so selecting a client or a
/// different preset keeps the header and action buttons in place.
#[derive(Clone, Copy)]
pub(super) struct Layout {
    pub width: f32,
    pub height: f32,
    pub top: f32,
    pub columns: bool,
    pub compact: bool,
    pub roomy: bool,
}

impl Layout {
    pub fn new(width: f32, height: f32) -> Self {
        let columns = width >= 744.;
        let top = if height < 400. { 0. } else { TITLEBAR_HEIGHT };
        let compact = height - top < if columns { 478. } else { 536. };
        let margin = if compact { 12. } else { 32. };
        let width = (width - margin)
            .max(0.)
            .min(if columns { 896. } else { 608. });
        let height = (height - top - margin)
            .max(0.)
            .min(if columns { 616. } else { 792. });
        let roomy = columns && width >= 824. && height >= 608.;
        Self {
            width,
            height,
            top,
            columns,
            compact,
            roomy,
        }
    }

    pub fn inline_header(self) -> bool {
        self.columns && self.height < 500.
    }

    pub fn padding(self) -> Pixels {
        if self.compact {
            space::md()
        } else if self.roomy {
            px(24.)
        } else {
            space::xl()
        }
    }

    pub fn section_gap(self) -> Pixels {
        if self.compact {
            space::xs()
        } else if self.roomy {
            space::xxl()
        } else if self.inline_header() {
            space::md()
        } else {
            space::lg()
        }
    }

    pub fn label_gap(self) -> Pixels {
        if self.compact {
            space::xs()
        } else if self.roomy {
            space::md()
        } else {
            space::sm()
        }
    }

    pub fn control_height(self) -> Pixels {
        if self.compact {
            px(28.)
        } else if self.roomy {
            px(40.)
        } else {
            px(34.)
        }
    }

    // Reserve room for the expanded permission controls before giving extra
    // space to results. Always leave the search field and a row reachable.
    pub fn recipients_height(self) -> Pixels {
        if self.compact {
            px((self.height - 328.).clamp(84., 188.))
        } else {
            px((self.height - 524.).clamp(180., 232.))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_editor_fits_large_scaled_and_compact_windows() {
        for (width, height) in [
            (1280., 1332.),
            (1040., 704.),
            (800., 520.),
            (640., 680.),
            (480., 320.),
        ] {
            let layout = Layout::new(width, height);
            assert!(layout.width < width);
            assert!(layout.height + layout.top < height);
            if !layout.columns {
                assert!(f32::from(layout.recipients_height()) >= 84.);
            }
        }
        let large = Layout::new(1280., 1332.);
        let short = Layout::new(800., 520.);
        let small = Layout::new(480., 320.);
        assert!(short.inline_header() && !short.compact);
        assert!(short.control_height() < large.control_height());
        assert!(large.roomy && large.columns);
        assert!(small.compact && !small.columns);
        assert!(large.padding() > small.padding());
        assert!(large.section_gap() > large.label_gap());
    }
}
