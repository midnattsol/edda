//! Design System tokens for Edda (spacing, radii, typography, elevation, backdrops).
//!
//! All UI views should reference these tokens instead of scattering raw `px(...)` and
//! `hsla(0.0, 0.0, 0.0, ...)` literals across components.

#![allow(dead_code)]

use gpui::{BoxShadow, Hsla, Pixels, hsla, point, px};

/// Height of the custom frameless titlebar / tab strip in logical pixels.
pub const TITLEBAR_HEIGHT: f32 = 42.0;

pub mod space {
    use gpui::{Pixels, px};

    pub const XXS: f32 = 2.0;
    pub const XS: f32 = 4.0;
    pub const SM: f32 = 6.0;
    pub const MD: f32 = 8.0;
    pub const LG: f32 = 12.0;
    pub const XL: f32 = 16.0;

    /// Leave room above pickers for the tab strip and below for the result list.
    pub fn picker_top() -> Pixels {
        px(64.)
    }
    pub fn palette_top() -> Pixels {
        px(80.)
    }
    pub fn diff_top() -> Pixels {
        px(56.)
    }
    pub fn hairline() -> Pixels {
        px(1.)
    }
    pub fn xxl() -> Pixels {
        px(20.)
    }

    #[inline]
    pub fn xxs() -> Pixels {
        px(XXS)
    }
    #[inline]
    pub fn xs() -> Pixels {
        px(XS)
    }
    #[inline]
    pub fn sm() -> Pixels {
        px(SM)
    }
    #[inline]
    pub fn md() -> Pixels {
        px(MD)
    }
    #[inline]
    pub fn lg() -> Pixels {
        px(LG)
    }
    #[inline]
    pub fn xl() -> Pixels {
        px(XL)
    }
}

pub mod radius {
    use gpui::{Pixels, px};

    pub const XS: f32 = 3.0;
    pub const SM: f32 = 4.0;
    pub const MD: f32 = 6.0;
    pub const LG: f32 = 10.0;
    pub const XL: f32 = 12.0;
    pub const PILL: f32 = 999.0;
    pub fn stroke() -> Pixels {
        px(1.)
    }

    #[inline]
    pub fn xs() -> Pixels {
        px(XS)
    }
    #[inline]
    pub fn sm() -> Pixels {
        px(SM)
    }
    #[inline]
    pub fn md() -> Pixels {
        px(MD)
    }
    #[inline]
    pub fn lg() -> Pixels {
        px(LG)
    }
    #[inline]
    pub fn xl() -> Pixels {
        px(XL)
    }
    #[inline]
    pub fn pill() -> Pixels {
        px(PILL)
    }
}

pub mod text {
    use gpui::{Pixels, px};

    pub const XXS: f32 = 10.0;
    pub const XS: f32 = 11.0;
    pub const SM: f32 = 11.5;
    pub const BASE: f32 = 12.0;
    pub const MD: f32 = 12.5;
    pub const LG: f32 = 13.0;
    pub const XL: f32 = 14.0;
    pub fn title() -> Pixels {
        px(15.)
    }
    pub fn heading() -> Pixels {
        px(17.)
    }

    #[inline]
    pub fn xxs() -> Pixels {
        px(XXS)
    }
    #[inline]
    pub fn xs() -> Pixels {
        px(XS)
    }
    #[inline]
    pub fn sm() -> Pixels {
        px(SM)
    }
    #[inline]
    pub fn base() -> Pixels {
        px(BASE)
    }
    #[inline]
    pub fn md() -> Pixels {
        px(MD)
    }
    #[inline]
    pub fn lg() -> Pixels {
        px(LG)
    }
    #[inline]
    pub fn xl() -> Pixels {
        px(XL)
    }
}

pub mod backdrop {
    use gpui::{Hsla, hsla};

    #[inline]
    pub fn transparent() -> Hsla {
        hsla(0.0, 0.0, 0.0, 0.0)
    }

    #[inline]
    pub fn light() -> Hsla {
        hsla(0.0, 0.0, 0.0, 0.35)
    }

    #[inline]
    pub fn modal() -> Hsla {
        hsla(0.0, 0.0, 0.0, 0.45)
    }

    #[inline]
    pub fn heavy() -> Hsla {
        hsla(0.0, 0.0, 0.0, 0.65)
    }
}

pub mod shadow {
    use super::*;

    fn drop_shadow(alpha: f32, y_offset: f32, blur: f32) -> Vec<BoxShadow> {
        vec![base(alpha, y_offset, blur)]
    }
    fn base(alpha: f32, y_offset: f32, blur: f32) -> BoxShadow {
        BoxShadow {
            color: hsla(0.0, 0.0, 0.0, alpha),
            offset: point(px(0.0), px(y_offset)),
            blur_radius: px(blur),
            spread_radius: px(0.0),
            inset: false,
        }
    }

    pub fn tab(lift: f32) -> Vec<BoxShadow> {
        drop_shadow(0.36 * lift, 1., 8.)
    }

    pub fn focus(color: Hsla) -> Vec<BoxShadow> {
        vec![BoxShadow {
            color: color.opacity(0.18),
            ..base(0., 0., 12.)
        }]
    }

    pub fn card(live: Option<Hsla>, selected: bool) -> Vec<BoxShadow> {
        if let Some(color) = live {
            vec![
                BoxShadow {
                    color: color.opacity(0.32),
                    spread_radius: px(1.5),
                    ..base(0., 0., 16.)
                },
                base(0.40, 8., 22.),
            ]
        } else if selected {
            vec![
                BoxShadow {
                    spread_radius: px(-10.),
                    ..base(0.44, 14., 28.)
                },
                base(0.20, 4., 12.),
            ]
        } else {
            drop_shadow(0.24, 4., 12.)
        }
    }

    pub fn popover() -> Vec<BoxShadow> {
        drop_shadow(0.45, 8.0, 20.0)
    }

    pub fn toast() -> Vec<BoxShadow> {
        drop_shadow(0.50, 8.0, 20.0)
    }

    pub fn modal() -> Vec<BoxShadow> {
        drop_shadow(0.55, 12.0, 28.0)
    }

    pub fn modal_lg() -> Vec<BoxShadow> {
        drop_shadow(0.55, 14.0, 32.0)
    }

    #[inline]
    pub fn scrim(alpha: f32) -> Hsla {
        hsla(0.0, 0.0, 0.0, alpha)
    }
}

#[inline]
pub fn titlebar_height() -> Pixels {
    px(TITLEBAR_HEIGHT)
}
