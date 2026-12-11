//! Built-in color themes and ANSI/256/RGB color resolver.

use gpui::{Hsla, rgb};

/// Color value stored in a terminal cell snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TermColor {
    DefaultFg,
    DefaultBg,
    Ansi(u8),
    Rgb(u8, u8, u8),
}

/// Complete UI + 16-color ANSI theme palette.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub id: &'static str,
    pub label: &'static str,
    pub bg: u32,
    pub bar: u32,
    pub tab_active: u32,
    pub tab_hover: u32,
    pub border: u32,
    pub border_active: u32,
    pub fg: u32,
    pub muted: u32,
    pub accent: u32,
    pub danger: u32,
    pub cursor: u32,
    pub selection_bg: u32,
    pub ansi: [u32; 16],
}

pub const THEMES: &[Theme] = &[
    Theme {
        id: "catppuccin-mocha",
        label: "Catppuccin Mocha",
        bg: 0x181825,
        bar: 0x11111B,
        tab_active: 0x1E1E2E,
        tab_hover: 0x242436,
        border: 0x313244,
        border_active: 0xCBA6F7,
        fg: 0xCDD6F4,
        muted: 0x6C7086,
        accent: 0xCBA6F7,
        danger: 0xF38BA8,
        cursor: 0xF5E0DC,
        selection_bg: 0x514B72,
        ansi: [
            0x45475A, 0xF38BA8, 0xA6E3A1, 0xF9E2AF, 0x89B4FA, 0xF5C2E7, 0x94E2D5, 0xBAC2DE,
            0x585B70, 0xF38BA8, 0xA6E3A1, 0xF9E2AF, 0x89B4FA, 0xF5C2E7, 0x94E2D5, 0xA6ADC8,
        ],
    },
    Theme {
        id: "kanagawa-wave",
        label: "Kanagawa Wave",
        bg: 0x1F1F28,
        bar: 0x16161D,
        tab_active: 0x2A2A37,
        tab_hover: 0x252532,
        border: 0x363646,
        border_active: 0x7E9CD8,
        fg: 0xDCD7BA,
        muted: 0x727169,
        accent: 0x7E9CD8,
        danger: 0xE82424,
        cursor: 0xC8C093,
        selection_bg: 0x365978,
        ansi: [
            0x090618, 0xC34043, 0x76946A, 0xC0A36E, 0x7E9CD8, 0x957FB8, 0x6A9589, 0xC8C093,
            0x727169, 0xE82424, 0x98BB6C, 0xE6C384, 0x7FB4CA, 0x938AA9, 0x7AA89F, 0xDCD7BA,
        ],
    },
    Theme {
        id: "tokyo-night",
        label: "Tokyo Night",
        bg: 0x1A1B26,
        bar: 0x13141C,
        tab_active: 0x24283B,
        tab_hover: 0x1F2335,
        border: 0x292E42,
        border_active: 0x7AA2F7,
        fg: 0xC0CAF5,
        muted: 0x565F89,
        accent: 0x7AA2F7,
        danger: 0xF7768E,
        cursor: 0xC0CAF5,
        selection_bg: 0x364A82,
        ansi: [
            0x15161E, 0xF7768E, 0x9ECE6A, 0xE0AF68, 0x7AA2F7, 0xBB9AF7, 0x7DCFFF, 0xA9B1D6,
            0x414868, 0xF7768E, 0x9ECE6A, 0xE0AF68, 0x7AA2F7, 0xBB9AF7, 0x7DCFFF, 0xC0CAF5,
        ],
    },
    Theme {
        id: "nord",
        label: "Nord",
        bg: 0x242933,
        bar: 0x1E222A,
        tab_active: 0x2E3440,
        tab_hover: 0x343B48,
        border: 0x3B4252,
        border_active: 0x88C0D0,
        fg: 0xECEFF4,
        muted: 0x7B88A1,
        accent: 0x88C0D0,
        danger: 0xBF616A,
        cursor: 0xD8DEE9,
        selection_bg: 0x4C566A,
        ansi: [
            0x3B4252, 0xBF616A, 0xA3BE8C, 0xEBCB8B, 0x81A1C1, 0xB48EAD, 0x88C0D0, 0xE5E9F0,
            0x4C566A, 0xBF616A, 0xA3BE8C, 0xEBCB8B, 0x81A1C1, 0xB48EAD, 0x8FBCBB, 0xECEFF4,
        ],
    },
    Theme {
        id: "rose-pine",
        label: "Rosé Pine",
        bg: 0x191724,
        bar: 0x13111C,
        tab_active: 0x26233A,
        tab_hover: 0x1F1D2E,
        border: 0x403D52,
        border_active: 0xC4A7E7,
        fg: 0xE0DEF4,
        muted: 0x6E6A86,
        accent: 0xC4A7E7,
        danger: 0xEB6F92,
        cursor: 0xEBBCBA,
        selection_bg: 0x524F67,
        ansi: [
            0x26233A, 0xEB6F92, 0x31748F, 0xF6C177, 0x9CCFD8, 0xC4A7E7, 0xEBBCBA, 0xE0DEF4,
            0x6E6A86, 0xEB6F92, 0x31748F, 0xF6C177, 0x9CCFD8, 0xC4A7E7, 0xEBBCBA, 0xE0DEF4,
        ],
    },
    Theme {
        id: "vesper",
        label: "Vesper",
        bg: 0x101010,
        bar: 0x0A0A0A,
        tab_active: 0x1A1A1A,
        tab_hover: 0x161616,
        border: 0x262626,
        border_active: 0xFFC799,
        fg: 0xFFFFFF,
        muted: 0x7E7E7E,
        accent: 0xFFC799,
        danger: 0xFF8080,
        cursor: 0xFFC799,
        selection_bg: 0x4A3E33,
        ansi: [
            0x1C1C1C, 0xFF8080, 0x99FFE4, 0xFFC799, 0xA0A0A0, 0xFFC799, 0x99FFE4, 0xFFFFFF,
            0x505050, 0xFF8080, 0x99FFE4, 0xFFC799, 0xB8B8B8, 0xFFC799, 0x99FFE4, 0xFFFFFF,
        ],
    },
];

impl Theme {
    pub fn index_by_name(name: &str) -> usize {
        THEMES
            .iter()
            .position(|t| t.id.eq_ignore_ascii_case(name) || t.label.eq_ignore_ascii_case(name))
            .unwrap_or(0)
    }

    pub fn bg_hsla(&self) -> Hsla {
        rgb(self.bg).into()
    }

    pub fn bar_hsla(&self) -> Hsla {
        rgb(self.bar).into()
    }

    pub fn tab_active_hsla(&self) -> Hsla {
        rgb(self.tab_active).into()
    }

    pub fn tab_hover_hsla(&self) -> Hsla {
        rgb(self.tab_hover).into()
    }

    pub fn border_hsla(&self) -> Hsla {
        rgb(self.border).into()
    }

    pub fn border_active_hsla(&self) -> Hsla {
        rgb(self.border_active).into()
    }

    pub fn fg_hsla(&self) -> Hsla {
        rgb(self.fg).into()
    }

    pub fn muted_hsla(&self) -> Hsla {
        rgb(self.muted).into()
    }

    pub fn accent_hsla(&self) -> Hsla {
        rgb(self.accent).into()
    }

    pub fn danger_hsla(&self) -> Hsla {
        rgb(self.danger).into()
    }

    pub fn cursor_hsla(&self) -> Hsla {
        rgb(self.cursor).into()
    }

    pub fn selection_bg_hsla(&self) -> Hsla {
        rgb(self.selection_bg).into()
    }

    pub fn resolve_fg(&self, color: TermColor) -> Hsla {
        match color {
            TermColor::DefaultFg => self.fg_hsla(),
            TermColor::DefaultBg => self.bg_hsla(),
            TermColor::Ansi(code) if code < 16 => rgb(self.ansi[usize::from(code)]).into(),
            TermColor::Ansi(code) => rgb(xterm_256_hex(code)).into(),
            TermColor::Rgb(r, g, b) => rgb_hex(r, g, b),
        }
    }

    pub fn resolve_bg(&self, color: TermColor) -> Hsla {
        match color {
            TermColor::DefaultBg => self.bg_hsla(),
            TermColor::DefaultFg => self.fg_hsla(),
            TermColor::Ansi(code) if code < 16 => rgb(self.ansi[usize::from(code)]).into(),
            TermColor::Ansi(code) => rgb(xterm_256_hex(code)).into(),
            TermColor::Rgb(r, g, b) => rgb_hex(r, g, b),
        }
    }

    /// Resolves `(fg, bg)` while enforcing WCAG AA contrast (>= 4.5:1) so text is always readable,
    /// including pastel-on-pastel combinations like `LS_COLORS` world-writable directories.
    pub fn resolve_span_colors(
        &self,
        fg: TermColor,
        bg: Option<TermColor>,
    ) -> (Hsla, Option<Hsla>) {
        let raw_fg = self.resolve_fg(fg);
        let bg_hsla = bg.map(|c| self.resolve_bg(c));
        let against = bg_hsla.unwrap_or_else(|| self.bg_hsla());
        let safe_fg = ensure_contrast(raw_fg, against);
        (safe_fg, bg_hsla)
    }
}

const MIN_CONTRAST_RATIO: f32 = 4.5;

fn ensure_contrast(fg: Hsla, bg: Hsla) -> Hsla {
    let fg_rgb = fg.to_rgb();
    let bg_rgb = bg.to_rgb();
    let bg_lum = rel_luminance(bg_rgb.r, bg_rgb.g, bg_rgb.b);
    let fg_lum = rel_luminance(fg_rgb.r, fg_rgb.g, fg_rgb.b);
    if contrast_ratio(fg_lum, bg_lum) >= MIN_CONTRAST_RATIO {
        return fg;
    }

    let (mut r, mut g, mut b) = (fg_rgb.r, fg_rgb.g, fg_rgb.b);
    let lighten = bg_lum <= 0.179;
    for _ in 0..18 {
        if lighten {
            r += (1.0 - r) * 0.28;
            g += (1.0 - g) * 0.28;
            b += (1.0 - b) * 0.28;
        } else {
            r *= 0.68;
            g *= 0.68;
            b *= 0.68;
        }
        let lum = rel_luminance(r, g, b);
        if contrast_ratio(lum, bg_lum) >= MIN_CONTRAST_RATIO {
            return rgb_hex(to_u8(r), to_u8(g), to_u8(b));
        }
    }
    if lighten {
        rgb(0xFFFFFF).into()
    } else {
        rgb(0x11111B).into()
    }
}

fn rel_luminance(r: f32, g: f32, b: f32) -> f32 {
    let lin = |c: f32| {
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

fn contrast_ratio(l1: f32, l2: f32) -> f32 {
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

fn to_u8(c: f32) -> u8 {
    (c.clamp(0.0, 1.0) * 255.0).round() as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_wcag_contrast_for_blue_on_green_ls_colors() {
        let mocha = THEMES[0];
        let (fg, bg) = mocha.resolve_span_colors(TermColor::Ansi(4), Some(TermColor::Ansi(2)));
        let fg_rgb = fg.to_rgb();
        let bg_rgb = bg.expect("bg").to_rgb();
        let ratio = contrast_ratio(
            rel_luminance(fg_rgb.r, fg_rgb.g, fg_rgb.b),
            rel_luminance(bg_rgb.r, bg_rgb.g, bg_rgb.b),
        );
        assert!(ratio >= MIN_CONTRAST_RATIO, "expected >= 4.5, got {ratio}");
    }
}

fn rgb_hex(r: u8, g: u8, b: u8) -> Hsla {
    let hex = (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b);
    rgb(hex).into()
}

fn xterm_256_hex(code: u8) -> u32 {
    if code < 16 {
        return THEMES[0].ansi[usize::from(code)];
    }
    if code < 232 {
        let idx = code - 16;
        let r = idx / 36;
        let g = (idx % 36) / 6;
        let b = idx % 6;
        let level = |v: u8| if v == 0 { 0u32 } else { 55 + u32::from(v) * 40 };
        return (level(r) << 16) | (level(g) << 8) | level(b);
    }
    let gray = 8 + u32::from(code - 232) * 10;
    (gray << 16) | (gray << 8) | gray
}
