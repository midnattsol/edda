//! Built-in color themes and ANSI/256/RGB color resolver.

use std::sync::OnceLock;

use gpui::{Hsla, rgb};

/// Number of built-in Chrome-style tab group colors.
pub const TAB_GROUP_COLOR_COUNT: u8 = 6;

/// Returns the theme-matched accent color for broadcast group `1..=4`.
pub fn group_color(group: u8, t: Theme) -> Hsla {
    t.group_color(group)
}

/// Returns the theme-matched color for Chrome-style tab group color index `0..6`.
pub fn tab_group_color(color_idx: u8, t: Theme) -> Hsla {
    t.tab_group_color(color_idx)
}

/// Color value stored in a terminal cell snapshot.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TermColor {
    #[default]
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
    pub fg: u32,
    pub muted: u32,
    pub accent: u32,
    pub danger: u32,
    pub cursor: u32,
    pub selection_bg: u32,
    pub ansi: [u32; 16],
}

pub const DEFAULT_THEME: &str = "carbon";

pub const THEMES: &[Theme] = &[
    Theme {
        id: "catppuccin-mocha",
        label: "Catppuccin Mocha",
        bg: 0x181825,
        bar: 0x11111B,
        tab_active: 0x29273C,
        tab_hover: 0x222135,
        border: 0x3B394F,
        fg: 0xCDD6F4,
        muted: 0xAEB3CE,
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
        id: "ghostty",
        label: "Graphite",
        bg: 0x282C34,
        bar: 0x1B1F26,
        tab_active: 0x323B48,
        tab_hover: 0x2B323D,
        border: 0x434D5B,
        fg: 0xDCDFE4,
        muted: 0xBBC4D2,
        accent: 0x61AFEF,
        danger: 0xE06C75,
        cursor: 0xDCDFE4,
        selection_bg: 0x3E4451,
        ansi: [
            0x3F4451, 0xE06C75, 0x98C379, 0xE5C07B, 0x61AFEF, 0xC678DD, 0x56B6C2, 0xD7DAE0,
            0x5C6370, 0xE06C75, 0x98C379, 0xE5C07B, 0x61AFEF, 0xC678DD, 0x56B6C2, 0xFFFFFF,
        ],
    },
    Theme {
        id: "kanagawa-wave",
        label: "Kanagawa Wave",
        bg: 0x1F1F28,
        bar: 0x16161D,
        tab_active: 0x323141,
        tab_hover: 0x292836,
        border: 0x454456,
        fg: 0xDCD7BA,
        muted: 0xBCB8AA,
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
        bar: 0x131521,
        tab_active: 0x282F48,
        tab_hover: 0x20263B,
        border: 0x363F5B,
        fg: 0xC0CAF5,
        muted: 0xA7B5DF,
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
        bar: 0x1B2029,
        tab_active: 0x323D50,
        tab_hover: 0x2A3343,
        border: 0x414D62,
        fg: 0xECEFF4,
        muted: 0xB5C3DB,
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
        bar: 0x14121E,
        tab_active: 0x302A43,
        tab_hover: 0x252137,
        border: 0x453D59,
        fg: 0xE0DEF4,
        muted: 0xB5AECD,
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
        bar: 0x0D0C0B,
        tab_active: 0x25211F,
        tab_hover: 0x1D1B19,
        border: 0x39332E,
        fg: 0xFFFFFF,
        muted: 0xB7B0AA,
        accent: 0xFFC799,
        danger: 0xFF8080,
        cursor: 0xFFC799,
        selection_bg: 0x4A3E33,
        ansi: [
            0x1C1C1C, 0xFF8080, 0x99FFE4, 0xFFC799, 0xA0A0A0, 0xFFC799, 0x99FFE4, 0xFFFFFF,
            0x505050, 0xFF8080, 0x99FFE4, 0xFFC799, 0xB8B8B8, 0xFFC799, 0x99FFE4, 0xFFFFFF,
        ],
    },
    Theme {
        id: DEFAULT_THEME,
        label: "Carbon",
        bg: 0x2C2B29,
        bar: 0x252422,
        tab_active: 0x383735,
        tab_hover: 0x3B3936,
        border: 0x464542,
        fg: 0xEAE7E1,
        muted: 0xB2AEA8,
        accent: 0x9FB7C7,
        danger: 0xF2A89B,
        cursor: 0xEAE7E1,
        selection_bg: 0x48535A,
        ansi: [
            0x504E4A, 0xE68E83, 0xA8BF94, 0xDEBD85, 0x8FAFCB, 0xC5A3C5, 0x86BFB8, 0xD6D2CB,
            0x817D76, 0xF2A89B, 0xC2D8A8, 0xEDD1A2, 0xAFCBE4, 0xDBBDDB, 0xA2D8CE, 0xF7F4EE,
        ],
    },
];

impl Theme {
    pub fn index_by_name(name: &str) -> usize {
        THEMES
            .iter()
            .position(|t| t.id.eq_ignore_ascii_case(name) || t.label.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| {
                THEMES
                    .iter()
                    .position(|t| t.id == DEFAULT_THEME)
                    .unwrap_or(0)
            })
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

    /// Shared surfaces for dialogs, popovers and floating controls.
    pub fn panel_hsla(&self) -> Hsla {
        self.tab_active_hsla()
    }

    pub fn row_hover_hsla(&self) -> Hsla {
        self.fg_hsla().opacity(0.055)
    }

    pub fn row_selected_hsla(&self) -> Hsla {
        self.accent_hsla().opacity(0.18)
    }

    /// Translucent so keycaps follow the underlying selection and hover.
    pub fn keycap_hsla(&self) -> Hsla {
        self.bar_hsla().opacity(0.32)
    }

    pub fn tab_hover_hsla(&self) -> Hsla {
        rgb(self.tab_hover).into()
    }

    pub fn border_hsla(&self) -> Hsla {
        rgb(self.border).into()
    }

    pub fn fg_hsla(&self) -> Hsla {
        rgb(self.fg).into()
    }

    /// Foreground on a solid destructive action, including pointer hover.
    pub fn on_danger_hsla(&self) -> Hsla {
        rgb(ensure_contrast_rgb(self.bar, self.danger_rgb(), 4.5)).into()
    }

    pub fn muted_hsla(&self) -> Hsla {
        rgb(self.muted).into()
    }

    pub fn accent_hsla(&self) -> Hsla {
        rgb(self.accent).into()
    }

    fn danger_rgb(&self) -> u32 {
        ensure_contrast_rgb(self.danger, self.tab_active, 3.1)
    }

    pub fn danger_hsla(&self) -> Hsla {
        rgb(self.danger_rgb()).into()
    }

    pub fn success_hsla(&self) -> Hsla {
        self.semantic_hsla(self.ansi[2])
    }

    pub fn warning_hsla(&self) -> Hsla {
        self.semantic_hsla(self.ansi[3])
    }

    pub fn info_hsla(&self) -> Hsla {
        self.semantic_hsla(self.ansi[6])
    }

    pub fn error_hsla(&self) -> Hsla {
        self.semantic_hsla(self.ansi[1])
    }

    fn semantic_hsla(&self, hex: u32) -> Hsla {
        rgb(ensure_contrast_pill_rgb(
            hex,
            self.tab_active,
            0.20,
            MIN_CONTRAST_RATIO_EXPLICIT_BG,
        ))
        .into()
    }

    pub fn cursor_hsla(&self) -> Hsla {
        rgb(self.cursor).into()
    }

    pub fn selection_bg_hsla(&self) -> Hsla {
        rgb(self.selection_bg).into()
    }

    /// Returns the theme-matched accent color for broadcast group `1..=4`.
    pub fn group_color(&self, group: u8) -> Hsla {
        let idx = match group {
            1 => 4, // blue
            2 => 2, // green
            3 => 3, // yellow
            _ => 5, // magenta
        };
        rgb(self.ansi[idx]).into()
    }

    /// Returns the theme-matched color for Chrome-style tab group color index `0..6`.
    pub fn tab_group_color(&self, color_idx: u8) -> Hsla {
        let ansi_idx = match color_idx % TAB_GROUP_COLOR_COUNT {
            0 => 4, // blue
            1 => 2, // green
            2 => 3, // yellow
            3 => 5, // magenta
            4 => 6, // cyan
            _ => 1, // red
        };
        rgb(self.ansi[ansi_idx]).into()
    }

    fn resolve_rgb(&self, color: TermColor) -> u32 {
        match color {
            TermColor::DefaultFg => self.fg,
            TermColor::DefaultBg => self.bg,
            TermColor::Ansi(code) if code < 16 => self.ansi[usize::from(code)],
            TermColor::Ansi(code) if code >= 232 => self.themed_xterm_gray(code),
            TermColor::Ansi(code) => xterm_256_hex(code),
            TermColor::Rgb(r, g, b) => pack_rgb(r, g, b),
        }
    }

    /// Harmonizes the xterm-256 grayscale ramp (`232..=255`) toward the active theme's
    /// `(bg -> fg)` chromatic tint while preserving each step's perceived brightness.
    /// This keeps 256-color TUIs (`fzf`, `vim`, `htop`, `git`) cohesive with every theme.
    fn themed_xterm_gray(&self, code: u8) -> u32 {
        let step = f32::from(code.saturating_sub(232));
        let u = (step / 23.0).clamp(0.0, 1.0);
        let level = 8.0 + step * 10.0;

        let (br, bg, bb) = unpack_rgb(self.bg);
        let (fr, fg, fb) = unpack_rgb(self.fg);
        let tr = f32::from(br) + (f32::from(fr) - f32::from(br)) * u;
        let tg = f32::from(bg) + (f32::from(fg) - f32::from(bg)) * u;
        let tb = f32::from(bb) + (f32::from(fb) - f32::from(bb)) * u;
        let t_mean = (tr + tg + tb) / 3.0;

        let r = (level + (tr - t_mean)).clamp(0.0, 255.0).round() as u8;
        let g = (level + (tg - t_mean)).clamp(0.0, 255.0).round() as u8;
        let b = (level + (tb - t_mean)).clamp(0.0, 255.0).round() as u8;
        pack_rgb(r, g, b)
    }

    /// Resolves `(fg, bg)` while protecting readability:
    /// - Explicit colored backgrounds (`bg.is_some()`, e.g. `LS_COLORS` world-writable dirs)
    ///   enforce WCAG AA contrast (`>= 4.5:1`).
    /// - Default terminal background (`bg.is_none()`) preserves intentional muted/dim colors
    ///   (TUI borders, comments, `fzf` gutters) and only rescues near-invisible text (`< 1.5:1`).
    pub fn resolve_span_colors(
        &self,
        fg: TermColor,
        bg: Option<TermColor>,
    ) -> (Hsla, Option<Hsla>) {
        // Fast path: all built-in themes guarantee high contrast (> 10:1) for default fg on default bg.
        if fg == TermColor::DefaultFg && bg.is_none() {
            return (self.fg_hsla(), None);
        }
        // Fast path: precomputed ANSI/256 LUT on default background (avoids repeated WCAG contrast
        // iterations and RGB->HSLA float math for ~95% of styled terminal spans).
        if let TermColor::Ansi(idx) = fg
            && bg.is_none()
            && let Some(lut) = ansi_default_bg_lut(self.id)
        {
            return (lut[usize::from(idx)], None);
        }
        let fg_rgb = self.resolve_rgb(fg);
        let bg_rgb = bg.map(|c| self.resolve_rgb(c));
        let (against_rgb, min_ratio) = match bg_rgb {
            Some(explicit_bg) => (explicit_bg, MIN_CONTRAST_RATIO_EXPLICIT_BG),
            None => (self.bg, MIN_CONTRAST_RATIO_DEFAULT_BG),
        };
        let safe_fg_rgb = ensure_contrast_rgb(fg_rgb, against_rgb, min_ratio);
        (rgb(safe_fg_rgb).into(), bg_rgb.map(|c| rgb(c).into()))
    }
}

type ThemeAnsiLut = Vec<(&'static str, Box<[Hsla; 256]>)>;

fn ansi_default_bg_lut(theme_id: &str) -> Option<&'static [Hsla; 256]> {
    static LUTS: OnceLock<ThemeAnsiLut> = OnceLock::new();
    let table = LUTS.get_or_init(|| {
        THEMES
            .iter()
            .map(|t| {
                let mut arr = Box::new([Hsla::default(); 256]);
                for (i, slot) in arr.iter_mut().enumerate() {
                    let fg_rgb = t.resolve_rgb(TermColor::Ansi(i as u8));
                    let safe = ensure_contrast_rgb(fg_rgb, t.bg, MIN_CONTRAST_RATIO_DEFAULT_BG);
                    *slot = rgb(safe).into();
                }
                (t.id, arr)
            })
            .collect()
    });
    table
        .iter()
        .find(|(id, _)| *id == theme_id)
        .map(|(_, arr)| arr.as_ref())
}

const MIN_CONTRAST_RATIO_EXPLICIT_BG: f32 = 4.5;
const MIN_CONTRAST_RATIO_DEFAULT_BG: f32 = 1.5;

fn srgb_lut() -> &'static [f32; 256] {
    static LUT: OnceLock<[f32; 256]> = OnceLock::new();
    LUT.get_or_init(|| {
        let mut table = [0.0f32; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            let c = i as f32 / 255.0;
            *slot = if c <= 0.03928 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            };
        }
        table
    })
}

#[inline]
fn unpack_rgb(hex: u32) -> (u8, u8, u8) {
    (
        ((hex >> 16) & 0xFF) as u8,
        ((hex >> 8) & 0xFF) as u8,
        (hex & 0xFF) as u8,
    )
}

#[inline]
fn pack_rgb(r: u8, g: u8, b: u8) -> u32 {
    (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b)
}

#[inline]
fn rel_luminance_u8(r: u8, g: u8, b: u8) -> f32 {
    let lut = srgb_lut();
    0.2126 * lut[usize::from(r)] + 0.7152 * lut[usize::from(g)] + 0.0722 * lut[usize::from(b)]
}

#[inline]
fn mix_rgb(bg_hex: u32, fg_hex: u32, alpha: f32) -> u32 {
    let (br, bg, bb) = unpack_rgb(bg_hex);
    let (fr, fg, fb) = unpack_rgb(fg_hex);
    let lerp = |b: u8, f: u8| -> u8 {
        (f32::from(b) * (1.0 - alpha) + f32::from(f) * alpha)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    pack_rgb(lerp(br, fr), lerp(bg, fg), lerp(bb, fb))
}

fn ensure_contrast_pill_rgb(fg_hex: u32, bg_hex: u32, pill_alpha: f32, min_ratio: f32) -> u32 {
    let (fr, fg, fb) = unpack_rgb(fg_hex);
    let (br, bg, bb) = unpack_rgb(bg_hex);
    let bg_lum = rel_luminance_u8(br, bg, bb);
    let meets_both = |candidate_hex: u32| -> bool {
        let (cr, cg, cb) = unpack_rgb(candidate_hex);
        let fg_lum = rel_luminance_u8(cr, cg, cb);
        if contrast_ratio(fg_lum, bg_lum) < min_ratio {
            return false;
        }
        let (pr, pg, pb) = unpack_rgb(mix_rgb(bg_hex, candidate_hex, pill_alpha));
        contrast_ratio(fg_lum, rel_luminance_u8(pr, pg, pb)) >= min_ratio
    };
    if meets_both(fg_hex) {
        return fg_hex;
    }

    let (mut r, mut g, mut b) = (
        f32::from(fr) / 255.0,
        f32::from(fg) / 255.0,
        f32::from(fb) / 255.0,
    );
    let lighten = bg_lum <= 0.179;
    for _ in 0..24 {
        if lighten {
            r += (1.0 - r) * 0.20;
            g += (1.0 - g) * 0.20;
            b += (1.0 - b) * 0.20;
        } else {
            r *= 0.78;
            g *= 0.78;
            b *= 0.78;
        }
        let candidate = pack_rgb(to_u8(r), to_u8(g), to_u8(b));
        if meets_both(candidate) {
            return candidate;
        }
    }
    if lighten { 0xFFFFFF } else { 0x000000 }
}

fn ensure_contrast_rgb(fg_hex: u32, bg_hex: u32, min_ratio: f32) -> u32 {
    let (fr, fg, fb) = unpack_rgb(fg_hex);
    let (br, bg, bb) = unpack_rgb(bg_hex);
    let bg_lum = rel_luminance_u8(br, bg, bb);
    let fg_lum = rel_luminance_u8(fr, fg, fb);
    if contrast_ratio(fg_lum, bg_lum) >= min_ratio {
        return fg_hex;
    }

    let (mut r, mut g, mut b) = (
        f32::from(fr) / 255.0,
        f32::from(fg) / 255.0,
        f32::from(fb) / 255.0,
    );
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
        let (ur, ug, ub) = (to_u8(r), to_u8(g), to_u8(b));
        let lum = rel_luminance_u8(ur, ug, ub);
        if contrast_ratio(lum, bg_lum) >= min_ratio {
            return pack_rgb(ur, ug, ub);
        }
    }
    if lighten { 0xFFFFFF } else { 0x000000 }
}

fn contrast_ratio(l1: f32, l2: f32) -> f32 {
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

fn to_u8(c: f32) -> u8 {
    (c.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// Converts xterm-256 color cube indices (`16..=231`) to packed `0xRRGGBB`.
fn xterm_256_hex(code: u8) -> u32 {
    let idx = code.saturating_sub(16);
    let r = idx / 36;
    let g = (idx % 36) / 6;
    let b = idx % 6;
    let level = |v: u8| if v == 0 { 0u32 } else { 55 + u32::from(v) * 40 };
    (level(r) << 16) | (level(g) << 8) | level(b)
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
            rel_luminance_u8(to_u8(fg_rgb.r), to_u8(fg_rgb.g), to_u8(fg_rgb.b)),
            rel_luminance_u8(to_u8(bg_rgb.r), to_u8(bg_rgb.g), to_u8(bg_rgb.b)),
        );
        assert!(
            ratio >= MIN_CONTRAST_RATIO_EXPLICIT_BG,
            "expected >= 4.5, got {ratio}"
        );
    }

    #[test]
    fn preserves_muted_tui_borders_on_default_bg() {
        let mocha = THEMES[0];
        let (fg, bg) = mocha.resolve_span_colors(TermColor::Ansi(238), None);
        assert!(bg.is_none());
        let expected: Hsla = rgb(mocha.themed_xterm_gray(238)).into();
        assert_eq!(fg, expected);
    }

    #[test]
    fn harmonizes_xterm_grays_with_theme_tint() {
        let mocha = THEMES[0];
        let (r, g, b) = unpack_rgb(mocha.themed_xterm_gray(237));
        assert!(
            b > r && b > g,
            "mocha gray 237 should keep cool blue tint: ({r},{g},{b})"
        );
        let vesper = THEMES.iter().find(|t| t.id == "vesper").expect("vesper");
        let (vr, vg, vb) = unpack_rgb(vesper.themed_xterm_gray(237));
        assert_eq!(
            (vr, vg, vb),
            (58, 58, 58),
            "neutral theme stays neutral gray"
        );
    }

    #[test]
    fn dialog_and_destructive_text_meet_contrast_target() {
        let luminance = |color: Hsla| {
            let rgb = color.to_rgb();
            rel_luminance_u8(to_u8(rgb.r), to_u8(rgb.g), to_u8(rgb.b))
        };
        for t in THEMES {
            let panel = t.panel_hsla();
            for surface in [
                panel,
                panel.blend(t.row_hover_hsla()),
                panel.blend(t.row_selected_hsla()),
            ] {
                let keycap = surface.blend(t.keycap_hsla());
                let ratio = contrast_ratio(luminance(t.muted_hsla()), luminance(keycap));
                assert!(ratio >= 4.5, "{} keycap on {surface:?}: {ratio}", t.id);
            }
            for (fg, bg) in [
                (t.muted_hsla(), t.tab_active_hsla()),
                (t.muted_hsla(), t.tab_hover_hsla()),
                (t.muted_hsla(), t.bar_hsla()),
                (t.muted_hsla(), t.bg_hsla()),
                (t.on_danger_hsla(), t.danger_hsla()),
            ] {
                let ratio = contrast_ratio(luminance(fg), luminance(bg));
                assert!(ratio >= 4.5, "{}: {ratio} ({fg:?} on {bg:?})", t.id);
            }
            for (name, semantic) in [
                ("success", t.success_hsla()),
                ("warning", t.warning_hsla()),
                ("info", t.info_hsla()),
                ("error", t.error_hsla()),
            ] {
                let on_panel = contrast_ratio(luminance(semantic), luminance(panel));
                assert!(on_panel >= 4.5, "{} {name} on panel: {on_panel}", t.id);
                let pill_bg = panel.blend(semantic.opacity(0.20));
                let on_pill = contrast_ratio(luminance(semantic), luminance(pill_bg));
                assert!(on_pill >= 4.5, "{} {name} on 20% pill: {on_pill}", t.id);
            }
        }
    }

    #[test]
    fn all_builtin_themes_pass_default_fg_on_bg_contrast() {
        for theme in THEMES {
            let (fr, fg, fb) = unpack_rgb(theme.fg);
            let fg_lum = rel_luminance_u8(fr, fg, fb);
            for (surface, hex) in [
                ("bg", theme.bg),
                ("tab_active", theme.tab_active),
                ("selection_bg", theme.selection_bg),
            ] {
                let (br, bg, bb) = unpack_rgb(hex);
                let ratio = contrast_ratio(fg_lum, rel_luminance_u8(br, bg, bb));
                assert!(
                    ratio >= MIN_CONTRAST_RATIO_EXPLICIT_BG,
                    "theme {} fg on {} contrast too low: {ratio}",
                    theme.id,
                    surface
                );
            }
        }
        assert_eq!(THEMES[Theme::index_by_name("ghostty")].id, "ghostty");
        assert_eq!(THEMES[Theme::index_by_name("Graphite")].id, "ghostty");
    }

    #[test]
    fn mid_luminance_bg_dark_fallback_meets_wcag_aa() {
        // #777777 has relative luminance ~0.184 (just above 0.179 threshold).
        let bg = 0x777777;
        let safe_fg = ensure_contrast_rgb(0x808080, bg, MIN_CONTRAST_RATIO_EXPLICIT_BG);
        let (fr, fg, fb) = unpack_rgb(safe_fg);
        let (br, bg_g, bb) = unpack_rgb(bg);
        let ratio = contrast_ratio(rel_luminance_u8(fr, fg, fb), rel_luminance_u8(br, bg_g, bb));
        assert!(
            ratio >= MIN_CONTRAST_RATIO_EXPLICIT_BG,
            "expected >= 4.5 on mid-luminance bg, got {ratio} (fg=#{safe_fg:06x})"
        );
    }

    #[test]
    fn carbon_is_the_default_theme() {
        assert_eq!(THEMES[Theme::index_by_name("Carbon")].id, "carbon");
        assert_eq!(THEMES[Theme::index_by_name("unknown")].id, DEFAULT_THEME);
    }

    #[test]
    fn ansi_default_bg_lut_matches_uncached_resolution_for_all_themes() {
        for theme in THEMES {
            let lut = ansi_default_bg_lut(theme.id).expect("LUT must exist for every theme");
            for idx in 0..=u8::MAX {
                let fg_rgb = theme.resolve_rgb(TermColor::Ansi(idx));
                let safe = ensure_contrast_rgb(fg_rgb, theme.bg, MIN_CONTRAST_RATIO_DEFAULT_BG);
                let expected: Hsla = rgb(safe).into();
                assert_eq!(
                    lut[usize::from(idx)],
                    expected,
                    "LUT mismatch for theme={} ansi={idx}",
                    theme.id
                );
                let (resolved_fg, resolved_bg) =
                    theme.resolve_span_colors(TermColor::Ansi(idx), None);
                assert_eq!(resolved_fg, expected);
                assert!(resolved_bg.is_none());
            }
        }
    }

    #[test]
    fn protected_shield_danger_and_warning_meet_contrast_across_all_8_themes() {
        assert_eq!(THEMES.len(), 8);
        let luminance = |color: Hsla| {
            let rgb = color.to_rgb();
            rel_luminance_u8(to_u8(rgb.r), to_u8(rgb.g), to_u8(rgb.b))
        };
        for t in THEMES {
            let active_tab_bg = t.bg_hsla();
            let inactive_tab_bg = t.bg_hsla().blend(gpui::hsla(0.0, 0.0, 0.0, 0.34));
            let titlebar_bg = t.bar_hsla().blend(t.bg_hsla().opacity(0.3));
            let tab_active_surface = t.tab_active_hsla();

            for (surface_name, bg) in [
                ("active_tab_bg", active_tab_bg),
                ("inactive_tab_bg", inactive_tab_bg),
                ("titlebar_bg", titlebar_bg),
                ("tab_active", tab_active_surface),
            ] {
                for (role, color) in [
                    ("danger", t.danger_hsla()),
                    ("warning", t.warning_hsla()),
                    ("success", t.success_hsla()),
                    ("info", t.info_hsla()),
                    ("accent", t.accent_hsla()),
                    ("muted", t.muted_hsla()),
                ] {
                    let ratio = contrast_ratio(luminance(color), luminance(bg));
                    assert!(
                        ratio >= 3.0,
                        "theme {} {role} contrast on {surface_name} too low: {ratio:.2}",
                        t.id
                    );
                }
            }
        }
    }
}
