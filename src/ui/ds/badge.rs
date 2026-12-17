//! Reusable badge, status dot, Protected Shield variants, and keycap primitives for Edda's Design System.

use gpui::{
    Div, ElementId, FontWeight, Hsla, InteractiveElement, IntoElement, ParentElement, SharedString,
    Stateful, Styled, div, px,
};

use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::titlebar::icons;

use super::tokens::{radius, space, text};

const SHIELD_UNSUPPORTED_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path stroke-dasharray="4 2" d="M12 2 3.8 5.7V11Q4 18 12 22Q20 18 20.2 11V5.7Z"/><circle cx="12" cy="12" r="3.4"/><path d="M9.6 14.4 14.4 9.6"/></svg>"#;
const SHIELD_UNKNOWN_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path stroke-dasharray="1.5 2" d="M12 2 3.8 5.7V11Q4 18 12 22Q20 18 20.2 11V5.7Z"/><path d="M10.2 9.4a2 2 0 1 1 3.1 1.6c-.7.5-1.3 1-1.3 2"/><circle cx="12" cy="15.8" r="0.6"/></svg>"#;

/// Distinct visual shield posture combining shape, stroke, glyph tag, and accessible color
/// (never relying on color alone).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShieldVariant {
    Enforced,
    Cooperative,
    Observed,
    Degraded,
    Unavailable,
    Unsupported,
    Unknown,
    Off,
}

impl ShieldVariant {
    pub const ALL: [Self; 8] = [
        Self::Enforced,
        Self::Cooperative,
        Self::Observed,
        Self::Degraded,
        Self::Unavailable,
        Self::Unsupported,
        Self::Unknown,
        Self::Off,
    ];

    /// Maps protection state + real `ExecutionCoverage` into a distinct `ShieldVariant`.
    pub fn from_posture(protected: bool, coverage: edda::execution::ExecutionCoverage) -> Self {
        if !protected {
            return Self::Off;
        }
        match coverage {
            edda::execution::ExecutionCoverage::Enforced => Self::Enforced,
            edda::execution::ExecutionCoverage::Cooperative => Self::Cooperative,
            edda::execution::ExecutionCoverage::Observed => Self::Observed,
            edda::execution::ExecutionCoverage::Degraded => Self::Degraded,
            edda::execution::ExecutionCoverage::Unavailable => Self::Unavailable,
            edda::execution::ExecutionCoverage::Unsupported => Self::Unsupported,
            edda::execution::ExecutionCoverage::Unknown => Self::Unknown,
        }
    }

    pub const fn icon_bytes(self) -> &'static [u8] {
        match self {
            Self::Enforced => icons::SHIELD_ENFORCED,
            Self::Cooperative => icons::SHIELD_COOPERATIVE,
            Self::Observed => icons::SHIELD_OBSERVED,
            Self::Degraded => icons::SHIELD_DEGRADED,
            Self::Unavailable => icons::SHIELD_UNAVAILABLE,
            Self::Unsupported => SHIELD_UNSUPPORTED_SVG,
            Self::Unknown => SHIELD_UNKNOWN_SVG,
            Self::Off => icons::SHIELD_OFF,
        }
    }

    pub const fn glyph(self) -> &'static str {
        match self {
            Self::Enforced => "✓",
            Self::Cooperative => "⇄",
            Self::Observed => "◎",
            Self::Degraded => "!",
            Self::Unavailable => "×",
            Self::Unsupported => "⊘",
            Self::Unknown => "?",
            Self::Off => "○",
        }
    }

    pub fn short_tag(self, lang: Language) -> &'static str {
        let s = strings(lang);
        match self {
            Self::Enforced => s.cov_badge_enforced,
            Self::Cooperative => s.cov_badge_cooperative,
            Self::Observed => s.cov_badge_observed,
            Self::Degraded => s.cov_badge_degraded,
            Self::Unavailable => s.cov_badge_unavailable,
            Self::Unsupported => s.cov_badge_unsupported,
            Self::Unknown => s.cov_badge_unknown,
            Self::Off => s.cov_badge_off,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        let s = strings(lang);
        match self {
            Self::Enforced => s.cov_enforced,
            Self::Cooperative => s.cov_cooperative,
            Self::Observed => s.cov_observed,
            Self::Degraded => s.cov_degraded,
            Self::Unavailable => s.cov_unavailable,
            Self::Unsupported => s.cov_unsupported,
            Self::Unknown => s.cov_unknown,
            Self::Off => s.cov_off,
        }
    }

    pub fn color(self, t: Theme) -> Hsla {
        match self {
            Self::Enforced => t.danger_hsla(),
            Self::Cooperative => t.info_hsla(),
            Self::Observed => t.accent_hsla(),
            Self::Degraded => t.warning_hsla(),
            Self::Unavailable | Self::Unsupported | Self::Unknown | Self::Off => t.muted_hsla(),
        }
    }
}

/// Compact non-color-only shield icon + tiny posture tag for tabs, headers, and cards.
/// Caller supplies a unique `ElementId` to guarantee zero GPUI ElementId collisions across surfaces.
pub fn shield_indicator(
    id: impl Into<ElementId>,
    variant: ShieldVariant,
    size_px: f32,
    show_tag: bool,
    lang: Language,
    t: Theme,
) -> Stateful<Div> {
    let color = variant.color(t);
    let mut el = div()
        .id(id)
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap(space::xxs())
        .child(icons::icon(variant.icon_bytes(), size_px, color));
    if show_tag {
        el = el.child(
            div()
                .px(space::xs())
                .py(space::hairline())
                .rounded(radius::sm())
                .bg(color.opacity(0.16))
                .border_1()
                .border_color(color.opacity(0.48))
                .text_size(px(9.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .whitespace_nowrap()
                .child(SharedString::from(format!(
                    "{} {}",
                    variant.glyph(),
                    variant.short_tag(lang)
                ))),
        );
    }
    el
}

/// Full shield pill badge with icon, glyph, and localized coverage label.
pub fn shield_badge(
    id: impl Into<ElementId>,
    variant: ShieldVariant,
    lang: Language,
    t: Theme,
) -> Stateful<Div> {
    let color = variant.color(t);
    div()
        .id(id)
        .px(space::sm())
        .py(space::xxs())
        .rounded(radius::sm())
        .bg(color.opacity(0.18))
        .border_1()
        .border_color(color.opacity(0.55))
        .flex()
        .items_center()
        .gap(space::xs())
        .text_size(text::xxs())
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .whitespace_nowrap()
        .child(icons::icon(variant.icon_bytes(), 12.0, color))
        .child(SharedString::from(format!(
            "{} {}",
            variant.glyph(),
            variant.label(lang)
        )))
}

/// Low-emphasis metadata on panel and selection backgrounds.
pub fn subtle_badge(label: impl Into<SharedString>, t: Theme) -> Div {
    div()
        .px(space::xs())
        .py(space::hairline())
        .rounded(radius::sm())
        .bg(t.keycap_hsla())
        .text_size(text::xxs())
        .text_color(t.muted_hsla())
        .child(label.into())
}

/// Shared monospace keycap for pickers and toolbar hints.
pub fn shortcut_badge(
    shortcut: impl Into<SharedString>,
    mono_font: SharedString,
    enabled: bool,
    t: Theme,
) -> impl IntoElement {
    let fg = if enabled {
        t.muted_hsla()
    } else {
        t.fg_hsla().opacity(0.25)
    };
    subtle_badge(shortcut, t)
        .px(space::sm())
        .py(space::xxs())
        .flex_shrink_0()
        .font_family(mono_font)
        .text_size(text::xs())
        .font_weight(FontWeight::NORMAL)
        .text_color(fg)
}

/// Compact tinted pill badge (used for AI grants, broadcast groups, diff baselines, status tags).
pub fn tinted_badge(label: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .px(space::sm())
        .py(space::xxs())
        .rounded(radius::sm())
        .bg(color.opacity(0.18))
        .border_1()
        .border_color(color.opacity(0.55))
        .text_size(text::xxs())
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .whitespace_nowrap()
        .child(label.into())
}

/// Small circular status indicator dot.
pub fn status_dot(color: Hsla, size_px: f32) -> Div {
    div()
        .w(px(size_px))
        .h(px(size_px))
        .rounded(radius::pill())
        .flex_shrink_0()
        .bg(color)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::theme::THEMES;

    #[test]
    fn shield_variants_have_distinct_shapes_glyphs_and_tags_across_themes_and_locales() {
        let mut icons = HashSet::new();
        let mut glyphs = HashSet::new();
        for variant in ShieldVariant::ALL {
            assert!(
                icons.insert(variant.icon_bytes()),
                "duplicate SVG icon for {variant:?}"
            );
            assert!(
                glyphs.insert(variant.glyph()),
                "duplicate glyph for {variant:?}"
            );
        }
        assert_eq!(icons.len(), 8);
        assert_eq!(glyphs.len(), 8);

        for lang in [Language::En, Language::Es] {
            let mut tags = HashSet::new();
            for variant in ShieldVariant::ALL {
                let tag = variant.short_tag(lang);
                assert!(!tag.trim().is_empty());
                assert!(tags.insert(tag), "duplicate short_tag for {variant:?}");
                assert!(!variant.label(lang).trim().is_empty());
            }
        }

        for theme in THEMES {
            for variant in ShieldVariant::ALL {
                let c = variant.color(*theme);
                assert!(c.a > 0.0);
            }
        }

        assert_eq!(
            ShieldVariant::from_posture(false, edda::execution::ExecutionCoverage::Enforced),
            ShieldVariant::Off
        );
        assert_eq!(
            ShieldVariant::from_posture(true, edda::execution::ExecutionCoverage::Enforced),
            ShieldVariant::Enforced
        );
        assert_eq!(
            ShieldVariant::from_posture(true, edda::execution::ExecutionCoverage::Cooperative),
            ShieldVariant::Cooperative
        );
        assert_eq!(
            ShieldVariant::from_posture(true, edda::execution::ExecutionCoverage::Observed),
            ShieldVariant::Observed
        );
        assert_eq!(
            ShieldVariant::from_posture(true, edda::execution::ExecutionCoverage::Degraded),
            ShieldVariant::Degraded
        );
        assert_eq!(
            ShieldVariant::from_posture(true, edda::execution::ExecutionCoverage::Unavailable),
            ShieldVariant::Unavailable
        );
        assert_eq!(
            ShieldVariant::from_posture(true, edda::execution::ExecutionCoverage::Unsupported),
            ShieldVariant::Unsupported
        );
        assert_eq!(
            ShieldVariant::from_posture(true, edda::execution::ExecutionCoverage::Unknown),
            ShieldVariant::Unknown
        );
    }
}
