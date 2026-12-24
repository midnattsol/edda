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
            let (resolved_fg, resolved_bg) = theme.resolve_span_colors(TermColor::Ansi(idx), None);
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
