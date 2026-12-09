//! Obsidian Craft v2.0: cool surfaces, hairline light, one locked indigo accent.
//! Chrome uses vector icons; user emoji remain confined to message content.

use std::sync::Arc;

use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, RichText, Stroke, TextStyle};

// ── Palette ────────────────────────────────────────────────────────────────

pub const CANVAS_DEEP: Color32 = Color32::from_rgb(0x08, 0x09, 0x0B);
pub const CANVAS: Color32 = Color32::from_rgb(0x0C, 0x0D, 0x10);
pub const SURFACE_1: Color32 = Color32::from_rgb(0x11, 0x12, 0x16);
pub const SURFACE_2: Color32 = Color32::from_rgb(0x16, 0x18, 0x1D);
pub const SURFACE_3: Color32 = Color32::from_rgb(0x1E, 0x20, 0x28);
pub const SURFACE_4: Color32 = Color32::from_rgb(0x26, 0x29, 0x34);
pub const PRIMARY: Color32 = Color32::from_rgb(0x5E, 0x6A, 0xD2);
pub const PRIMARY_HOVER: Color32 = Color32::from_rgb(0x74, 0x80, 0xE8);
pub const PRIMARY_PRESSED: Color32 = Color32::from_rgb(0x4B, 0x56, 0xBA);
pub const ON_PRIMARY: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
pub const ACTION_INVERSE: Color32 = Color32::from_rgb(0xF7, 0xF8, 0xF8);
pub const ON_ACTION_INVERSE: Color32 = Color32::from_rgb(0x09, 0x0A, 0x0D);
pub const INK: Color32 = Color32::from_rgb(0xF4, 0xF5, 0xF7);
pub const INK_SECONDARY: Color32 = Color32::from_rgb(0xA6, 0xAB, 0xB8);
pub const INK_MUTED: Color32 = Color32::from_rgb(0x6B, 0x70, 0x80);
pub const INK_DISABLED: Color32 = Color32::from_rgb(0x45, 0x49, 0x57);
pub const STATUS_ONLINE: Color32 = Color32::from_rgb(0x3D, 0xD6, 0x8C);
pub const STATUS_ENCRYPTED: Color32 = Color32::from_rgb(0x7C, 0x88, 0xEC);
pub const STATUS_WARNING: Color32 = Color32::from_rgb(0xF5, 0xB8, 0x41);
pub const STATUS_DANGER: Color32 = Color32::from_rgb(0xEF, 0x64, 0x61);

// Premultiplied sRGBA equivalents of white at 7%, 12%, and 16%.
pub const HAIRLINE: Color32 = Color32::from_rgba_premultiplied(75, 75, 75, 18);
pub const HAIRLINE_TOP: Color32 = Color32::from_rgba_premultiplied(98, 98, 98, 31);
pub const HAIRLINE_STRONG: Color32 = Color32::from_rgba_premultiplied(112, 112, 112, 41);
pub const PRIMARY_TINT: Color32 = Color32::from_rgba_premultiplied(34, 39, 85, 36);
pub const ENCRYPTED_TINT: Color32 = Color32::from_rgba_premultiplied(43, 48, 90, 31);

// Compatibility roles keep every existing view on the canonical surface ladder.
pub const SURFACE: Color32 = SURFACE_1;
pub const CARD: Color32 = SURFACE_2;
pub const INPUT: Color32 = CANVAS;
pub const HOVER: Color32 = SURFACE_3;
pub const BORDER: Color32 = HAIRLINE;
pub const ACCENT: Color32 = PRIMARY;
pub const ON_ACCENT: Color32 = ON_PRIMARY;
pub const STATUS_TEAL: Color32 = STATUS_ONLINE;
pub const DANGER: Color32 = STATUS_DANGER;
pub const TEXT: Color32 = INK;
pub const TEXT_MUTED: Color32 = INK_SECONDARY;
pub const TEXT_FAINT: Color32 = INK_MUTED;
pub const NEUTRALS: [Color32; 10] =
    [CANVAS_DEEP, CANVAS, SURFACE_1, SURFACE_2, SURFACE_3, SURFACE_4, INK, INK_SECONDARY, INK_MUTED, INK_DISABLED];

pub const R_KEYCAP: u8 = 4;
pub const R_ROW: u8 = 6;
pub const R_CONTROL: u8 = 8;
pub const R_CARD: u8 = 12;
pub const R_DIALOG: u8 = 16;
pub const R_PILL: u8 = 255;
pub const CORNER_RADII: [u8; 5] = [R_KEYCAP, R_ROW, R_CONTROL, R_CARD, R_DIALOG];

pub fn radius(r: u8) -> CornerRadius {
    CornerRadius::same(r)
}

// ── Font families ──────────────────────────────────────────────────────────

pub const FAMILY_DISPLAY: &str = "display";
pub const FAMILY_TABULAR: &str = "tabular";

static INTER: &[u8] = include_bytes!("../../../../assets/brand/Inter.ttf");
static SPACE_GROTESK: &[u8] = include_bytes!("../../../../assets/brand/SpaceGrotesk.ttf");
static LOGO_PNG: &[u8] = include_bytes!("../../../../assets/brand/kachd-logo.png");

pub fn logo_png() -> &'static [u8] {
    LOGO_PNG
}

/// Installs Inter (body), Space Grotesk (headings) and a fixed-width numeral family.
/// egui's bundled fonts remain as fallbacks so message emoji/symbols still render.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert("Inter".into(), Arc::new(FontData::from_static(INTER)));
    fonts.font_data.insert("SpaceGrotesk".into(), Arc::new(FontData::from_static(SPACE_GROTESK)));

    // Body text: Inter first, bundled fonts remain as glyph fallbacks (emoji etc).
    fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "Inter".into());

    // Headings: Space Grotesk, then Inter.
    fonts.families.insert(FontFamily::Name(FAMILY_DISPLAY.into()), vec!["SpaceGrotesk".into(), "Inter".into()]);

    // Tabular numerals: egui cannot toggle OpenType `tnum`, so digits come from the
    // bundled fixed-width face (every digit has identical advance) and Inter backs it
    // up for any other glyph.
    let mut tab: Vec<String> = fonts.families.get(&FontFamily::Monospace).cloned().unwrap_or_default().into_iter().take(1).collect();
    tab.push("Inter".into());
    fonts.families.insert(FontFamily::Name(FAMILY_TABULAR.into()), tab);

    ctx.set_fonts(fonts);
}

pub fn display_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(FAMILY_DISPLAY.into()))
}

pub fn tabular_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(FAMILY_TABULAR.into()))
}

/// Timestamps, counts, file sizes: fixed-width digits so columns line up.
pub fn row_title(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).size(14.0).strong().color(INK)
}

pub fn tabular(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).font(tabular_font(12.5)).color(TEXT_MUTED)
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(TEXT_MUTED)
}

pub fn faint(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(TEXT_FAINT).size(12.5)
}

pub fn heading(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).font(display_font(22.0)).extra_letter_spacing(-0.44).color(TEXT)
}

pub fn subheading(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).font(display_font(17.0)).extra_letter_spacing(-0.255).color(TEXT)
}

pub fn section_label(text: impl Into<String>) -> RichText {
    RichText::new(text.into().to_uppercase()).size(11.0).strong().extra_letter_spacing(0.88).color(TEXT_FAINT)
}

// ── Style ──────────────────────────────────────────────────────────────────

pub fn visuals() -> egui::Visuals {
    let mut v = egui::Visuals::dark();
    v.override_text_color = None; // keep hints and disabled text derivable from the widget colours
    v.panel_fill = SURFACE_1;
    v.window_fill = CARD;
    v.extreme_bg_color = CANVAS;
    v.faint_bg_color = SURFACE;
    v.code_bg_color = INPUT;
    v.hyperlink_color = ACCENT;
    v.warn_fg_color = STATUS_WARNING;
    v.error_fg_color = DANGER;
    v.window_stroke = Stroke::new(1.0_f32, BORDER);
    v.window_corner_radius = radius(R_DIALOG);
    v.menu_corner_radius = radius(R_CONTROL);
    v.window_shadow = egui::epaint::Shadow::NONE;
    v.popup_shadow = v.window_shadow;
    v.selection.bg_fill = PRIMARY_TINT;
    v.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    v.text_cursor.stroke = Stroke::new(2.0_f32, ACCENT);

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = SURFACE;
    w.noninteractive.weak_bg_fill = SURFACE;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.noninteractive.corner_radius = radius(R_CONTROL);

    w.inactive.bg_fill = INPUT;
    w.inactive.weak_bg_fill = INPUT;
    w.inactive.bg_stroke = Stroke::new(1.0_f32, HAIRLINE);
    w.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.inactive.corner_radius = radius(R_CONTROL);

    w.hovered.bg_fill = HOVER;
    w.hovered.weak_bg_fill = HOVER;
    w.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER);
    w.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.hovered.corner_radius = radius(R_CONTROL);
    w.hovered.expansion = 0.0;

    w.active.bg_fill = SURFACE_4;
    w.active.weak_bg_fill = SURFACE_4;
    w.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    w.active.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.active.corner_radius = radius(R_CONTROL);
    w.active.expansion = 0.0;

    w.open.bg_fill = HOVER;
    w.open.weak_bg_fill = HOVER;
    w.open.bg_stroke = Stroke::new(1.0_f32, BORDER);
    w.open.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.open.corner_radius = radius(R_CONTROL);
    v
}

pub fn install_style(ctx: &egui::Context) {
    ctx.set_visuals(visuals());
    ctx.style_mut(|s| {
        if os_reduce_motion() {
            s.animation_time = 0.0;
        }
        s.spacing.item_spacing = egui::vec2(8.0, 8.0);
        s.spacing.button_padding = egui::vec2(14.0, 8.0);
        s.spacing.interact_size.y = 34.0;
        s.spacing.window_margin = Margin::same(20);
        s.spacing.scroll = egui::style::ScrollStyle::floating();
        s.text_styles.insert(TextStyle::Heading, display_font(22.0));
        s.text_styles.insert(TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Button, FontId::new(13.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Small, FontId::new(12.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Monospace, tabular_font(13.0));
    });
}

/// Read the platform preference once while installing the style.
fn os_reduce_motion() -> bool {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "user32")]
        unsafe extern "system" {
            fn SystemParametersInfoW(action: u32, param: u32, data: *mut std::ffi::c_void, flags: u32) -> i32;
        }
        let mut enabled: i32 = 1;
        // SPI_GETCLIENTAREAANIMATION (Windows Vista and later).
        return unsafe { SystemParametersInfoW(0x1042, 0, (&mut enabled as *mut i32).cast(), 0) != 0 } && enabled == 0;
    }
    #[cfg(target_os = "linux")]
    {
        return std::process::Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "enable-animations"])
            .output()
            .is_ok_and(|out| out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "false");
    }
    #[allow(unreachable_code)]
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spread(c: Color32) -> u8 {
        let [r, g, b, _] = c.to_array();
        r.max(g).max(b) - r.min(g).min(b)
    }

    #[test]
    fn palette_matches_the_brief() {
        assert_eq!(CANVAS_DEEP, Color32::from_rgb(0x08, 0x09, 0x0B));
        assert_eq!(CANVAS, Color32::from_rgb(0x0C, 0x0D, 0x10));
        assert_eq!(SURFACE_1, Color32::from_rgb(0x11, 0x12, 0x16));
        assert_eq!(SURFACE_2, Color32::from_rgb(0x16, 0x18, 0x1D));
        assert_eq!(SURFACE_3, Color32::from_rgb(0x1E, 0x20, 0x28));
        assert_eq!(SURFACE_4, Color32::from_rgb(0x26, 0x29, 0x34));
        assert_eq!(PRIMARY, Color32::from_rgb(0x5E, 0x6A, 0xD2));
        assert_eq!(PRIMARY_HOVER, Color32::from_rgb(0x74, 0x80, 0xE8));
        assert_eq!(PRIMARY_PRESSED, Color32::from_rgb(0x4B, 0x56, 0xBA));
        assert_eq!(ACTION_INVERSE, Color32::from_rgb(0xF7, 0xF8, 0xF8));
        assert_eq!(ON_ACTION_INVERSE, Color32::from_rgb(0x09, 0x0A, 0x0D));
        assert_eq!(INK, Color32::from_rgb(0xF4, 0xF5, 0xF7));
        assert_eq!(INK_SECONDARY, Color32::from_rgb(0xA6, 0xAB, 0xB8));
        assert_eq!(INK_MUTED, Color32::from_rgb(0x6B, 0x70, 0x80));
        assert_eq!(INK_DISABLED, Color32::from_rgb(0x45, 0x49, 0x57));
        assert_eq!(STATUS_ONLINE, Color32::from_rgb(0x3D, 0xD6, 0x8C));
        assert_eq!(STATUS_ENCRYPTED, Color32::from_rgb(0x7C, 0x88, 0xEC));
        assert_eq!(STATUS_WARNING, Color32::from_rgb(0xF5, 0xB8, 0x41));
        assert_eq!(STATUS_DANGER, Color32::from_rgb(0xEF, 0x64, 0x61));
        assert_eq!(HAIRLINE, Color32::from_rgba_unmultiplied(255, 255, 255, 18));
        assert_eq!(HAIRLINE_TOP, Color32::from_rgba_unmultiplied(255, 255, 255, 31));
        assert_eq!(HAIRLINE_STRONG, Color32::from_rgba_unmultiplied(255, 255, 255, 41));
        assert_eq!(PRIMARY_TINT, Color32::from_rgba_unmultiplied(94, 106, 210, 36));
        assert_eq!(ENCRYPTED_TINT, Color32::from_rgba_unmultiplied(124, 136, 236, 31));
    }

    #[test]
    fn exactly_one_chromatic_accent_among_ui_tokens() {
        // Every surface and text token is a cool grey (tiny channel spread).
        for c in NEUTRALS {
            assert!(spread(c) <= 0x18, "{c:?} is not a neutral grey");
        }
        // Only ACCENT is a chromatic action colour: it is the one used for selection,
        // links, focus and primary fills. Teal and danger are status/semantic only.
        let v = visuals();
        assert_eq!(v.selection.stroke.color, ACCENT);
        assert_eq!(v.hyperlink_color, ACCENT);
        assert_eq!(v.widgets.active.bg_stroke.color, ACCENT);
        for c in [
            v.widgets.inactive.bg_fill,
            v.widgets.hovered.bg_fill,
            v.widgets.active.bg_fill,
            v.widgets.open.bg_fill,
            v.panel_fill,
            v.window_fill,
        ] {
            assert!(spread(c) <= 0x14, "widget fill {c:?} introduced a second accent");
            assert_ne!(c, STATUS_TEAL);
        }
    }

    /// Every UI/logic source except `emoji.rs` (the one file allowed to hold pictographs).
    fn sources() -> Vec<(&'static str, &'static str)> {
        vec![
            ("theme.rs", include_str!("theme.rs")),
            ("widgets.rs", include_str!("widgets.rs")),
            ("icons.rs", include_str!("icons.rs")),
            ("app.rs", include_str!("app.rs")),
            ("state.rs", include_str!("state.rs")),
            ("actions.rs", include_str!("actions.rs")),
            ("backend.rs", include_str!("backend.rs")),
            ("crypto.rs", include_str!("crypto.rs")),
            ("format.rs", include_str!("format.rs")),
            ("views/mod.rs", include_str!("views/mod.rs")),
            ("views/auth.rs", include_str!("views/auth.rs")),
            ("views/mls_setup.rs", include_str!("views/mls_setup.rs")),
            ("views/feed.rs", include_str!("views/feed.rs")),
            ("views/home.rs", include_str!("views/home.rs")),
            ("views/messages.rs", include_str!("views/messages.rs")),
            ("views/notifications.rs", include_str!("views/notifications.rs")),
            ("views/settings.rs", include_str!("views/settings.rs")),
            ("views/vault.rs", include_str!("views/vault.rs")),
            ("views/communities/mod.rs", include_str!("views/communities/mod.rs")),
            ("views/communities/modals.rs", include_str!("views/communities/modals.rs")),
            ("views/communities/panels.rs", include_str!("views/communities/panels.rs")),
        ]
    }

    #[test]
    fn teal_is_only_referenced_by_the_status_dot() {
        // Teal is defined here and drawn only by `widgets::status_dot`.
        let mut users = Vec::new();
        for (name, src) in sources() {
            // Skip this file's own test code: only count real references in other files.
            if name != "theme.rs" && src.contains("STATUS_TEAL") {
                users.push(name);
            }
        }
        assert_eq!(users, ["widgets.rs"], "STATUS_TEAL must only be used by widgets::status_dot");
        let widgets = include_str!("widgets.rs");
        let uses = widgets.matches("STATUS_TEAL").count();
        assert_eq!(uses, 1, "exactly one drawing site (status_dot)");
    }

    #[test]
    fn architectural_corner_radii_and_a_pill() {
        assert_eq!(CORNER_RADII, [4, 6, 8, 12, 16]);
        let v = visuals();
        for w in [v.widgets.noninteractive, v.widgets.inactive, v.widgets.hovered, v.widgets.active, v.widgets.open] {
            assert_eq!(w.corner_radius, radius(R_CONTROL));
        }
        assert_eq!(v.window_corner_radius, radius(R_DIALOG));
    }

    #[test]
    fn code_never_hardcodes_corner_radii() {
        // Everything goes through `theme::radius(theme::R_*)`; a numeric literal would
        // sneak in a fourth radius. (`icons.rs` strokes tiny glyph boxes and is exempt.)
        for (name, src) in sources().into_iter().filter(|(n, _)| *n != "icons.rs" && *n != "theme.rs") {
            for needle in ["CornerRadius::same(", "corner_radius(", "Rounding"] {
                for (i, _) in src.match_indices(needle) {
                    let rest = &src[i + needle.len()..];
                    let arg: String = rest.chars().take_while(|c| *c != ')').collect();
                    assert!(
                        !arg.trim().chars().next().is_some_and(|c| c.is_ascii_digit()),
                        "{name}: numeric corner radius `{}` (use theme::R_*)",
                        arg.trim()
                    );
                }
            }
        }
    }

    #[test]
    fn obsolete_palette_cannot_leak_into_chrome() {
        let old_accent = Color32::from_rgb(177, 197, 255);
        let old_border = Color32::from_rgb(67, 70, 83);
        for color in NEUTRALS.into_iter().chain([PRIMARY, ON_PRIMARY, HAIRLINE]) {
            assert_ne!(color, old_accent);
            assert_ne!(color, old_border);
        }
        for (name, source) in sources() {
            let source = source.to_ascii_lowercase();
            for old in ["#b1c5ff", "#434653", "0xb1, 0xc5, 0xff", "0x43, 0x46, 0x53"] {
                // The guard itself names forbidden values; production code must never do so.
                let production = source.split("#[cfg(test)]").next().unwrap();
                assert!(!production.contains(old), "obsolete palette in {name}");
            }
        }
    }

    fn is_emoji(c: char) -> bool {
        let u = c as u32;
        (0x1F000..=0x1FAFF).contains(&u) || (0x2600..=0x27BF).contains(&u) || (0x2B00..=0x2BFF).contains(&u) || u == 0xFE0F || u == 0x200D
    }

    #[test]
    fn chrome_contains_zero_emoji() {
        for (name, src) in sources() {
            for c in src.chars() {
                assert!(!is_emoji(c), "{name} contains emoji/pictograph U+{:X} in chrome", c as u32);
            }
        }
        // And the allowed place does hold them, so the scan above is meaningful.
        assert!(include_str!("emoji.rs").chars().any(is_emoji));
    }

    #[test]
    fn copy_lock_and_danger_roles_are_enforced() {
        let banned = [
            "Discover communities",
            "Join Invite",
            "New message",
            "Not now",
            "Skip",
            "Retry",
            "msgs",
            " dl",
            "Saves",
            "Add people",
            "Kick",
            "New private DM",
            "Join with an invite",
        ];
        for (name, source) in sources().into_iter().filter(|(name, _)| *name != "theme.rs") {
            let production = source.split("#[cfg(test)]").next().unwrap();
            for phrase in banned {
                assert!(!production.contains(&format!("\"{phrase}\"")), "{name} contains banned label {phrase}");
            }
            for line in production.lines().filter(|line| line.contains("theme::DANGER")) {
                assert!(!line.contains("status_dot") && !line.contains("radius_px"), "{name}: danger used for presence");
            }
        }
        let widgets = include_str!("widgets.rs");
        let status = widgets.split("pub fn status_dot").nth(1).unwrap().split("/// Round initials").next().unwrap();
        assert!(status.contains("STATUS_WARNING"));
        assert!(!status.contains("DANGER"));
        assert!(widgets.contains("DANGER.gamma_multiply(0.12)"));
        assert!(widgets.contains("DANGER.gamma_multiply(0.28)"));
    }

    #[test]
    fn tabular_numerals_use_the_fixed_width_family() {
        assert_eq!(tabular_font(12.0).family, FontFamily::Name(FAMILY_TABULAR.into()));
    }
}
