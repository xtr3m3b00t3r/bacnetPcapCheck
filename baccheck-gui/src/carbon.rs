//! Carbon Design System v11 tokens, typography, and the small component vocabulary the GUI
//! needs. Token values come from the `@carbon/styles` 1.114.0 build vendored in
//! `baccheck-core/assets`, the same baseline as the HTML report.

use baccheck_core::report::Severity;
use rune::{col, row, text, Color, El, TextStyle};

fn c(hex: u32) -> Color {
    Color::srgb(hex)
}

/// Carbon theme tokens: White for system-light, Gray 100 for system-dark.
#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub bg: Color,
    pub layer01: Color,
    pub layer02: Color,
    pub layer_hover: Color,
    pub layer_active: Color,
    pub layer_selected: Color,
    pub layer_selected_inverse: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_placeholder: Color,
    pub text_on_color: Color,
    pub text_inverse: Color,
    pub border_subtle: Color,
    pub border_strong: Color,
    pub border_inverse: Color,
    pub focus: Color,
    pub interactive: Color,
    pub link: Color,
    pub support_error: Color,
    pub support_warning: Color,
    pub support_success: Color,
    pub support_info: Color,
    pub field01: Color,
    pub button_primary: Color,
    pub button_secondary: Color,
    pub button_tertiary: Color,
    pub tag_red_bg: Color,
    pub tag_red_fg: Color,
    pub tag_magenta_bg: Color,
    pub tag_magenta_fg: Color,
    pub tag_warm_bg: Color,
    pub tag_warm_fg: Color,
    pub tag_cool_bg: Color,
    pub tag_cool_fg: Color,
    pub shell_bg: Color,
    pub shell_text: Color,
    pub shell_text_secondary: Color,
    pub shell_border: Color,
}

impl Theme {
    pub fn new(dark: bool) -> Self {
        if dark {
            Self {
                bg: c(0x161616),
                layer01: c(0x262626),
                layer02: c(0x393939),
                layer_hover: c(0x333333),
                layer_active: c(0x525252),
                layer_selected: c(0x393939),
                layer_selected_inverse: c(0xf4f4f4),
                text_primary: c(0xf4f4f4),
                text_secondary: c(0xc6c6c6),
                text_placeholder: c(0x6f6f6f),
                text_on_color: c(0xffffff),
                text_inverse: c(0x161616),
                border_subtle: c(0x393939),
                border_strong: c(0x6f6f6f),
                border_inverse: c(0xf4f4f4),
                focus: c(0xffffff),
                interactive: c(0x4589ff),
                link: c(0x78a9ff),
                support_error: c(0xfa4d56),
                support_warning: c(0xf1c21b),
                support_success: c(0x42be65),
                support_info: c(0x4589ff),
                field01: c(0x262626),
                button_primary: c(0x0f62fe),
                button_secondary: c(0x6f6f6f),
                button_tertiary: c(0xffffff),
                tag_red_bg: c(0xa2191f),
                tag_red_fg: c(0xffd7d9),
                tag_magenta_bg: c(0x9f1853),
                tag_magenta_fg: c(0xffd6e8),
                tag_warm_bg: c(0x565151),
                tag_warm_fg: c(0xf7f3f2),
                tag_cool_bg: c(0x4d5358),
                tag_cool_fg: c(0xf2f4f8),
                shell_bg: c(0x161616),
                shell_text: c(0xf4f4f4),
                shell_text_secondary: c(0xc6c6c6),
                shell_border: c(0x393939),
            }
        } else {
            Self {
                bg: c(0xffffff),
                layer01: c(0xf4f4f4),
                layer02: c(0xffffff),
                layer_hover: c(0xe8e8e8),
                layer_active: c(0xc6c6c6),
                layer_selected: c(0xe0e0e0),
                layer_selected_inverse: c(0x161616),
                text_primary: c(0x161616),
                text_secondary: c(0x525252),
                text_placeholder: c(0x8d8d8d),
                text_on_color: c(0xffffff),
                text_inverse: c(0xffffff),
                border_subtle: c(0xe0e0e0),
                border_strong: c(0x8d8d8d),
                border_inverse: c(0x161616),
                focus: c(0x0f62fe),
                interactive: c(0x0f62fe),
                link: c(0x0f62fe),
                support_error: c(0xda1e28),
                support_warning: c(0xf1c21b),
                support_success: c(0x24a148),
                support_info: c(0x0043ce),
                field01: c(0xf4f4f4),
                button_primary: c(0x0f62fe),
                button_secondary: c(0x393939),
                button_tertiary: c(0x0f62fe),
                tag_red_bg: c(0xffd7d9),
                tag_red_fg: c(0xa2191f),
                tag_magenta_bg: c(0xffd6e8),
                tag_magenta_fg: c(0x9f1853),
                tag_warm_bg: c(0xe5e0df),
                tag_warm_fg: c(0x171414),
                tag_cool_bg: c(0xdde1e6),
                tag_cool_fg: c(0x121619),
                shell_bg: c(0x161616),
                shell_text: c(0xffffff),
                shell_text_secondary: c(0xc6c6c6),
                shell_border: c(0x393939),
            }
        }
    }
}

pub const LABEL_01: TextStyle = TextStyle::new(12.0, 400.0).lh(16.0).tracking(0.32);
pub const LABEL_01_MED: TextStyle = TextStyle::new(12.0, 600.0).lh(16.0).tracking(0.32);
pub const BODY_COMPACT: TextStyle = TextStyle::new(14.0, 400.0).lh(18.0).tracking(0.16);
pub const BODY_01: TextStyle = TextStyle::new(14.0, 400.0).lh(20.0).tracking(0.16);
pub const BODY_01_MED: TextStyle = TextStyle::new(14.0, 600.0).lh(20.0).tracking(0.16);
pub const BODY_02: TextStyle = TextStyle::new(16.0, 400.0).lh(24.0);
pub const HEADING_03: TextStyle = TextStyle::new(20.0, 400.0).lh(26.0);
pub const HEADING_04: TextStyle = TextStyle::new(28.0, 400.0).lh(36.0);
pub const MONO_01: TextStyle = TextStyle::new(12.0, 400.0).lh(16.0).mono();

/// Uppercase severity label used in tags and accessible names so colour is never the only signal.
pub fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
    }
}

/// Carbon severity tags use the same colour mapping as the HTML report, with the uppercase
/// severity label so colour is never the only signal.
pub fn severity_tag(severity: Severity, t: Theme) -> El {
    let (bg, fg) = match severity {
        Severity::Critical => (t.tag_red_bg, t.tag_red_fg),
        Severity::High => (t.tag_magenta_bg, t.tag_magenta_fg),
        Severity::Medium => (t.tag_warm_bg, t.tag_warm_fg),
        Severity::Low => (t.tag_cool_bg, t.tag_cool_fg),
    };
    let label = severity_label(severity);
    row()
        .h(24.0)
        .px(8.0)
        .radius(12.0)
        .items_center()
        .justify_center()
        .fill(bg)
        .child(text(label).font(LABEL_01).color(fg))
}

/// Carbon inline notification surface: layer surface with a coloured left rule.
pub fn callout(title: &str, body: String, accent: Color, t: Theme) -> El {
    col()
        .w_full()
        .fill(t.layer01)
        .border_sides([0.0, 0.0, 0.0, 4.0], accent)
        .px(16.0)
        .py(12.0)
        .gap(4.0)
        .child(text(title).font(BODY_01_MED).color(t.text_primary))
        .child(
            text(body)
                .w_full()
                .wrap()
                .font(BODY_01)
                .color(t.text_primary),
        )
}
