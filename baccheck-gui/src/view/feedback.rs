//! Inline capture and export feedback strips.

use std::path::Path;

use rune::{col, row, text, El};

use crate::carbon::{self, Theme, BODY_01, BODY_01_MED};

use super::actions::open_in_browser_button;

pub(super) fn error_callout(message: &str, t: Theme) -> El {
    carbon::callout("Capture error", message.to_string(), t.support_error, t)
        .key("capture-error")
        .role("alert")
}

pub(super) fn error_strip(message: &str, t: Theme) -> El {
    row()
        .w_full()
        .px(24.0)
        .pt(12.0)
        .child(error_callout(message, t))
}

pub(super) fn export_error_strip(message: &str, t: Theme) -> El {
    row().w_full().px(24.0).pt(12.0).child(
        carbon::callout("Export error", message.to_string(), t.support_error, t)
            .key("export-error")
            .role("alert"),
    )
}

pub(super) fn export_success_strip(path: &Path, t: Theme) -> El {
    row().w_full().px(24.0).pt(12.0).child(
        row()
            .key("export-success")
            .w_full()
            .fill(t.layer01)
            .border_sides([0.0, 0.0, 0.0, 4.0], t.support_success)
            .px(16.0)
            .py(12.0)
            .items_center()
            .gap(16.0)
            .role("status")
            .label("Report exported")
            .child(
                col()
                    .grow(1.0)
                    .gap(2.0)
                    .child(
                        text("Report exported")
                            .font(BODY_01_MED)
                            .color(t.text_primary),
                    )
                    .child(
                        text(format!("Report written to {}", path.display()))
                            .key("export-path")
                            .w_full()
                            .wrap()
                            .font(BODY_01)
                            .color(t.text_primary),
                    ),
            )
            .child(open_in_browser_button(t)),
    )
}
