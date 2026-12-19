//! Indeterminate busy state and the inline busy strip shown over a loaded report.

use std::path::Path;

use rune::{col, el, row, text, El};

use crate::carbon::{Theme, BODY_01, HEADING_03};
use crate::state::State;

use super::actions::cancel_button;
use super::format::capture_name;

pub(super) fn busy_view(s: &State, t: Theme) -> El {
    let name = s
        .analyzing_path()
        .map(capture_name)
        .unwrap_or_else(|| "capture".to_string());
    row()
        .key("busy-view")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .items_center()
        .justify_center()
        .px(24.0)
        .child(
            col()
                .items_center()
                .gap(12.0)
                .max_w(520.0)
                .child(
                    text(format!("Analysing {name}…"))
                        .key("busy-title")
                        .role("heading")
                        .level(1)
                        .font(HEADING_03)
                        .color(t.text_primary),
                )
                .child(indeterminate_bar(&format!("Analysing {name}"), t))
                .child(
                    text("Reading the capture and detecting network issues.")
                        .w_full()
                        .wrap()
                        .font(BODY_01)
                        .color(t.text_secondary),
                )
                .child(cancel_button(t)),
        )
}

pub(super) fn busy_strip(path: &Path, t: Theme) -> El {
    let name = capture_name(path);
    row()
        .key("busy-strip")
        .w_full()
        .px(24.0)
        .pt(12.0)
        .pb(4.0)
        .items_center()
        .gap(16.0)
        .child(indeterminate_bar(&format!("Analysing {name}"), t))
        .child(
            text(format!("Analysing {name}…"))
                .key("busy-title")
                .font(BODY_01)
                .color(t.text_primary),
        )
        .child(cancel_button(t))
}

fn indeterminate_bar(label: &str, t: Theme) -> El {
    el().key("analysis-progress")
        .role("progressbar")
        .label(label.to_string())
        .busy(true)
        .w(240.0)
        .h(4.0)
        .fill(t.layer02)
        .child(el().w(96.0).h(4.0).fill(t.interactive))
}
