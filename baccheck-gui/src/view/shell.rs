//! Application shell bar: product name, capture name, and header actions.

use rune::{el, row, text, El};

use crate::carbon::{Theme, BODY_01_MED, LABEL_01};
use crate::state::State;

use super::actions::{export_html_button, open_capture_button, ButtonKind};
use super::format::capture_name;

pub(super) fn shell_header(s: &State, t: Theme) -> El {
    let mut right = row().items_center().gap(12.0);
    if let Some(report) = s.report() {
        right = right.child(
            text(report.stats.capture_name.as_str())
                .key("header-capture-name")
                .font(LABEL_01)
                .color(t.shell_text_secondary),
        );
    } else if let Some(path) = s.analyzing_path() {
        right = right.child(
            text(capture_name(path))
                .key("header-capture-name")
                .font(LABEL_01)
                .color(t.shell_text_secondary),
        );
    }
    if s.report().is_some() || s.is_analyzing() {
        right = right.child(open_capture_button(
            "open-capture-header",
            ButtonKind::Ghost,
            t,
        ));
    }
    right = right.child(export_html_button(s, t));
    row()
        .key("shell-header")
        .w_full()
        .h(48.0)
        .px(16.0)
        .items_center()
        .gap(16.0)
        .fill(t.shell_bg)
        .border_sides([0.0, 0.0, 1.0, 0.0], t.shell_border)
        .child(text("BACcheck").font(BODY_01_MED).color(t.shell_text))
        .child(el().w(1.0).h(20.0).fill(t.shell_border))
        .child(
            text("Capture report")
                .font(LABEL_01)
                .color(t.shell_text_secondary),
        )
        .child(el().grow(1.0))
        .child(right)
}
