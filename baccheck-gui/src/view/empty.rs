//! Empty state: drop zone, Open capture action, and accepted-format hint.

use rune::{col, row, text, El};

use crate::carbon::{Theme, BODY_01, HEADING_03, HEADING_04, LABEL_01};
use crate::state::State;

use super::actions::{open_capture_button, ButtonKind};
use super::feedback::error_callout;

pub(super) fn empty_view(s: &State, t: Theme) -> El {
    let mut content = col()
        .key("empty-state")
        .w_full()
        .max_w(640.0)
        .gap(16.0)
        .items_center()
        .child(
            text("Open a BACnet/IP capture")
                .key("empty-title")
                .role("heading")
                .level(1)
                .font(HEADING_04)
                .color(t.text_primary),
        )
        .child(drop_zone(t))
        .child(
            text("Accepted formats: .pcap and .pcapng")
                .key("accepted-formats")
                .font(LABEL_01)
                .color(t.text_secondary),
        );
    if let Some(error) = s.error() {
        content = content.child(error_callout(error, t));
    }
    row()
        .key("empty-view")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .items_center()
        .justify_center()
        .px(24.0)
        .child(content)
}

fn drop_zone(t: Theme) -> El {
    col()
        .key("drop-zone")
        .role("region")
        .label("Capture drop zone")
        .w_full()
        .fill(t.layer01)
        .border(1.0, t.border_strong)
        .px(32.0)
        .py(28.0)
        .gap(12.0)
        .items_center()
        .child(
            text("Drop a capture here")
                .key("drop-title")
                .font(HEADING_03)
                .color(t.text_primary),
        )
        .child(
            text("or choose a file from disk")
                .font(BODY_01)
                .color(t.text_secondary),
        )
        .child(open_capture_button(
            "empty-open-capture",
            ButtonKind::Primary,
            t,
        ))
}
