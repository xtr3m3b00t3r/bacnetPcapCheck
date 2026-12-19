//! Findings list row.

use rune::{col, el, row, text, El};

use baccheck_core::report::Finding;

use crate::carbon::{self, Theme, BODY_01_MED, LABEL_01};
use crate::state::State;

use super::format::{devices_short, finding_accessible_label, fmt_n};

pub(super) fn finding_row(
    idx: usize,
    position: usize,
    total: usize,
    f: &Finding,
    selected: bool,
    t: Theme,
) -> El {
    let display_name = f.issue.spec().display_name;
    let accent = el()
        .w(4.0)
        .fill(if selected { t.interactive } else { t.layer01 });
    row()
        .key(format!("finding-{idx}"))
        .w_full()
        .fill(if selected {
            t.layer_selected
        } else {
            t.layer01
        })
        .border_sides([0.0, 0.0, 1.0, 0.0], t.border_subtle)
        .focusable(true)
        .role("option")
        .label(finding_accessible_label(f))
        .position_in_set(position, total)
        .checked(selected)
        .focus_selected(selected)
        .on_press(move |s: &mut State| s.select(idx))
        .child(accent)
        .child(
            col()
                .grow(1.0)
                .px(12.0)
                .py(12.0)
                .gap(4.0)
                .child(row().items_center().gap(8.0).child(
                    carbon::severity_tag(f.severity, t).key(format!("finding-{idx}-severity")),
                ))
                .child(
                    text(display_name)
                        .w_full()
                        .wrap()
                        .font(BODY_01_MED)
                        .color(t.text_primary),
                )
                .child(
                    text(format!(
                        "{} occurrences · {}",
                        fmt_n(f.occurrences),
                        devices_short(f)
                    ))
                    .w_full()
                    .wrap()
                    .font(LABEL_01)
                    .color(t.text_secondary),
                ),
        )
}
