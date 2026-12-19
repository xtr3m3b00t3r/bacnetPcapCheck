//! Finding detail pane: devices, evidence, timestamps, and remediation steps.

use rune::{col, el, row, text, El};

use baccheck_core::report::Finding;

use crate::carbon::{self, Theme, BODY_01, HEADING_04, LABEL_01, LABEL_01_MED, MONO_01};

use super::format::{fmt_n, fmt_time, frames_text};

/// Shared detail-pane container so the selected-finding and empty-filter states align identically.
pub(super) fn detail_pane() -> El {
    col()
        .key("finding-detail")
        .role("region")
        .label("Finding detail")
        .w_full()
        .max_w(780.0)
        .px(32.0)
        .pt(24.0)
        .pb(96.0)
        .gap(24.0)
}

pub(super) fn finding_detail(f: &Finding, t: Theme) -> El {
    detail_pane()
        .child(
            col()
                .w_full()
                .gap(8.0)
                .child(
                    row()
                        .items_center()
                        .gap(12.0)
                        .child(carbon::severity_tag(f.severity, t).key("detail-severity"))
                        .child(
                            text(format!("{} occurrences", fmt_n(f.occurrences)))
                                .key("detail-occurrences")
                                .font(LABEL_01)
                                .color(t.text_secondary),
                        ),
                )
                .child(
                    text(f.issue.spec().display_name)
                        .key("detail-issue-name")
                        .role("heading")
                        .level(2)
                        .w_full()
                        .wrap()
                        .font(HEADING_04)
                        .color(t.text_primary),
                )
                .child(
                    text(format!(
                        "First seen {} · last seen {}",
                        fmt_time(f.first_seen),
                        fmt_time(f.last_seen)
                    ))
                    .key("detail-seen")
                    .w_full()
                    .wrap()
                    .font(LABEL_01)
                    .color(t.text_secondary),
                ),
        )
        .child(el().w_full().h(1.0).fill(t.border_subtle))
        .child(finding_devices(f, t))
        .child(finding_evidence(f, t))
        .child(remediation_block(f, t))
}

fn finding_devices(f: &Finding, t: Theme) -> El {
    let mut block = col()
        .key("detail-devices")
        .w_full()
        .gap(6.0)
        .child(section_label("Affected devices", t));
    if f.affected.is_empty() {
        block = block.child(
            text("The whole network")
                .font(BODY_01)
                .color(t.text_primary),
        );
    } else {
        for (idx, device) in f.affected.iter().enumerate() {
            block = block.child(
                row()
                    .gap(8.0)
                    .items_start()
                    .child(text("•").font(BODY_01).color(t.text_secondary))
                    .child(
                        text(device.describe())
                            .key(format!("detail-device-{idx}"))
                            .grow(1.0)
                            .wrap()
                            .font(BODY_01)
                            .color(t.text_primary),
                    ),
            );
        }
    }
    block
}

fn finding_evidence(f: &Finding, t: Theme) -> El {
    col()
        .key("detail-evidence")
        .w_full()
        .gap(6.0)
        .child(section_label("Evidence", t))
        .child(
            text(f.evidence.summary.as_str())
                .key("detail-evidence-summary")
                .w_full()
                .wrap()
                .font(BODY_01)
                .color(t.text_primary),
        )
        .child(section_label("Exemplar frames", t))
        .child(
            text(frames_text(f))
                .key("detail-frames")
                .font(MONO_01)
                .color(t.text_secondary),
        )
}

fn remediation_block(f: &Finding, t: Theme) -> El {
    let mut block = col()
        .key("detail-remediation")
        .w_full()
        .gap(8.0)
        .child(section_label("Steps to improve", t));
    for (i, step) in f.remediation_steps().iter().enumerate() {
        block = block.child(
            row()
                .key(format!("detail-step-{i}"))
                .w_full()
                .gap(8.0)
                .items_start()
                .child(
                    text(format!("{}.", i + 1))
                        .font(BODY_01)
                        .color(t.text_secondary),
                )
                .child(
                    text(step.as_str())
                        .grow(1.0)
                        .wrap()
                        .font(BODY_01)
                        .color(t.text_primary),
                ),
        );
    }
    block
}

fn section_label(label: &str, t: Theme) -> El {
    text(label.to_uppercase())
        .font(LABEL_01_MED)
        .color(t.text_secondary)
}
