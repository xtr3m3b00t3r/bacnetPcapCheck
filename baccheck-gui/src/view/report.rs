//! Settled report view: summary, severity filter, and split findings list/detail.

use rune::{col, el, row, text, El, FocusGroupMove, Orientation, ScrollSpec, Tx};

use baccheck_core::report::{Report, Severity};

use crate::carbon::{
    self, Theme, BODY_01, BODY_02, BODY_COMPACT, HEADING_03, LABEL_01, LABEL_01_MED,
};
use crate::state::{SeverityFilter, State};

use super::busy::busy_strip;
use super::detail::{detail_pane, finding_detail};
use super::feedback::{error_strip, export_error_strip, export_success_strip};
use super::format::{capture_meta, count_severity, counts_text, fmt_n};
use super::list::finding_row;

pub(super) fn report_view(s: &State, report: &Report, t: Theme) -> El {
    let mut body = col().key("report-view").w_full().grow(1.0).min_h(0.0);
    if let Some(path) = s.analyzing_path() {
        body = body.child(busy_strip(path, t));
    }
    if let Some(error) = s.error() {
        body = body.child(error_strip(error, t));
    }
    if let Some(error) = s.export_error() {
        body = body.child(export_error_strip(error, t));
    }
    if let Some(path) = s.exported_path() {
        body = body.child(export_success_strip(path, t));
    }
    body.child(report_summary(s, report, t))
        .child(report_split(s, report, t))
}

fn report_summary(s: &State, report: &Report, t: Theme) -> El {
    let mut summary = col()
        .key("report-summary")
        .w_full()
        .px(24.0)
        .pt(20.0)
        .pb(16.0)
        .gap(12.0);
    if report.capture_health_warning {
        let stats = &report.stats;
        let body = format!(
            "More than half of this capture is not decodable BACnet: {} undecoded and {} non-BACnet frames out of {}. Read the findings with care.",
            fmt_n(stats.undecoded_frames),
            fmt_n(stats.non_bacnet_frames),
            fmt_n(stats.total_frames)
        );
        summary = summary.child(
            carbon::callout("Capture health warning", body, t.support_warning, t)
                .key("capture-health-warning"),
        );
    }
    summary = summary
        .child(
            row()
                .w_full()
                .items_center()
                .gap(12.0)
                .child(
                    text("Capture report")
                        .key("report-title")
                        .role("heading")
                        .level(1)
                        .font(HEADING_03)
                        .color(t.text_primary),
                )
                .child(el().grow(1.0))
                .child(
                    text(counts_text(report))
                        .key("finding-counts")
                        .font(BODY_01)
                        .color(t.text_secondary),
                ),
        )
        .child(bluf_block(report, t))
        .child(
            text(capture_meta(report))
                .key("capture-stats")
                .w_full()
                .wrap()
                .font(LABEL_01)
                .color(t.text_secondary),
        )
        .child(severity_filter(s, t));
    summary
}

fn severity_filter(s: &State, t: Theme) -> El {
    let current = s.filter();
    let mut group = row()
        .key("severity-filter")
        .role("radiogroup")
        .label("Minimum severity filter")
        .orientation(Orientation::Horizontal)
        .gap(8.0)
        .items_center()
        .focus_group();
    for filter in SeverityFilter::ALL {
        let active = filter == current;
        let label = filter.label();
        let mut chip = row()
            .key(format!("severity-filter-{}", filter.id()))
            .h(32.0)
            .px(12.0)
            .items_center()
            .justify_center()
            .role("radio")
            .label(format!("Minimum severity: {label}"))
            .checked(active)
            .focus_selected(active)
            .focusable(true)
            .on_press(move |s: &mut State| s.set_filter(filter))
            .child(text(label).font(BODY_COMPACT).color(if active {
                t.text_on_color
            } else {
                t.text_primary
            }));
        chip = if active {
            chip.fill(t.button_primary)
        } else {
            chip.fill(t.layer01).border(1.0, t.border_subtle)
        };
        group = group.child(chip);
    }
    row()
        .key("severity-filter-row")
        .w_full()
        .items_center()
        .gap(12.0)
        .child(
            text("Minimum severity")
                .font(LABEL_01_MED)
                .color(t.text_secondary),
        )
        .child(group)
}

fn bluf_block(report: &Report, t: Theme) -> El {
    let critical = count_severity(report, Severity::Critical);
    let high = count_severity(report, Severity::High);
    let (title, detail, accent) = if report.findings.is_empty() {
        (
            "No issues need attention.".to_string(),
            "No findings were detected in this capture.".to_string(),
            t.support_success,
        )
    } else {
        let first = report.findings[0].issue.spec().display_name;
        let title = format!("{critical} critical and {high} high-severity issues need attention.");
        let detail = format!(
            "The capture shows {} findings. Fix “{}” first, then work down the list by severity.",
            report.findings.len(),
            first
        );
        let accent = if critical + high > 0 {
            t.support_error
        } else {
            t.support_info
        };
        (title, detail, accent)
    };
    col()
        .key("bluf")
        .role("region")
        .label("Summary")
        .w_full()
        .fill(t.layer01)
        .border_sides([0.0, 0.0, 0.0, 4.0], accent)
        .px(20.0)
        .py(14.0)
        .gap(4.0)
        .child(
            text(title)
                .key("bluf-headline")
                .w_full()
                .wrap()
                .font(HEADING_03)
                .color(t.text_primary),
        )
        .child(
            text(detail)
                .key("bluf-detail")
                .w_full()
                .wrap()
                .font(BODY_01)
                .color(t.text_secondary),
        )
}

fn report_split(s: &State, report: &Report, t: Theme) -> El {
    let selected = s.selected_index();
    let filter = s.filter();
    let visible_total = report
        .findings
        .iter()
        .filter(|finding| filter.includes(finding.severity))
        .count();
    let left_top = col()
        .key("findings-top")
        .w_full()
        .px(16.0)
        .py(16.0)
        .gap(10.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], t.border_subtle)
        .child(
            text("Findings")
                .key("findings-heading")
                .role("heading")
                .level(2)
                .font(HEADING_03)
                .color(t.text_primary),
        );

    let mut rows = col()
        .key("findings-list")
        .role("listbox")
        .label("Findings")
        .orientation(Orientation::Vertical)
        .focus_group()
        .focus_group_memory(true)
        .on_focus_group_move(|s: &mut State, mv: FocusGroupMove, _tx: &mut Tx| {
            s.select_visible(mv.index);
        })
        .w_full();
    if report.findings.is_empty() {
        rows = rows.child(
            row().px(16.0).py(24.0).child(
                text("This capture has no findings.")
                    .font(BODY_01)
                    .color(t.text_secondary),
            ),
        );
    } else if visible_total == 0 {
        rows = rows.child(empty_list_text("empty-filter-list", t));
    } else {
        let mut position = 0;
        for (idx, finding) in report.findings.iter().enumerate() {
            if !filter.includes(finding.severity) {
                continue;
            }
            position += 1;
            rows = rows.child(finding_row(
                idx,
                position,
                visible_total,
                finding,
                selected == Some(idx),
                t,
            ));
        }
    }
    let list = col()
        .key("findings-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(rows);
    let left = col()
        .key("findings-pane")
        .w(400.0)
        .h_full()
        .min_h(0.0)
        .fill(t.layer01)
        .border_sides([0.0, 1.0, 0.0, 0.0], t.border_subtle)
        .child(left_top)
        .child(list);

    let detail = match s.selected_finding() {
        Some(finding) => finding_detail(finding, t),
        None if report.findings.is_empty() => {
            empty_detail("This capture has no findings.", None, t)
        }
        None => empty_detail(
            "No findings match the current severity filter.",
            Some("empty-filter-detail"),
            t,
        ),
    };
    let right = col()
        .key("finding-detail-scroll")
        .grow(1.0)
        .h_full()
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(row().w_full().justify_center().child(detail));

    row()
        .key("report-split")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(left)
        .child(right)
}

fn empty_list_text(key: &'static str, t: Theme) -> El {
    row().px(16.0).py(24.0).child(
        text("No findings match the current severity filter.")
            .key(key)
            .w_full()
            .wrap()
            .font(BODY_01)
            .color(t.text_secondary),
    )
}

fn empty_detail(message: &str, key: Option<&'static str>, t: Theme) -> El {
    let mut label = text(message).font(BODY_02).color(t.text_secondary);
    if let Some(key) = key {
        label = label.key(key);
    }
    detail_pane().child(label)
}
