//! The BACcheck GUI view: empty state, busy state, and the settled report view
//! (Variant C split master-detail with the BLUF summary block above the split).

use std::path::{Path, PathBuf};
use std::time::Duration;

use baccheck_core::report::{Finding, Report, Severity};
use rune::{
    col, el, row, text, Cursor, Cx, El, FileDialogOptions, FileDialogResult, FocusGroupMove,
    Orientation, ScrollSpec, Tx,
};

use crate::carbon::{
    self, BODY_01, BODY_01_MED, BODY_02, BODY_COMPACT, HEADING_03, HEADING_04, LABEL_01,
    LABEL_01_MED, MONO_01, T,
};
use crate::state::{SeverityFilter, State, CAPTURE_EXTENSIONS};

pub fn view(s: &State, cx: &mut Cx<State>) -> El {
    let t = T::new(cx.system_dark());
    cx.foreground(t.text_primary);
    cx.focus_ring(2.0, 0.0, t.focus);
    cx.press_cursor(Cursor::Pointer);
    cx.press_on_return();

    let body = match s.report() {
        Some(report) => report_view(s, report, t),
        None if s.is_analyzing() => busy_view(s, t),
        None => empty_view(s, t),
    };
    col()
        .key("app-root")
        .w_full()
        .h_full()
        .fill(t.bg)
        .accepts_extensions(CAPTURE_EXTENSIONS)
        .on_drop_files(open_dropped_capture)
        .on_drop_rejected(reject_dropped_capture)
        .child(shell_header(s, t))
        .child(body)
}

fn open_dropped_capture(s: &mut State, files: &[PathBuf], _tx: &mut Tx) {
    if let Some(path) = files.first() {
        s.open_capture(path.clone());
    }
}

fn reject_dropped_capture(s: &mut State, files: &[PathBuf], _tx: &mut Tx) {
    // A mixed drop delivers accepted files first; a rejected sibling must not replace that import.
    if s.is_analyzing() {
        return;
    }
    if let Some(path) = files.first() {
        s.open_capture(path.clone());
    }
}

#[derive(Clone, Copy)]
enum ButtonKind {
    Primary,
    Secondary,
    Ghost,
}

fn button(label: &str, kind: ButtonKind, t: T) -> El {
    let (fill, ink, border) = match kind {
        ButtonKind::Primary => (Some(t.button_primary), t.text_on_color, None),
        ButtonKind::Secondary => (Some(t.button_secondary), t.text_on_color, None),
        ButtonKind::Ghost => (None, t.shell_text, Some(t.shell_border)),
    };
    let mut b = row()
        .h(40.0)
        .px(16.0)
        .items_center()
        .justify_center()
        .focusable(true)
        .role("button")
        .label(label)
        .child(text(label).font(BODY_COMPACT).color(ink));
    if let Some(fill) = fill {
        b = b.fill(fill);
    }
    if let Some(border) = border {
        b = b.border(1.0, border);
    }
    b
}

fn open_capture_button(key: &'static str, kind: ButtonKind, t: T) -> El {
    button("Open capture", kind, t)
        .key(key)
        .on_press(|_s: &mut State, tx: &mut Tx| open_capture_dialog(tx))
}

fn cancel_button(t: T) -> El {
    button("Cancel", ButtonKind::Secondary, t)
        .key("cancel-analysis")
        .on_press(|s: &mut State, _tx: &mut Tx| s.cancel_analysis())
}

fn open_capture_dialog(tx: &mut Tx) {
    let options = FileDialogOptions {
        title: "Open capture".into(),
        ..FileDialogOptions::default()
    }
    .filter("PCAP captures", CAPTURE_EXTENSIONS);
    tx.open_file(
        options,
        |s: &mut State, result: FileDialogResult, _tx: &mut Tx| match result {
            Ok(Some(path)) => s.open_capture(path),
            Ok(None) => {}
            Err(err) => s.set_error(format!("Could not open the file dialog. {err}")),
        },
    );
}

fn export_html_button(s: &State, t: T) -> El {
    button("Export HTML", ButtonKind::Ghost, t)
        .key("export-html")
        .disabled(!s.can_export())
        .on_press(|s: &mut State, tx: &mut Tx| open_export_dialog(s, tx))
}

fn open_export_dialog(s: &mut State, tx: &mut Tx) {
    if !s.can_export() {
        return;
    }
    let default = s.default_export_path();
    let directory = default
        .as_ref()
        .and_then(|path| path.parent())
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(Path::to_path_buf);
    let file_name = default
        .as_ref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned());
    let options = FileDialogOptions {
        title: "Export HTML".into(),
        directory,
        file_name,
        ..FileDialogOptions::default()
    }
    .filter("HTML", &["html"]);
    tx.save_file(
        options,
        |s: &mut State, result: FileDialogResult, _tx: &mut Tx| match result {
            Ok(Some(path)) => s.export_html(&path),
            Ok(None) => {}
            Err(err) => s.set_export_error(format!("Could not open the save dialog. {err}")),
        },
    );
}

fn shell_header(s: &State, t: T) -> El {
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

fn indeterminate_bar(label: &str, t: T) -> El {
    el().key("analysis-progress")
        .role("progressbar")
        .label(label.to_string())
        .busy(true)
        .w(240.0)
        .h(4.0)
        .fill(t.layer02)
        .child(el().w(96.0).h(4.0).fill(t.interactive))
}

fn busy_view(s: &State, t: T) -> El {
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

fn empty_view(s: &State, t: T) -> El {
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

fn drop_zone(t: T) -> El {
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

fn error_callout(message: &str, t: T) -> El {
    carbon::callout("Capture error", message.to_string(), t.support_error, t)
        .key("capture-error")
        .role("alert")
}

fn busy_strip(path: &Path, t: T) -> El {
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

fn error_strip(message: &str, t: T) -> El {
    row()
        .w_full()
        .px(24.0)
        .pt(12.0)
        .child(error_callout(message, t))
}

fn export_error_strip(message: &str, t: T) -> El {
    row().w_full().px(24.0).pt(12.0).child(
        carbon::callout("Export error", message.to_string(), t.support_error, t)
            .key("export-error")
            .role("alert"),
    )
}

fn export_success_strip(path: &Path, t: T) -> El {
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

fn open_in_browser_button(t: T) -> El {
    button("Open in browser", ButtonKind::Secondary, t)
        .key("open-in-browser")
        .on_press(|s: &mut State, tx: &mut Tx| {
            let Some(path) = s.exported_path().map(Path::to_path_buf) else {
                return;
            };
            if let Err(err) = tx.open_path(&path) {
                s.set_export_error(format!(
                    "Could not open {} in the default browser. {err}",
                    path.display()
                ));
            }
        })
}

fn report_view(s: &State, report: &Report, t: T) -> El {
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

fn report_summary(s: &State, report: &Report, t: T) -> El {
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

fn severity_filter(s: &State, t: T) -> El {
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

fn bluf_block(report: &Report, t: T) -> El {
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

fn report_split(s: &State, report: &Report, t: T) -> El {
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

fn empty_list_text(key: &'static str, t: T) -> El {
    row().px(16.0).py(24.0).child(
        text("No findings match the current severity filter.")
            .key(key)
            .w_full()
            .wrap()
            .font(BODY_01)
            .color(t.text_secondary),
    )
}

fn empty_detail(message: &str, key: Option<&'static str>, t: T) -> El {
    let mut label = text(message).font(BODY_02).color(t.text_secondary);
    if let Some(key) = key {
        label = label.key(key);
    }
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
        .child(label)
}

fn finding_row(idx: usize, position: usize, total: usize, f: &Finding, selected: bool, t: T) -> El {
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
        .label(format!("Select finding {display_name}"))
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

fn finding_detail(f: &Finding, t: T) -> El {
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
                        fmt_duration(f.first_seen),
                        fmt_duration(f.last_seen)
                    ))
                    .key("detail-seen")
                    .font(LABEL_01)
                    .color(t.text_secondary),
                ),
        )
        .child(el().w_full().h(1.0).fill(t.border_subtle))
        .child(finding_devices(f, t))
        .child(finding_evidence(f, t))
        .child(remediation_block(f, t))
}

fn finding_devices(f: &Finding, t: T) -> El {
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

fn finding_evidence(f: &Finding, t: T) -> El {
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

fn remediation_block(f: &Finding, t: T) -> El {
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

fn section_label(label: &str, t: T) -> El {
    text(label.to_uppercase())
        .font(LABEL_01_MED)
        .color(t.text_secondary)
}

fn count_severity(report: &Report, severity: Severity) -> usize {
    report
        .findings
        .iter()
        .filter(|finding| finding.severity == severity)
        .count()
}

fn counts_text(report: &Report) -> String {
    format!(
        "{} findings · {} critical · {} high · {} medium · {} low",
        report.findings.len(),
        count_severity(report, Severity::Critical),
        count_severity(report, Severity::High),
        count_severity(report, Severity::Medium),
        count_severity(report, Severity::Low)
    )
}

fn capture_meta(report: &Report) -> String {
    let stats = &report.stats;
    format!(
        "{} · {} frames · {} decoded · {} undecoded · {} non-BACnet · span {}",
        stats.capture_name,
        fmt_n(stats.total_frames),
        fmt_n(stats.decoded_frames),
        fmt_n(stats.undecoded_frames),
        fmt_n(stats.non_bacnet_frames),
        fmt_duration(stats.span())
    )
}

fn devices_short(f: &Finding) -> String {
    match f.affected.as_slice() {
        [] => "Whole network".to_string(),
        [one] => one.describe(),
        [first, rest @ ..] => format!("{} +{} more", first.describe(), rest.len()),
    }
}

fn frames_text(f: &Finding) -> String {
    if f.evidence.frames.is_empty() {
        "none".to_string()
    } else {
        f.evidence
            .frames
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn fmt_n(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn fmt_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

fn capture_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}
