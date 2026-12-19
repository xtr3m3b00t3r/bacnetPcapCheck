//! Headless Rune runtime tests for explicit HTML report export: disabled states, Save dialog
//! defaults, filter parity, cancellation and no automatic writes, inline feedback, and the
//! explicit Open in browser action.

mod common;

use std::path::PathBuf;

use baccheck_core::report::{render_html, Severity};
use baccheck_gui::State;
use common::{
    any_text_contains, directory_entries, element, gated_analyzer, has_text, pump_until,
    report_runtime, runtime, text_of, TempDir,
};
use rune::{ElementInfo, FileDialogKind, Key, KeyEvent, Mods, PathAction, PathRequest, Runtime};

fn export_button(rt: &Runtime<State>) -> ElementInfo {
    rt.find_by_role("button", "Export HTML")
        .expect("Export HTML action")
}

#[test]
fn export_is_disabled_without_a_report_and_while_analysis_is_running() {
    // Empty state: the action exists, is disabled, and cannot open a Save dialog.
    let mut rt = runtime(State::new(), false);
    let empty = export_button(&rt);
    assert!(empty.disabled, "Export HTML disabled with no report");
    assert_eq!(empty.accessible_name.as_deref(), Some("Export HTML"));
    let _ = rt.try_click_by_role("button", "Export HTML");
    rt.frame(1.0 / 60.0);
    assert!(rt.file_dialog().is_none());

    // Busy with no report yet: still disabled.
    let (release, analyzer) = gated_analyzer();
    let state = State::with_analyzer(Some(PathBuf::from("/captures/site.pcap")), analyzer);
    let mut rt = runtime(state, false);
    assert!(rt.state.is_analyzing());
    assert!(
        export_button(&rt).disabled,
        "Export HTML disabled while first analysis runs"
    );
    let _ = rt.try_click_by_role("button", "Export HTML");
    rt.frame(1.0 / 60.0);
    assert!(rt.file_dialog().is_none());

    // Report loaded and idle: enabled and focusable.
    release.send(common::report()).expect("release report");
    pump_until(&mut rt, |state| state.report().is_some());
    let idle = export_button(&rt);
    assert!(!idle.disabled, "Export HTML enabled when report is idle");
    assert!(idle.focusable, "Export HTML is keyboard-focusable");

    // Report loaded but a newer analysis is running: disabled and does not open a dialog.
    rt.update(|state, _| state.open_capture("/captures/newer.pcap"));
    rt.frame(1.0 / 60.0);
    assert!(rt.state.is_analyzing());
    let busy = export_button(&rt);
    assert!(
        busy.disabled,
        "Export HTML disabled while analysis runs over a loaded report"
    );
    let _ = rt.try_click_by_role("button", "Export HTML");
    rt.frame(1.0 / 60.0);
    assert!(rt.file_dialog().is_none());

    // Cancelling restores the idle report view and re-enables export.
    rt.click_by_role("button", "Cancel");
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.is_analyzing());
    assert!(!export_button(&rt).disabled);
}

#[test]
fn export_dialog_defaults_beside_capture_and_success_shows_path_and_explicit_open() {
    let dir = TempDir::new("default");
    let capture = dir.path().join("hero-site-week34.pcap");
    std::fs::write(&capture, b"placeholder capture").expect("write capture placeholder");
    let (release, analyzer) = gated_analyzer();
    let state = State::with_analyzer(Some(capture.clone()), analyzer);
    // Dark GUI theme: the exported deliverable must still match the light Carbon renderer.
    let mut rt = runtime(state, true);
    release.send(common::report()).expect("release report");
    pump_until(&mut rt, |state| state.report().is_some());

    rt.click_by_role("button", "Export HTML");
    {
        let (kind, options) = rt.file_dialog().expect("native Save dialog requested");
        assert_eq!(kind, FileDialogKind::Save);
        assert_eq!(options.title, "Export HTML");
        assert_eq!(options.directory.as_deref(), Some(dir.path()));
        assert_eq!(
            options.file_name.as_deref(),
            Some("hero-site-week34.baccheck.html")
        );
        assert_eq!(
            options.filters,
            vec![("HTML".to_string(), vec!["html".to_string()])]
        );
    }

    let target = dir.path().join("hero-site-week34.baccheck.html");
    rt.resolve_file_dialog(Some(target.clone()))
        .expect("save dialog open");
    rt.frame(1.0 / 60.0);

    let html = std::fs::read_to_string(&target).expect("exported HTML file");
    assert_eq!(html, render_html(&common::report(), None));
    assert!(
        rt.take_path_requests().is_empty(),
        "a successful export never opens the browser automatically"
    );

    let success = element(&rt, "export-success");
    assert_eq!(success.role, "status");
    assert!(
        text_of(&rt, "export-path").contains(target.display().to_string().as_str()),
        "success feedback names the written path"
    );
    let open = rt
        .find_by_role("button", "Open in browser")
        .expect("Open in browser action");
    assert!(open.focusable, "Open in browser is keyboard-focusable");

    // Keyboard invocation of the explicit action requests the OS default handler.
    rt.focus_by_role("button", "Open in browser");
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::default(),
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.take_path_requests(),
        vec![PathRequest {
            path: target,
            action: PathAction::Open,
        }]
    );
}

#[test]
fn export_dialog_resolves_relative_capture_directory_to_absolute() {
    for (capture, expected_suffix) in [
        ("site-week34.pcap", None),
        ("captures/site-week34.pcap", Some("captures")),
    ] {
        let (release, analyzer) = gated_analyzer();
        let state = State::with_analyzer(Some(PathBuf::from(capture)), analyzer);
        let mut rt = runtime(state, false);
        release.send(common::report()).expect("release report");
        pump_until(&mut rt, |state| state.report().is_some());

        rt.click_by_role("button", "Export HTML");
        let (kind, options) = rt.file_dialog().expect("native Save dialog requested");
        assert_eq!(kind, FileDialogKind::Save);
        let mut expected_dir = std::env::current_dir().expect("current dir");
        if let Some(suffix) = expected_suffix {
            expected_dir = expected_dir.join(suffix);
        }
        assert!(expected_dir.is_absolute());
        assert_eq!(
            options.directory.as_deref(),
            Some(expected_dir.as_path()),
            "save dialog resolves relative capture {capture:?} beside the capture"
        );
        assert_eq!(
            options.file_name.as_deref(),
            Some("site-week34.baccheck.html")
        );
    }
}

#[test]
fn export_applies_active_filter_and_writes_to_chosen_destination() {
    let dir = TempDir::new("filtered");
    let report = common::report();
    let mut state = State::new();
    state.show_report(report.clone());
    let mut rt = runtime(state, true);

    rt.click_by_role("radio", "Minimum severity: High+");
    assert_eq!(rt.state.filter().minimum(), Some(Severity::High));

    rt.click_by_role("button", "Export HTML");
    {
        let (kind, options) = rt.file_dialog().expect("native Save dialog requested");
        assert_eq!(kind, FileDialogKind::Save);
        assert_eq!(
            options.file_name.as_deref(),
            Some("hero-site-week34.baccheck.html")
        );
    }

    let target = dir.path().join("custom-report.html");
    rt.resolve_file_dialog(Some(target.clone()))
        .expect("save dialog open");
    rt.frame(1.0 / 60.0);

    let html = std::fs::read_to_string(&target).expect("exported filtered HTML");
    assert_eq!(html, render_html(&report, Some(Severity::High)));
    assert_ne!(
        html,
        render_html(&report, None),
        "the active filter changes exported findings"
    );
    assert!(any_text_contains(&rt, "custom-report.html"));
    assert!(element(&rt, "export-success").role == "status");
}

#[test]
fn importing_and_analysing_writes_nothing_and_cancel_export_writes_nothing() {
    let dir = TempDir::new("cancel");
    let capture = dir.path().join("site-week34.pcap");
    std::fs::write(&capture, b"placeholder capture").expect("write capture placeholder");
    let entries_before = directory_entries(dir.path());
    let (release, analyzer) = gated_analyzer();
    let state = State::with_analyzer(Some(capture), analyzer);
    let mut rt = runtime(state, false);
    release.send(common::report()).expect("release report");
    pump_until(&mut rt, |state| state.report().is_some());

    assert_eq!(directory_entries(dir.path()), entries_before);
    assert!(rt.take_path_requests().is_empty());
    assert!(!has_text(&rt, "Report written"));
    assert!(rt.find_by_role("button", "Open in browser").is_err());

    rt.click_by_role("button", "Export HTML");
    assert!(matches!(
        rt.file_dialog().map(|(kind, _)| kind),
        Some(FileDialogKind::Save)
    ));
    rt.resolve_file_dialog(None).expect("cancel save dialog");
    rt.frame(1.0 / 60.0);

    assert_eq!(directory_entries(dir.path()), entries_before);
    assert!(rt
        .elements()
        .iter()
        .all(|e| e.exiting || e.key.as_deref() != Some("export-success")));
    assert!(rt
        .elements()
        .iter()
        .all(|e| e.exiting || e.key.as_deref() != Some("export-error")));
    assert!(rt.find_by_role("button", "Open in browser").is_err());
    assert!(rt.take_path_requests().is_empty());
}

#[test]
fn write_failure_shows_inline_feedback_and_a_later_export_recovers() {
    let dir = TempDir::new("failure");
    let mut rt = report_runtime(false);

    rt.click_by_role("button", "Export HTML");
    assert_eq!(
        rt.file_dialog().map(|(kind, _)| kind),
        Some(FileDialogKind::Save)
    );
    let bad_target = dir.path().join("missing-dir").join("report.html");
    rt.resolve_file_dialog(Some(bad_target.clone()))
        .expect("save dialog open");
    rt.frame(1.0 / 60.0);

    assert!(!bad_target.exists());
    let error = element(&rt, "export-error");
    assert_eq!(error.role, "alert");
    assert!(any_text_contains(
        &rt,
        bad_target.display().to_string().as_str()
    ));
    assert!(any_text_contains(&rt, "Could not write the report"));
    assert!(rt.find_by_role("button", "Open in browser").is_err());
    assert!(rt
        .elements()
        .iter()
        .all(|e| e.exiting || e.key.as_deref() != Some("export-success")));
    assert!(rt.take_path_requests().is_empty());

    // A subsequent successful export clears the error and shows success feedback.
    let good_target = dir.path().join("report.html");
    rt.click_by_role("button", "Export HTML");
    rt.resolve_file_dialog(Some(good_target.clone()))
        .expect("save dialog open");
    rt.frame(1.0 / 60.0);

    assert_eq!(
        std::fs::read_to_string(&good_target).expect("exported HTML"),
        render_html(&common::report(), None)
    );
    assert!(rt
        .elements()
        .iter()
        .all(|e| e.exiting || e.key.as_deref() != Some("export-error")));
    assert_eq!(element(&rt, "export-success").role, "status");
    assert!(rt.find_by_role("button", "Open in browser").is_ok());
}
