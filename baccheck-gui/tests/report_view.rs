//! Headless Rune runtime tests for the GUI state/view seam: empty state, file picker, OS drop,
//! import error recovery, off-thread analysis, report view, selection, theme and stale-result
//! fencing.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use baccheck_core::report::Report;
use baccheck_gui::carbon::T;
use baccheck_gui::{build_app, AnalysisError, CancellationToken, State};
use rune::{ElementInfo, Env, FileDialogKind, Runtime};

fn runtime(state: State, dark: bool) -> Runtime<State> {
    let mut rt = build_app(state).headless_runtime((1280.0, 860.0), Env::new(dark, 1.0));
    rt.frame(0.0);
    rt
}

fn element(rt: &Runtime<State>, key: &str) -> ElementInfo {
    rt.elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("missing element with key {key:?}"))
}

fn text_of(rt: &Runtime<State>, key: &str) -> String {
    element(rt, key)
        .text
        .unwrap_or_else(|| panic!("element {key:?} has no text"))
}

fn has_text(rt: &Runtime<State>, expected: &str) -> bool {
    rt.elements()
        .iter()
        .any(|e| e.text.as_deref() == Some(expected))
}

fn pump_until(rt: &mut Runtime<State>, mut ready: impl FnMut(&State) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        rt.frame(1.0 / 60.0);
        if ready(&rt.state) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for background analysis"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn scripted_analyzer() -> (
    mpsc::Sender<Result<Report, AnalysisError>>,
    baccheck_gui::Analyzer,
) {
    let (tx, rx) = mpsc::channel::<Result<Report, AnalysisError>>();
    let rx = Arc::new(Mutex::new(rx));
    let analyzer: baccheck_gui::Analyzer = Arc::new(
        move |_path: &Path, _token: &CancellationToken| -> Result<Report, AnalysisError> {
            match rx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .recv()
            {
                Ok(outcome) => outcome,
                Err(err) => Err(AnalysisError::Failed(err.to_string())),
            }
        },
    );
    (tx, analyzer)
}

fn drop_files_onto(rt: &mut Runtime<State>, names: &[&str]) {
    let paths: Vec<PathBuf> = names.iter().map(PathBuf::from).collect();
    rt.drag_files(paths.clone(), Some((640.0, 430.0)));
    rt.drop_files(paths, Some((640.0, 430.0)));
    rt.frame(1.0 / 60.0);
}

fn live_error_count(rt: &Runtime<State>) -> usize {
    rt.elements()
        .iter()
        .filter(|e| !e.exiting && e.key.as_deref() == Some("capture-error"))
        .count()
}

fn gated_analyzer() -> (mpsc::Sender<Report>, baccheck_gui::Analyzer) {
    let (tx, rx) = mpsc::channel::<Report>();
    let rx = Arc::new(Mutex::new(rx));
    let analyzer: baccheck_gui::Analyzer = Arc::new(
        move |_path: &Path, _token: &CancellationToken| -> Result<Report, AnalysisError> {
            let report = rx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .recv()
                .map_err(|err| AnalysisError::Failed(err.to_string()))?;
            Ok(report)
        },
    );
    (tx, analyzer)
}

fn report_runtime() -> Runtime<State> {
    let mut state = State::new();
    state.show_report(common::report());
    runtime(state, false)
}

#[test]
fn empty_state_offers_drop_zone_open_action_and_formats() {
    let rt = runtime(State::new(), false);
    let t = T::new(false);

    assert_eq!(element(&rt, "app-root").fill, t.bg);
    assert!(has_text(&rt, "Open a BACnet/IP capture"));
    assert!(has_text(&rt, "Drop a capture here"));
    assert!(has_text(&rt, "Accepted formats: .pcap and .pcapng"));
    assert_eq!(
        element(&rt, "empty-title")
            .text_style
            .and_then(|style| style.family)
            .as_deref(),
        Some("IBM Plex Sans")
    );

    let button = rt
        .find_by_role("button", "Open capture")
        .expect("Open capture action");
    assert!(button.focusable);
    assert!(element(&rt, "drop-zone").role == "region");

    let drop = element(&rt, "drop-zone");
    assert_eq!(drop.role, "region");
    assert_eq!(drop.label.as_deref(), Some("Capture drop zone"));
}

#[test]
fn open_capture_dialog_filters_pcap_formats_and_analysis_runs_off_thread() {
    let (release, analyzer) = gated_analyzer();
    let state = State::with_analyzer(None, analyzer);
    let mut rt = runtime(state, false);

    rt.click_by_role("button", "Open capture");
    {
        let (kind, options) = rt.file_dialog().expect("native open dialog requested");
        assert_eq!(kind, FileDialogKind::Open);
        assert_eq!(options.title, "Open capture");
        assert_eq!(
            options.filters,
            vec![(
                "PCAP captures".to_string(),
                vec!["pcap".to_string(), "pcapng".to_string()]
            )]
        );
    }

    rt.resolve_file_dialog(Some(PathBuf::from("hero-site-week34.pcap")))
        .expect("dialog open");
    rt.frame(1.0 / 60.0);

    assert_eq!(
        text_of(&rt, "busy-title"),
        "Analysing hero-site-week34.pcap…"
    );
    let progress = rt
        .find_by_role("progressbar", "Analysing hero-site-week34.pcap")
        .expect("indeterminate busy progressbar");
    assert!(progress.busy);
    let cancel = rt
        .find_by_role("button", "Cancel")
        .expect("Cancel action during analysis");
    assert!(cancel.focusable);
    assert!(
        rt.elements()
            .iter()
            .filter_map(|element| element.text.as_deref())
            .all(|text| !text.contains('%')),
        "busy state must not show a numeric progress percentage"
    );
    assert!(rt.state.is_analyzing());

    release
        .send(common::report())
        .expect("release fixture report");
    pump_until(&mut rt, |state| state.report().is_some());

    assert_eq!(text_of(&rt, "header-capture-name"), "hero-site-week34.pcap");
    assert!(has_text(&rt, "Capture health warning"));
}

#[test]
fn cancelling_file_dialog_leaves_empty_state_unchanged() {
    let state = State::with_analyzer(
        None,
        Arc::new(|_path: &Path, _token: &CancellationToken| {
            Err(AnalysisError::Failed("unused".to_string()))
        }),
    );
    let mut rt = runtime(state, false);

    rt.click_by_role("button", "Open capture");
    rt.resolve_file_dialog(None).expect("dialog open");
    rt.frame(1.0 / 60.0);

    assert!(rt.file_dialog().is_none());
    assert!(rt.state.report().is_none());
    assert!(!rt.state.is_analyzing());
    assert!(has_text(&rt, "Open a BACnet/IP capture"));
}

#[test]
fn capture_path_argument_starts_analysis_immediately() {
    let (release, analyzer) = gated_analyzer();
    let state = State::with_analyzer(Some(PathBuf::from("/captures/site-week34.pcap")), analyzer);
    let mut rt = runtime(state, false);

    assert_eq!(text_of(&rt, "busy-title"), "Analysing site-week34.pcap…");
    assert!(rt.state.is_analyzing());

    release
        .send(common::report())
        .expect("release fixture report");
    pump_until(&mut rt, |state| state.report().is_some());
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate device instance number"
    );
}

#[test]
fn report_view_shows_health_bluf_stats_and_findings_in_report_order() {
    let rt = report_runtime();

    assert_eq!(
        text_of(&rt, "capture-stats"),
        "hero-site-week34.pcap · 18,432 frames · 7,918 decoded · 5,100 undecoded · 5,414 non-BACnet · span 12:47"
    );
    assert_eq!(
        text_of(&rt, "finding-counts"),
        "10 findings · 1 critical · 2 high · 5 medium · 2 low"
    );
    assert!(has_text(&rt, "Capture health warning"));
    assert!(has_text(
        &rt,
        "More than half of this capture is not decodable BACnet: 5,100 undecoded and 5,414 non-BACnet frames out of 18,432. Read the findings with care."
    ));
    assert_eq!(
        text_of(&rt, "bluf-headline"),
        "1 critical and 2 high-severity issues need attention."
    );
    assert_eq!(
        text_of(&rt, "bluf-detail"),
        "The capture shows 10 findings. Fix “Duplicate device instance number” first, then work down the list by severity."
    );

    let options: Vec<String> = rt
        .elements()
        .into_iter()
        .filter(|e| e.role == "option")
        .filter_map(|e| e.accessible_name)
        .collect();
    assert_eq!(
        options,
        vec![
            "Select finding Duplicate device instance number",
            "Select finding Broadcast / Who-Is storm",
            "Select finding Duplicate BBMD / forwarding loop",
            "Select finding Unresponsive device",
            "Select finding Foreign-device registration failure",
            "Select finding Segmentation misuse",
            "Select finding Routing rejection",
            "Select finding Confirmed-service retransmission",
            "Select finding Incomplete BDT on BBMD",
            "Select finding Unicast I-Am without directed Who-Is",
        ]
    );

    // The first finding is selected, so its full detail is in the right-hand pane.
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate device instance number"
    );
    assert_eq!(text_of(&rt, "detail-occurrences"), "7 occurrences");
    assert_eq!(
        text_of(&rt, "detail-seen"),
        "First seen 00:03 · last seen 02:08"
    );
    assert_eq!(
        text_of(&rt, "detail-device-0"),
        "Device 101 @ 10.20.4.11:47808"
    );
    assert_eq!(
        text_of(&rt, "detail-device-1"),
        "Device 205 @ 10.20.4.48:47808"
    );
    assert_eq!(
        text_of(&rt, "detail-evidence-summary"),
        "Two devices answer I-Am with instance 101 from different IP addresses."
    );
    assert_eq!(text_of(&rt, "detail-frames"), "412, 896, 1503, 2240, 3187");
    assert_eq!(
        element(&rt, "detail-frames")
            .text_style
            .and_then(|style| style.family)
            .as_deref(),
        Some("IBM Plex Mono")
    );
    assert!(has_text(
        &rt,
        "Find each device that answers with the shared instance number: Device 101 @ 10.20.4.11:47808, Device 205 @ 10.20.4.48:47808."
    ));
    assert!(has_text(&rt, "1."));
    assert!(has_text(&rt, "2."));
    assert!(has_text(&rt, "3."));

    assert!(element(&rt, "finding-0").item_selected);
    assert!(!element(&rt, "finding-1").item_selected);
}

#[test]
fn capture_health_warning_is_absent_when_the_report_flag_is_clear() {
    let fixture = common::report();
    let healthy = Report::build(
        baccheck_core::report::CaptureStats {
            total_frames: 100_000,
            ..fixture.stats
        },
        fixture.findings,
    );
    assert!(!healthy.capture_health_warning);

    let mut state = State::new();
    state.show_report(healthy);
    let rt = runtime(state, false);

    assert!(!has_text(&rt, "Capture health warning"));
    assert!(rt
        .elements()
        .iter()
        .all(|e| e.key.as_deref() != Some("capture-health-warning")));
    assert_eq!(
        text_of(&rt, "bluf-headline"),
        "1 critical and 2 high-severity issues need attention."
    );
}

#[test]
fn selecting_a_finding_updates_the_detail_pane_and_selection_state() {
    let mut rt = report_runtime();

    rt.click("finding-1");

    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Broadcast / Who-Is storm"
    );
    assert_eq!(text_of(&rt, "detail-occurrences"), "214 occurrences");
    assert_eq!(
        text_of(&rt, "detail-seen"),
        "First seen 00:01 · last seen 06:42"
    );
    assert_eq!(
        text_of(&rt, "detail-device-0"),
        "Device 12 @ 10.20.4.3:47808"
    );
    assert_eq!(
        text_of(&rt, "detail-device-1"),
        "Device 44 @ 10.20.4.9:47808"
    );
    assert_eq!(text_of(&rt, "detail-frames"), "120, 455, 990, 1420, 2011");
    assert_eq!(
        text_of(&rt, "detail-evidence-summary"),
        "Who-Is broadcasts rise to 14 per second from two senders."
    );
    assert!(has_text(
        &rt,
        "Find the busiest senders in the evidence: Device 12 @ 10.20.4.3:47808, Device 44 @ 10.20.4.9:47808."
    ));
    assert!(!has_text(
        &rt,
        "Two devices answer I-Am with instance 101 from different IP addresses."
    ));

    assert!(!element(&rt, "finding-0").item_selected);
    assert!(element(&rt, "finding-1").item_selected);

    let tree = rt.accessibility_tree();
    let selected = |key: &str| {
        tree.nodes
            .iter()
            .find(|(_, node)| node.author_id() == Some(key))
            .and_then(|(_, node)| node.is_selected())
    };
    assert_eq!(selected("finding-0"), Some(false));
    assert_eq!(selected("finding-1"), Some(true));
}

#[test]
fn severity_tags_use_carbon_colours_with_uppercase_text() {
    let rt = report_runtime();
    let t = T::new(false);
    let cases = [
        (0, t.tag_red_bg, "CRITICAL"),
        (1, t.tag_magenta_bg, "HIGH"),
        (2, t.tag_magenta_bg, "HIGH"),
        (3, t.tag_warm_bg, "MEDIUM"),
        (4, t.tag_warm_bg, "MEDIUM"),
        (5, t.tag_warm_bg, "MEDIUM"),
        (6, t.tag_warm_bg, "MEDIUM"),
        (7, t.tag_warm_bg, "MEDIUM"),
        (8, t.tag_cool_bg, "LOW"),
        (9, t.tag_cool_bg, "LOW"),
    ];
    for (idx, bg, label) in cases {
        let pill = element(&rt, &format!("finding-{idx}-severity"));
        assert_eq!(pill.fill, bg, "severity tag colour for finding {idx}");
        assert!(
            has_text(&rt, label),
            "uppercase severity label {label} for finding {idx}"
        );
    }
    let elements = rt.elements();
    let count = |label: &str| {
        elements
            .iter()
            .filter(|e| e.text.as_deref() == Some(label))
            .count()
    };
    // Critical appears once in the list row and once in the selected detail pane.
    assert_eq!(count("CRITICAL"), 2);
    assert_eq!(count("HIGH"), 2);
    assert_eq!(count("MEDIUM"), 5);
    assert_eq!(count("LOW"), 2);
}

#[test]
fn appearance_follows_system_dark_live() {
    let mut rt = report_runtime();
    let light = T::new(false);
    let dark = T::new(true);

    assert_eq!(element(&rt, "app-root").fill, light.bg);
    assert_eq!(element(&rt, "findings-pane").fill, light.layer01);
    assert!(has_text(&rt, "Duplicate device instance number"));

    rt.set_system_dark(true);
    rt.frame(1.0 / 60.0);
    assert_eq!(element(&rt, "app-root").fill, dark.bg);
    assert_eq!(element(&rt, "findings-pane").fill, dark.layer01);
    assert_eq!(element(&rt, "finding-0-severity").fill, dark.tag_red_bg);

    rt.set_system_dark(false);
    rt.frame(1.0 / 60.0);
    assert_eq!(element(&rt, "app-root").fill, light.bg);
    assert_eq!(element(&rt, "findings-pane").fill, light.layer01);
}

#[test]
fn cancelling_analysis_returns_to_empty_state_and_ignores_late_result() {
    let token_slot: Arc<Mutex<Option<CancellationToken>>> = Arc::new(Mutex::new(None));
    let finished = Arc::new(AtomicBool::new(false));
    let (release, rx) = mpsc::channel::<Report>();
    let rx = Arc::new(Mutex::new(rx));
    let analyzer: baccheck_gui::Analyzer = {
        let token_slot = Arc::clone(&token_slot);
        let finished = Arc::clone(&finished);
        Arc::new(
            move |_path: &Path, token: &CancellationToken| -> Result<Report, AnalysisError> {
                *token_slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(token.clone());
                let received = rx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .recv();
                finished.store(true, Ordering::Release);
                received.map_err(|err| AnalysisError::Failed(err.to_string()))
            },
        )
    };
    let state = State::with_analyzer(Some(PathBuf::from("/captures/site-week34.pcap")), analyzer);
    let mut rt = runtime(state, false);
    assert!(rt.state.is_analyzing());
    assert_eq!(text_of(&rt, "busy-title"), "Analysing site-week34.pcap…");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if token_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
        {
            break;
        }
        assert!(Instant::now() < deadline, "analyzer did not start");
        std::thread::sleep(Duration::from_millis(1));
    }

    rt.click_by_role("button", "Cancel");
    rt.frame(1.0 / 60.0);

    assert!(!rt.state.is_analyzing());
    assert!(rt.state.report().is_none());
    assert!(rt.state.error().is_none());
    assert!(has_text(&rt, "Open a BACnet/IP capture"));
    assert!(rt
        .elements()
        .iter()
        .all(|element| element.exiting || element.key.as_deref() != Some("busy-title")));
    let token = token_slot
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
        .expect("analyzer received its token");
    assert!(token.is_cancelled());

    release.send(common::report()).expect("release late result");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !finished.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "analyzer did not finish");
        std::thread::sleep(Duration::from_millis(1));
    }
    for _ in 0..30 {
        rt.frame(1.0 / 60.0);
        std::thread::sleep(Duration::from_millis(5));
    }

    assert!(rt.state.report().is_none());
    assert!(!rt.state.is_analyzing());
    assert!(rt.state.error().is_none());
    assert!(has_text(&rt, "Open a BACnet/IP capture"));
}

#[test]
fn cancelling_analysis_restores_previous_report_and_selection() {
    let (release, analyzer) = gated_analyzer();
    let mut state = State::with_analyzer(None, analyzer);
    state.show_report(common::report());
    state.select(2);
    let mut rt = runtime(state, false);
    let selected_name = text_of(&rt, "detail-issue-name");
    assert_eq!(rt.state.selected_index(), Some(2));

    rt.update(|state, _| state.open_capture("new.pcap"));
    rt.frame(1.0 / 60.0);
    assert!(rt.state.is_analyzing());
    assert_eq!(text_of(&rt, "busy-title"), "Analysing new.pcap…");
    assert!(rt.find_by_role("button", "Cancel").is_ok());
    assert_eq!(text_of(&rt, "detail-issue-name"), selected_name);

    rt.click_by_role("button", "Cancel");
    rt.frame(1.0 / 60.0);

    assert!(!rt.state.is_analyzing());
    assert_eq!(rt.state.selected_index(), Some(2));
    assert_eq!(
        rt.state
            .report()
            .expect("previous report remains")
            .stats
            .capture_name,
        "hero-site-week34.pcap"
    );
    assert_eq!(text_of(&rt, "detail-issue-name"), selected_name);
    assert_eq!(text_of(&rt, "header-capture-name"), "hero-site-week34.pcap");
    assert!(rt.find_by_role("button", "Cancel").is_err());
    assert!(rt
        .elements()
        .iter()
        .all(|element| element.exiting || element.key.as_deref() != Some("busy-title")));

    let mut late = common::report();
    late.stats.capture_name = "new.pcap".to_string();
    release.send(late).expect("release late result");
    for _ in 0..30 {
        rt.frame(1.0 / 60.0);
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(
        rt.state
            .report()
            .expect("previous report remains")
            .stats
            .capture_name,
        "hero-site-week34.pcap"
    );
    assert_eq!(rt.state.selected_index(), Some(2));
    assert_eq!(text_of(&rt, "detail-issue-name"), selected_name);
}

#[test]
fn stale_analysis_result_cannot_replace_the_current_capture() {
    let (release_first, first_rx) = mpsc::channel::<Report>();
    let (release_second, second_rx) = mpsc::channel::<Report>();
    let first_rx = Arc::new(Mutex::new(first_rx));
    let second_rx = Arc::new(Mutex::new(second_rx));
    let first_token: Arc<Mutex<Option<CancellationToken>>> = Arc::new(Mutex::new(None));
    let analyzer: baccheck_gui::Analyzer = {
        let first_token = Arc::clone(&first_token);
        Arc::new(
            move |path: &Path, token: &CancellationToken| -> Result<Report, AnalysisError> {
                let rx = if path == Path::new("first.pcap") {
                    *first_token
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(token.clone());
                    Arc::clone(&first_rx)
                } else {
                    Arc::clone(&second_rx)
                };
                let report = rx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .recv()
                    .map_err(|err| AnalysisError::Failed(err.to_string()))?;
                Ok(report)
            },
        )
    };
    let mut rt = runtime(State::with_analyzer(None, analyzer), false);

    rt.update(|state, _| state.open_capture("first.pcap"));
    rt.frame(1.0 / 60.0);
    assert_eq!(text_of(&rt, "busy-title"), "Analysing first.pcap…");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if first_token
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
        {
            break;
        }
        assert!(Instant::now() < deadline, "first analyzer did not start");
        std::thread::sleep(Duration::from_millis(1));
    }

    rt.update(|state, _| state.open_capture("second.pcap"));
    rt.frame(1.0 / 60.0);
    assert_eq!(text_of(&rt, "busy-title"), "Analysing second.pcap…");
    assert!(
        first_token
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .expect("first analyzer token")
            .is_cancelled(),
        "starting a newer import cancels the superseded run cooperatively"
    );

    let mut second = common::report();
    second.stats.capture_name = "second.pcap".to_string();
    release_second
        .send(second)
        .expect("release second analysis");
    pump_until(&mut rt, |state| {
        state
            .report()
            .is_some_and(|report| report.stats.capture_name == "second.pcap")
    });
    assert_eq!(text_of(&rt, "header-capture-name"), "second.pcap");

    let mut first = common::report();
    first.stats.capture_name = "first.pcap".to_string();
    release_first.send(first).expect("release first analysis");
    for _ in 0..30 {
        rt.frame(1.0 / 60.0);
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(
        rt.state
            .report()
            .expect("second report remains")
            .stats
            .capture_name,
        "second.pcap"
    );
    assert_eq!(text_of(&rt, "header-capture-name"), "second.pcap");
    assert!(!rt.state.is_analyzing());
}

#[test]
fn dropping_a_capture_onto_the_window_opens_it_through_the_state_entry_point() {
    let (release, analyzer) = gated_analyzer();
    let mut rt = runtime(State::with_analyzer(None, analyzer), false);

    drop_files_onto(&mut rt, &["dropped-site.pcapng"]);

    assert_eq!(
        rt.state.analyzing_path(),
        Some(Path::new("dropped-site.pcapng"))
    );
    assert_eq!(text_of(&rt, "busy-title"), "Analysing dropped-site.pcapng…");

    let mut report = common::report();
    report.stats.capture_name = "dropped-site.pcapng".to_string();
    release.send(report).expect("release fixture report");
    pump_until(&mut rt, |state| state.report().is_some());

    assert_eq!(text_of(&rt, "header-capture-name"), "dropped-site.pcapng");
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate device instance number"
    );
}

#[test]
fn dropping_an_unsupported_file_shows_inline_error_without_starting_analysis() {
    let calls = Arc::new(AtomicUsize::new(0));
    let analyzer_calls = Arc::clone(&calls);
    let analyzer: baccheck_gui::Analyzer =
        Arc::new(move |_path: &Path, _token: &CancellationToken| {
            analyzer_calls.fetch_add(1, Ordering::SeqCst);
            Err(AnalysisError::Failed(
                "analysis must not start for an unsupported file".to_string(),
            ))
        });
    let mut rt = runtime(State::with_analyzer(None, analyzer), false);

    drop_files_onto(&mut rt, &["notes.txt"]);

    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!rt.state.is_analyzing());
    assert!(rt.state.report().is_none());
    let message = rt
        .state
        .error()
        .expect("unsupported-file error")
        .to_string();
    assert!(
        message.contains("notes.txt"),
        "error names the file: {message}"
    );
    assert!(
        message.contains(".pcap and .pcapng"),
        "error states accepted formats: {message}"
    );
    let callout = element(&rt, "capture-error");
    assert_eq!(callout.role, "alert");
    assert!(has_text(&rt, &message));
    assert!(has_text(&rt, "Open a BACnet/IP capture"));
}

#[test]
fn invalid_capture_file_shows_core_error_inline_and_writes_nothing() {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "baccheck-gui-invalid-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp capture dir");
    let capture = dir.join("broken.pcap");
    std::fs::write(&capture, b"junk").expect("write invalid capture");
    let expected = baccheck_core::analyse_capture(&capture)
        .expect_err("invalid capture must fail core analysis")
        .to_string();
    let entries_before = directory_entries(&dir);

    let mut rt = runtime(State::new(), false);
    rt.drag_files(vec![capture.clone()], Some((640.0, 430.0)));
    rt.drop_files(vec![capture.clone()], Some((640.0, 430.0)));
    rt.frame(1.0 / 60.0);
    pump_until(&mut rt, |state| state.error().is_some());

    assert_eq!(rt.state.error(), Some(expected.as_str()));
    assert!(rt.state.report().is_none());
    assert!(!rt.state.is_analyzing());
    let callout = element(&rt, "capture-error");
    assert_eq!(callout.role, "alert");
    assert!(
        has_text(&rt, &expected),
        "core error text is visible inline"
    );
    assert!(has_text(&rt, "Open a BACnet/IP capture"));
    assert_eq!(directory_entries(&dir), entries_before);

    std::fs::remove_dir_all(dir).ok();
}

fn directory_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read temp capture dir")
        .map(|entry| {
            entry
                .expect("temp dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn failed_import_keeps_loaded_report_and_selected_finding() {
    let (outcome, analyzer) = scripted_analyzer();
    let mut state = State::with_analyzer(None, analyzer);
    state.show_report(common::report());
    let mut rt = runtime(state, false);

    rt.click("finding-2");
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate BBMD / forwarding loop"
    );
    assert_eq!(rt.state.selected_index(), Some(2));

    drop_files_onto(&mut rt, &["broken.pcap"]);
    assert!(rt.state.is_analyzing());
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate BBMD / forwarding loop"
    );
    assert!(element(&rt, "finding-2").item_selected);

    let core_error = "capture is corrupt: capture ends abruptly (truncated)";
    outcome
        .send(Err(AnalysisError::Failed(core_error.to_string())))
        .expect("release failed analysis");
    pump_until(&mut rt, |state| state.error().is_some());

    assert_eq!(rt.state.error(), Some(core_error));
    assert!(!rt.state.is_analyzing());
    assert_eq!(rt.state.selected_index(), Some(2));
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate BBMD / forwarding loop"
    );
    assert!(element(&rt, "finding-2").item_selected);
    assert_eq!(
        text_of(&rt, "finding-counts"),
        "10 findings · 1 critical · 2 high · 5 medium · 2 low"
    );
    let callout = element(&rt, "capture-error");
    assert_eq!(callout.role, "alert");
    assert!(has_text(&rt, core_error));
}

#[test]
fn opening_a_valid_capture_after_an_error_clears_error_and_shows_new_report() {
    let (outcome, analyzer) = scripted_analyzer();
    let mut state = State::with_analyzer(None, analyzer);
    state.show_report(common::report());
    let mut rt = runtime(state, false);

    drop_files_onto(&mut rt, &["broken.pcap"]);
    outcome
        .send(Err(AnalysisError::Failed(
            "not a recognised pcap or pcapng file".to_string(),
        )))
        .expect("release failed analysis");
    pump_until(&mut rt, |state| state.error().is_some());
    assert_eq!(element(&rt, "capture-error").role, "alert");

    drop_files_onto(&mut rt, &["recovered-site.pcap"]);
    assert!(rt.state.error().is_none());
    assert_eq!(live_error_count(&rt), 0);
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate device instance number"
    );

    let mut report = common::report();
    report.stats.capture_name = "recovered-site.pcap".to_string();
    outcome.send(Ok(report)).expect("release recovered report");
    pump_until(&mut rt, |state| {
        state
            .report()
            .is_some_and(|report| report.stats.capture_name == "recovered-site.pcap")
    });

    assert!(rt.state.error().is_none());
    assert_eq!(live_error_count(&rt), 0);
    assert_eq!(text_of(&rt, "header-capture-name"), "recovered-site.pcap");
    assert_eq!(rt.state.selected_index(), Some(0));
}

#[test]
fn empty_state_handles_import_error_and_recovers_on_next_valid_capture() {
    let (outcome, analyzer) = scripted_analyzer();
    let mut rt = runtime(State::with_analyzer(None, analyzer), false);

    drop_files_onto(&mut rt, &["unreadable.pcap"]);
    let core_error = "could not read capture: permission denied (os error 13)";
    outcome
        .send(Err(AnalysisError::Failed(core_error.to_string())))
        .expect("release failed analysis");
    pump_until(&mut rt, |state| state.error().is_some());

    assert_eq!(rt.state.error(), Some(core_error));
    assert!(rt.state.report().is_none());
    assert!(!rt.state.is_analyzing());
    assert_eq!(element(&rt, "capture-error").role, "alert");
    assert!(has_text(&rt, core_error));
    assert!(has_text(&rt, "Open a BACnet/IP capture"));

    drop_files_onto(&mut rt, &["good-site.pcap"]);
    assert!(rt.state.error().is_none());
    assert_eq!(live_error_count(&rt), 0);

    let mut report = common::report();
    report.stats.capture_name = "good-site.pcap".to_string();
    outcome.send(Ok(report)).expect("release recovered report");
    pump_until(&mut rt, |state| state.report().is_some());

    assert!(rt.state.error().is_none());
    assert_eq!(live_error_count(&rt), 0);
    assert_eq!(text_of(&rt, "header-capture-name"), "good-site.pcap");
}
