//! Headless Rune runtime tests for severity filtering, selection fallback, empty-filter state,
//! accessible roles/labels, and keyboard operation of the report view.

mod common;

use std::path::Path;
use std::sync::Arc;

use baccheck_core::report::{Report, Severity};
use baccheck_gui::{build_app, AnalysisError, CancellationToken, SeverityFilter, State};
use rune::a11y::{Role, Toggled};
use rune::{ElementInfo, Env, FileDialogKind, Key, KeyEvent, Mods, Runtime};

fn runtime(state: State) -> Runtime<State> {
    let mut rt = build_app(state).headless_runtime((1280.0, 860.0), Env::new(false, 1.0));
    rt.frame(0.0);
    rt
}

fn report_runtime() -> Runtime<State> {
    let mut state = State::new();
    state.show_report(common::report());
    runtime(state)
}

fn element(rt: &Runtime<State>, key: &str) -> ElementInfo {
    rt.elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some(key) && !e.exiting)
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
        .any(|e| !e.exiting && e.text.as_deref() == Some(expected))
}

fn option_keys(rt: &Runtime<State>) -> Vec<String> {
    rt.elements()
        .into_iter()
        .filter(|e| e.role == "option" && !e.exiting)
        .filter_map(|e| e.key)
        .collect()
}

fn focused_key(rt: &Runtime<State>) -> Option<String> {
    rt.elements()
        .into_iter()
        .find(|e| e.focused && !e.exiting)
        .and_then(|e| e.key)
}

fn press_key(rt: &mut Runtime<State>, key: Key) {
    rt.key(KeyEvent {
        key,
        mods: Mods::default(),
    });
    rt.frame(1.0 / 60.0);
}

#[test]
fn severity_filter_labels_and_export_minimum_are_explicit() {
    assert_eq!(SeverityFilter::default(), SeverityFilter::All);
    assert_eq!(
        SeverityFilter::ALL,
        [
            SeverityFilter::All,
            SeverityFilter::Critical,
            SeverityFilter::HighPlus,
            SeverityFilter::MediumPlus,
        ]
    );

    let cases = [
        (SeverityFilter::All, "All", None),
        (
            SeverityFilter::Critical,
            "Critical",
            Some(Severity::Critical),
        ),
        (SeverityFilter::HighPlus, "High+", Some(Severity::High)),
        (
            SeverityFilter::MediumPlus,
            "Medium+",
            Some(Severity::Medium),
        ),
    ];
    for (filter, label, minimum) in cases {
        assert_eq!(filter.label(), label);
        assert_eq!(filter.minimum(), minimum);
    }

    assert!(SeverityFilter::All.includes(Severity::Low));
    assert!(SeverityFilter::All.includes(Severity::Medium));
    assert!(SeverityFilter::All.includes(Severity::High));
    assert!(SeverityFilter::All.includes(Severity::Critical));

    assert!(SeverityFilter::Critical.includes(Severity::Critical));
    assert!(!SeverityFilter::Critical.includes(Severity::High));

    assert!(SeverityFilter::HighPlus.includes(Severity::Critical));
    assert!(SeverityFilter::HighPlus.includes(Severity::High));
    assert!(!SeverityFilter::HighPlus.includes(Severity::Medium));

    assert!(SeverityFilter::MediumPlus.includes(Severity::High));
    assert!(SeverityFilter::MediumPlus.includes(Severity::Medium));
    assert!(!SeverityFilter::MediumPlus.includes(Severity::Low));
}

#[test]
fn filter_offers_four_options_and_hides_rows_below_threshold_in_both_panes() {
    let mut rt = report_runtime();
    let report_before = rt.state.report().expect("fixture report").clone();

    let group = rt
        .find_by_role("radiogroup", "Minimum severity filter")
        .expect("filter radiogroup");
    assert_eq!(group.role, "radiogroup");
    assert_eq!(
        group.accessible_name.as_deref(),
        Some("Minimum severity filter")
    );

    for (key, label) in [
        ("severity-filter-all", "All"),
        ("severity-filter-critical", "Critical"),
        ("severity-filter-high-plus", "High+"),
        ("severity-filter-medium-plus", "Medium+"),
    ] {
        let radio = element(&rt, key);
        assert_eq!(radio.role, "radio", "role for {label}");
        let expected = format!("Minimum severity: {label}");
        assert_eq!(
            radio.accessible_name.as_deref(),
            Some(expected.as_str()),
            "accessible label for {label}"
        );
        assert!(
            radio.focusable,
            "filter control {label} is keyboard-focusable"
        );
    }

    assert_eq!(option_keys(&rt).len(), 10);

    rt.click_by_role("radio", "Minimum severity: Critical");
    assert_eq!(rt.state.filter(), SeverityFilter::Critical);
    assert_eq!(rt.state.filter().minimum(), Some(Severity::Critical));
    assert_eq!(option_keys(&rt), vec!["finding-0"]);
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate device instance number"
    );
    assert!(!rt
        .elements()
        .iter()
        .any(|e| !e.exiting && e.key.as_deref() == Some("finding-1")));
    assert_eq!(rt.state.report(), Some(&report_before));

    rt.click_by_role("radio", "Minimum severity: High+");
    assert_eq!(rt.state.filter().minimum(), Some(Severity::High));
    assert_eq!(
        option_keys(&rt),
        vec!["finding-0", "finding-1", "finding-2"]
    );
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate device instance number"
    );
    assert_eq!(rt.state.report(), Some(&report_before));

    rt.click_by_role("radio", "Minimum severity: Medium+");
    assert_eq!(rt.state.filter().minimum(), Some(Severity::Medium));
    assert_eq!(
        option_keys(&rt),
        vec![
            "finding-0",
            "finding-1",
            "finding-2",
            "finding-3",
            "finding-4",
            "finding-5",
            "finding-6",
            "finding-7",
        ]
    );
    assert!(!has_text(&rt, "LOW"));
    assert_eq!(rt.state.report(), Some(&report_before));

    rt.click_by_role("radio", "Minimum severity: All");
    assert_eq!(rt.state.filter(), SeverityFilter::All);
    assert_eq!(rt.state.filter().minimum(), None);
    assert_eq!(option_keys(&rt).len(), 10);
    assert_eq!(rt.state.report(), Some(&report_before));
}

#[test]
fn filter_change_preserves_visible_selection_and_falls_back_to_first_visible() {
    let mut rt = report_runtime();

    rt.click("finding-2");
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate BBMD / forwarding loop"
    );
    assert_eq!(rt.state.selected_index(), Some(2));

    rt.click_by_role("radio", "Minimum severity: High+");
    assert_eq!(rt.state.selected_index(), Some(2));
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate BBMD / forwarding loop"
    );
    assert!(element(&rt, "finding-2").item_selected);

    rt.click_by_role("radio", "Minimum severity: Critical");
    assert_eq!(rt.state.selected_index(), Some(0));
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate device instance number"
    );
    assert!(element(&rt, "finding-0").item_selected);
    assert_eq!(rt.state.filter().minimum(), Some(Severity::Critical));

    rt.click_by_role("radio", "Minimum severity: All");
    rt.click("finding-3");
    assert_eq!(rt.state.selected_index(), Some(3));
    rt.click_by_role("radio", "Minimum severity: Medium+");
    assert_eq!(rt.state.selected_index(), Some(3));
    assert_eq!(text_of(&rt, "detail-issue-name"), "Unresponsive device");

    rt.click_by_role("radio", "Minimum severity: All");
    rt.click("finding-1");
    rt.click_by_role("radio", "Minimum severity: High+");
    assert_eq!(rt.state.selected_index(), Some(1));
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Broadcast / Who-Is storm"
    );

    let tree = rt.accessibility_tree();
    let node = |key: &str| {
        tree.nodes
            .iter()
            .find(|(_, node)| node.author_id() == Some(key))
            .map(|(_, node)| node)
            .unwrap_or_else(|| panic!("missing accessibility node {key:?}"))
    };
    assert_eq!(node("finding-1").role(), Role::ListBoxOption);
    assert_eq!(
        node("finding-1").label(),
        Some("Select finding Broadcast / Who-Is storm")
    );
    assert_eq!(node("finding-1").is_selected(), Some(true));
    assert_eq!(node("finding-0").is_selected(), Some(false));
}

#[test]
fn empty_filter_state_is_shown_in_both_panes_and_recovers() {
    let fixture = common::report();
    let low_only = Report::build(
        fixture.stats,
        fixture
            .findings
            .into_iter()
            .filter(|finding| finding.severity == Severity::Low)
            .collect(),
    );
    assert_eq!(low_only.findings.len(), 2);

    let mut state = State::new();
    state.show_report(low_only);
    let mut rt = runtime(state);

    assert_eq!(option_keys(&rt), vec!["finding-0", "finding-1"]);
    assert_eq!(text_of(&rt, "detail-issue-name"), "Incomplete BDT on BBMD");

    rt.click_by_role("radio", "Minimum severity: Critical");
    assert!(option_keys(&rt).is_empty());
    assert!(!rt
        .elements()
        .iter()
        .any(|e| !e.exiting && e.key.as_deref() == Some("detail-issue-name")));
    assert_eq!(
        element(&rt, "empty-filter-list").text.as_deref(),
        Some("No findings match the current severity filter.")
    );
    assert_eq!(
        element(&rt, "empty-filter-detail").text.as_deref(),
        Some("No findings match the current severity filter.")
    );
    assert_eq!(rt.state.selected_index(), None);
    assert!(rt.state.selected_finding().is_none());
    assert_eq!(rt.state.report().expect("report").findings.len(), 2);

    rt.click_by_role("radio", "Minimum severity: All");
    assert_eq!(option_keys(&rt), vec!["finding-0", "finding-1"]);
    assert_eq!(rt.state.selected_index(), Some(0));
    assert_eq!(text_of(&rt, "detail-issue-name"), "Incomplete BDT on BBMD");
    assert!(!rt
        .elements()
        .iter()
        .any(|e| !e.exiting && e.key.as_deref() == Some("empty-filter-list")));
}

#[test]
fn controls_are_keyboard_operable_with_accessible_roles_labels_and_selection() {
    let unused = State::with_analyzer(
        None,
        Arc::new(
            |_path: &Path, _token: &CancellationToken| -> Result<Report, AnalysisError> {
                Err(AnalysisError::Failed("unused".to_string()))
            },
        ),
    );
    let mut rt = runtime(unused);

    let open = rt
        .find_by_role("button", "Open capture")
        .expect("Open capture button");
    assert_eq!(open.role, "button");
    assert_eq!(open.accessible_name.as_deref(), Some("Open capture"));
    assert!(open.focusable);

    rt.focus_by_role("button", "Open capture");
    let focused = rt
        .elements()
        .into_iter()
        .find(|e| e.focused)
        .expect("focused Open capture");
    assert_eq!(focused.key.as_deref(), Some("empty-open-capture"));
    assert!(focused.focus_visible, "keyboard focus is visibly exposed");
    press_key(&mut rt, Key::Enter);
    assert!(matches!(
        rt.file_dialog().map(|(kind, _)| kind),
        Some(FileDialogKind::Open)
    ));
    rt.resolve_file_dialog(None).expect("dialog open");
    rt.frame(0.0);

    rt.focus_by_role("button", "Open capture");
    press_key(&mut rt, Key::Text(" ".into()));
    assert!(matches!(
        rt.file_dialog().map(|(kind, _)| kind),
        Some(FileDialogKind::Open)
    ));
    rt.resolve_file_dialog(None).expect("dialog open");
    rt.frame(0.0);

    let mut rt = report_runtime();
    let group = rt
        .find_by_role("radiogroup", "Minimum severity filter")
        .expect("filter radiogroup");
    assert_eq!(group.role, "radiogroup");
    assert_eq!(
        group.accessible_name.as_deref(),
        Some("Minimum severity filter")
    );

    for (key, label) in [
        ("severity-filter-all", "All"),
        ("severity-filter-critical", "Critical"),
        ("severity-filter-high-plus", "High+"),
        ("severity-filter-medium-plus", "Medium+"),
    ] {
        let radio = element(&rt, key);
        assert_eq!(radio.role, "radio");
        let expected = format!("Minimum severity: {label}");
        assert_eq!(radio.accessible_name.as_deref(), Some(expected.as_str()));
        assert!(radio.focusable);
    }

    rt.focus_by_role("radio", "Minimum severity: All");
    let all_radio = element(&rt, "severity-filter-all");
    assert!(all_radio.focused && all_radio.focus_visible);
    press_key(&mut rt, Key::Right);
    assert_eq!(rt.state.filter(), SeverityFilter::Critical);
    assert_eq!(rt.state.filter().minimum(), Some(Severity::Critical));
    assert_eq!(rt.state.selected_index(), Some(0));
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Duplicate device instance number"
    );
    press_key(&mut rt, Key::Right);
    assert_eq!(rt.state.filter(), SeverityFilter::HighPlus);

    rt.focus_by_role("radio", "Minimum severity: All");
    press_key(&mut rt, Key::Text(" ".into()));
    assert_eq!(rt.state.filter(), SeverityFilter::All);

    rt.focus_by_role("radio", "Minimum severity: Critical");
    press_key(&mut rt, Key::Enter);
    assert_eq!(rt.state.filter(), SeverityFilter::Critical);

    let tree = rt.accessibility_tree();
    let node = |key: &str| {
        tree.nodes
            .iter()
            .find(|(_, node)| node.author_id() == Some(key))
            .map(|(_, node)| node)
            .unwrap_or_else(|| panic!("missing accessibility node {key:?}"))
    };
    assert_eq!(node("severity-filter-all").role(), Role::RadioButton);
    assert_eq!(
        node("severity-filter-all").label(),
        Some("Minimum severity: All")
    );
    assert_eq!(node("severity-filter-all").toggled(), Some(Toggled::False));
    assert_eq!(
        node("severity-filter-critical").toggled(),
        Some(Toggled::True)
    );

    rt.click_by_role("radio", "Minimum severity: All");
    let list = rt
        .find_by_role("listbox", "Findings")
        .expect("Findings listbox");
    assert_eq!(list.role, "listbox");
    assert_eq!(list.accessible_name.as_deref(), Some("Findings"));

    let row = rt
        .find_by_role("option", "Select finding Unresponsive device")
        .expect("finding row option");
    assert_eq!(row.role, "option");
    assert!(row.focusable);

    rt.focus_by_role("option", "Select finding Unresponsive device");
    assert_eq!(focused_key(&rt).as_deref(), Some("finding-3"));
    press_key(&mut rt, Key::Enter);
    assert_eq!(rt.state.selected_index(), Some(3));
    assert_eq!(text_of(&rt, "detail-issue-name"), "Unresponsive device");

    rt.focus_by_role("option", "Select finding Routing rejection");
    press_key(&mut rt, Key::Text(" ".into()));
    assert_eq!(rt.state.selected_index(), Some(6));
    assert_eq!(text_of(&rt, "detail-issue-name"), "Routing rejection");

    press_key(&mut rt, Key::Down);
    assert_eq!(focused_key(&rt).as_deref(), Some("finding-7"));
    let focused_row = element(&rt, "finding-7");
    assert!(focused_row.focused && focused_row.focus_visible);
    assert_eq!(rt.state.selected_index(), Some(7));
    assert_eq!(
        text_of(&rt, "detail-issue-name"),
        "Confirmed-service retransmission"
    );

    let tree = rt.accessibility_tree();
    let node = |key: &str| {
        tree.nodes
            .iter()
            .find(|(_, node)| node.author_id() == Some(key))
            .map(|(_, node)| node)
            .unwrap_or_else(|| panic!("missing accessibility node {key:?}"))
    };
    assert_eq!(node("finding-7").role(), Role::ListBoxOption);
    assert_eq!(
        node("finding-7").label(),
        Some("Select finding Confirmed-service retransmission")
    );
    assert_eq!(node("finding-7").is_selected(), Some(true));
    assert_eq!(node("finding-6").is_selected(), Some(false));
}
