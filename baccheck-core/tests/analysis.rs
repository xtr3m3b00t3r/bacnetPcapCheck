use std::io::Write;
use std::path::PathBuf;

use baccheck_core::{
    analyse_capture, analyse_capture_cancellable, AnalysisError, CancellationToken,
};

fn capture_file() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("create temp dir");
    let path = dir.path().join(baccheck_synth::SAMPLE_CAPTURE_NAME);
    let mut file = std::fs::File::create(&path).expect("create capture file");
    file.write_all(&baccheck_synth::sample_capture())
        .expect("write synthetic capture");
    (dir, path)
}

#[test]
fn normal_analysis_produces_the_same_report_as_the_uncancelled_contract() {
    let (_dir, path) = capture_file();

    let expected = analyse_capture(&path).expect("uncancelled analysis succeeds");
    let actual = analyse_capture_cancellable(&path, &CancellationToken::new())
        .expect("fresh token analysis succeeds");

    assert_eq!(actual, expected);
    assert!(!actual.findings.is_empty(), "sample capture has findings");
    assert_eq!(
        actual.stats.capture_name,
        baccheck_synth::SAMPLE_CAPTURE_NAME
    );
}

#[test]
fn a_cancelled_run_reports_cancellation_instead_of_a_report() {
    let (_dir, path) = capture_file();
    let token = CancellationToken::new();
    token.cancel();

    let result = analyse_capture_cancellable(&path, &token);

    assert!(matches!(result, Err(AnalysisError::Cancelled)));
}

#[test]
fn a_cancelled_run_reports_cancellation_instead_of_a_read_error() {
    let token = CancellationToken::new();
    token.cancel();

    let result = analyse_capture_cancellable(
        std::path::Path::new("/no/such/capture-does-not-exist.pcap"),
        &token,
    );

    assert!(matches!(result, Err(AnalysisError::Cancelled)));
}

#[test]
fn cancelling_through_a_clone_stops_a_shared_run() {
    let (_dir, path) = capture_file();
    let token = CancellationToken::new();
    let shared = token.clone();
    shared.cancel();

    assert!(token.is_cancelled());
    assert!(matches!(
        analyse_capture_cancellable(&path, &token),
        Err(AnalysisError::Cancelled)
    ));
}
