//! Realistic fixture report: all ten issue categories, every severity level, devices, evidence,
//! remediation, and an unhealthy capture so the health warning is exercised. Also holds the
//! headless runtime, element-tree, pump, analyzer, and temp-directory helpers shared by the GUI
//! integration test crates.

#![allow(dead_code)] // each test crate uses a different subset

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use baccheck_core::report::{
    CaptureStats, DeviceRef, Evidence, Finding, IssueId, Report, Severity,
};
use baccheck_gui::{build_app, AnalysisError, CancellationToken, State};
use rune::{ElementInfo, Env, Runtime};

fn dev(instance: Option<u32>, ip: &str) -> DeviceRef {
    DeviceRef {
        device_instance: instance,
        ip: ip.parse::<IpAddr>().expect("fixture IP address"),
        port: None,
    }
}

fn finding(
    issue: IssueId,
    severity: Severity,
    affected: Vec<DeviceRef>,
    occurrences: u64,
    summary: &str,
    frames: Vec<u64>,
    seen: (f32, f32),
) -> Finding {
    Finding {
        issue,
        severity,
        affected,
        occurrences,
        evidence: Evidence {
            summary: summary.to_string(),
            frames,
        },
        first_seen: Duration::from_secs_f32(seen.0),
        last_seen: Duration::from_secs_f32(seen.1),
    }
}

pub fn report() -> Report {
    let stats = CaptureStats {
        capture_name: "hero-site-week34.pcap".to_string(),
        total_frames: 18_432,
        decoded_frames: 7_918,
        undecoded_frames: 5_100,
        non_bacnet_frames: 5_414,
        first_timestamp: Some(Duration::ZERO),
        last_timestamp: Some(Duration::from_secs(767)),
    };

    let findings = vec![
        finding(
            IssueId::DuplicateDeviceId,
            Severity::Critical,
            vec![dev(Some(101), "10.20.4.11"), dev(Some(205), "10.20.4.48")],
            7,
            "Two devices answer I-Am with instance 101 from different IP addresses.",
            vec![412, 896, 1503, 2240, 3187],
            (3.2, 128.4),
        ),
        finding(
            IssueId::BroadcastStorm,
            Severity::High,
            vec![dev(Some(12), "10.20.4.3"), dev(Some(44), "10.20.4.9")],
            214,
            "Who-Is broadcasts rise to 14 per second from two senders.",
            vec![120, 455, 990, 1420, 2011],
            (1.0, 402.6),
        ),
        finding(
            IssueId::DuplicateBbmd,
            Severity::High,
            vec![dev(Some(8), "10.20.4.1"), dev(Some(9), "10.20.4.2")],
            18,
            "Forwarded broadcasts bounce between two BBMDs on the same subnet.",
            vec![2300, 2450, 2610],
            (310.0, 355.2),
        ),
        finding(
            IssueId::UnresponsiveDevice,
            Severity::Medium,
            vec![dev(Some(310), "10.20.5.23")],
            12,
            "ReadProperty requests to device 310 receive no response.",
            vec![612, 940, 1612],
            (42.0, 300.5),
        ),
        finding(
            IssueId::ForeignDeviceRegistrationFailure,
            Severity::Medium,
            vec![dev(Some(77), "10.20.6.10")],
            4,
            "The foreign device registration is rejected by the BBMD.",
            vec![1802, 1904, 2010],
            (210.0, 240.0),
        ),
        finding(
            IssueId::SegmentationMisuse,
            Severity::Medium,
            vec![dev(Some(144), "10.20.4.60"), dev(Some(205), "10.20.4.48")],
            9,
            "Segmented replies are sent to a device that did not advertise segmentation.",
            vec![2700, 2782, 2890],
            (360.0, 390.0),
        ),
        finding(
            IssueId::RoutingRejection,
            Severity::Medium,
            vec![dev(Some(44), "10.20.4.9")],
            6,
            "A router rejects frames addressed to an unknown network.",
            vec![3110, 3220, 3450],
            (420.0, 480.0),
        ),
        finding(
            IssueId::ConfirmedServiceRetransmission,
            Severity::Medium,
            vec![dev(Some(310), "10.20.5.23"), dev(Some(44), "10.20.4.9")],
            23,
            "Confirmed requests repeat after the APDU timeout without a reply.",
            vec![5200, 5240, 5300, 5410],
            (610.0, 700.0),
        ),
        finding(
            IssueId::IncompleteBdt,
            Severity::Low,
            vec![dev(Some(8), "10.20.4.1")],
            2,
            "The BBMD's broadcast distribution table is missing another BBMD.",
            vec![3700, 3810],
            (500.0, 510.0),
        ),
        finding(
            IssueId::UnicastIAm,
            Severity::Low,
            vec![dev(Some(61), "10.20.4.77")],
            5,
            "A device sends unicast I-Am without a preceding directed Who-Is.",
            vec![4100, 4200, 4330],
            (540.0, 575.0),
        ),
    ];

    Report::build(stats, findings)
}

pub fn runtime(state: State, dark: bool) -> Runtime<State> {
    let mut rt = build_app(state).headless_runtime((1280.0, 860.0), Env::new(dark, 1.0));
    rt.frame(0.0);
    rt
}

pub fn report_runtime(dark: bool) -> Runtime<State> {
    let mut state = State::new();
    state.show_report(report());
    runtime(state, dark)
}

pub fn element(rt: &Runtime<State>, key: &str) -> ElementInfo {
    rt.elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some(key) && !e.exiting)
        .unwrap_or_else(|| panic!("missing element with key {key:?}"))
}

pub fn text_of(rt: &Runtime<State>, key: &str) -> String {
    element(rt, key)
        .text
        .unwrap_or_else(|| panic!("element {key:?} has no text"))
}

pub fn has_text(rt: &Runtime<State>, expected: &str) -> bool {
    rt.elements()
        .iter()
        .any(|e| !e.exiting && e.text.as_deref() == Some(expected))
}

pub fn any_text_contains(rt: &Runtime<State>, needle: &str) -> bool {
    rt.elements()
        .iter()
        .any(|e| !e.exiting && e.text.as_deref().is_some_and(|text| text.contains(needle)))
}

pub fn pump_until(rt: &mut Runtime<State>, mut ready: impl FnMut(&State) -> bool) {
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

pub fn gated_analyzer() -> (mpsc::Sender<Report>, baccheck_gui::Analyzer) {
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

pub fn directory_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read temp dir")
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

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(label: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "baccheck-gui-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.path).ok();
    }
}
