pub mod decode;
pub mod detect;
pub mod pcap;
pub mod report;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use decode::{decode_packet, DecodeRecord};
use pcap::{read_capture, PcapError};
use report::{CaptureStats, Report};

/// Cooperative cancellation signal for one analysis run.
///
/// Clones share the same flag, so a UI thread can cancel while a worker thread analyses. The flag
/// is checked at the pcap read loop and decoding boundaries of
/// [`analyse_capture_cancellable`]: at the start of a run, before reading each packet, after
/// reading it and before decoding it, and before detection starts. Work already in progress for a
/// single frame finishes before the next check; the run stops at the next boundary.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    /// Creates a fresh, uncancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests cancellation. Idempotent and callable from any thread, including while an
    /// analysis sharing this token is running.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Returns true once [`cancel`](Self::cancel) has been called on this token or a clone.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Why a cancellable analysis run did not produce a [`Report`].
///
/// Cancellation is kept distinct from a capture read failure so callers can return to their
/// previous view without showing an error.
#[derive(Debug)]
pub enum AnalysisError {
    /// The run stopped because its [`CancellationToken`] was cancelled.
    Cancelled,
    /// The capture could not be read.
    Capture(PcapError),
}

impl std::fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AnalysisError::Cancelled => write!(f, "analysis cancelled"),
            AnalysisError::Capture(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for AnalysisError {}

impl From<PcapError> for AnalysisError {
    fn from(err: PcapError) -> Self {
        AnalysisError::Capture(err)
    }
}

/// Runs the whole pipeline on one capture: read, decode, detect, aggregate.
///
/// Fails only when the capture cannot be read. A frame that cannot be decoded is counted in the
/// report's stats, never an error.
pub fn analyse_capture(path: &Path) -> Result<Report, PcapError> {
    match analyse(path, None) {
        Ok(report) => Ok(report),
        Err(AnalysisError::Capture(err)) => Err(err),
        Err(AnalysisError::Cancelled) => {
            unreachable!("an analysis without a cancellation token cannot be cancelled")
        }
    }
}

/// Cancellable form of [`analyse_capture`]: same read, decode, detect and aggregation pipeline,
/// with cooperative cancellation checked at each packet boundary.
///
/// A normal capture produces exactly the same [`Report`] as [`analyse_capture`]. If `token` is
/// cancelled before the run starts, the function returns [`AnalysisError::Cancelled`] before
/// opening the capture, so cancellation is never reported as a read error. A run cancelled while
/// reading or decoding stops at the next boundary and discards its partial records.
pub fn analyse_capture_cancellable(
    path: &Path,
    token: &CancellationToken,
) -> Result<Report, AnalysisError> {
    analyse(path, Some(token))
}

fn analyse(path: &Path, token: Option<&CancellationToken>) -> Result<Report, AnalysisError> {
    analyse_with(path, || token.is_some_and(CancellationToken::is_cancelled))
}

/// Core of the analysis seam with an explicit cancellation predicate, so tests can stop at each
/// cooperative check boundary deterministically without thread timing.
fn analyse_with(path: &Path, mut cancelled: impl FnMut() -> bool) -> Result<Report, AnalysisError> {
    if cancelled() {
        return Err(AnalysisError::Cancelled);
    }

    let mut stats = CaptureStats {
        capture_name: path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string()),
        ..CaptureStats::default()
    };
    let mut records: Vec<DecodeRecord> = Vec::new();

    for packet in read_capture(path)? {
        if cancelled() {
            return Err(AnalysisError::Cancelled);
        }
        let packet = packet?;
        stats.total_frames += 1;
        stats.first_timestamp = Some(match stats.first_timestamp {
            Some(first) => first.min(packet.timestamp),
            None => packet.timestamp,
        });
        stats.last_timestamp = Some(match stats.last_timestamp {
            Some(last) => last.max(packet.timestamp),
            None => packet.timestamp,
        });
        if cancelled() {
            return Err(AnalysisError::Cancelled);
        }
        match decode_packet(&packet) {
            None => stats.non_bacnet_frames += 1,
            Some(DecodeRecord::Undecoded { .. }) => stats.undecoded_frames += 1,
            Some(record) => {
                stats.decoded_frames += 1;
                records.push(record);
            }
        }
    }

    if cancelled() {
        return Err(AnalysisError::Cancelled);
    }
    let findings = detect::detect_all(&records, &stats);
    if cancelled() {
        return Err(AnalysisError::Cancelled);
    }
    Ok(Report::build(stats, findings))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::path::{Path, PathBuf};

    use super::*;

    fn sample_capture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("create temp dir");
        let path = dir.path().join(baccheck_synth::SAMPLE_CAPTURE_NAME);
        std::fs::write(&path, baccheck_synth::sample_capture()).expect("write sample capture");
        (dir, path)
    }

    fn total_checks(path: &Path) -> usize {
        let checks = Cell::new(0usize);
        analyse_with(path, || {
            checks.set(checks.get() + 1);
            false
        })
        .expect("uncancelled analysis succeeds");
        checks.get()
    }

    #[test]
    fn cancelling_at_any_cooperative_check_stops_with_cancelled() {
        let (_dir, path) = sample_capture();
        let checks = total_checks(&path);
        assert!(
            checks >= 6,
            "sample capture exercises start, per-packet, and post-detect checks"
        );

        for stop_at in 1..=checks {
            let seen = Cell::new(0usize);
            let result = analyse_with(&path, || {
                seen.set(seen.get() + 1);
                seen.get() >= stop_at
            });
            assert!(
                matches!(result, Err(AnalysisError::Cancelled)),
                "cancellation at check {stop_at} of {checks} reports Cancelled"
            );
            assert_eq!(seen.get(), stop_at, "run stops at the cancel boundary");
        }
    }

    #[test]
    fn cancelling_after_the_final_detection_check_discards_the_report() {
        let (_dir, path) = sample_capture();
        let checks = total_checks(&path);
        let seen = Cell::new(0usize);
        let result = analyse_with(&path, || {
            seen.set(seen.get() + 1);
            seen.get() >= checks
        });
        assert_eq!(seen.get(), checks);
        assert!(matches!(result, Err(AnalysisError::Cancelled)));
    }

    #[test]
    fn cancelling_before_opening_a_missing_capture_never_reports_a_read_error() {
        let result = analyse_with(Path::new("missing-capture-does-not-exist.pcap"), || true);
        assert!(matches!(result, Err(AnalysisError::Cancelled)));
    }
}
