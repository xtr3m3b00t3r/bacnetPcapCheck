//! Pure presentation formatting for capture metadata, findings, and row accessible names.

use std::path::Path;
use std::time::Duration;

use baccheck_core::report::{Finding, Report, Severity};

use crate::carbon::severity_label;

pub(super) fn capture_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

pub(super) fn counts_text(report: &Report) -> String {
    format!(
        "{} findings · {} critical · {} high · {} medium · {} low",
        report.findings.len(),
        count_severity(report, Severity::Critical),
        count_severity(report, Severity::High),
        count_severity(report, Severity::Medium),
        count_severity(report, Severity::Low)
    )
}

pub(super) fn count_severity(report: &Report, severity: Severity) -> usize {
    report
        .findings
        .iter()
        .filter(|finding| finding.severity == severity)
        .count()
}

pub(super) fn capture_meta(report: &Report) -> String {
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

pub(super) fn devices_short(f: &Finding) -> String {
    match f.affected.as_slice() {
        [] => "Whole network".to_string(),
        [one] => one.describe(),
        [first, rest @ ..] => format!("{} +{} more", first.describe(), rest.len()),
    }
}

pub(super) fn frames_text(f: &Finding) -> String {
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

/// Accessible label for a finding row. Includes severity, occurrence count, and device summary so
/// repeated issue display names across devices remain distinguishable.
pub(super) fn finding_accessible_label(f: &Finding) -> String {
    format!(
        "Select finding {}: {}, {} occurrences, {}",
        severity_label(f.severity),
        f.issue.spec().display_name,
        fmt_n(f.occurrences),
        devices_short(f)
    )
}

pub(super) fn fmt_n(n: u64) -> String {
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

pub(super) fn fmt_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    format!("{:02}:{:02}", secs / 60, secs % 60)
}
