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

/// `YYYY-MM-DD HH:MM:SS UTC` from a Unix timestamp, matching the HTML report's finding times.
pub(super) fn fmt_time(since_epoch: Duration) -> String {
    let secs = since_epoch.as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to (year, month, day). Howard Hinnant's `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}
