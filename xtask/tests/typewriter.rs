//! The report as typed on screen in the demo recordings: the text must carry what the HTML report
//! says, with no markup left over, and the playback must not mangle it.

use std::time::Duration;

use xtask::typewriter::{report_text, type_out, Pace};

/// The sample report: three findings, the same HTML the site publishes.
fn sample_text(width: usize) -> String {
    let html = xtask::docs::build_sample_report().expect("sample report builds");
    report_text(&html, width)
}

#[test]
fn text_carries_the_whole_report() {
    let text = sample_text(112);
    for expected in [
        "3 findings: 2 high, 1 medium.",
        "Capture: sample.pcap",
        "FIX LIST",
        "FINDINGS",
        "What to do",
        "Designed by Benjamin D.W Truman",
    ] {
        assert!(text.contains(expected), "missing {expected:?}:\n{text}");
    }
    // Each issue is a numbered fix-list row and again a finding heading. (The summary line also
    // names the two worst, so a bare count of the name would not say which.)
    for (n, severity, issue) in [
        (1, "HIGH", "Duplicate device instance number"),
        (2, "HIGH", "Unresponsive device"),
        (3, "MEDIUM", "Foreign-device registration failure"),
    ] {
        let row = format!("\n  {n}. {severity} {issue}\n");
        let heading = format!("\n{severity} {issue}\n");
        assert_eq!(
            text.matches(&row).count(),
            1,
            "fix-list row {row:?} in:\n{text}"
        );
        assert_eq!(
            text.matches(&heading).count(),
            1,
            "heading {heading:?} in:\n{text}"
        );
    }
    // Three findings, each with three numbered steps, and the fix list numbered 1 to 3.
    for step in ["    1. ", "    2. ", "    3. "] {
        assert_eq!(text.matches(step).count(), 3, "step {step:?} in:\n{text}");
    }
}

#[test]
fn text_has_no_markup_residue_or_run_together_words() {
    let text = sample_text(112);
    for residue in [
        "<",
        ">",
        "&amp;",
        "&lt;",
        "cds--",
        "rpt-",
        "Done",
        "function ",
    ] {
        assert!(
            !text.contains(residue),
            "found {residue:?} in the report text:\n{text}"
        );
    }
    // Adjacent inline elements must keep a space between them ("BACcheckBACnet"). Nothing in this
    // report's text has a lower-case letter directly followed by a capital, so one is a lost space.
    let chars: Vec<char> = text.chars().collect();
    for w in chars.windows(2) {
        assert!(
            !(w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase()),
            "a lower-case letter runs into a capital: {w:?} in:\n{text}"
        );
    }
    assert!(!text.contains("BACcheckBACnet"));
    assert!(!text.contains("BACcheckMIT"));
}

#[test]
fn wrapped_lines_fit_and_hang_under_their_text() {
    for width in [60, 112] {
        let text = sample_text(width);
        for line in text.lines() {
            assert!(
                line.chars().count() <= width,
                "{width}: line too long: {line:?}"
            );
        }
    }
    // A step that wraps continues under its own text, not under its number.
    let text = sample_text(60);
    let at = text
        .find("    1. Find each device")
        .expect("the first step is printed");
    let continuation = text[at..].lines().nth(1).expect("the step wraps");
    assert!(
        continuation.starts_with("       ") && !continuation.starts_with("        "),
        "continuation is not aligned under the text: {continuation:?}"
    );
}

#[test]
fn entities_are_decoded_once_and_script_text_is_not_markup() {
    // The script holds a `<` that is not a tag, and the report text carries on after it.
    let html = "<html><head><title>ignored</title></head><body>\
                <script>if (1 < 2) { x = '</b>'; }</script>\
                <p class=\"rpt-evidence\">a &amp; b &lt;c&gt; &quot;d&quot; &amp;lt;</p>\
                <style>p > b { color: red }</style>\
                <p class=\"rpt-label\">after</p></body></html>";
    assert_eq!(report_text(html, 80), "  a & b <c> \"d\" &lt;\n\n  after");
}

#[test]
fn a_second_table_gets_its_own_column_labels() {
    let table = |labels: [&str; 3], cells: [&str; 3]| {
        format!(
            "<table><thead><tr>{}</tr></thead><tbody><tr>{}</tr></tbody></table>",
            labels.map(|l| format!("<th>{l}</th>")).concat(),
            cells.map(|c| format!("<td>{c}</td>")).concat(),
        )
    };
    let html = format!(
        "<body>{}{}</body>",
        table(["Sev", "Issue", "Where"], ["HIGH", "One", "here"]),
        table(["Sev", "Issue", "Action"], ["LOW", "Two", "do this"]),
    );
    let text = report_text(&html, 80);
    assert!(text.contains("Where: here"), "{text}");
    assert!(text.contains("Action: do this"), "{text}");
    assert!(!text.contains("Where: do this"), "{text}");
}

#[test]
fn a_line_pause_comes_on_top_of_the_character_pause() {
    let pace = Pace {
        char_delay: Duration::from_millis(30),
        line_delay: Duration::from_millis(40),
    };
    let started = std::time::Instant::now();
    type_out("ab\n", &pace, &mut Vec::new()).expect("writes to memory");
    // a, b and the newline cost 30 ms each, and the end of the line 40 ms more.
    assert!(
        started.elapsed() >= Duration::from_millis(130),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn playback_prints_the_text_unchanged() {
    // Multi-byte characters survive being written one at a time.
    let text = "BACcheck · 1 finding — fix it\n  next line\n";
    let pace = Pace {
        char_delay: Duration::ZERO,
        line_delay: Duration::ZERO,
    };
    let mut out = Vec::new();
    type_out(text, &pace, &mut out).expect("writes to memory");
    assert_eq!(String::from_utf8(out).expect("valid UTF-8"), text);
}
