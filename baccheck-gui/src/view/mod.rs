//! The BACcheck GUI view: empty state, busy state, and the settled report view
//! (Variant C split master-detail with the BLUF summary block above the split).

mod actions;
mod busy;
mod detail;
mod empty;
mod feedback;
mod format;
mod list;
mod report;
mod shell;

use std::path::PathBuf;

use rune::{col, Cursor, Cx, El, Tx};

use crate::carbon::Theme;
use crate::state::{State, CAPTURE_EXTENSIONS};

pub fn view(s: &State, cx: &mut Cx<State>) -> El {
    let t = Theme::new(cx.system_dark());
    cx.foreground(t.text_primary);
    cx.focus_ring(2.0, 0.0, t.focus);
    cx.press_cursor(Cursor::Pointer);
    cx.press_on_return();

    let body = match s.report() {
        Some(report) => report::report_view(s, report, t),
        None if s.is_analyzing() => busy::busy_view(s, t),
        None => empty::empty_view(s, t),
    };
    col()
        .key("app-root")
        .w_full()
        .h_full()
        .fill(t.bg)
        .accepts_extensions(CAPTURE_EXTENSIONS)
        .on_drop_files(open_dropped_capture)
        .on_drop_rejected(reject_dropped_capture)
        .child(shell::shell_header(s, t))
        .child(body)
}

fn open_dropped_capture(s: &mut State, files: &[PathBuf], _tx: &mut Tx) {
    open_first_dropped(s, files);
}

fn reject_dropped_capture(s: &mut State, files: &[PathBuf], _tx: &mut Tx) {
    // A mixed drop delivers accepted files first; a rejected sibling must not replace that import.
    if !s.is_analyzing() {
        open_first_dropped(s, files);
    }
}

fn open_first_dropped(s: &mut State, files: &[PathBuf]) {
    if let Some(path) = files.first() {
        s.open_capture(path.clone());
    }
}
