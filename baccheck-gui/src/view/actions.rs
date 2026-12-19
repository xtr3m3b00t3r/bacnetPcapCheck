//! Shared view actions: Carbon buttons and the native Open/Save dialog adapters.

use std::path::Path;

use rune::{row, text, El, FileDialogOptions, FileDialogResult, Tx};

use crate::carbon::{Theme, BODY_COMPACT};
use crate::state::{State, CAPTURE_EXTENSIONS};

#[derive(Clone, Copy)]
pub(super) enum ButtonKind {
    Primary,
    Secondary,
    Ghost,
}

pub(super) fn button(label: &str, kind: ButtonKind, t: Theme) -> El {
    let (fill, ink, border) = match kind {
        ButtonKind::Primary => (Some(t.button_primary), t.text_on_color, None),
        ButtonKind::Secondary => (Some(t.button_secondary), t.text_on_color, None),
        ButtonKind::Ghost => (None, t.shell_text, Some(t.shell_border)),
    };
    let mut b = row()
        .h(40.0)
        .px(16.0)
        .items_center()
        .justify_center()
        .focusable(true)
        .role("button")
        .label(label)
        .child(text(label).font(BODY_COMPACT).color(ink));
    if let Some(fill) = fill {
        b = b.fill(fill);
    }
    if let Some(border) = border {
        b = b.border(1.0, border);
    }
    b
}

pub(super) fn open_capture_button(key: &'static str, kind: ButtonKind, t: Theme) -> El {
    button("Open capture", kind, t)
        .key(key)
        .on_press(|_s: &mut State, tx: &mut Tx| open_capture_dialog(tx))
}

pub(super) fn cancel_button(t: Theme) -> El {
    button("Cancel", ButtonKind::Secondary, t)
        .key("cancel-analysis")
        .on_press(|s: &mut State, _tx: &mut Tx| s.cancel_analysis())
}

fn open_capture_dialog(tx: &mut Tx) {
    let options = FileDialogOptions {
        title: "Open capture".into(),
        ..FileDialogOptions::default()
    }
    .filter("PCAP captures", CAPTURE_EXTENSIONS);
    tx.open_file(
        options,
        |s: &mut State, result: FileDialogResult, _tx: &mut Tx| match result {
            Ok(Some(path)) => s.open_capture(path),
            Ok(None) => {}
            Err(err) => s.set_error(format!("Could not open the file dialog. {err}")),
        },
    );
}

pub(super) fn export_html_button(s: &State, t: Theme) -> El {
    button("Export HTML", ButtonKind::Ghost, t)
        .key("export-html")
        .disabled(!s.can_export())
        .on_press(|s: &mut State, tx: &mut Tx| open_export_dialog(s, tx))
}

fn open_export_dialog(s: &mut State, tx: &mut Tx) {
    if !s.can_export() {
        return;
    }
    let default = s.default_export_path();
    let directory = default
        .as_ref()
        .and_then(|path| path.parent())
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(Path::to_path_buf);
    let file_name = default
        .as_ref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned());
    let options = FileDialogOptions {
        title: "Export HTML".into(),
        directory,
        file_name,
        ..FileDialogOptions::default()
    }
    .filter("HTML", &["html"]);
    tx.save_file(
        options,
        |s: &mut State, result: FileDialogResult, _tx: &mut Tx| match result {
            Ok(Some(path)) => s.export_html(&path),
            Ok(None) => {}
            Err(err) => s.set_export_error(format!("Could not open the save dialog. {err}")),
        },
    );
}

pub(super) fn open_in_browser_button(t: Theme) -> El {
    button("Open in browser", ButtonKind::Secondary, t)
        .key("open-in-browser")
        .on_press(|s: &mut State, tx: &mut Tx| {
            let Some(path) = s.exported_path().map(Path::to_path_buf) else {
                return;
            };
            if let Err(err) = tx.open_path(&path) {
                s.set_export_error(format!(
                    "Could not open {} in the default browser. {err}",
                    path.display()
                ));
            }
        })
}
