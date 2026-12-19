//! BACcheck desktop GUI: a native Rune + Carbon Design System v11 report viewer.
//!
//! Native adapters (the optional capture path argument, the native file picker, and OS drops) all
//! feed [`State::open_capture`]; analysis runs off the UI thread and lands back through
//! [`State::poll`], fenced by a generation so stale results cannot replace a newer capture.

pub mod carbon;
pub mod state;
pub mod view;

use std::path::PathBuf;

use rune::{App, AppSpec};

pub use baccheck_core::CancellationToken;
pub use state::{AnalysisError, Analyzer, SeverityFilter, State};

static FONTS: &[&[u8]] = &[
    include_bytes!("../assets/IBMPlexSans-Light.ttf"),
    include_bytes!("../assets/IBMPlexSans-Regular.ttf"),
    include_bytes!("../assets/IBMPlexSans-SemiBold.ttf"),
    include_bytes!("../assets/IBMPlexMono-Regular.ttf"),
];

fn app_spec() -> AppSpec<State> {
    AppSpec::<State> {
        min_size: Some((1024.0, 680.0)),
        fonts: FONTS,
        families: ("IBM Plex Sans", "IBM Plex Mono"),
        setup: Some(State::setup),
        poll: Some(State::poll),
        ..AppSpec::new(
            "BACcheck — capture report",
            (1280.0, 860.0),
            State::new,
            view::view,
        )
    }
}

/// Builds the GUI app with a caller-supplied initial state (used by the binary and headless
/// tests).
pub fn build_app(initial: State) -> App<State> {
    App::new(app_spec()).with_state(initial)
}

/// Launches the GUI, opening the optional capture path argument immediately.
pub fn run() {
    let capture = rune::extra_args()
        .iter()
        .find(|arg| !arg.starts_with('-'))
        .map(PathBuf::from);
    build_app(State::launch(capture)).run();
}
