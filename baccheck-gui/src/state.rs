//! Application state and the capture-to-report analysis plumbing.
//!
//! Native adapters (path argument, file picker, OS drop) all enter through [`State::open_capture`].
//! Analysis runs on Rune's task pool and reports back through a shared slot plus the app waker;
//! [`State::poll`] applies the outcome on the UI thread. Each run carries a cancellation token and
//! the generation that requested it: Cancel (or a newer import) signals the token and bumps the
//! generation, so a cancelled or superseded run can never replace the current view.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use baccheck_core::report::{Finding, Report, Severity};
use baccheck_core::CancellationToken;
use rune::{Tx, Waker};

/// Capture file extensions accepted by every import entry point (picker, OS drop, path argument).
pub const CAPTURE_EXTENSIONS: &[&str] = &["pcap", "pcapng"];

/// Why an analysis run did not produce a [`Report`].
#[derive(Debug)]
pub enum AnalysisError {
    /// The run was cancelled cooperatively through its token.
    Cancelled,
    /// The capture could not be read or analysed; the message is user-facing.
    Failed(String),
}

/// Blocking analysis work for one capture path. The default is
/// `baccheck_core::analyse_capture_cancellable`.
pub type Analyzer =
    Arc<dyn Fn(&Path, &CancellationToken) -> Result<Report, AnalysisError> + Send + Sync>;

/// Minimum-severity filter applied to the report view only. `All` means no minimum threshold;
/// [`SeverityFilter::minimum`] gives the `Option<Severity>` the HTML exporter takes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SeverityFilter {
    #[default]
    All,
    Critical,
    HighPlus,
    MediumPlus,
}

impl SeverityFilter {
    /// Every filter option, in display order.
    pub const ALL: [SeverityFilter; 4] = [
        SeverityFilter::All,
        SeverityFilter::Critical,
        SeverityFilter::HighPlus,
        SeverityFilter::MediumPlus,
    ];

    /// Visible option label.
    pub fn label(self) -> &'static str {
        match self {
            SeverityFilter::All => "All",
            SeverityFilter::Critical => "Critical",
            SeverityFilter::HighPlus => "High+",
            SeverityFilter::MediumPlus => "Medium+",
        }
    }

    /// Stable key suffix for the option control.
    pub fn id(self) -> &'static str {
        match self {
            SeverityFilter::All => "all",
            SeverityFilter::Critical => "critical",
            SeverityFilter::HighPlus => "high-plus",
            SeverityFilter::MediumPlus => "medium-plus",
        }
    }

    /// Minimum severity for export, or `None` for `All` (no threshold).
    pub fn minimum(self) -> Option<Severity> {
        match self {
            SeverityFilter::All => None,
            SeverityFilter::Critical => Some(Severity::Critical),
            SeverityFilter::HighPlus => Some(Severity::High),
            SeverityFilter::MediumPlus => Some(Severity::Medium),
        }
    }

    /// Whether a finding of `severity` is visible under this filter.
    pub fn includes(self, severity: Severity) -> bool {
        self.minimum().is_none_or(|minimum| severity >= minimum)
    }
}

struct AnalysisOutcome {
    generation: u64,
    result: Result<Report, AnalysisError>,
}

/// The whole application state behind the view.
pub struct State {
    report: Option<Report>,
    filter: SeverityFilter,
    selected: Option<usize>,
    analyzing: Option<PathBuf>,
    token: Option<CancellationToken>,
    error: Option<String>,
    generation: u64,
    outcome: Arc<Mutex<Option<AnalysisOutcome>>>,
    waker: Option<Waker>,
    pending_launch: Option<PathBuf>,
    analyzer: Analyzer,
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

impl State {
    /// Starts with the empty state. Use [`State::launch`] to open a capture path at startup.
    pub fn new() -> Self {
        Self::launch(None)
    }

    /// Starts with an optional capture path argument; analysis begins once the app setup hook
    /// supplies its waker.
    pub fn launch(path: Option<PathBuf>) -> Self {
        Self::with_analyzer(path, Arc::new(analyse_path))
    }

    /// Builds state with a caller-supplied analyzer, used by tests to drive analysis without a
    /// real capture file.
    pub fn with_analyzer(path: Option<PathBuf>, analyzer: Analyzer) -> Self {
        Self {
            report: None,
            filter: SeverityFilter::All,
            selected: None,
            analyzing: None,
            token: None,
            error: None,
            generation: 0,
            outcome: Arc::new(Mutex::new(None)),
            waker: None,
            pending_launch: path,
            analyzer,
        }
    }

    /// App setup hook: records the waker and starts a launch-path analysis queued before setup.
    pub fn setup(&mut self, waker: Waker) {
        self.waker = Some(waker);
        if let Some(path) = self.pending_launch.take() {
            self.open_capture(path);
        }
    }

    /// Frame poll hook: drains a landed analysis outcome and returns true when visible state
    /// changed. Stale generations are discarded. A cancelled outcome leaves the previous report
    /// and selection untouched and shows no error.
    pub fn poll(&mut self, _seconds: f64, _tx: &mut Tx) -> bool {
        let outcome = lock(&self.outcome).take();
        let Some(outcome) = outcome else {
            return false;
        };
        if outcome.generation != self.generation {
            return false;
        }
        self.analyzing = None;
        self.token = None;
        match outcome.result {
            Ok(report) => {
                self.report = Some(report);
                self.selected = self.first_visible();
                self.error = None;
            }
            Err(AnalysisError::Cancelled) => {
                self.error = None;
            }
            Err(AnalysisError::Failed(message)) => {
                self.error = Some(message);
            }
        }
        true
    }

    /// Native import entry point: begins analysing `path` off the UI thread. The current report
    /// and selection stay on screen until the new report arrives or an error is reported. A run
    /// already in flight is cancelled cooperatively and fenced off as stale. Unsupported file
    /// extensions are rejected inline without starting analysis.
    pub fn open_capture(&mut self, path: impl Into<PathBuf>) {
        let path = path.into();
        if !is_capture_path(&path) {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            self.set_error(format!(
                "Unsupported file “{name}”. BACcheck opens .pcap and .pcapng captures."
            ));
            return;
        }
        let Some(waker) = self.waker.clone() else {
            self.pending_launch = Some(path);
            return;
        };
        self.pending_launch = None;
        if let Some(token) = self.token.take() {
            token.cancel();
        }
        self.generation = self.generation.wrapping_add(1);
        let generation = self.generation;
        let token = CancellationToken::new();
        self.token = Some(token.clone());
        self.analyzing = Some(path.clone());
        self.error = None;
        *lock(&self.outcome) = None;

        let analyzer = Arc::clone(&self.analyzer);
        let outcome = Arc::clone(&self.outcome);
        let spawn = rune::task::spawn("baccheck-gui analysis", move || {
            let result = analyzer(&path, &token);
            let mut slot = lock(&outcome);
            let keep = slot
                .as_ref()
                .is_none_or(|existing| existing.generation <= generation);
            if keep {
                *slot = Some(AnalysisOutcome { generation, result });
            }
            drop(slot);
            waker();
        });
        if let Err(err) = spawn {
            self.analyzing = None;
            self.token = None;
            self.error = Some(format!("Could not start capture analysis. {err}"));
        }
    }

    /// Cancels the in-flight analysis, if any, and returns to the previous report (selection
    /// intact) or the empty state. The cancelled worker's result is fenced off and discarded.
    pub fn cancel_analysis(&mut self) {
        if !self.is_analyzing() {
            return;
        }
        if let Some(token) = self.token.take() {
            token.cancel();
        }
        self.generation = self.generation.wrapping_add(1);
        self.analyzing = None;
        self.error = None;
        *lock(&self.outcome) = None;
    }

    /// Replaces the visible report with a settled one, resetting selection and fencing any
    /// in-flight analysis.
    pub fn show_report(&mut self, report: Report) {
        if let Some(token) = self.token.take() {
            token.cancel();
        }
        self.generation = self.generation.wrapping_add(1);
        self.analyzing = None;
        self.error = None;
        *lock(&self.outcome) = None;
        self.report = Some(report);
        self.selected = self.first_visible();
    }

    /// Changes the minimum-severity filter. A still-visible selection is preserved; otherwise
    /// the first visible finding is selected, or nothing when the filter hides every finding.
    pub fn set_filter(&mut self, filter: SeverityFilter) {
        self.filter = filter;
        if self.report.is_some() {
            let keep = self.selected.filter(|&index| self.is_visible(index));
            self.selected = keep.or_else(|| self.first_visible());
        } else {
            self.selected = None;
        }
    }

    pub fn filter(&self) -> SeverityFilter {
        self.filter
    }

    /// Selects a visible finding by its index in `Report` order.
    pub fn select(&mut self, index: usize) {
        if self.is_visible(index) {
            self.selected = Some(index);
        }
    }

    /// Selects a visible finding by its zero-based position in the filtered list.
    pub fn select_visible(&mut self, visible_index: usize) {
        let filter = self.filter;
        let selected = self.report.as_ref().and_then(|report| {
            report
                .findings
                .iter()
                .enumerate()
                .filter(|(_, finding)| filter.includes(finding.severity))
                .nth(visible_index)
                .map(|(index, _)| index)
        });
        if let Some(index) = selected {
            self.selected = Some(index);
        }
    }

    fn is_visible(&self, index: usize) -> bool {
        self.report
            .as_ref()
            .and_then(|report| report.findings.get(index))
            .is_some_and(|finding| self.filter.includes(finding.severity))
    }

    fn first_visible(&self) -> Option<usize> {
        let report = self.report.as_ref()?;
        report
            .findings
            .iter()
            .position(|finding| self.filter.includes(finding.severity))
    }

    pub fn report(&self) -> Option<&Report> {
        self.report.as_ref()
    }

    pub fn selected_finding(&self) -> Option<&Finding> {
        let report = self.report.as_ref()?;
        self.selected.and_then(|index| report.findings.get(index))
    }

    pub fn selected_index(&self) -> Option<usize> {
        self.selected
    }

    pub fn is_analyzing(&self) -> bool {
        self.analyzing.is_some()
    }

    pub fn analyzing_path(&self) -> Option<&Path> {
        self.analyzing.as_deref()
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub(crate) fn set_error(&mut self, message: impl Into<String>) {
        self.error = Some(message.into());
    }
}

fn is_capture_path(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            CAPTURE_EXTENSIONS
                .iter()
                .any(|allowed| extension.eq_ignore_ascii_case(allowed))
        })
}

fn analyse_path(path: &Path, token: &CancellationToken) -> Result<Report, AnalysisError> {
    baccheck_core::analyse_capture_cancellable(path, token).map_err(|err| match err {
        baccheck_core::AnalysisError::Cancelled => AnalysisError::Cancelled,
        baccheck_core::AnalysisError::Capture(err) => AnalysisError::Failed(err.to_string()),
    })
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
