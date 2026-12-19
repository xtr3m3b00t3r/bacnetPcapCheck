# Native Rune GUI with Carbon Design System

BACcheck is a Rust core and CLI that emits a self-contained HTML report. We are adding a native desktop GUI (`baccheck-gui`) for Linux and Windows while keeping `baccheck-cli` unchanged and preserving `baccheck-core`'s `analyse_capture` contract. The core gains an additive cooperative cancellation seam (`analyse_capture_cancellable` and `CancellationToken`) used by the GUI, with cancellation checked at packet and detection boundaries; the GUI renders the `Report` natively and exports the existing HTML report unchanged. The GUI is built with Rune pinned to an exact `dev` revision, uses Carbon Design System v11 tokens and components rendered directly on Rune primitives rather than `rune-kit` defaults, and follows the system appearance with the light Carbon theme and Gray 100 for dark mode.

## Considered Options

- **Webview/Tauri shell over the HTML report** — rejected because the GUI needs native report views and background capture analysis, and Rune gives GPU-native UI plus headless snapshot/tree verification without a browser runtime.
- **`rune-kit` components with a Carbon colour theme** — rejected as the default because its component shapes follow another design system; Carbon-specific components are built locally, with `rune-kit` optional only where a component can be fully Carbon-styled.
- **HTML report as the only report surface** — rejected because the GUI should present findings natively; the HTML report remains the printable export deliverable.

## Consequences

- Rune is pre-release, so the exact `dev` revision is pinned and bumped deliberately with verification.
- Windows support is part of v1 and needs a Windows CI check alongside Ubuntu tests.
- Carbon tokens and components live in the GUI crate, not in `baccheck-core`, so the core stays free of UI dependencies.
- `baccheck-core`'s analysis seam is additive: `analyse_capture` and CLI behaviour are unchanged, while `analyse_capture_cancellable` and `CancellationToken` let the GUI cancel long runs cooperatively.
