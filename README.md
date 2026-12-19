# BACcheck

BACcheck reads a BACnet/IP capture (pcap/pcapng), decodes it, and detects the top ~10
network problems a field engineer needs to fix — delivered as a field-engineer-facing
HTML report with prescriptive remediation steps. The native desktop app, `baccheck-gui`,
opens one capture and presents the report view directly; it supersedes the previously
planned TUI.

## Download

Prebuilt beta binaries are published on the
[releases page](https://github.com/xtr3m3b00t3r/bacnetPcapCheck/releases/tag/v0.1.0-beta.1)
as **v0.1.0-beta.1**:

- **Linux x86_64:** download `baccheck-v0.1.0-beta.1-linux-x86_64.tar.gz`, extract it
  (`tar -xzf baccheck-v0.1.0-beta.1-linux-x86_64.tar.gz`), then run
  `baccheck-v0.1.0-beta.1-linux-x86_64/baccheck-gui` for the desktop app or
  `baccheck-v0.1.0-beta.1-linux-x86_64/baccheck` for the CLI.
- **Windows x86_64:** download `baccheck-v0.1.0-beta.1-windows-x86_64.zip`, extract it,
  then run `baccheck-gui.exe` for the desktop app or `baccheck.exe` for the CLI.

Each archive contains both `baccheck-gui` and `baccheck`, plus `README.md`, `LICENSE`,
and `THIRD-PARTY-NOTICES.md`. Each download has a matching `.sha256` checksum file:
verify it with `sha256sum -c <archive>.sha256` on Linux, or compare
`certutil -hashfile <archive> SHA256` with the file contents on Windows.

These are **beta builds**: unsigned binaries built from source, with no installers.
Expect rough edges, and read [Use at your own risk](#use-at-your-own-risk) before
relying on a report.

## Desktop GUI

`baccheck-gui` is a native Rune + Carbon report viewer for Linux and Windows. Launch it
with no arguments to get the drop zone and **Open capture** action, or pass a capture path
to start analysis immediately:

```sh
cargo run -p baccheck-gui
cargo run -p baccheck-gui -- path/to/capture.pcap
```

The app analyses captures off the UI thread, follows the system light/dark appearance,
and makes no outbound network calls. For a release binary:

```sh
cargo build --release -p baccheck-gui
```

## Licence

BACcheck is released under the [MIT Licence](LICENSE) — use it, study it, change it,
ship it in whatever you want, no strings. If it helps you, that's what it's for.

This is a personal project, shared to demonstrate engineering craft; it is not a
product or a business.

## Use at your own risk

BACcheck reads a capture and gives you its best reading of it. That reading can be
wrong, and a clean report is not proof of a healthy network. Check findings against
the capture and your own judgement before you change anything on a live system.

You use it at your own risk. I accept no liability for anything that follows from
using it. The full terms are in the [MIT Licence](LICENSE).

## Documentation

The site is live at https://xtr3m3b00t3r.github.io/bacnetPcapCheck/, served from the `docs` folder.
Its root `docs/index.html` is the landing page; the manual is a separate self-contained file,
`docs/manual.html`, that also opens offline. `docs/sample-report.html` is a real report, rendered
from a synthetic capture that the dev-only `synth` crate builds byte by byte. Edit the pages in
`docs/src/` and the landing page in `xtask/src/docs.rs`, then run `cargo xtask docs-build`. A test
fails when a committed file is stale. The xtask and `synth` are dev-only; release builds use
`cargo build --release -p baccheck-cli`.
