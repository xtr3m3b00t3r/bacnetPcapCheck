# BACcheck beta

This is a **beta** release of BACcheck: a field-engineer-facing tool that reads a
BACnet/IP capture (pcap/pcapng), decodes it, detects common network problems, and gives
you a native desktop report view plus an HTML report with prescriptive remediation steps.

## Beta warnings — read before use

- **This is beta software.** It is released as unsigned, self-contained binaries built
  from source for Linux and Windows. There are no installers, code signing, or launcher
  integration.
- **Use at your own risk.** BACcheck reads a capture and gives its best reading of it.
  That reading can be wrong, and a clean report is not proof of a healthy network. Check
  findings against the capture and your own judgement before you change anything on a
  live system.
- **No warranty.** The project is MIT-licensed. The author accepts no liability for
  anything that follows from using it. Read the `LICENSE` included in each archive.
- **Beta expectations.** Expect rough edges and breaking changes between beta releases.
  Report problems on the project issue tracker with the capture details you can share.
- **Offline by design.** The GUI makes no outbound network calls and sends no telemetry.
  The HTML report is self-contained and needs no network access to open.

## What is in the archives

- `baccheck-gui` — native Rune + Carbon report viewer for Linux and Windows: open or
  drag in one `.pcap`/`.pcapng`, triage findings by severity, inspect evidence and
  remediation steps, and explicitly export the HTML report.
- `baccheck` — command-line analyser that writes the same HTML report and exits with
  findings-based status codes.
- `README.md`, `LICENSE`, and `THIRD-PARTY-NOTICES.md` (including the bundled IBM Plex
  fonts and Carbon Design System notices).

Each platform archive has a matching `.sha256` checksum file.

## Platform notes

- **Linux x86_64:** build from `ubuntu-latest`. Requires a desktop session with GPU and
  X11/Wayland support for the native window.
- **Windows x86_64:** build from `windows-latest`. Run the `.exe` from the extracted
  archive; no installer is provided.

## Source and feedback

Source, issues, and the manual are at
<https://github.com/xtr3m3b00t3r/bacnetPcapCheck>.
