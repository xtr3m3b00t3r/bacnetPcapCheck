# BACcheck

BACcheck reads a BACnet/IP capture (pcap/pcapng), decodes it, and detects the top ~10
network problems a field engineer needs to fix — delivered as a field-engineer-facing
HTML report with prescriptive remediation steps. An interactive TUI is planned for v2.

Design decisions are tracked on the [wayfinder map](https://github.com/xtr3m3b00t3r/bacnetPcapCheck/issues/15).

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
