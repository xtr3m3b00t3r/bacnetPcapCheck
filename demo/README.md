# Demo recordings

The landing page embeds one recording of the hero capture (three findings) and one per detector,
ten in all. Every recording runs the real `baccheck` binary on a synthetic capture written by
`baccheck-synth`; no real network data is published. Each recording has two parts: the CLI run
with its summary line and exit code, then the report, typed out line by line so the terminal
scrolls slowly enough to read. The tapes here are the source; the media they render is checked by
eye, not by a test.

## Tooling

**Settled: VHS records this CLI cleanly.** VHS 2.0.0 drives `ttyd` 1.7.7 in a pseudo-terminal and
encodes with `ffmpeg` 9.1.

VHS records a terminal, not a browser, so the report appears as text. `show-report` (a hidden
`xtask` subcommand, wrapped by a shell function in `setup.tape`) reads the HTML report `baccheck` wrote and prints its
visible text, wrapped to the screen and played back at a reading pace. The text comes from the
HTML itself, so it always says what the report says. The landing page links the styled sample
report for the visual layout.

Dependencies: `vhs`, `ttyd` and `ffmpeg` on `PATH`.

On Arch:

```sh
sudo pacman -S vhs ttyd ffmpeg
```

Without root (the route used on the author's machine), install the static releases into any
directory on `PATH`, for example `~/.local/bin`:

```sh
mkdir -p ~/.local/opt/vhs ~/.local/bin
curl -fsSL -o /tmp/vhs.tar.gz \
  https://github.com/charmbracelet/vhs/releases/download/v2.0.0/vhs_2.0.0_Linux_x86_64.tar.gz
tar -xzf /tmp/vhs.tar.gz -C ~/.local/opt/vhs --strip-components=1
install -m755 ~/.local/opt/vhs/vhs ~/.local/bin/vhs
curl -fsSL -o ~/.local/bin/ttyd \
  https://github.com/tsl0922/ttyd/releases/download/1.7.7/ttyd.x86_64
chmod 755 ~/.local/bin/ttyd
```

## Render

```sh
cargo xtask demo
```

That one command writes the captures into `demo/captures/`, builds the CLI, stages it and `xtask`
(for `show-report`) in `demo/bin/`, acknowledges the one-time first-run notice in `demo/.config`
so it never appears on camera, and runs every tape. Relative paths in a tape resolve against the
directory VHS is started in, so the tapes assume the repository root. A full render takes about
fifteen minutes: VHS records in real time, and the typed report is most of each recording.

Outputs:

- `docs/demo/<slug>.mp4` — committed; the landing page loads these as separate files.
- `demo/gifs/<slug>.gif` — ignored; the same recording as a GIF.

The manual (`docs/manual.html`) contains no video and stays one self-contained file.

## Tapes

`setup.tape` carries the shared terminal settings, the wait timeout, and hidden setup: the `PATH`
and the `show-report` shell function. Each recording sources it, sets its two outputs, then types what a
user would: the `baccheck` command, the exit code, and `show-report` on the report. It then waits
for the report's footer to appear, so the recording ends when the typing does, and holds the
finished screen for four seconds. Editing a tape changes only that recording; adding one means a
capture function in `baccheck-synth` and a `Demo` entry in `xtask/src/demo.rs`.

## Pace

`show-report` types 8 ms per character and pauses 200 ms at the end of each line, which is about
18 seconds for a one-finding report and 40 seconds for the hero. To change it for every
recording, edit the defaults on `Task::ShowReport` in `xtask/src/main.rs`; to try a pace in one
tape, pass the flags in the tape's `Type` line (`show-report <html> --char-ms 5 --line-ms 100`,
and `--width` for the wrap column). Faster text means shorter GIFs; slower is easier to read.
