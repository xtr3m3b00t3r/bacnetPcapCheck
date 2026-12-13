# Shared settings and hidden setup for every recording. `demo/bin` holds the built binaries and
# the captures live in `demo/captures`; both are written by `cargo xtask demo`.
Set Shell bash
Set Width 1300
Set Height 700
Set FontSize 15
Set Padding 20
Set Framerate 30
Set TypingSpeed 20ms
Set WaitTimeout 180s
Set Theme "Catppuccin Mocha"

Hide
Type "export PATH=$PWD/demo/bin:$PATH"
Enter
# VHS records a terminal, not a browser: `show-report` prints the report's text, typed out line by
# line so the screen scrolls at a reading pace. See demo/README.md.
Type `show-report() { xtask show-report "$@"; }`
Enter
Type "clear"
Enter
Sleep 200ms
Show
