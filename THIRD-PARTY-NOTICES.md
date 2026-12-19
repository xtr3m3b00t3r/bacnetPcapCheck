# Third-party notices

BACcheck is MIT-licensed (see `LICENSE`). Each report it writes embeds the following third-party
material inside `baccheck-core/assets/carbon.min.css`, and the desktop GUI bundles the IBM Plex
font files in `baccheck-gui/assets/`.

## Carbon Design System (`@carbon/styles` 1.114.0)

Copyright IBM Corp. Licensed under the Apache License, Version 2.0.
<https://www.apache.org/licenses/LICENSE-2.0>
Source: <https://github.com/carbon-design-system/carbon>

The compiled CSS is vendored with the remote `@font-face` rules removed. No Carbon icons are
bundled or used by the GUI.

## IBM Plex (Sans Light, Regular, SemiBold; Mono Regular)

Copyright © 2017 IBM Corp., with Reserved Font Name "Plex". Licensed under the SIL Open Font
License, Version 1.1. <https://openfontlicense.org>
Source: <https://github.com/IBM/plex>

The HTML report embeds Latin1-subset woff2 data as base64; the desktop GUI bundles the full
TrueType Plex faces in `baccheck-gui/assets/`. The bundled files are not modified.
