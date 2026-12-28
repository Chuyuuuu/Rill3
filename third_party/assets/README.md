# Rill/3 assets and desktop native components

## Desktop fonts

The GUI uses modified variable fonts from [Google Fonts](https://github.com/google/fonts). Each font remains under the SIL Open Font License 1.1. The [combined notice](bundled-OFL.txt) reproduces the notice in `internal/gui/assets/fonts/OFL.txt`. The table links the individual upstream licenses, including the original copyright lines and disclaimers.

| Font in `internal/gui/assets/fonts/` | Font version | Glyphs | Upstream license | Local copy |
| --- | --- | ---: | --- | --- |
| `GoogleSans-VF.ttf.gz` | 14.000 | 759 | [Google Sans](https://github.com/google/fonts/blob/fc0842ce25d003e57a2fc72cd4c4a6af6175a2cc/ofl/googlesans/OFL.txt) | [OFL](google-sans-OFL.txt) |
| `GoogleSansCode-VF.ttf.gz` | 6.001 | 687 | [Google Sans Code](https://github.com/google/fonts/blob/43845d4cdeb6d9701a6df74f37b57788053c504d/ofl/googlesanscode/OFL.txt) | [OFL](google-sans-code-OFL.txt) |
| `NotoSansSC-VF.ttf.gz` | 2.004-H2 | 4,376 | [Noto Sans SC](https://github.com/google/fonts/blob/2894aab31764f10f29c421bdfd2340d3b382d384/ofl/notosanssc/OFL.txt) | [OFL](noto-sans-sc-OFL.txt) |

`build/tools/build_google_fonts.py` limits weights to 400–600, removes hinting and selected tables, subsets character coverage for Google Sans and Noto Sans SC, fixes the Google Sans grade and optical size, and adjusts vertical metrics and spacing for Noto Sans SC. Linux and Windows embed the compressed files. The macOS application stores a shared copy in `Contents/Resources/fonts`.

The copyright and trademark entries in the distributed font files are reproduced below. The Noto Sans SC font and its upstream license give Adobe’s copyright years as 2014–2021. The combined notice also preserves the 2014–2022 Adobe and 2022 Noto credits.

- **Google Sans**\
  Copyright 2025 The Google Sans Project Authors (github.com/googlefonts/googlesans)\
  “Google” and “Google Sans” are trademarks of Google LLC.
- **Google Sans Code**\
  Copyright 2025 The Google Sans Code Project Authors (github.com/googlefonts/googlesans-code)\
  “Google”, “Google Sans” and “Google Sans Code” are trademarks of Google LLC.
- **Noto Sans SC**\
  (c) 2014-2021 Adobe (http://www.adobe.com/), with Reserved Font Name 'Source'.\
  Source is a trademark of Adobe in the United States and/or other countries.

Gio uses **Go Regular** in window decorations. The [Go font family notice](go-fonts.txt) contains the Bigelow & Holmes copyright, conditions and disclaimer from [golang.org/x/image v0.26.0](https://github.com/golang/image/blob/v0.26.0/font/gofont/ttfs/README). It covers the family imported by `gioui.org/font/gofont`.

## Icons and color profiles

[Google Material Design Icons](https://github.com/google/material-design-icons) are distributed under the [Apache License 2.0](material-icons-Apache-2.0.txt). Gio’s Material theme uses the IconVG versions of `ToggleCheckBox`, `ToggleCheckBoxOutlineBlank`, `ToggleRadioButtonChecked` and `ToggleRadioButtonUnchecked` from `golang.org/x/exp/shiny/materialdesign/icons` at revision `7e4ce0ab07d0`. The Go package credits Copyright 2016 The Go Authors. All rights reserved.

Android uses the Material icon vectors from AndroidX Compose Material Icons Core and Extended and platform fonts. Its launcher and tile artwork is defined in `android/app/src/main/res/drawable`. The desktop wave artwork and Windows resources are built with the project’s icon tools in `build/tools`.

The PNG icon and icon resources contain the Generic RGB Profile. Copyright 2007 Apple Inc., all rights reserved. This credit applies to the color profile embedded in the artwork. No separate license to the profile is granted here.

## Linux GUI

Gio v0.10.3 includes generated Wayland protocol bindings. The following files reproduce the copyright notices, permission terms and disclaimers in the corresponding `gioui.org/app` C sources and headers.

| Source files | Notice |
| --- | --- |
| `wayland_text_input.c`, `wayland_text_input.h` | [Text input](wayland-text-input.txt) |
| `wayland_xdg_decoration.c`, `wayland_xdg_decoration.h` | [XDG decoration](wayland-xdg-decoration.txt) |
| `wayland_xdg_shell.c`, `wayland_xdg_shell.h` | [XDG shell](wayland-xdg-shell.txt) |

Linux GUI binaries use the host’s EGL, Wayland, X11, XKB and C runtime libraries. macOS and Windows use the operating system’s frameworks and DLLs. These shared libraries are supplied by the host system.

## Documentation

The following credits apply to embedded subsets and color data in `formal/paper.pdf`.

- **Latin Modern** includes Roman, Sans, Mono, Math Italic and Math Symbols. The embedded fonts carry both of the following notices.
  - Copyright 2003--2009 by B. Jackowski and J.M. Nowacki (on behalf of TeX USERS GROUPS).
  - Copyright 2003, 2009 B. Jackowski and J. M. Nowacki (on behalf of TeX users groups).
  - [Latin Modern](https://ctan.org/pkg/lm) is distributed under the [GUST Font License](latin-modern-GUST.txt), which incorporates the [LaTeX Project Public License 1.3c](LPPL-1.3c.txt) or later.
- **Fandol** includes Fang, Hei and Song. Copyright (c) 2012-2013, Clerk Ma, Jie Su. The Fang subset also credits “Converted by Andrey V. Panov from TeX fonts”. The [Fandol distribution](https://ctan.org/pkg/fandol) provides the [GNU GPL version 3 with the font exception](fandol-GPL-3.0-with-font-exception.txt).
- **MSAM10** from [AMSFonts](https://ctan.org/pkg/amsfonts). Copyright (c) 1997, 2009 American Mathematical Society (<http://www.ams.org>), with Reserved Font Name MSAM10. See the [AMSFonts SIL Open Font License](amsfonts-OFL.txt).
- **sRGB IEC61966-2.1**. Copyright (c) 1998 Hewlett-Packard Company. The embedded profile matches [HP/sRGB.icm](https://salsa.debian.org/debian/icc-profiles/-/blob/master/HP/sRGB.icm) in Debian’s ICC profiles collection. See the [profile licensing agreement](hp-sRGB.txt) from the [package copyright file](https://salsa.debian.org/debian/icc-profiles/-/blob/master/debian/copyright).
