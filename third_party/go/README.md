# Rill/4 Go notices

Rill/4 v1.1.2-beta uses Go 1.25.14 for the Linux desktop GUI and Go 1.27.5 for the other release targets. The inventory also covers Linux amd64 and arm64 builds of `cmd/rill` in client and server modes with Go 1.25.14.

## Build coverage

| Component | Targets |
| --- | --- |
| `cmd/rill` and `cmd/rill-sub` | Linux amd64 and arm64 |
| `cmd/rill-gui` with `ttyonly` | Linux amd64 and arm64 |
| `cmd/rill-client` | Linux and macOS amd64 and arm64, Windows amd64 |
| `cmd/rill-gui` | Linux and macOS amd64 and arm64 with cgo, Windows amd64 |
| `cmd/rill-android` | APK core for arm64-v8a, armeabi-v7a and x86_64, built as Linux executables |

The module list follows `go list -mod=readonly -deps` for these targets. Direct and indirect follow `go.mod`. The build graph uses no module replacements. Checksum-only entries for tests and tools fall outside this list. Platform resources, fonts and Android application dependencies have separate notices.

## Application modules

Each module name links to the source archive for the specified version. Identical upstream texts share a local file. The [copyright lines and file headers](source-notices/copyrights.txt) supplement the full terms below.

| Module source | Version | Dependency | Targets | Upstream files |
| --- | --- | --- | --- | --- |
| [gioui.org](https://proxy.golang.org/gioui.org/@v/v0.10.3.zip) | `v0.10.3` | Direct | Desktop GUI | [Unlicense OR MIT](licenses/gio.txt) |
| [gioui.org/shader](https://proxy.golang.org/gioui.org/shader/@v/v1.0.9.zip) | `v1.0.9` | Indirect | Desktop GUI | [Unlicense OR MIT](licenses/gio.txt) |
| [github.com/go-text/typesetting](https://proxy.golang.org/github.com/go-text/typesetting/@v/v0.3.5.zip) | `v0.3.5` | Direct | Desktop GUI | [Unlicense OR BSD-3-Clause](licenses/typesetting.txt) |
| [github.com/godbus/dbus/v5](https://proxy.golang.org/github.com/godbus/dbus/v5/@v/v5.2.2.zip) | `v5.2.2` | Indirect | Linux GUI | [BSD-2-Clause](licenses/godbus.txt) |
| [github.com/google/btree](https://proxy.golang.org/github.com/google/btree/@v/v1.1.2.zip) | `v1.1.2` | Indirect | Android core | [Apache-2.0](licenses/btree.txt) |
| [github.com/klauspost/cpuid/v2](https://proxy.golang.org/github.com/klauspost/cpuid/v2/@v/v2.2.6.zip) | `v2.2.6` | Direct | All | [MIT](licenses/cpuid.txt) |
| [github.com/metacubex/cpu](https://proxy.golang.org/github.com/metacubex/cpu/@v/v0.1.0.zip) | `v0.1.0` | Indirect | All | [BSD-3-Clause](licenses/metacubex-go.txt) |
| [github.com/metacubex/hkdf](https://proxy.golang.org/github.com/metacubex/hkdf/@v/v0.1.0.zip) | `v0.1.0` | Indirect | All | [BSD-3-Clause](licenses/metacubex-go.txt) |
| [github.com/metacubex/hpke](https://proxy.golang.org/github.com/metacubex/hpke/@v/v0.1.0.zip) | `v0.1.0` | Indirect | All | [BSD-3-Clause](licenses/metacubex-go.txt) |
| [github.com/metacubex/http](https://proxy.golang.org/github.com/metacubex/http/@v/v0.1.7.zip) | `v0.1.7` | Direct | All | [BSD-3-Clause](licenses/metacubex-go.txt) |
| [github.com/metacubex/mlkem](https://proxy.golang.org/github.com/metacubex/mlkem/@v/v0.1.0.zip) | `v0.1.0` | Direct | All | [BSD-3-Clause](licenses/metacubex-go.txt) |
| [github.com/metacubex/qpack](https://proxy.golang.org/github.com/metacubex/qpack/@v/v0.6.0.zip) | `v0.6.0` | Indirect | All | [MIT](licenses/qpack.txt) |
| [github.com/metacubex/quic-go](https://proxy.golang.org/github.com/metacubex/quic-go/@v/v0.61.1-0.20260727080200-2548683b76f4.zip) | `v0.61.1-0.20260727080200-2548683b76f4` | Direct | All | [MIT](licenses/quic-go.txt) |
| [github.com/metacubex/randv2](https://proxy.golang.org/github.com/metacubex/randv2/@v/v0.2.0.zip) | `v0.2.0` | Indirect | All | [GPL v3 root](licenses/randv2.txt) · [Go BSD](licenses/randv2-go-base.txt) |
| [github.com/metacubex/tls](https://proxy.golang.org/github.com/metacubex/tls/@v/v0.1.9.zip) | `v0.1.9` | Direct | All | [BSD-3-Clause](licenses/metacubex-go.txt) |
| [github.com/sagernet/gvisor](https://proxy.golang.org/github.com/sagernet/gvisor/@v/v0.0.0-20260727.0-sing-box-mod.3.zip) | `v0.0.0-20260727.0-sing-box-mod.3` | Direct | Android core | [Apache-2.0 and file exceptions](licenses/gvisor.txt) · [AUTHORS](licenses/gvisor-authors.txt) |
| [golang.org/x/crypto](https://proxy.golang.org/golang.org/x/crypto/@v/v0.46.0.zip) | `v0.46.0` | Direct | All | [BSD-3-Clause](licenses/go.txt) · [PATENTS](licenses/go-patents.txt) |
| [golang.org/x/exp](https://proxy.golang.org/golang.org/x/exp/@v/v0.0.0-20250711185948-6ae5c78190dc.zip) | `v0.0.0-20250711185948-6ae5c78190dc` | Indirect | All | [BSD-3-Clause](licenses/go.txt) · [PATENTS](licenses/go-patents.txt) |
| [golang.org/x/exp/shiny](https://proxy.golang.org/golang.org/x/exp/shiny/@v/v0.0.0-20250408133849-7e4ce0ab07d0.zip) | `v0.0.0-20250408133849-7e4ce0ab07d0` | Indirect | Desktop GUI | [BSD-3-Clause](licenses/go.txt) |
| [golang.org/x/image](https://proxy.golang.org/golang.org/x/image/@v/v0.26.0.zip) | `v0.26.0` | Direct | Desktop GUI | [BSD-3-Clause](licenses/go.txt) · [PATENTS](licenses/go-patents.txt) |
| [golang.org/x/net](https://proxy.golang.org/golang.org/x/net/@v/v0.48.0.zip) | `v0.48.0` | Direct | All except Windows CLI | [BSD-3-Clause](licenses/go.txt) · [PATENTS](licenses/go-patents.txt) |
| [golang.org/x/sys](https://proxy.golang.org/golang.org/x/sys/@v/v0.43.0.zip) | `v0.43.0` | Direct | All | [BSD-3-Clause](licenses/go.txt) · [PATENTS](licenses/go-patents.txt) |
| [golang.org/x/text](https://proxy.golang.org/golang.org/x/text/@v/v0.32.0.zip) | `v0.32.0` | Indirect | Desktop GUI | [BSD-3-Clause](licenses/go.txt) · [PATENTS](licenses/go-patents.txt) |
| [golang.org/x/time](https://proxy.golang.org/golang.org/x/time/@v/v0.15.0.zip) | `v0.15.0` | Indirect | Android core | [BSD-3-Clause](licenses/go.txt) · [PATENTS](licenses/go-patents.txt) |

### Module-specific notices

- **gVisor** includes [Apache 2.0 and the MIT and BSD exceptions](licenses/gvisor.txt) and its [authors list](licenses/gvisor-authors.txt). Selected `pkg/sync` files carry BSD headers. The gVisor and Google B-tree modules include no separate NOTICE file in these versions.
- **quic-go** includes a [modified version of Ross Oreto's tree implementation](source-notices/quic-go-tree.txt). Its Go-derived files also carry [Go terms](licenses/go.txt). The brand assets under its upstream `assets/` directory are outside this distribution.
- **cpuid** includes Go-derived code in `os_linux_arm64.go` under the [Go x/sys terms](licenses/go.txt).
- **randv2** carries [GNU GPL version 3](licenses/randv2.txt) at its root. Multiple files retain Go Authors and BSD headers. The [original BSD terms](licenses/randv2-go-base.txt) and [patent grant](licenses/go-patents.txt) come from the Go revision named in its README. Both notices are retained.
- **MetaCubeX Go backports** identify the following Go sources. For the remaining six backports, the original Go terms match the [Go license](licenses/go.txt). Their module-level [LICENSE](licenses/metacubex-go.txt) is also included.

| Backport | Upstream Go source identified by the module |
| --- | --- |
| github.com/metacubex/cpu | [src/internal/cpu @ e4216d54](https://github.com/golang/go/tree/e4216d54f58616b862013e2810436462db08b6ed/src/internal/cpu) |
| github.com/metacubex/hkdf | [src/crypto/internal/fips140/hkdf @ d327e52d](https://github.com/golang/go/blob/d327e52d438854acae275cdf9d2c1fe42f037eb8/src/crypto/internal/fips140/hkdf/) · [src/crypto/hkdf @ 86bbea0c](https://github.com/golang/go/blob/86bbea0cfa72041fb4315eb22099b0bc83caa314/src/crypto/hkdf/) |
| github.com/metacubex/hpke | [src/crypto/hpke @ e3088d6e](https://github.com/golang/go/tree/e3088d6eb8ff0d63edc3452cbed827cb67231182/src/crypto/hpke) |
| github.com/metacubex/http | [src/net/http @ a70addd3](https://github.com/golang/go/tree/a70addd3b31ccb685f48867e24c6c2b4dc364a11/src/net/http) |
| github.com/metacubex/mlkem | [src/crypto/internal/fips140/mlkem @ 592775ec](https://github.com/golang/go/tree/592775ec7d8bbc99ee0a1ada56c4490c855f9385/src/crypto/internal/fips140/mlkem) · [src/crypto/mlkem @ 2b8dbb35](https://github.com/golang/go/tree/2b8dbb35b0d6a5601ae9b6f1d1de106774251214/src/crypto/mlkem) |
| github.com/metacubex/randv2 | [src/math/rand/v2 @ 587c3847](https://github.com/golang/go/tree/587c3847da81aa7cfc3b3db2677c8586c94df13a/src/math/rand/v2) |
| github.com/metacubex/tls | [src/crypto/tls @ go1.26.0](https://github.com/golang/go/tree/go1.26.0/src/crypto/tls) |

### Desktop rendering and text

- Gio credits [Canvas](https://github.com/tdewolff/canvas/blob/master/LICENSE.md) for stroke algorithms in `internal/stroke/stroke.go`. See the [Canvas MIT license](licenses/canvas.txt).
- Go Text includes [HarfBuzz notices](licenses/harfbuzz.txt) and the [Keith Packard notice](source-notices/fontscan.txt) in `fontscan/langset_gen.go`. Its font matching and metadata code credits [Fontconfig](https://gitlab.freedesktop.org/fontconfig/fontconfig). See the [Fontconfig COPYING file](licenses/fontconfig.txt).
- Go Text's `font/renderer.go` includes bitmap handling adapted from [the FreeType Project](https://freetype.org/). See the [FreeType Project License](licenses/freetype.txt).
- Unicode tables and CLDR-derived data used in Go and its dependencies are accompanied by the [Unicode copyright and permission notice](licenses/unicode.txt) from [Unicode, Inc.](https://www.unicode.org/license.txt).

These additional credits follow the source comments. Where comments omit a revision, the notices come from the named upstream project. The Fontconfig reference text is from 2.18.4.

## Go runtime and standard library

The toolchain source archives for [Go 1.25.14](https://go.dev/dl/go1.25.14.src.tar.gz) and [Go 1.27.5](https://go.dev/dl/go1.27.5.src.tar.gz) contain the [BSD-3-Clause license](licenses/go.txt) and [additional patent grant](licenses/go-patents.txt). The same texts accompany the following copies under `src/vendor` in each toolchain. Their versions come from that toolchain's `src/vendor/modules.txt`.

| Bundled module | Go 1.25.14 | Go 1.27.5 |
| --- | --- | --- |
| golang.org/x/crypto | `v0.39.0` | `v0.52.1-0.20260526024921-9beb694f9766` |
| golang.org/x/net | `v0.41.1-0.20260708234123-5ef02b8d6d76` | `v0.55.1-0.20261201025511-4a8894ccf416` |
| golang.org/x/sys | `v0.33.1-0.20260225210015-e0c9f78de999` | `v0.45.0` |
| golang.org/x/text | `v0.26.0` | `v0.37.0` |

The [standard library notices](source-notices/go-runtime.txt) include Inferno-derived runtime routines, SunPro, Cephes and SLEEF math routines, the Rijndael reference implementation, fiat-crypto and the JPEG notices. Identical notices shared across files appear once.

This software is based in part on the work of the Independent JPEG Group. Go 1.25.14's JPEG package also credits the MPEG Software Simulation Group.

The Go 1.25.14 `compress/flate` source credits [Snappy-Go](https://github.com/golang/snappy) and [Snappy](https://github.com/google/snappy). See [Snappy-Go LICENSE](licenses/snappy-go.txt) and [Snappy COPYING](licenses/snappy.txt). These credits concern the encoder and exclude the upstream benchmark data. The Snappy-Go reference text is from v1.0.0.
