# Getting Started

[简体中文](../zh-CN/getting-started.md) · **English**

Download the client and server from [Rill/4 v1.0.0](https://github.com/Chuyuuuu/Rill3/releases/tag/v1.0.0) or build both from the same source revision on `main`. The repository and Go module path remain `github.com/Chuyuuuu/Rill3`.

The older `v1.1.1-alpha` release belongs to Rill/3 on `legacy`. Version numbers alone cannot tell you which protocol is newer. **Upgrade the client and server together** when moving to Rill/4.

The examples use the **Rill/4 UDP-only configuration with zero proactive data redundancy**. Rill/4 has no FEC. Set `-no-racing` on **both** endpoints to disable speculative copies of initial packets, datagrams and tail retries. Each sender sets this independently. The CLI allows racing by default. Selective retransmissions, ACKs, padding and path management still consume bandwidth.

## Requirements

- Building from source requires **Go 1.25+** as specified in [go.mod](../../go.mod).
- On Linux servers, `fq` qdisc and enlarged UDP socket buffers are recommended for high-BDP links.

## Build from Source

If you downloaded the binaries, skip the build commands. The examples below use `bin/rill` for `rill-server-<os>-<arch>` and `bin/rill-client` for `rill-cli-<os>-<arch>`. Substitute the paths to your executables.

```sh
go build -trimpath -o bin/rill ./cmd/rill
go build -trimpath -o bin/rill-client ./cmd/rill-client

# Cross-compile Linux server binaries
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/rill-server-linux-amd64 ./cmd/rill
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/rill-server-linux-arm64 ./cmd/rill

# Optional desktop client (requires native Gio build dependencies)
go build -trimpath -o bin/rill-gui ./cmd/rill-gui
```

### macOS Native Desktop App

To build the Universal (Apple Silicon + Intel) native Gio `Rill.app` and drag-to-Applications DMG:

```sh
./build/macos/build-app.sh
```

Output artifacts are written to `bin/dist/Rill.app` and `bin/dist/Rill-macOS-universal.dmg`.

## Identity & Key Generation

Generate independent client and server identities. Exchange **only** the public `.crt` files and never share `.key` files:

```sh
# On the client
bin/rill keygen -role client -identity ~/.config/rill

# On the server
bin/rill keygen -role server -identity /etc/rill
```

Each side needs its own `.key`/`.crt` plus the peer's `.crt` in the identity directory (`client.key`, `client.crt`, `server.crt` on the client; `server.key`, `server.crt`, `client.crt` on the server).

## Server Setup

Use QUIC v1 and TLS 1.3 over UDP. The example listens on IPv4. Add `-dual` for an IPv6 listener on the same port. Use a port available to the service account and match it on the client. Omit `-reality-listen` to leave the optional TCP listener disabled.

```sh
bin/rill server -identity /etc/rill -listen 0.0.0.0:8443 \
  -cover quic -quic-cc rill -no-racing
```

Common server flags:

- `-dual`: Listen on `[::]` alongside the IPv4 wildcard port.
- `-cover quic|auto|webrtc|raw`: Outer protocol stack (default `quic`; `mimic` is accepted as an alias for `quic`).
- `-quic-cc rill|cubic` selects congestion control for QUIC v1. The default `rill` mode uses Rill/4 coupled congestion control and supports the negotiated RFC 9001 1-RTT fast path. The `cubic` mode uses the default Cubic controller in `quic-go`.
- `-stealth off|standard|high`: Traffic shaping level (default `standard`).
- `-port-range`: Optional UDP port list or range (e.g. `443,8443` or `20000-20031`).
- `-initial` and `-mbps` set the starting UDP send rate and aggregate ceiling in Mbps (defaults `40` and `1000`). The default `-target-mbps 0` leaves rate selection adaptive.
- `-workers`: `SO_REUSEPORT` UDP reader workers per port.

Matching authentication versions do not guarantee compatible data frames. Rill/4 cannot decode Rill/3 coded repair frames.

When upgrading, remove `-fec-min` and `-no-fec` from startup scripts. The CLI accepts these flags with a warning and ignores their values. Clients can still import older JSON configurations (`fec_min`, `no_fec`) and links (`fec`, `nofec`). They omit those settings on export.

## Client Setup

### Option 1: `rill client` (SOCKS5 TCP + UDP)

Replace `SERVER_IPV4` with the server address. For dual-stack UDP, also pass `-alternate "[SERVER_IPV6]:8443"` and enable `-dual` on the server. The local SOCKS5 proxy can serve TCP applications over a UDP-only tunnel.

```sh
bin/rill client -identity ~/.config/rill \
  -server SERVER_IPV4:8443 -cover quic -quic-cc rill \
  -no-racing -tcp-rail off -no-update-check -listen 127.0.0.1:18780
```

### Option 2: `rill-client` (Mixed SOCKS5 + HTTP/HTTPS, URIs & Multi-Node JSON)

Both exports contain the **client private key**. Keep them private. These commands create new files in the identity directory and refuse to overwrite existing ones.

```sh
(
  umask 077
  set -Ce
  bin/rill-client export-url -identity ~/.config/rill \
    -server SERVER_IPV4:8443 -cover quic -no-racing -tcp-rail off > ~/.config/rill/client.uri
  bin/rill-client export-config -identity ~/.config/rill \
    -server SERVER_IPV4:8443 -cover quic -no-racing -tcp-rail off > ~/.config/rill/client.json
)
```

The client stores these settings as `"no_racing": true` and `"tcp_rail": "off"` in JSON, or `noracing=1` and `tcp=off` in the URI. Start one client at a time on the default port.

```sh
bin/rill-client -c ~/.config/rill/client.json -no-update-check

# Alternatives for an existing multi-node configuration
bin/rill-client -c ~/.config/rill/rill3-nodes.json -list
bin/rill-client -c ~/.config/rill/rill3-nodes.json -node hk -no-update-check
bin/rill-client -c ~/.config/rill/rill3-nodes.json -all -no-update-check
```

Without arguments, `rill-client` checks `./rill-client.json`, `~/.config/rill/rill3-nodes.json`, then `~/.config/rill/client.json`. Use `-c` to select a file explicitly. The client also accepts `-url 'rill://…'`, but command arguments may appear in shell history or process listings. The startup option `-no-update-check` skips the GitHub release lookup.

### Option 3: `rill-gui` (Native Desktop GUI, TTY Menu & Daemon)

```sh
# Launch native GPU desktop GUI
bin/rill-gui

# Interactive terminal menu (Unix)
bin/rill-gui -tty

# Headless daemon with auto-connect
bin/rill-gui -daemon -connect
```

## Optional TCP transport

To allow TLS over TCP, add `-reality-listen 0.0.0.0:8443` to the server and supply `-reality SERVER_IPV4:8443` with `-tcp-rail auto` or `always` on the client. With only `-reality` and no UDP server, the client dials TCP directly. These modes fall outside the UDP-only example. See [transport selection](architecture.md).

## Mihomo Integration

```yaml
proxies:
  - name: Rill4
    type: socks5
    server: 127.0.0.1
    port: 18780
    udp: true
```

## Deployment

- **Linux systemd** — Install the binary at `/usr/local/lib/rill/rill` and the identity files under `/etc/rill` (directory `0700`, files `0600`). The [service](../../deploy/systemd/rill.service) uses UDP 443 by default. Set `RILL_OPTS="-listen 0.0.0.0:8443 -no-racing"` in `/etc/rill/rate.conf` to match this example.
- **macOS launcher** — [Rill.command](../../deploy/macos/Rill.command) reads `~/.config/rill/endpoint` and optional `alternate`, `reality`, `sni`, `lanes` and `interface` files. Use the explicit CLI command above for the no-racing configuration. Run `deploy/macos/Rill.command stop` to stop the launcher.

## Verification

Add `-stats` on both endpoints to inspect periodic session counters. `unsent` counts local UDP submission failures. `retx` counts retry activity and can include unnecessary retries after reordering. Neither measures packets lost on the network. For source checks, run

```sh
go vet ./...
go test -race -count=1 ./...
```
