# Getting Started

[简体中文](../zh-CN/getting-started.md) · **English**

## Requirements

- **Go 1.25+** (uses the standard library `crypto/mlkem`).
- On Linux servers, `fq` qdisc and enlarged UDP socket buffers are recommended for high-BDP links.

## Build from Source

```sh
go build -trimpath -o bin/rill ./cmd/rill
go build -trimpath -o bin/rill-client ./cmd/rill-client
go build -trimpath -o bin/rill-gui ./cmd/rill-gui

# Cross-compile Linux server binaries
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/rill-server-linux-amd64 ./cmd/rill
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/rill-server-linux-arm64 ./cmd/rill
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

Start the Rill/3 server on UDP 443 with standard RFC 9000/9001/9221 QUIC v1 + TLS 1.3 (`X25519MLKEM768`) and a standard kernel TLS 1.3 TCP rail on TCP 443:

```sh
bin/rill server -dual -identity /etc/rill -listen 0.0.0.0:443 \
  -cover quic -quic-cc rill -sni www.apple.com \
  -reality-listen 0.0.0.0:443 -reality-fallback www.apple.com:443 \
  -initial 80 -mbps 1000
```

Common server flags:

- `-dual`: Listen on `[::]` alongside the IPv4 wildcard port.
- `-cover quic|auto|webrtc|raw`: Outer protocol stack (default `quic`; `mimic` is accepted as an alias for `quic`).
- `-quic-cc rill|cubic`: Congestion control mode on standard QUIC v1 (`rill` enables Rill's adaptive CC + RLNC + zero-copy RFC 9001 1-RTT fast path; `cubic` uses `quic-go`'s default Cubic).
- `-stealth off|standard|high`: Traffic shaping level (default `standard`).
- `-port-range`: Optional UDP port list or range (e.g. `443,8443` or `20000-20031`).
- `-mbps`: Safety ceiling for aggregate UDP send rate in Mbps (default `400`; congestion control runs pure adaptive by default without needing `-target-mbps`).
- `-workers`: `SO_REUSEPORT` UDP reader workers per port.

## Client Setup

### Option 1: `rill client` (SOCKS5 TCP + UDP)

```sh
bin/rill client -identity ~/.config/rill \
  -server SERVER_IPV4:443 -alternate "[SERVER_IPV6]:443" \
  -reality SERVER_IPV4:443 -tcp-rail auto \
  -cover quic -sni www.apple.com -lanes 4 -elastic \
  -listen 127.0.0.1:18780
```

### Option 2: `rill-client` (Mixed SOCKS5 + HTTP/HTTPS, URIs & Multi-Node JSON)

Export a standalone `rill://` URI or single-file JSON config from an identity directory:

```sh
bin/rill-client export-url -identity ~/.config/rill \
  -server SERVER_IPV4:443 -alternate "[SERVER_IPV6]:443" \
  -reality SERVER_IPV4:443 -cover quic -sni www.apple.com

bin/rill-client export-config -identity ~/.config/rill \
  -server SERVER_IPV4:443 -cover quic > ~/.config/rill/rill3-nodes.json
```

Run directly from a URI or multi-node JSON bundle:

```sh
bin/rill-client 'rill://...'
bin/rill-client -c ~/.config/rill/rill3-nodes.json
bin/rill-client -c ~/.config/rill/rill3-nodes.json -node hk
bin/rill-client -c ~/.config/rill/rill3-nodes.json -all
```

When launched with no arguments, `rill-client` automatically discovers `./rill-client.json`, `~/.config/rill/rill3-nodes.json`, or `~/.config/rill/client.json`.

### Option 3: `rill-gui` (Native Desktop GUI, TTY Menu & Daemon)

```sh
# Launch native GPU desktop GUI
bin/rill-gui

# Interactive terminal menu (Unix)
bin/rill-gui -tty

# Headless daemon with auto-connect
bin/rill-gui -daemon -connect
```

## Mihomo Integration

```yaml
proxies:
  - name: Rill3
    type: socks5
    server: 127.0.0.1
    port: 18780
    udp: true
```

## Deployment

- **Linux systemd**: Install the binary to `/usr/local/lib/rill/rill`, place identity files in `/etc/rill` (`0700`/`0600`), set optional flags via `RILL_OPTS` in `/etc/rill/rate.conf`, and install [deploy/systemd/rill.service](../../deploy/systemd/rill.service).
- **macOS launcher**: Put your server address in `~/.config/rill/endpoint` (optional `alternate`, `reality`, `sni`, `lanes`, `interface`), run [deploy/macos/Rill.command](../../deploy/macos/Rill.command) to start, and `deploy/macos/Rill.command stop` to stop.

## Verification

```sh
go vet ./...
go test -race -count=1 ./...
```
