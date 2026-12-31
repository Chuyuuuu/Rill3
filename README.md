<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rill4-banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/rill4-banner-light.svg">
    <img alt="Rill/4" src="docs/assets/rill4-banner-light.svg" width="320">
  </picture>
</p>

<p align="center">
  High-throughput, multipath post-quantum encrypted proxy and network tunneling engine.
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a> · <a href="docs/en/getting-started.md">Getting Started</a> · <a href="docs/en/benchmarks.md">Benchmarks</a> · <a href="docs/en/architecture.md">Architecture</a>
</p>

---

## Features

- **QUIC v1 and TLS 1.3** — Supports hybrid `X25519MLKEM768` key exchange and `X25519`, ALPN `h3`, server public-key pinning, TLS exporter-bound Ed25519 client signatures and an optional zero-copy 1-RTT data path (`-cover reality|masque|upgen|quic`, `-quic-cc rill|cubic`).
- **Dual-Stack & Multihomed Aggregation** — Native SOCKS5 and HTTP/HTTPS proxies with user-space multipath scheduling. A single application download can transfer distinct byte ranges over IPv4 and IPv6 simultaneously on one network interface (set `-dual` on the server and `-server` / `-alternate` on the client), or span multiple NICs (`-interfaces`) and relays (`-entries`).
- **Zero Proactive Redundancy & Selective Retransmission** — Rill/4 eliminates forward error correction (FEC), saving parity traffic and encoding and decoding costs. With `-no-racing` on both peers and `-tcp-rail off` on the client, each range is sent once and losses are repaired on demand. Across five IPv4 sites, median costs per MiB delivered were 1.085 MiB sent by both peers combined and 20.04 ms of client CPU time.
- **Adaptive Congestion Control & Stream Scheduling** — UDP paths within each address family share a congestion budget. Delivery rate, queueing delay and loss feedback guide pacing. Supports interactive stream prioritization, batched bulk I/O and an optional TLS 1.3 TCP rail (`-reality`, `-tcp-rail auto|always`).
- **CLI, Desktop & Android Clients** — Ships with `rill` (server + SOCKS5 TCP/UDP), `rill-client` (mixed SOCKS5 + HTTP/HTTPS, multi-node JSON, `rill://` URIs), `rill-gui` (native GPU Gio desktop client, macOS/Windows tray, system proxy toggle, interactive TTY menu, Universal `Rill.app`), and an **Android Studio Kotlin + Jetpack Compose MD3 VPN client** (`android/` + pure-Go `cmd/rill-android`).

## Documentation

- **[Getting Started](docs/en/getting-started.md)** — Building from source, key generation, server & client setup, desktop GUI, Mihomo integration, and systemd deployment.
- **[Benchmarks](docs/en/benchmarks.md)** — Public network benchmark environment and Rill/4 vs. Hysteria2 test tables.
- **[Architecture](docs/en/architecture.md)** — Transports, selective retransmission, congestion control, multipath scheduling and repository layout.
- **[Wire protocol](docs/en/protocol.md)** — Authentication v4, joining a session, Fast1RTT and frame layouts.
- **[Formal verification](formal/README.md)** — Tamarin authentication and admission proofs, Z3 replay-window induction, bounded TLC checks and the [paper](formal/paper.pdf).
- **[Monorepo & Android Client](docs/en/monorepo.md)** — Git sparse-checkout profiles, pure-Go Android VPN architecture, and Android Studio build guide.
- **[Release Asset Naming & Publishing Standard](docs/en/release-standard.md)** — Binary and installer naming, updater compatibility, third-party notices and release checklist.
- **[Contributing](CONTRIBUTING.md)** — Conventional Commits rules, testing, and pull request workflow.

## Contributors

<table>
  <tr>
    <td align="center">
      <a href="https://github.com/Chuyuuuu">
        <img src="https://github.com/Chuyuuuu.png?size=64" width="64" alt="Chuyuuuu" /><br />
        <sub><b>Chuyuuuu</b></sub>
      </a>
    </td>
    <td align="center">
      <a href="https://github.com/Kyaron233">
        <img src="https://github.com/Kyaron233.png?size=64" width="64" alt="Kyaron233" /><br />
        <sub><b>Kyaron233</b></sub>
      </a>
    </td>
    <td align="center">
      <a href="https://github.com/ZherKing">
        <img src="https://github.com/ZherKing.png?size=64" width="64" alt="ZherKing" /><br />
        <sub><b>ZherKing</b></sub>
      </a>
    </td>
    <td align="center">
      <a href="https://github.com/Murlors">
        <img src="https://github.com/Murlors.png?size=64" width="64" alt="murlors" /><br />
        <sub><b>murlors</b></sub>
      </a>
    </td>
  </tr>
</table>

## License

Licensed under the [GNU General Public License v3.0](LICENSE).

[Third-party licenses and notices](THIRD_PARTY_NOTICES.md)
