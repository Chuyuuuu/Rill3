<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rill3-banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/rill3-banner-light.svg">
    <img alt="Rill/3" src="docs/assets/rill3-banner-light.svg" width="320">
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

- **Standard RFC 9000/9001/9221 QUIC v1 & Post-Quantum TLS 1.3** — Built directly on upstream `quic-go` and `crypto/tls` with native TLS 1.3 `X25519MLKEM768` (FIPS 203) hybrid post-quantum key exchange, ALPN `h3`, TLS Exporter-bound mutual Ed25519 authentication, and a zero-copy RFC 9001 1-RTT Short Header fast path (`-cover quic`, `-quic-cc rill|cubic`).
- **Heterogeneous Multi-Rail Transport** — Concurrent IPv4/IPv6 UDP multipath with an optional standard kernel **TLS 1.3 TCP** rail (`-reality`, `-tcp-rail auto|always`) with transparent HTTPS fallback for UDP-restricted network resilience or cross-protocol aggregation, plus a built-in Fake-TCP engine.
- **Shannon-Lean SIMD RLNC FEC & Low-Latency Data Plane** — Dual-track disjoint-stripe RLNC + receiver-driven HARQ with adaptive cross-lane skew grace, native 4-way AVX2/SSSE3 and ARM64 NEON GF(2⁸) kernels, batched GSO (`UDP_SEGMENT`) / GRO (`UDP_GRO`) / `sendmmsg`, SRPT interactive preemption, and 0-RTT dual-lane racing.
- **Adaptive Congestion Control v3** — Forward one-way queuing delay (OWD) estimation immune to reverse-path congestion, windowed `MinLoss` overdrive protection, multi-path aggregate conservation, shared-bottleneck detection, passive SACK drop-window avoidance, and online `QoSProfiler` Make-Before-Break lane rotation.
- **CLI, Desktop & Android Clients** — Ships with `rill` (server + SOCKS5 TCP/UDP), `rill-client` (mixed SOCKS5 + HTTP/HTTPS, multi-node JSON, `rill://` URIs), `rill-gui` (native GPU Gio desktop client, macOS/Windows tray, system proxy toggle, interactive TTY menu, Universal `Rill.app`), and an **Android Studio Kotlin + Jetpack Compose MD3 VPN client** (`android/` + pure-Go `cmd/rill-android`).

## Documentation

- **[Getting Started](docs/en/getting-started.md)** — Building from source, key generation, server & client setup, desktop GUI, Mihomo integration, and systemd deployment.
- **[Benchmarks](docs/en/benchmarks.md)** — Public network benchmark environment and Rill/3 vs. Hysteria2 test tables.
- **[Architecture](docs/en/architecture.md)** — Wire format, RLNC coding, congestion control internals, and repository layout.
- **[Monorepo & Android Client](docs/en/monorepo.md)** — Git sparse-checkout profiles, pure-Go Android VPN architecture, and Android Studio build guide.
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
  </tr>
</table>

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
