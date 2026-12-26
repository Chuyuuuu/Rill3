<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rill3-banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/rill3-banner-light.svg">
    <img alt="Rill/3" src="docs/assets/rill3-banner-light.svg" width="320">
  </picture>
</p>

<p align="center">
  High-throughput, censorship-resistant, multipath post-quantum encrypted proxy engine.
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a> · <a href="docs/en/getting-started.md">Getting Started</a> · <a href="docs/en/benchmarks.md">Benchmarks</a> · <a href="docs/en/architecture.md">Architecture</a>
</p>

---

## Features

- **RFC 9001 QUIC v1 Mimicry & Post-Quantum Auth** — Handshakes mimic standard Chrome QUIC v1 Initial packets (`X25519MLKEM768`, GREASE, ECH, ALPN `h3`) with hybrid X25519 + **ML-KEM-768 (FIPS 203)** key exchange and mutual Ed25519 authentication; supports `-cover webrtc` (DTLS 1.2 + SRTP) and `-cover auto` fallback.
- **Anti-Probing HTTP/3 Fallback** — Unauthenticated probes transparently fall back to a real HTTP/3 origin (`-fallback`) with strict RFC 9000 3× anti-amplification limits and automatic startup site profiling (`-probe-site`).
- **Heterogeneous Multi-Rail Transport** — Concurrent IPv4/IPv6 UDP multipath with optional kernel TLS 1.3 **REALITY TCP** rail (`-reality`, `-tcp-rail auto|always`) for UDP-blocked survival or cross-protocol aggregation, plus a built-in Fake-TCP engine.
- **SIMD RLNC FEC & Low-Latency Data Plane** — Dual-track disjoint-stripe sliding-window RLNC with Coded-ARQ, native 4-way AVX2/SSSE3 and ARM64 NEON GF(2⁸) kernels, batched GSO (`UDP_SEGMENT`) / `sendmmsg` / `SO_TXTIME`, SRPT interactive preemption, and 0-RTT dual-lane racing.
- **Adaptive Congestion Control v3** — Forward one-way queuing delay (OWD) estimation immune to reverse-path congestion, adaptive loss compensation, shared-bottleneck detection, passive SACK drop-window evasion, and online `QoSProfiler` Make-Before-Break lane rotation.
- **CLI, Mixed Proxy & Desktop App** — Ships with `rill` (server + SOCKS5 TCP/UDP), `rill-client` (mixed SOCKS5 + HTTP/HTTPS, multi-node JSON, `rill://` URIs), and `rill-gui` (native GPU Gio desktop client, macOS/Windows tray, system proxy toggle, interactive TTY menu, and Universal `Rill.app`).

## Documentation

- **[Getting Started](docs/en/getting-started.md)** — Building from source, key generation, server & client setup, desktop GUI, Mihomo integration, and systemd deployment.
- **[Benchmarks](docs/en/benchmarks.md)** — Public network benchmark environment and Rill/3 vs. Hysteria2 test tables.
- **[Architecture](docs/en/architecture.md)** — Wire format, RLNC coding, congestion control internals, and repository layout.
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
