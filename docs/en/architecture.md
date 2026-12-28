# Architecture

[简体中文](../zh-CN/architecture.md) · **English**

## 1. Standard QUIC v1 + Post-Quantum TLS 1.3 Transport

- **QUIC v1 (default `-cover quic`, also accepts `mimic`)**. Each UDP lane uses `github.com/metacubex/quic-go` and `github.com/metacubex/tls` for a separate TLS 1.3 handshake with ALPN `h3`. Both `X25519MLKEM768` and `X25519` are supported.
- **Connection authentication and admission**. Each connection disables TLS 1.3 session resumption and performs a full handshake where the client checks the pinned Ed25519 server key, then sends an exporter-bound signature on the first bidirectional stream. The server verifies the request against `MultiIdentity` and stores the matching client key at creation. QUIC and TCP share an admission check that verifies ownership, instance identity and liveness under the session lock before consuming the join sequence. See the [wire protocol](protocol.md) and [verification scope](../../formal/README.md).
- **Zero-Copy RFC 9001 1-RTT Fast Path (`-quic-cc rill` vs. `-quic-cc cubic`)**: After TLS 1.3 authentication completes on Stream 0, `-quic-cc rill` (default) derives RFC 9001 Section 5.1/5.3/5.4 1-RTT traffic keys directly from the negotiated TLS 1.3 application secrets and switches the 1-RTT `DATAGRAM` (`0x30`) data plane onto an allocation-free in-place Short Header engine with native Linux `UDP_GSO` / `UDP_GRO` (26B wire overhead), while `-quic-cc cubic` stays on `quic-go`'s built-in RFC 9221 datagram pump + Cubic congestion control.
- **Transport Fallback & Compatibility**: `-cover auto` falls back seamlessly from QUIC v1 to standard TLS 1.3 TCP (`-reality`) when UDP is restricted or unavailable; legacy `-cover webrtc` / `-cover raw` remain available for diagnostics.

## 2. Heterogeneous Multi-Rail Transport

- **Kernel TLS 1.3 TCP Rail (`-reality-listen` / `-reality`)**: Runs over the native OS TCP stack without root privileges using standard TLS 1.3 (`X25519MLKEM768`) + Exporter-bound Ed25519 auth; unauthenticated clients splice transparently to `-reality-fallback`. Operates standalone when UDP is unavailable or concurrently alongside QUIC UDP lanes (`-tcp-rail auto|always`).
- **Fake-TCP Engine**: Built-in synthetic TCP rail featuring SYN-ISN AES-Feistel epoch authentication, RFC 5961 blind-RST defense, and TLS 1.3 ApplicationData GSO/GRO coalescing and reassembly.

## 3. Shannon-Lean Disjoint-Stripe RLNC & SIMD Data Plane

- **Dual-Track Disjoint-Stripe RLNC + HARQ**: Separates latency-sensitive interactive traffic (fast track) from bulk throughput (64-packet L2-resident disjoint stripes). Bulk body stripes use Shannon-tight rateless first-shot sizing paired with continuous binomial receiver-driven HARQ and adaptive cross-lane skew grace (`rttSpread` + learned loss-free `rxSpan`), keeping wire consumption within a few percent of pure ARQ while eliminating multi-RTT head-of-line stalls.
- **Native SIMD GF(2⁸) Kernels**: Hand-written 4-way vectorized assembly using AVX2/SSSE3 (`VPSHUFB`/`PSHUFB`) on `amd64` and NEON (`VTBL`) on `arm64`, with a portable generic fallback.
- **Low-Latency Packet I/O**: Supports multi-packet GSO (`UDP_SEGMENT`, 8-packet burst decorrelation), kernel `UDP_GRO` super-datagram splitting, `sendmmsg`, RTT-decayed SRPT interactive stream preemption, and 0-RTT dual-lane speculative first-flight racing.

## 4. Adaptive Congestion Control v3

- **Forward One-Way Queuing Delay (OWD)**: `FrameAck` carries monotonic microsecond receiver timestamps to isolate forward queuing delay independently of reverse-path congestion.
- **Loss, `MinLoss` & Multi-Path Conservation**: Combines sliding-window median/MAD loss dispersion (`lossWindow`), a 15-second windowed `MinLoss` filter (symmetrical to BBR `MinRTT`) that separates baseline random loss from self-induced overdrive, `≥320 ms` smoothed aggregate bandwidth conservation, pairwise OWD covariance for shared-bottleneck detection, and native DF-bit DPLPMTUD.
- **Passive Drop-Window Avoidance**: Tracks exact per-length SACK outcomes across 48×32B buckets with KL-divergence testing and bidirectional sync, automatically applying Pad-Up or Split-Down to handle ISP packet-length anomalies.
- **Online `QoSProfiler`**: Learns stateful per-5-tuple throttling thresholds online and triggers Make-Before-Break hot-standby lane rotation at `0.80×` of the learned threshold.

## 5. Repository Layout

| Path | Description |
| :--- | :--- |
| `cmd/rill` | Server and SOCKS5 (`TCP CONNECT` + `UDP ASSOCIATE`) CLI entrypoint |
| `cmd/rill-client` | Standalone mixed SOCKS5 + HTTP/HTTPS client CLI entrypoint |
| `cmd/rill-sub` | Encrypted `RILLSUB1` subscription generator and HTTP(S) server |
| `cmd/rill-gui` | Desktop GUI / TTY / Daemon thin entrypoint (and Windows `.syso` resource) |
| `cmd/rill-android` | Pure-Go Android VPN core (gVisor L3 TUN, router, local control API) |
| `android` | Android Studio Kotlin + Jetpack Compose MD3 client project |
| `internal/rill` | Core transport engine (QUIC v1 / TLS 1.3 transport, PQ handshake, RLNC/SIMD, CC v3, TLS TCP rail) |
| `formal` | Tamarin composition proof, Z3 replay-window induction, TLA+ models, runner and results |
| `internal/gui` | Native Gio desktop GUI, OS tray/sysproxy/autostart/daemon, and interactive TTY menu |
| `scripts` | Monorepo Git sparse-checkout helper script |
| `build/macos` | Universal macOS `Rill.app` bundle manifest (`Info.plist`) & DMG builder |
| `build/linux` | Linux `amd64`/`arm64` native Gio GUI cross-build script |
| `build/tools` | Cross-platform icon renderer (`gen_icon.m`) and Windows `.ico`/`.syso` generator (`gen_win_res.go`) |
| `deploy/systemd` | Hardened Linux `systemd` service unit |
| `deploy/macos` | macOS `launchctl` CLI launcher script |
| `docs` | Bilingual documentation (`en/`, `zh-CN/`) and README banner assets (`assets/`) |
