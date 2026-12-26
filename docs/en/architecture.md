# Architecture

[简体中文](../zh-CN/architecture.md) · **English**

## 1. Wire Mimicry & Post-Quantum Authentication

- **RFC 9001 Chrome QUIC v1 Initial (`-cover mimic`)**: The 1-RTT session handshake emits standard 2×1250B QUIC v1 Initial packets decryptable with the public RFC 9001 Initial salt into a structurally valid TLS 1.3 ClientHello (GREASE, SNI, ALPN `h3`, `0x11ec` `X25519MLKEM768`, `0xfe0d` ECH, `0x0039` QUIC Transport Parameters).
- **Hybrid Post-Quantum Key Schedule**: Session master keys combine Static-Static X25519, Ephemeral X25519, and **ML-KEM-768 (FIPS 203)** with mutual Ed25519 signatures, eliminating offline password-guessing surfaces and supporting `MultiIdentity` per-user isolation.
- **Sibling Lanes & Data Plane**: Additional UDP lanes and proactive rotations attach via Chrome 0-RTT PSK Initials; steady-state data runs over zero-overhead RFC 9001 1-RTT Short Headers with a constant 8-byte DCID per lane.
- **Fallback Covers & Probing Defense**: Supports `-cover webrtc` (DTLS 1.2 + SRTP/RTP) and `-cover auto` (`mimic -> webrtc -> raw -> REALITY TCP`). Unauthenticated probes are transparently forwarded to `-fallback` under strict RFC 9000 3× anti-amplification limits and `≥8B` backend SCID validation; `-probe-site` automatically mirrors the fallback origin's handshake profile at startup.

## 2. Heterogeneous Multi-Rail Transport

- **Kernel TLS 1.3 REALITY TCP (`-reality-listen` / `-reality`)**: Runs over the native OS TCP stack without root privileges using a Chrome TLS 1.3 REALITY handshake; unauthenticated clients splice transparently to `-reality-fallback`. Operates standalone when UDP is blocked or concurrently alongside UDP lanes (`-tcp-rail auto|always`).
- **Fake-TCP Engine**: Built-in synthetic TCP rail featuring SYN-ISN time-window HMAC authentication, RFC 5961 blind-RST defense, and TLS 1.3 ApplicationData GSO/GRO coalescing and reassembly.

## 3. Disjoint-Stripe RLNC & SIMD Data Plane

- **Dual-Track Sliding-Window RLNC**: Separates latency-sensitive interactive traffic (8-packet fast track) from bulk throughput (32-packet main track) with disjoint-stripe generation coding and Coded-ARQ fresh linear-combination repairs.
- **Native SIMD GF(2⁸) Kernels**: Hand-written 4-way vectorized assembly using AVX2/SSSE3 (`VPSHUFB`/`PSHUFB`) on `amd64` and NEON (`VTBL`) on `arm64`, with a portable generic fallback.
- **Low-Latency Packet I/O**: Supports multi-packet GSO (`UDP_SEGMENT`, 8-packet burst decorrelation), `sendmmsg`, `SO_TXTIME` pacing, RTT-decayed SRPT interactive stream preemption, and 0-RTT dual-lane speculative first-flight racing.

## 4. Adaptive Congestion Control v3

- **Forward One-Way Queuing Delay (OWD)**: `FrameAck` carries monotonic microsecond receiver timestamps to isolate forward queuing delay independently of reverse-path congestion.
- **Loss & Bottleneck Modeling**: Combines burst-loss variance (`Mood`), adaptive random-loss compensation (up to 65%), pairwise OWD covariance for shared-bottleneck detection, verified-MTU protection against PMTU blackholes, and a 30-second aggregate bandwidth filter.
- **Passive Drop-Window Avoidance**: Tracks exact per-length SACK outcomes across 48×32B buckets with KL-divergence testing and bidirectional sync, automatically applying Pad-Up or Split-Down to bypass ISP packet-length blackholes.
- **Online `QoSProfiler`**: Learns stateful per-5-tuple throttling thresholds online and triggers Make-Before-Break hot-standby lane rotation at `0.80×` of the learned threshold.

## 5. Repository Layout

| Path | Description |
| :--- | :--- |
| `cmd/rill` | Server and SOCKS5 (`TCP CONNECT` + `UDP ASSOCIATE`) CLI entrypoint |
| `cmd/rill-client` | Standalone mixed SOCKS5 + HTTP/HTTPS client CLI entrypoint |
| `cmd/rill-gui` | Desktop GUI / TTY / Daemon thin entrypoint (and Windows `.syso` resource) |
| `internal/rill` | Core transport engine (wire mimicry, PQ handshake, RLNC/SIMD, CC v3, REALITY/Fake-TCP) |
| `internal/gui` | Native Gio desktop GUI, OS tray/sysproxy/autostart/daemon, and interactive TTY menu |
| `build/macos` | Universal macOS `Rill.app` bundle manifest (`Info.plist`) & DMG builder |
| `build/linux` | Linux `amd64`/`arm64` native Gio GUI cross-build script |
| `build/tools` | Cross-platform icon renderer (`gen_icon.m`) and Windows `.ico`/`.syso` generator (`gen_win_res.go`) |
| `deploy/systemd` | Hardened Linux `systemd` service unit |
| `deploy/macos` | macOS `launchctl` CLI launcher script |
| `docs` | Bilingual documentation (`en/`, `zh-CN/`) and README banner assets (`assets/`) |
