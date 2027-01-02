# Benchmarks

[简体中文](../zh-CN/benchmarks.md) · **English**

## Test Environment

| Node Role | Hardware & Kernel | Measured Link Characteristics | Protocol & Test Configuration |
| :--- | :--- | :--- | :--- |
| Quanzhou China Telecom (Client) | 2 vCPU x86-64, 5941 MiB, Debian 11 · Linux 5.10 | Dual stack, 2027-01-02 21:15–21:55 (UTC+8, evening peak), UDP buffer limits 208 KiB | Randomized within each site, SOCKS5 → HTTP/1.1 loopback origin, SHA-256 |
| US West Oracle Node | 2 vCPU arm64, 11925 MiB, Ubuntu 24.04 · Linux 7.0 | Dual stack, UDP buffer limits 8 MiB | 5-way + bidirectional random loss over IPv4 |
| France Node | 1 vCPU x86-64, 967 MiB, Debian 13 · Linux 6.12 | Dual stack, UDP buffer limits 8 MiB | 5-way |
| Hong Kong Asymmetric Node | 2 vCPU x86-64, 7941 MiB, Ubuntu 24.04 · Linux 6.8 | Asymmetric dual stack, UDP buffer limits 8 MiB | 5-way |
| India Oracle Node | 2 vCPU arm64, 11924 MiB, Ubuntu 26.04 · Linux 7.0 | IPv4, UDP buffer limits 8 MiB | IPv4 pair, Rill/4 UDP 8443, Hy2 UDP 443 |
| RackNerd US West Node | 1 vCPU x86-64, 976 MiB, Debian 11 · Linux 5.10 | IPv4, UDP buffer limits 32 MiB | IPv4 pair |

| Protocol | Parameters |
| :--- | :--- |
| Rill/4 | HTTP/3 MASQUE (RFC 9298) + Fast1RTT + TLS 1.3 (`X25519MLKEM768`, 2-tier ECDSA P-256 CA+Leaf verification), UDP only, no FEC, racing off · `-cover masque -tls-cert/-tls-key + -ca -web-root /var/www/rill-cover -quic-cc rill -stealth standard -handshake-split bwr -sni qz-v4.test -mbps 1000 -no-racing` · Client `-lanes 8 -initial 80 -fast-open -tcp-rail off` |
| Hysteria2 (`v2.14.0`) | Salamander, `fastOpen: true`, 100 Mbps up / 500 Mbps down, stream / connection windows 26,843,545 / 67,108,864 B, 29 ports (30 s), fixed port in India |
| Workload | 5 s startup wait, SHAKE256 payload, 64 KiB gap / timeout 0.5 s / 20 s, other groups 1 s / 90 s, simultaneous four-stream start |
| Measurement | Medians of verified groups, wall time for four streams, equal-weight geometric mean of four median rates, nftables IP TX + RX per endpoint, process CPU time, shared server CPU divided by session count |
| CSV | [Trials](../assets/rill4-trials.csv) · [Traffic and client CPU](../assets/rill4-traffic.csv) · [Server CPU](../assets/rill4-server.csv) · [Loss](../assets/rill4-loss.csv) · [RTT](../assets/rill4-rtt.csv) |

## US West Oracle ARM64 — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 0.90 | 0.68–1.34 | 0.197 s | Baseline | **+52.0%** |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.59 | 0.42–1.39 | 0.194 s | -34.2% | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 0.87 | 0.62–1.30 | **0.189 s** | -3.0% | **+47.4%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 0.83 | 0.50–1.25 | 0.196 s | -7.7% | **+40.2%** |
| Interactive `64 KiB × 6` | **`rill_dual`** | **6/6** | **0.91** | **0.89–1.31** | 0.191 s | **+0.8%** | **+53.2%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 57.15 | 53.70–64.03 | 0.190 s | Baseline | **+16.2%** |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 49.17 | 41.26–60.32 | 0.194 s | -14.0% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 160.94 | 92.87–168.68 | **0.185 s** | **+181.6%** | **+227.3%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 131.58 | 94.52–169.18 | 0.192 s | **+130.2%** | **+167.6%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **164.48** | **112.09–175.93** | 0.186 s | **+187.8%** | **+234.5%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 107.18 | 88.06–111.31 | **0.190 s** | Baseline | **+12.0%** |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 95.72 | 92.35–106.83 | 0.291 s | -10.7% | Baseline |
| 4-stream `4×8 MiB × 4` | **`rill_v4`** | **4/4** | **182.80** | **157.90–188.92** | 0.200 s | **+70.6%** | **+91.0%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 158.56 | 150.36–202.03 | 0.195 s | **+47.9%** | **+65.6%** |
| 4-stream `4×8 MiB × 4` | `rill_dual` | **4/4** | 177.56 | 134.95–185.35 | 0.202 s | **+65.7%** | **+85.5%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v4` | 3/3 | 10.39 | 9.97–10.40 | **0.000 s** | Baseline | **+8.4%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v6` | 1/3 | 9.59 | 9.59–9.59 | 0.389 s | -7.7% | Baseline |
| Single-stream Upload `16 MiB × 3` | `rill_v4` | **3/3** | 9.83 | 9.77–9.95 | **0.000 s** | -5.4% | **+2.5%** |
| Single-stream Upload `16 MiB × 3` | `rill_v6` | **3/3** | 9.60 | 9.38–9.74 | **0.000 s** | -7.6% | **+0.1%** |
| Single-stream Upload `16 MiB × 3` | **`rill_dual`** | **3/3** | **19.61** | **19.60–20.54** | **0.000 s** | **+88.8%** | **+104.6%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 15.47 / 12.78 | — | — | Baseline / -17.4% | +21.0% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **22.41** / **20.19** / **26.84** | — | — | **1.45×** / **1.31×** / **1.74×** | **1.75×** / **1.58×** / **2.10×** |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 352.71 MB | **377.79 MB (+24.9%)** | 70.81 MB | 448.60 MB (+27.2%, Baseline) | 890.97 MB | 17.52 s (69.9 MiB) | 18.71 s/sess (102.1 MiB, 2 sess) |
| `hy2_v6` | 319.16 MB | 383.45 MB (+26.8%) | **38.21 MB** | **421.66 MB (+32.1%, -6.0%)** | **568.73 MB** | **14.06 s (62.1 MiB)** | ↑ shared server |
| **`rill_v4`** | 352.71 MB | 385.88 MB (+27.6%) | 55.54 MB | **441.42 MB (+25.1%, -1.6%)** | **382.89 MB** | **7.76 s (53.4 MiB)** | **8.39 s/sess (-55.2%, 74.7 MiB, 3 sess)** |
| **`rill_v6`** | 352.71 MB | 393.34 MB (+30.1%) | 56.38 MB | 449.72 MB (+27.5%, +0.2%) | **385.82 MB** | **7.95 s (87.0 MiB)** | ↑ shared server |
| **`rill_dual`** | 352.71 MB | 384.22 MB (+27.1%) *(v4 68.1% / v6 31.9%)* | 55.08 MB | **439.29 MB (+24.5%, -2.1%)** | **385.13 MB** | **7.04 s (83.8 MiB)** | ↑ shared server |

## France Node (1 vCPU / 1 GiB) — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | **`hy2_v4`** | 6/6 | **0.96** | **0.57–2.18** | 0.217 s | Baseline | **+18.9%** |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.80 | 0.53–0.90 | 0.215 s | -15.9% | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 0.88 | 0.68–1.06 | 0.226 s | -7.8% | **+9.7%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 0.77 | 0.56–1.09 | 0.213 s | -19.8% | -4.7% |
| Interactive `64 KiB × 6` | `rill_dual` | **6/6** | 0.88 | 0.79–0.91 | **0.198 s** | -8.1% | **+9.3%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 50.30 | 47.85–63.70 | 0.221 s | Baseline | **+4.9%** |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 47.93 | 42.46–65.33 | 0.202 s | -4.7% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 133.30 | 86.72–136.34 | 0.218 s | **+165.0%** | **+178.1%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 130.44 | 88.98–148.81 | 0.214 s | **+159.3%** | **+172.1%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **145.06** | **112.16–179.35** | **0.197 s** | **+188.4%** | **+202.6%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 90.22 | 79.02–101.52 | 0.291 s | Baseline | -14.4% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 105.43 | 85.19–107.18 | 0.450 s | **+16.9%** | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 132.32 | 108.40–143.66 | 0.232 s | **+46.7%** | **+25.5%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 154.23 | 138.19–162.75 | **0.218 s** | **+70.9%** | **+46.3%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **157.56** | **145.61–165.57** | 0.230 s | **+74.6%** | **+49.4%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 10.52 | 10.40–12.26 | **0.000 s** | Baseline | **+19.5%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 1/3 | 8.81 | 8.81–8.81 | 1.023 s | -16.3% | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 10.47 | 10.25–10.62 | **0.000 s** | -0.5% | **+18.9%** |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 10.11 | 9.35–13.34 | **0.000 s** | -3.9% | **+14.8%** |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **19.46** | **19.23–24.39** | **0.000 s** | **+85.0%** | **+121.0%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 14.61 / 13.75 | — | — | Baseline / -5.9% | +6.3% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **20.08** / **19.87** / **25.00** | — | — | **1.37×** / **1.36×** / **1.71×** | **1.46×** / **1.44×** / **1.82×** |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 327.55 MB | 389.64 MB (+28.9%) | 39.45 MB | 429.09 MB (+31.0%, Baseline) | 543.93 MB | 9.09 s (87.0 MiB) | 8.21 s/sess (74.6 MiB, 2 sess) |
| `hy2_v6` | 310.77 MB | 387.38 MB (+28.1%) | **27.84 MB** | **415.22 MB (+33.6%, -3.2%)** | **503.24 MB** | 9.32 s (67.1 MiB) | ↑ shared server |
| **`rill_v4`** | 327.55 MB | 382.57 MB (+26.5%) | 28.18 MB | **410.75 MB (+25.4%, -4.3%)** | **350.12 MB** | **6.96 s (82.1 MiB)** | **6.41 s/sess (-22.0%, 140.6 MiB, 3 sess)** |
| **`rill_v6`** | 327.55 MB | **375.60 MB (+24.2%)** | 29.83 MB | **405.44 MB (+23.8%, -5.5%)** | **356.01 MB** | **6.72 s (87.1 MiB)** | ↑ shared server |
| **`rill_dual`** | 327.55 MB | 377.88 MB (+25.0%) *(v4 50.4% / v6 49.6%)* | 28.63 MB | **406.51 MB (+24.1%, -5.3%)** | **353.90 MB** | **6.34 s (83.3 MiB)** | ↑ shared server |

## Hong Kong Asymmetric Dual-Stack — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 1.72 | 0.83–2.06 | 0.083 s | Baseline | **+123.6%** |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.77 | 0.72–1.52 | 0.343 s | -55.3% | Baseline |
| Interactive `64 KiB × 6` | **`rill_v4`** | **6/6** | **2.01** | **1.48–2.74** | 0.081 s | **+17.3%** | **+162.4%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 0.61 | 0.48–0.76 | 0.340 s | -64.2% | -20.0% |
| Interactive `64 KiB × 6` | `rill_dual` | **6/6** | 1.91 | 1.46–2.12 | **0.079 s** | **+11.1%** | **+148.5%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 58.67 | 52.12–82.64 | **0.082 s** | Baseline | **+66.1%** |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 35.32 | 26.30–39.96 | 0.343 s | -39.8% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 77.18 | 63.71–151.42 | 0.121 s | **+31.5%** | **+118.5%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 77.02 | 65.76–89.29 | 0.339 s | **+31.3%** | **+118.1%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **140.96** | **106.62–215.97** | **0.082 s** | **+140.2%** | **+299.1%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 129.82 | 85.47–151.64 | 0.139 s | Baseline | **+112.7%** |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 61.04 | 49.32–70.98 | 0.703 s | -53.0% | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 164.96 | 127.24–197.64 | 0.122 s | **+27.1%** | **+170.2%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 89.51 | 77.85–113.40 | 0.512 s | -31.0% | **+46.6%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **174.83** | **167.72–213.91** | **0.113 s** | **+34.7%** | **+186.4%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 11.49 | 10.73–11.49 | **0.000 s** | Baseline | — |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 0/3 | — | — | — | — | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 10.04 | 9.99–10.33 | **0.000 s** | -12.6% | — |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 9.68 | 1.10–9.85 | **0.000 s** | -15.7% | — |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **20.00** | **19.31–21.86** | **0.000 s** | **+74.2%** | — |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 15/18 | 19.69 / — | — | — | Baseline / — | — / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **22.53** / **14.23** / **31.14** | — | — | **1.14×** / 0.72× / **1.58×** | — / — / — |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 327.55 MB | 603.49 MB (+99.6%) | 45.74 MB | 649.23 MB (+98.2%, Baseline) | 569.28 MB | 12.76 s (42.2 MiB) | 19.75 s/sess (51.3 MiB, 2 sess) |
| `hy2_v6` | 302.38 MB | 388.81 MB (+28.6%) | 36.69 MB | **425.50 MB (+40.7%, -34.5%)** | 1044.50 MB | 16.42 s (74.7 MiB) | ↑ shared server |
| **`rill_v4`** | 327.55 MB | 578.78 MB (+91.4%) | **29.25 MB** | **608.03 MB (+85.6%, -6.3%)** | **361.72 MB** | **9.78 s (29.0 MiB)** | **17.26 s/sess (-12.6%, 46.0 MiB, 3 sess)** |
| **`rill_v6`** | 327.55 MB | 386.47 MB (+27.8%) | 29.47 MB | **415.94 MB (+27.0%, -35.9%)** | **358.74 MB** | **9.23 s (30.3 MiB)** | ↑ shared server |
| **`rill_dual`** | 327.55 MB | **380.03 MB (+25.7%)** *(v4 22.1% / v6 77.9%)* | 29.73 MB | **409.76 MB (+25.1%, -36.9%)** | **354.69 MB** | **7.85 s (29.3 MiB)** | ↑ shared server |

## India Oracle ARM64 — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | Rill/4 | **8/8** | 0.45 | 0.30–0.62 | 0.417 s | -2.5% (0.97×) |
| Interactive `64 KiB × 8` | **Hysteria v2.14.0** | 8/8 | **0.46** | **0.43–0.69** | **0.382 s** | Baseline |
| Single-stream `32 MiB × 5` | **Rill/4** | **5/5** | **81.90** | **53.36–95.16** | 0.386 s | **+215.7% (3.16×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 25.95 | 23.03–31.61 | **0.381 s** | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/4** | **4/4** | **107.09** | **83.55–118.49** | **0.385 s** | **+88.7% (1.89×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.0 | 4/4 | 56.75 | 55.70–66.51 | 0.386 s | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/4 | **3/3** | 9.59 | 9.43–10.12 | **0.000 s** | -9.7% (0.90×) |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.63** | **10.35–10.92** | **0.000 s** | Baseline |
| 4-Metric GeoMean | **Rill/4** | **20/20** | — | — | — | **+51.3% (1.51×)** |

| Protocol | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. Hy2) | Client Total Wire (vs. Hy2) | Server CPU (RSS) | Client CPU (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rill/4** | 327.68 MB | 382.33 MB (+26.4%) | **28.83 MB** | **411.16 MB (+25.5%, -0.8%)** | **350.57 MB (-29.1%)** | **7.80 s (-49.5%, 96.0 MiB)** | **6.07 s (-45.1%, 88.8 MiB)** |
| Hysteria v2.14.0 | 327.68 MB | **370.61 MB (+22.5%)** | 44.00 MB | 414.61 MB (+26.5%, Baseline) | 494.16 MB (Baseline) | 15.46 s (55.1 MiB) | 11.06 s (79.5 MiB) |

## RackNerd US West (1 vCPU / 1 GiB) — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | **Rill/4** | **8/8** | **1.34** | **0.90–1.45** | 0.182 s | **+22.4% (1.22×)** |
| Interactive `64 KiB × 8` | Hysteria v2.14.0 | 8/8 | 1.09 | 0.76–1.63 | **0.164 s** | Baseline |
| Single-stream `32 MiB × 5` | **Rill/4** | **5/5** | **111.94** | **87.58–167.54** | **0.179 s** | **+97.0% (1.97×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 56.83 | 47.77–71.91 | 0.184 s | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/4** | **4/4** | **120.83** | **104.04–125.36** | 0.213 s | **+30.2% (1.30×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.0 | 4/4 | 92.80 | 73.63–128.56 | **0.205 s** | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/4 | **3/3** | 9.67 | 9.46–10.26 | **0.000 s** | -7.6% (0.92×) |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.46** | **10.39–11.69** | **0.000 s** | Baseline |
| 4-Metric GeoMean | **Rill/4** | **20/20** | — | — | — | **+30.5% (1.31×)** |

| Protocol | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. Hy2) | Client Total Wire (vs. Hy2) | Server CPU (RSS) | Client CPU (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rill/4** | 327.68 MB | **358.93 MB (+18.6%)** | **28.57 MB** | **387.50 MB (+18.3%, -34.8%)** | **353.05 MB (-37.2%)** | **8.41 s (-34.9%, 79.5 MiB)** | **6.92 s (-50.0%, 70.9 MiB)** |
| Hysteria v2.14.0 | 327.68 MB | 547.91 MB (+81.1%) | 45.99 MB | 593.90 MB (+81.2%, Baseline) | 562.26 MB (Baseline) | 12.91 s (71.1 MiB) | 13.85 s (108.0 MiB) |

## US West Oracle ARM64 — Controlled Bidirectional Random Packet Loss (IPv4)

| Parameter | Configuration |
| :--- | :--- |
| Path & Baseline | Quanzhou Telecom → US West Oracle ARM64 (IPv4), 300 × 1,204 B UDP echo, 5 ms gap, 600 ms timeout, RTT `192.6 ms`, 252/300 |
| Loss Injection | Both nftables `input` chains, independent per-packet drops, `numgen random mod 1000 < P`, cold start per level |
| Empirical `nft` Drop | `+0%` DL 0.00% / UL 0.00% · `+10%` DL 10.01%–10.04% / UL 9.87%–9.97% · `+20%` DL 20.04%–20.19% / UL 20.05%–20.29% · `+30%` DL 29.83%–30.08% / UL 29.72%–29.83% |
| Protocols | Rill/4 (8 UDP lanes) vs. Hysteria v2.14.0 (Salamander, 29 ports) |

| Injected Loss | Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` | Interactive `64 KiB × 5` | Rill/4 | **5/5** | 0.90 | 0.65–1.27 | 0.203 s | -1.0% (0.99×) |
| `+0%` | Interactive `64 KiB × 5` | **Hysteria v2.14.0** | 5/5 | **0.91** | **0.87–1.36** | **0.194 s** | Baseline |
| `+0%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **159.93** | **91.46–181.08** | **0.190 s** | **+167.2% (2.67×)** |
| `+0%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 59.85 | 34.10–64.57 | 0.204 s | Baseline |
| `+0%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **165.77** | **162.92–181.47** | **0.190 s** | **+103.9% (2.04×)** |
| `+0%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 81.32 | 72.25–86.85 | 0.211 s | Baseline |
| `+0%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 11.31 | 9.17–11.92 | **0.000 s** | -2.4% (0.98×) |
| `+0%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **11.59** | **11.21–16.85** | **0.000 s** | Baseline |
| `+10%` | Interactive `64 KiB × 5` | **Rill/4** | **5/5** | **0.65** | **0.50–0.86** | **0.187 s** | **+89.0% (1.89×)** |
| `+10%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.34 | 0.26–0.43 | 0.438 s | Baseline |
| `+10%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **122.77** | **79.22–151.23** | **0.186 s** | **+213.0% (3.13×)** |
| `+10%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 39.23 | 27.66–39.76 | 0.382 s | Baseline |
| `+10%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **147.61** | **146.06–155.81** | **0.189 s** | **+109.0% (2.09×)** |
| `+10%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 70.62 | 63.87–74.25 | 0.414 s | Baseline |
| `+10%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 8.28 | 7.93–8.98 | **0.000 s** | -10.7% (0.89×) |
| `+10%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **9.27** | **9.25–9.86** | **0.000 s** | Baseline |
| `+20%` | Interactive `64 KiB × 5` | **Rill/4** | **5/5** | **0.41** | **0.27–0.62** | **0.400 s** | **+14.1% (1.14×)** |
| `+20%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.36 | 0.27–0.81 | 0.413 s | Baseline |
| `+20%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **72.72** | **65.49–103.61** | 0.624 s | **+159.1% (2.59×)** |
| `+20%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 28.07 | 24.50–35.03 | **0.421 s** | Baseline |
| `+20%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **101.36** | **93.66–103.39** | **0.584 s** | **+75.6% (1.76×)** |
| `+20%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 57.74 | 53.27–60.89 | 0.612 s | Baseline |
| `+20%` | Upload `4 MiB × 3` | **Rill/4** | **3/3** | **7.53** | **7.39–8.19** | **0.000 s** | **+18.9% (1.19×)** |
| `+20%` | Upload `4 MiB × 3` | Hysteria v2.14.0 | 3/3 | 6.33 | 5.83–8.16 | **0.000 s** | Baseline |
| `+30%` | Interactive `64 KiB × 5` | **Rill/4** | **5/5** | **0.41** | **0.30–0.62** | **0.196 s** | **+5.7% (1.06×)** |
| `+30%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.39 | 0.28–0.42 | 0.634 s | Baseline |
| `+30%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **73.53** | **36.69–80.74** | 0.592 s | **+236.1% (3.36×)** |
| `+30%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 21.88 | 15.42–31.06 | **0.449 s** | Baseline |
| `+30%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **93.11** | **92.29–96.40** | **0.394 s** | **+111.1% (2.11×)** |
| `+30%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 44.11 | 43.96–46.65 | 0.632 s | Baseline |
| `+30%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 5.46 | 5.20–6.00 | **0.000 s** | -11.7% (0.88×) |
| `+30%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **6.19** | **4.31–6.77** | **0.000 s** | Baseline |

| Injected Loss | 4-Metric GeoMean | Server Total Wire (Rill/4 vs. Hy2) | Client Total Wire (Rill/4 vs. Hy2) | Server CPU (Rill/4 vs. Hy2) | Client CPU (Rill/4 vs. Hy2) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` | **1.51× (+51.5%)** | **265.15 vs. 284.23 MB (-6.7%)** | **228.42 vs. 273.44 MB (-16.5%)** | **4.02 vs. 10.51 s (-61.8%)** | **3.43 vs. 7.08 s (-51.6%)** |
| `+10%` | **1.82× (+82.3%)** | **288.73 vs. 308.17 MB (-6.3%)** | **252.83 vs. 317.64 MB (-20.4%)** | **5.08 vs. 11.61 s (-56.2%)** | **3.88 vs. 7.85 s (-50.6%)** |
| `+20%` | **1.58× (+57.6%)** | **330.84 vs. 340.41 MB (-2.8%)** | **286.73 vs. 366.08 MB (-21.7%)** | **6.81 vs. 13.26 s (-48.6%)** | **4.57 vs. 8.48 s (-46.1%)** |
| `+30%` | **1.60× (+60.4%)** | **379.98 vs. 391.28 MB (-2.9%)** | **331.13 vs. 429.25 MB (-22.9%)** | **8.68 vs. 14.42 s (-39.8%)** | **5.61 vs. 9.57 s (-41.4%)** |
