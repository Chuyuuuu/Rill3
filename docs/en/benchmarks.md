# Benchmarks

[简体中文](../zh-CN/benchmarks.md) · **English**

## Test Environment

| Node Role | Hardware & Kernel | Measured Link Characteristics | Protocol & Test Configuration |
| :--- | :--- | :--- | :--- |
| Quanzhou China Telecom (Client) | 2 vCPU x86_64, Debian 11, Linux 5.10, 16 MiB buffers | Dual-stack; IPv4 & IPv6 uplinks independently capped at ~10 Mbps; downlink ~500 Mbps ceiling | Unified load generator; randomized interleaving; incompressible random streams via loopback `origin.py`; end-to-end SHA-256 verification; NIC-level `nftables` wire byte counters (`postrouting`/`prerouting` cross-checked byte-exact against `output`) |
| US West Oracle Node | 2 vCPU ARM64 Neoverse-N1, 11.9 GiB RAM, Ubuntu, Linux 7.0 | Dual-stack; IPv4/IPv6 RTT ~178–193 ms (ICMP disabled on OCI) | 5-way dual-stack + controlled loss: Rill/3 (`306205e` / `25af87c`, 8 lanes) vs. Hysteria v2.14.0 (full-strength, 29-port hopping) |
| France Node | 1 vCPU Xeon E5-2680 v4 (AVX2), 967 MiB RAM, Debian 13, Linux 6.12 | Dual-stack; IPv4 RTT 230–238 ms; IPv6 RTT 214–217 ms | 5-way dual-stack: Rill/3 (`306205e`, 8 lanes) vs. Hysteria v2.14.0 (full-strength, 29-port hopping) |
| Hong Kong Asymmetric Node | 2 vCPU EPYC 7513, 7.9 GiB RAM, Ubuntu, Linux 6.8, `fq` | Dual-stack; IPv4 RTT ~77–88 ms; IPv6 RTT ~324–342 ms | 5-way dual-stack: Rill/3 (`25af87c`, 8 lanes) vs. Hysteria v2.14.0 (full-strength, 29-port hopping) |
| India Oracle Node | 2 vCPU ARM64 Neoverse-N1, 11.9 GiB RAM, Ubuntu, Linux 7.0 | IPv4 only; RTT ~346–350 ms (ICMP disabled on OCI) | IPv4 2-way: Rill/3 (`306205e`, 8 lanes, UDP 8443) vs. Hysteria v2.14.0 (full-strength, single-port UDP 443) |
| RackNerd US West Node | 1 vCPU Xeon Gold 6152, 976 MiB RAM, Debian 11, Linux 5.10 | IPv4 only; RTT 169–171 ms (20% pre-test ICMP loss) | IPv4 2-way: Rill/3 (`306205e`, 8 lanes) vs. Hysteria v2.14.0 (full-strength, 29-port hopping) |

| Protocol | Parameters |
| :--- | :--- |
| Rill/3 (`306205e` / `25af87c`) | Standard QUIC v1 + TLS 1.3 (`X25519MLKEM768`) with RFC 9001 1-RTT fast path; `-cover quic -quic-cc rill -stealth standard -sni www.apple.com -lanes 8 -initial 80 -mbps 1000 -fast-open`, pure adaptive (no `-target-mbps`); `GOMEMLIMIT=180MiB` on 1 GiB nodes |
| Hysteria2 (`v2.14.0`, Full-Strength) | Salamander obfuscation, `fastOpen: true`, `up: 100 mbps / down: 500 mbps`, `quic: initStreamReceiveWindow/maxStreamReceiveWindow: 26843545, initConnReceiveWindow/maxConnReceiveWindow: 67108864` (both ends), 29-port hopping (`hopInterval: 30s`, single-port on India OCI) |

## US West Oracle ARM64 — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 1.13 | 0.64–1.37 | 0.194 s | Baseline | -18.0% |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 1.38 | 0.89–1.39 | 0.190 s | +21.9% | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 2.06 | 1.25–2.88 | 0.181 s | **+82.2%** | **+49.5%** |
| Interactive `64 KiB × 6` | **`rill_v6`** | **6/6** | **2.91** | **2.88–2.93** | **0.179 s** | **+157.4%** | **+111.1%** |
| Interactive `64 KiB × 6` | **`rill_dual`** | **6/6** | **2.84** | 1.30–2.85 | 0.183 s | **+150.9%** | **+105.8%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 32.61 | 28.00–76.36 | 0.401 s | Baseline | -55.1% |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 72.66 | 56.70–80.63 | **0.178 s** | +122.8% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 145.98 | 103.39–237.76 | 0.182 s | **+347.7%** | **+100.9%** |
| Single-stream `32 MiB × 5` | **`rill_v6`** | **5/5** | **233.78** | 101.20–**248.78** | **0.178 s** | **+616.9%** | **+221.8%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **201.90** | **110.38**–215.82 | 0.179 s | **+519.2%** | **+177.9%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 116.12 | 90.65–132.34 | 0.199 s | Baseline | -8.3% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 126.63 | 112.86–140.62 | 0.289 s | +9.1% | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 247.58 | 240.16–**282.67** | 0.188 s | **+113.2%** | **+95.5%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 231.96 | 217.00–272.14 | **0.186 s** | **+99.8%** | **+83.2%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **264.83** | **259.54**–282.61 | 0.187 s | **+128.1%** | **+109.1%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v4` | 3/3 | 9.85 | 9.72–9.88 | **0.000 s** | Baseline | +3.5% |
| Single-stream Upload `16 MiB × 3` | `hy2_v6` | 1/3 | 9.51 | 9.51–9.51 | 0.382 s | -3.4% | Baseline |
| Single-stream Upload `16 MiB × 3` | `rill_v4` | **3/3** | 9.49 | 9.44–9.65 | **0.000 s** | -3.6% | -0.2% |
| Single-stream Upload `16 MiB × 3` | `rill_v6` | **3/3** | 9.59 | 9.58–9.70 | **0.000 s** | -2.7% | +0.8% |
| Single-stream Upload `16 MiB × 3` | **`rill_dual`** | **3/3** | **19.76** | **18.71–19.94** | **0.000 s** | **+100.6%** | **+107.7%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 14.33 / 18.64 | — | — | Baseline / +30.1% | -23.1% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **29.00** / **35.08** / **41.62** | — | — | **2.02×** / **2.45×** / **2.90×** | **1.56×** / **1.88×** / **2.23×** |

| Mode | Goodput | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 352.71 MB | 384.18 MB (+27.1%) | 70.46 MB | 454.65 MB (+28.9%, Baseline) | 913.62 MB | 17.93 s (69.8 MiB) | 17.78 s/sess (102.3 MiB, 2 sess) |
| `hy2_v6` | 319.16 MB | 357.73 MB (+18.3%) | 36.92 MB | 394.65 MB (+23.7%, -13.2%) | 673.49 MB | 14.62 s (55.8 MiB) | ↑ shared server |
| **`rill_v4`** | **352.71 MB** | 391.64 MB (+29.5%) | **58.38 MB** | **450.02 MB (+27.6%, -1.0%)** | **413.26 MB** | **9.29 s (26.4 MiB)** | **10.78 s/sess (-39.4%, 55.1 MiB, 3 sess)** |
| **`rill_v6`** | **352.71 MB** | 386.36 MB (+27.8%) | **58.38 MB** | **444.74 MB (+26.1%, -2.2%)** | **419.06 MB** | **9.35 s (58.0 MiB)** | ↑ shared server |
| **`rill_dual`** | **352.71 MB** | **382.69 MB (+26.6%)** *(34.4% v4 / 65.6% v6)* | 59.46 MB | **442.15 MB (+25.4%, -2.7%)** | **419.58 MB** | **8.67 s (36.8 MiB)** | ↑ shared server |

## France Node (1 vCPU / 1 GiB) — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 0.96 | 0.79–1.27 | 0.212 s | Baseline | +5.7% |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.91 | 0.66–1.36 | 0.194 s | -5.4% | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 2.57 | 1.10–2.60 | 0.200 s | **+167.7%** | **+182.8%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 2.45 | **1.24**–2.66 | 0.190 s | **+154.7%** | **+169.1%** |
| Interactive `64 KiB × 6` | **`rill_dual`** | **6/6** | **2.85** | 1.16–**2.87** | **0.183 s** | **+197.0%** | **+213.9%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 50.51 | 45.48–68.25 | 0.224 s | Baseline | +4.3% |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 48.42 | 43.90–66.99 | 0.210 s | -4.1% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 176.43 | **104.18–270.37** | 0.198 s | **+249.3%** | **+264.3%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 181.37 | 90.05–193.22 | 0.191 s | **+259.1%** | **+274.5%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **188.83** | 83.51–238.23 | **0.183 s** | **+273.8%** | **+290.0%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 105.47 | 98.45–109.53 | 0.262 s | Baseline | -2.0% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 107.60 | 95.79–130.49 | 0.250 s | +2.0% | Baseline |
| 4-stream `4×8 MiB × 4` | **`rill_v4`** | **4/4** | **242.46** | **240.41–264.86** | **0.208 s** | **+129.9%** | **+125.3%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 207.27 | 191.09–222.10 | 0.217 s | **+96.5%** | **+92.6%** |
| 4-stream `4×8 MiB × 4` | `rill_dual` | **4/4** | 220.20 | 135.50–243.01 | 0.211 s | **+108.8%** | **+104.6%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 10.73 | 10.51–10.74 | **0.000 s** | Baseline | +19.6% |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 1/3 | 8.97 | 8.97–8.97 | 0.864 s | -16.4% | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 9.90 | 9.68–10.03 | **0.000 s** | -7.7% | +10.4% |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 9.64 | 9.26–10.73 | **0.000 s** | -10.2% | +7.5% |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **20.13** | **18.07–21.88** | **0.000 s** | **+87.6%** | **+124.4%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 15.31 / 14.35 | — | — | Baseline / -6.2% | +6.6% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **32.30** / **30.68** / **39.30** | — | — | **2.11×** / **2.01×** / **2.57×** | **2.25×** / **2.14×** / **2.74×** |

| Mode | Goodput | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 327.55 MB | 374.80 MB (+23.9%) | 38.15 MB | 412.95 MB (+26.1%, Baseline) | 553.82 MB | 9.49 s (87.7 MiB) | 7.98 s/sess (75.6 MiB, 2 sess) |
| `hy2_v6` | 310.77 MB | 377.02 MB (+24.7%) | 27.64 MB | 404.66 MB (+30.2%, -2.0%) | 445.75 MB | 9.30 s (88.4 MiB) | ↑ shared server |
| `rill_v4` | **327.55 MB** | 417.39 MB (+38.0%) | **31.23 MB** | 448.62 MB (+37.0%, +8.6%) | **391.30 MB** | **7.89 s (65.3 MiB)** | 8.15 s/sess (+2.1%, **35.8 MiB**, 3 sess) |
| `rill_v6` | **327.55 MB** | 406.75 MB (+34.5%) | 31.56 MB | 438.31 MB (+33.8%, +6.1%) | **384.41 MB** | **7.89 s (93.6 MiB)** | ↑ shared server |
| **`rill_dual`** | **327.55 MB** | 396.25 MB (+31.0%) *(38.8% v4 / 61.2% v6)* | 31.90 MB | **428.15 MB (+30.7%, +3.7%)** | **384.61 MB** | **7.28 s (87.4 MiB)** | ↑ shared server |

## Hong Kong Asymmetric Dual-Stack — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 2.03 | 1.02–**5.41** | 0.088 s | Baseline | +158.6% |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.78 | 0.51–0.79 | 0.335 s | -61.3% | Baseline |
| Interactive `64 KiB × 6` | **`rill_v4`** | **6/6** | **3.01** | 0.98–5.17 | **0.077 s** | **+48.2%** | **+283.3%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 1.58 | 0.75–1.59 | 0.328 s | -22.4% | **+100.8%** |
| Interactive `64 KiB × 6` | `rill_dual` | **6/6** | 2.68 | 0.93–4.75 | 0.078 s | **+32.3%** | **+242.1%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 72.81 | 66.78–87.86 | 0.082 s | Baseline | +74.3% |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 41.77 | 36.14–58.17 | 0.342 s | -42.6% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 75.38 | 63.38–116.04 | 0.079 s | **+3.5%** | **+80.5%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 123.81 | 74.05–144.28 | 0.324 s | **+70.0%** | **+196.4%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **160.43** | **91.02–208.87** | **0.078 s** | **+120.3%** | **+284.1%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 144.88 | 100.15–153.87 | 0.237 s | Baseline | +91.7% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 75.56 | 71.87–88.71 | 0.338 s | -47.8% | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 119.92 | 105.71–138.29 | **0.090 s** | -17.2% | **+58.7%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 125.92 | 106.94–150.94 | 0.334 s | -13.1% | **+66.6%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **180.00** | **139.10–207.51** | 0.127 s | **+24.2%** | **+138.2%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 9.30 | 9.25–10.06 | **0.000 s** | Baseline | +3.9% |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 1/3 | 8.95 | 8.95–8.95 | 0.668 s | -3.8% | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 7.65 | 6.79–7.85 | **0.000 s** | -17.7% | -14.5% |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 8.73 | 8.26–9.26 | **0.000 s** | -6.1% | -2.4% |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **19.03** | **17.79–19.56** | **0.000 s** | **+104.6%** | **+112.7%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 21.12 / 12.20 | — | — | Baseline / -42.2% | +73.1% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **21.36** / **21.52** / **34.85** | — | — | **1.01×** / **1.02×** / **1.65×** | **1.75×** / **1.76×** / **2.86×** |

| Mode | Goodput | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 327.55 MB | 551.20 MB (+82.3%) | 43.35 MB | 594.55 MB (+81.5%, Baseline) | 616.91 MB | 14.02 s (59.5 MiB) | 17.73 s/sess (64.6 MiB, 2 sess) |
| `hy2_v6` | 310.77 MB | 355.83 MB (+17.7%) | 27.10 MB | 382.93 MB (+23.2%, -35.6%) | 517.05 MB | 10.81 s (90.7 MiB) | ↑ shared server |
| **`rill_v4`** | **327.55 MB** | 545.44 MB (+80.4%) | 37.91 MB | **583.35 MB (+78.1%, -1.9%)** | **416.09 MB** | **10.74 s (24.6 MiB)** | **16.21 s/sess (-8.6%, 31.9 MiB, 3 sess)** |
| **`rill_v6`** | **327.55 MB** | 381.62 MB (+26.2%) | 33.56 MB | **415.18 MB (+26.8%, -30.2%)** | **390.44 MB** | **8.57 s (45.2 MiB)** | ↑ shared server |
| **`rill_dual`** | **327.55 MB** | 495.47 MB (+63.9%) *(21.8% v4 / 78.2% v6)* | 32.93 MB | **528.39 MB (+61.3%, -11.1%)** | **473.71 MB** | **9.18 s (66.3 MiB)** | ↑ shared server |

## India Oracle ARM64 — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | **Rill/3 (`306205e`)** | **8/8** | **1.40** | **0.69–1.51** | **0.350 s** | **+123.1% (2.23×)** |
| Interactive `64 KiB × 8` | Hysteria v2.14.0 | 8/8 | 0.63 | 0.41–0.63 | 0.418 s | Baseline |
| Single-stream `32 MiB × 5` | **Rill/3 (`306205e`)** | **5/5** | **115.21** | **61.30–151.22** | **0.346 s** | **+341.7% (4.42×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 26.08 | 21.23–28.79 | 0.418 s | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/3 (`306205e`)** | **4/4** | **157.49** | **148.06–163.16** | **0.376 s** | **+175.3% (2.75×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.0 | 4/4 | 57.21 | 56.36–59.63 | 0.627 s | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/3 (`306205e`) | **3/3** | 8.90 | 8.08–9.18 | **0.000 s** | -15.9% (0.84×) |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.58** | **9.99–11.47** | **0.000 s** | Baseline |
| 4-Metric GeoMean | **Rill/3 (`306205e`)** | **20/20** | — | — | — | **+118.6% (2.19×)** |

| Protocol | Goodput | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. Hy2) | Client Total Wire (vs. Hy2) | Server CPU (RSS) | Client CPU (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rill/3 (`306205e`)** | 327.68 MB | 378.10 MB (+25.0%) | **33.41 MB** | **411.51 MB (+25.6%, -1.8%)** | **391.18 MB (-17.7%)** | **9.87 s (-36.0%, 116.2 MiB)** | **7.92 s (-27.5%, 35.7 MiB)** |
| Hysteria v2.14.0 | 327.68 MB | 376.00 MB (+24.3%) | 42.94 MB | 418.94 MB (+27.8%, Baseline) | 475.49 MB (Baseline) | 15.43 s (67.1 MiB) | 10.93 s (86.1 MiB) |

## RackNerd US West (1 vCPU / 1 GiB) — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | **Rill/3 (`306205e`)** | **8/8** | **3.05** | **1.42–3.22** | **0.159 s** | **+37.2% (1.37×)** |
| Interactive `64 KiB × 8` | Hysteria v2.14.0 | 8/8 | 2.23 | 0.95–3.07 | 0.175 s | Baseline |
| Single-stream `32 MiB × 5` | **Rill/3 (`306205e`)** | **5/5** | **131.92** | **107.44–145.33** | **0.161 s** | **+106.6% (2.07×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 63.84 | 55.73–124.80 | 0.180 s | Baseline |
| 4-stream `4×8 MiB × 4` | Rill/3 (`306205e`) | **4/4** | 152.42 | **131.53**–164.01 | 0.224 s | -8.5% (0.91×) |
| 4-stream `4×8 MiB × 4` | **Hysteria v2.14.0** | 4/4 | **166.59** | 102.00–**181.17** | **0.189 s** | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/3 (`306205e`) | **3/3** | 9.91 | 9.81–10.06 | **0.000 s** | -7.8% (0.92×) |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.75** | **10.37–10.81** | 0.001 s | Baseline |
| 4-Metric GeoMean | **Rill/3 (`306205e`)** | **20/20** | — | — | — | **+24.3% (1.24×)** |

| Protocol | Goodput | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. Hy2) | Client Total Wire (vs. Hy2) | Server CPU (RSS) | Client CPU (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rill/3 (`306205e`)** | 327.68 MB | **378.28 MB (+25.0%)** | **30.50 MB** | **408.78 MB (+24.8%, -28.5%)** | **384.94 MB (-31.7%)** | **10.05 s (-12.3%, 117.1 MiB)** | **7.82 s (-44.4%, 22.3 MiB)** |
| Hysteria v2.14.0 | 327.68 MB | 530.09 MB (+75.2%) | 41.54 MB | 571.63 MB (+74.4%, Baseline) | 563.52 MB (Baseline) | 11.46 s (85.2 MiB) | 14.07 s (115.4 MiB) |

## US West Oracle ARM64 — Controlled Bidirectional Random Packet Loss (IPv4)

| Parameter | Configuration |
| :--- | :--- |
| Path & Baseline | Quanzhou Telecom → US West Oracle ARM64 (IPv4); pre-test 300×1204B UDP probe RTT `192.8 ms`, natural RTT loss `12.0%` (~6.0% one-way) |
| Loss Injection | Receiver-side `nftables` `input` hook (`numgen random mod 1000 < P`) on both ends (independent per-packet drop; GSO & `fq_codel` intact); cold client restart per tier |
| Empirical `nft` Drop | `+0%`: `0.00%`; `+10%`: DL `10.07–10.09%` / UL `10.01–10.23%`; `+20%`: DL `19.87–19.91%` / UL `20.10–20.15%`; `+30%`: DL `29.86–29.95%` / UL `29.65–29.97%` |
| Protocols | Rill/3 (`306205e`, 8 lanes, `-cover quic -quic-cc rill -stealth standard -sni www.apple.com -fast-open`, pure adaptive) vs. Hysteria v2.14.0 (Full-Strength: Salamander, 29-port hopping, `up: 100 / down: 500 mbps`, `fastOpen: true`, 25 MiB/64 MiB QUIC windows) |

| Injected Loss | Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` | Interactive `64 KiB × 5` | **Rill/3 (`306205e`)** | **5/5** | **2.83** | **1.27–2.84** | **0.183 s** | **+210.8% (3.11×)** |
| `+0%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.91 | 0.87–1.37 | 0.194 s | Baseline |
| `+0%` | Single-stream `32 MiB × 3` | **Rill/3 (`306205e`)** | **3/3** | **201.33** | **95.92–204.38** | **0.183 s** | **+287.9% (3.88×)** |
| `+0%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 51.91 | 45.31–86.84 | 0.193 s | Baseline |
| `+0%` | 4-stream `4×8 MiB × 3` | **Rill/3 (`306205e`)** | **3/3** | **253.31** | **183.03–270.10** | **0.188 s** | **+133.8% (2.34×)** |
| `+0%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 108.35 | 97.85–110.85 | 0.209 s | Baseline |
| `+0%` | Upload `4 MiB × 3` | Rill/3 (`306205e`) | **3/3** | 10.35 | 9.95–10.86 | **0.000 s** | -16.2% (0.84×) |
| `+0%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **12.35** | **11.32–12.42** | **0.000 s** | Baseline |
| `+10%` | Interactive `64 KiB × 5` | **Rill/3 (`306205e`)** | **5/5** | **1.27** | **1.23–2.86** | **0.185 s** | **+84.8% (1.85×)** |
| `+10%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.69 | 0.52–1.36 | 0.387 s | Baseline |
| `+10%` | Single-stream `32 MiB × 3` | **Rill/3 (`306205e`)** | **3/3** | **171.71** | **91.98–194.60** | **0.182 s** | **+434.5% (5.34×)** |
| `+10%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 32.13 | 31.30–37.35 | 0.203 s | Baseline |
| `+10%` | 4-stream `4×8 MiB × 3` | **Rill/3 (`306205e`)** | **3/3** | **190.00** | **185.18–196.76** | **0.196 s** | **+173.4% (2.73×)** |
| `+10%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 69.50 | 52.93–80.69 | 0.432 s | Baseline |
| `+10%` | Upload `4 MiB × 3` | Rill/3 (`306205e`) | **3/3** | 9.04 | 7.92–10.18 | **0.000 s** | -2.3% (0.98×) |
| `+10%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **9.26** | **8.51–11.48** | **0.000 s** | Baseline |
| `+20%` | Interactive `64 KiB × 5` | **Rill/3 (`306205e`)** | **5/5** | **2.63** | **1.21–2.87** | **0.190 s** | **+291.7% (3.92×)** |
| `+20%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.67 | 0.45–0.92 | 0.404 s | Baseline |
| `+20%` | Single-stream `32 MiB × 3` | **Rill/3 (`306205e`)** | **3/3** | **170.88** | **54.27–197.95** | **0.182 s** | **+517.4% (6.17×)** |
| `+20%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 27.68 | 26.95–28.13 | 0.402 s | Baseline |
| `+20%` | 4-stream `4×8 MiB × 3` | **Rill/3 (`306205e`)** | **3/3** | **203.06** | **164.62–206.62** | **0.195 s** | **+405.7% (5.06×)** |
| `+20%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 40.15 | 33.98–44.83 | 0.524 s | Baseline |
| `+20%` | Upload `4 MiB × 3` | Rill/3 (`306205e`) | **3/3** | 7.10 | **6.25**–7.70 | **0.000 s** | -6.0% (0.94×) |
| `+20%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **7.56** | 5.49–**7.76** | **0.000 s** | Baseline |
| `+30%` | Interactive `64 KiB × 5` | **Rill/3 (`306205e`)** | **5/5** | **2.72** | **0.79–2.83** | **0.192 s** | **+459.3% (5.59×)** |
| `+30%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.49 | 0.14–0.65 | 0.649 s | Baseline |
| `+30%` | Single-stream `32 MiB × 3` | **Rill/3 (`306205e`)** | **3/3** | **132.47** | **49.29–168.30** | **0.185 s** | **+535.8% (6.36×)** |
| `+30%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 20.84 | 20.82–21.38 | 0.666 s | Baseline |
| `+30%` | 4-stream `4×8 MiB × 3` | **Rill/3 (`306205e`)** | **3/3** | **182.56** | **163.31–185.88** | **0.202 s** | **+345.4% (4.45×)** |
| `+30%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 40.99 | 19.96–49.33 | 0.792 s | Baseline |
| `+30%` | Upload `4 MiB × 3` | **Rill/3 (`306205e`)** | **3/3** | **6.91** | **5.32–8.77** | **0.000 s** | **+10.4% (1.10×)** |
| `+30%` | Upload `4 MiB × 3` | Hysteria v2.14.0 | 3/3 | 6.26 | 3.60–7.58 | **0.000 s** | Baseline |

| Injected Loss | 4-Metric GeoMean | Server Total Wire (Rill/3 vs. Hy2) | Client Total Wire (Rill/3 vs. Hy2) | Server CPU (Rill/3 vs. Hy2) | Client CPU (Rill/3 vs. Hy2) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` | **2.20× (+120.4%)** | 277.10 vs. 268.63 MB (+3.2%) | **253.93 vs. 276.93 MB (-8.3%)** | **5.84 vs. 10.30 s (-43.3%)** | **4.31 vs. 7.50 s (-42.5%)** |
| `+10%` | **2.27× (+126.6%)** | 308.15 vs. 297.78 MB (+3.5%) | **283.47 vs. 309.81 MB (-8.5%)** | **8.15 vs. 12.54 s (-35.0%)** | **5.02 vs. 7.76 s (-35.3%)** |
| `+20%` | **3.27× (+227.4%)** | 350.38 vs. 332.34 MB (+5.4%) | **329.46 vs. 358.42 MB (-8.1%)** | **8.55 vs. 13.11 s (-34.8%)** | **6.10 vs. 8.52 s (-28.4%)** |
| `+30%` | **3.64× (+263.6%)** | 404.58 vs. 378.98 MB (+6.8%) | **371.66 vs. 402.45 MB (-7.7%)** | **10.12 vs. 13.71 s (-26.2%)** | **6.30 vs. 9.36 s (-32.7%)** |
