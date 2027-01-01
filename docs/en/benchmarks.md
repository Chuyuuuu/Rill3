# Benchmarks

[简体中文](../zh-CN/benchmarks.md) · **English**

## Test Environment

| Node Role | Hardware & Kernel | Measured Link Characteristics | Protocol & Test Configuration |
| :--- | :--- | :--- | :--- |
| Quanzhou China Telecom (Client) | 2 vCPU x86-64, 5941 MiB, Debian 11 · Linux 5.10 | Dual stack, 2027-01-01 (UTC+8), UDP buffer limits 208 KiB | Randomized within each site, SOCKS5 → HTTP/1.1 loopback origin, SHA-256 |
| US West Oracle Node | 2 vCPU arm64, 11925 MiB, Ubuntu 24.04 · Linux 7.0 | Dual stack, UDP buffer limits 8 MiB | 5-way + bidirectional random loss over IPv4 |
| France Node | 1 vCPU x86-64, 967 MiB, Debian 13 · Linux 6.12 | Dual stack, UDP buffer limits 8 MiB | 5-way |
| Hong Kong Asymmetric Node | 2 vCPU x86-64, 7941 MiB, Ubuntu 24.04 · Linux 6.8 | Asymmetric dual stack, UDP buffer limits 8 MiB | 5-way |
| India Oracle Node | 2 vCPU arm64, 11924 MiB, Ubuntu 26.04 · Linux 7.0 | IPv4, UDP buffer limits 8 MiB | IPv4 pair, Rill/4 UDP 8443, Hy2 UDP 443 |
| RackNerd US West Node | 1 vCPU x86-64, 976 MiB, Debian 11 · Linux 5.10 | IPv4, UDP buffer limits 32 MiB | IPv4 pair |

| Protocol | Parameters |
| :--- | :--- |
| Rill/4 | QUIC v1 + TLS 1.3 (REALITY / HTTP/3 MASQUE), UDP only, no FEC, racing off · `-cover reality -quic-cc rill -stealth standard -sni www.cloudflare.com -mbps 1000 -no-racing` · Client `-lanes 8 -initial 80 -fast-open -tcp-rail off` |
| Hysteria2 (`v2.14.0`) | Salamander, `fastOpen: true`, 100 Mbps up / 500 Mbps down, stream / connection windows 26,843,545 / 67,108,864 B, 29 ports (30 s), fixed port in India |
| Workload | 5 s startup wait, SHAKE256 payload, 64 KiB gap / timeout 0.5 s / 20 s, other groups 1 s / 90 s, simultaneous four-stream start |
| Measurement | Medians of verified groups, wall time for four streams, equal-weight geometric mean of four median rates, nftables IP TX + RX per endpoint, process CPU time, shared server CPU divided by session count |
| CSV | [Trials](../assets/rill4-trials.csv) · [Traffic and client CPU](../assets/rill4-traffic.csv) · [Server CPU](../assets/rill4-server.csv) · [Loss](../assets/rill4-loss.csv) · [RTT](../assets/rill4-rtt.csv) |

## US West Oracle ARM64 — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 1.16 | 0.54–1.46 | 0.197 s | Baseline | -15.9% |
| Interactive `64 KiB × 6` | **`hy2_v6`** | 6/6 | **1.37** | **0.67–2.84** | **0.191 s** | **+18.9%** | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 1.06 | 0.83–1.36 | 0.202 s | -8.0% | -22.6% |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 1.24 | 0.15–2.51 | 0.196 s | **+7.6%** | -9.5% |
| Interactive `64 KiB × 6` | `rill_dual` | **6/6** | 1.28 | 1.22–1.38 | 0.196 s | **+11.2%** | -6.4% |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 76.92 | 62.05–86.78 | 0.195 s | Baseline | **+2.2%** |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 75.29 | 61.15–82.53 | **0.183 s** | -2.1% | Baseline |
| Single-stream `32 MiB × 5` | **`rill_v4`** | **5/5** | **205.45** | **111.86–214.88** | 0.186 s | **+167.1%** | **+172.9%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 161.68 | 103.06–184.94 | 0.189 s | **+110.2%** | **+114.7%** |
| Single-stream `32 MiB × 5` | `rill_dual` | **5/5** | 162.75 | 124.01–208.18 | 0.190 s | **+111.6%** | **+116.2%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 157.11 | 143.04–174.33 | 0.190 s | Baseline | **+21.7%** |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 129.12 | 114.18–131.36 | 0.201 s | -17.8% | Baseline |
| 4-stream `4×8 MiB × 4` | **`rill_v4`** | **4/4** | **203.36** | **154.93–213.62** | **0.183 s** | **+29.4%** | **+57.5%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 200.88 | 198.29–203.87 | 0.189 s | **+27.9%** | **+55.6%** |
| 4-stream `4×8 MiB × 4` | `rill_dual` | **4/4** | 179.68 | 137.71–231.18 | 0.193 s | **+14.4%** | **+39.2%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v4` | 3/3 | 9.79 | 9.75–9.81 | **0.000 s** | Baseline | **+3.7%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v6` | 1/3 | 9.45 | 9.45–9.45 | 0.566 s | -3.6% | Baseline |
| Single-stream Upload `16 MiB × 3` | `rill_v4` | **3/3** | 9.50 | 9.29–9.71 | **0.000 s** | -3.0% | **+0.5%** |
| Single-stream Upload `16 MiB × 3` | `rill_v6` | **3/3** | 9.65 | 9.34–10.06 | **0.000 s** | -1.5% | **+2.2%** |
| Single-stream Upload `16 MiB × 3` | **`rill_dual`** | **3/3** | **20.50** | **20.20–20.82** | **0.000 s** | **+109.3%** | **+117.0%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 19.23 / 18.84 | — | — | Baseline / -2.0% | +2.0% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **25.48** / **24.98** / **29.62** | — | — | **1.33×** / **1.30×** / **1.54×** | **1.35×** / **1.33×** / **1.57×** |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 352.71 MB | 349.34 MB (+15.5%) | 69.39 MB | 418.73 MB (+18.7%, Baseline) | 916.43 MB | 16.51 s (69.1 MiB) | 16.59 s/sess (95.7 MiB, 2 sess) |
| `hy2_v6` | 319.16 MB | 354.60 MB (+17.3%) | **37.60 MB** | **392.20 MB (+22.9%, -6.3%)** | **567.72 MB** | **12.77 s (59.4 MiB)** | ↑ shared server |
| **`rill_v4`** | 352.71 MB | 347.39 MB (+14.9%) | 56.65 MB | **404.04 MB (+14.6%, -3.5%)** | **396.52 MB** | **7.64 s (75.8 MiB)** | **7.45 s/sess (-55.1%, 103.7 MiB, 3 sess)** |
| **`rill_v6`** | 352.71 MB | 351.84 MB (+16.4%) | 57.55 MB | **409.39 MB (+16.1%, -2.2%)** | **403.11 MB** | **7.63 s (67.7 MiB)** | ↑ shared server |
| **`rill_dual`** | 352.71 MB | **345.99 MB (+14.4%)** *(v4 72.8% / v6 27.2%)* | 55.74 MB | **401.73 MB (+13.9%, -4.1%)** | **392.47 MB** | **6.70 s (66.1 MiB)** | ↑ shared server |

## France Node (1 vCPU / 1 GiB) — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 0.96 | 0.73–1.14 | 0.231 s | Baseline | -8.8% |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 1.05 | 0.85–1.33 | **0.200 s** | **+9.7%** | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 0.88 | 0.68–1.15 | 0.240 s | -8.3% | -16.4% |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 1.15 | 0.59–1.18 | 0.215 s | **+19.4%** | **+8.9%** |
| Interactive `64 KiB × 6` | **`rill_dual`** | **6/6** | **1.20** | **0.60–1.31** | 0.211 s | **+24.6%** | **+13.6%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 53.27 | 37.39–65.41 | 0.218 s | Baseline | -20.4% |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 66.91 | 8.06–70.46 | 0.215 s | **+25.6%** | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 118.17 | 87.99–157.68 | 0.210 s | **+121.8%** | **+76.6%** |
| Single-stream `32 MiB × 5` | **`rill_v6`** | **5/5** | **178.93** | **87.85–197.20** | **0.198 s** | **+235.9%** | **+167.4%** |
| Single-stream `32 MiB × 5` | `rill_dual` | **5/5** | 155.93 | 104.33–204.46 | 0.209 s | **+192.7%** | **+133.0%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 115.14 | 104.55–141.60 | 0.252 s | Baseline | -13.5% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 133.10 | 116.45–143.05 | 0.237 s | **+15.6%** | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 152.60 | 111.08–167.48 | 0.253 s | **+32.5%** | **+14.6%** |
| 4-stream `4×8 MiB × 4` | **`rill_v6`** | **4/4** | **199.47** | **175.43–223.69** | **0.230 s** | **+73.3%** | **+49.9%** |
| 4-stream `4×8 MiB × 4` | `rill_dual` | **4/4** | 155.48 | 146.84–180.27 | 0.240 s | **+35.0%** | **+16.8%** |
| Single-stream Upload `8 MiB × 3` | **`hy2_v4`** | 3/3 | **10.81** | **10.55–11.88** | **0.000 s** | Baseline | **+18.0%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 1/3 | 9.16 | 9.16–9.16 | 0.447 s | -15.3% | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 9.35 | 8.45–10.09 | **0.000 s** | -13.5% | **+2.1%** |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 10.24 | 9.00–10.65 | **0.000 s** | -5.3% | **+11.8%** |
| Single-stream Upload `8 MiB × 3` | `rill_dual` | **3/3** | 9.62 | 8.36–10.11 | **0.000 s** | -11.0% | **+5.0%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 15.89 / 17.13 | — | — | Baseline / +7.8% | -7.2% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **19.64** / **25.46** / **23.00** | — | — | **1.24×** / **1.60×** / **1.45×** | **1.15×** / **1.49×** / **1.34×** |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 327.55 MB | 372.27 MB (+23.1%) | 39.23 MB | 411.50 MB (+25.6%, Baseline) | 537.05 MB | 8.62 s (78.4 MiB) | 7.50 s/sess (70.8 MiB, 2 sess) |
| `hy2_v6` | 310.77 MB | 359.52 MB (+18.9%) | **26.85 MB** | **386.37 MB (+24.3%, -6.1%)** | **500.75 MB** | 8.67 s (63.9 MiB) | ↑ shared server |
| **`rill_v4`** | 327.55 MB | 350.47 MB (+15.9%) | 29.21 MB | **379.68 MB (+15.9%, -7.7%)** | **356.28 MB** | **6.97 s (82.4 MiB)** | **6.68 s/sess (-10.8%, 126.7 MiB, 3 sess)** |
| **`rill_v6`** | 327.55 MB | **346.58 MB (+14.6%)** | 29.25 MB | **375.83 MB (+14.7%, -8.7%)** | **358.10 MB** | **6.31 s (69.7 MiB)** | ↑ shared server |
| **`rill_dual`** | 327.55 MB | 349.47 MB (+15.6%) *(v4 78.8% / v6 21.2%)* | 29.48 MB | **378.95 MB (+15.7%, -7.9%)** | **355.34 MB** | **6.89 s (82.9 MiB)** | ↑ shared server |

## Hong Kong Asymmetric Dual-Stack — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 1.39 | 0.91–2.97 | **0.081 s** | Baseline | **+84.1%** |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.76 | 0.50–0.79 | 0.335 s | -45.7% | Baseline |
| Interactive `64 KiB × 6` | **`rill_v4`** | **6/6** | **1.87** | **1.26–2.68** | 0.082 s | **+34.2%** | **+147.2%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 0.70 | 0.52–0.76 | 0.343 s | -49.3% | -6.6% |
| Interactive `64 KiB × 6` | `rill_dual` | **6/6** | 1.05 | 0.82–2.03 | 0.097 s | -24.4% | **+39.2%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 83.88 | 70.24–117.23 | **0.081 s** | Baseline | **+112.5%** |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 39.47 | 32.03–44.51 | 0.332 s | -53.0% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 134.97 | 71.24–163.19 | 0.082 s | **+60.9%** | **+242.0%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 89.42 | 74.60–113.52 | 0.335 s | **+6.6%** | **+126.6%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **206.12** | **124.03–239.85** | 0.186 s | **+145.7%** | **+422.3%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 129.87 | 114.67–144.24 | **0.091 s** | Baseline | **+65.5%** |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 78.49 | 65.53–94.58 | 0.532 s | -39.6% | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 165.15 | 145.20–179.27 | 0.096 s | **+27.2%** | **+110.4%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 104.91 | 93.90–131.08 | 0.346 s | -19.2% | **+33.7%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **233.34** | **179.22–258.13** | 0.131 s | **+79.7%** | **+197.3%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 10.97 | 10.68–11.19 | **0.000 s** | Baseline | — |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 0/3 | — | — | — | — | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 10.16 | 8.99–10.71 | **0.000 s** | -7.4% | — |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 8.90 | 8.66–11.90 | **0.000 s** | -18.9% | — |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **23.72** | **20.71–24.26** | **0.000 s** | **+116.2%** | — |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 15/18 | 20.19 / — | — | — | Baseline / — | — / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **25.50** / **15.58** / **33.09** | — | — | **1.26×** / 0.77× / **1.64×** | — / — / — |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 327.55 MB | 563.63 MB (+86.4%) | 45.93 MB | 609.55 MB (+86.1%, Baseline) | 578.89 MB | 12.95 s (68.5 MiB) | 18.59 s/sess (60.8 MiB, 2 sess) |
| `hy2_v6` | 302.38 MB | 361.94 MB (+19.7%) | 37.19 MB | **399.13 MB (+32.0%, -34.5%)** | 926.64 MB | 14.55 s (70.1 MiB) | ↑ shared server |
| **`rill_v4`** | 327.55 MB | 562.03 MB (+85.9%) | 30.16 MB | **592.19 MB (+80.8%, -2.8%)** | **375.18 MB** | **9.54 s (32.6 MiB)** | **15.90 s/sess (-14.5%, 42.1 MiB, 3 sess)** |
| **`rill_v6`** | 327.55 MB | **352.06 MB (+16.4%)** | 30.15 MB | **382.21 MB (+16.7%, -37.3%)** | **361.89 MB** | **7.87 s (31.9 MiB)** | ↑ shared server |
| **`rill_dual`** | 327.55 MB | 406.86 MB (+34.6%) *(v4 47.7% / v6 52.3%)* | **28.80 MB** | **435.66 MB (+33.0%, -28.5%)** | **361.72 MB** | **7.53 s (36.2 MiB)** | ↑ shared server |

## India Oracle ARM64 — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | Rill/4 | **8/8** | 0.54 | 0.33–0.65 | 0.400 s | -21.3% (0.79×) |
| Interactive `64 KiB × 8` | **Hysteria v2.14.0** | 8/8 | **0.68** | **0.46–1.36** | **0.384 s** | Baseline |
| Single-stream `32 MiB × 5` | **Rill/4** | **5/5** | **81.03** | **63.01–114.70** | 0.398 s | **+100.6% (2.01×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 40.39 | 39.75–47.78 | **0.384 s** | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/4** | **4/4** | **104.57** | **94.19–111.57** | 0.392 s | **+26.1% (1.26×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.0 | 4/4 | 82.93 | 69.80–91.98 | **0.389 s** | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/4 | **3/3** | 9.21 | 7.91–9.24 | **0.000 s** | -10.8% (0.89×) |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.32** | **10.21–10.96** | **0.000 s** | Baseline |
| 4-Metric GeoMean | **Rill/4** | **20/20** | — | — | — | **+15.5% (1.15×)** |

| Protocol | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. Hy2) | Client Total Wire (vs. Hy2) | Server CPU (RSS) | Client CPU (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rill/4** | 327.68 MB | **353.28 MB (+16.8%)** | **29.06 MB** | **382.34 MB (+16.7%, -4.9%)** | **357.56 MB (-29.0%)** | **7.12 s (-51.2%, 94.5 MiB)** | **5.89 s (-42.6%, 92.2 MiB)** |
| Hysteria v2.14.0 | 327.68 MB | 361.28 MB (+19.4%) | 40.73 MB | 402.01 MB (+22.7%, Baseline) | 503.81 MB (Baseline) | 14.58 s (55.6 MiB) | 10.27 s (73.8 MiB) |

## RackNerd US West (1 vCPU / 1 GiB) — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | Rill/4 | **8/8** | 1.48 | 1.35–2.82 | **0.169 s** | -4.7% (0.95×) |
| Interactive `64 KiB × 8` | **Hysteria v2.14.0** | 8/8 | **1.56** | **1.05–3.08** | **0.169 s** | Baseline |
| Single-stream `32 MiB × 5` | **Rill/4** | **5/5** | **102.35** | **97.00–126.15** | **0.173 s** | **+70.6% (1.71×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 60.00 | 50.06–75.55 | 0.189 s | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/4** | **4/4** | **110.83** | **96.63–127.17** | 0.262 s | **+16.7% (1.17×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.0 | 4/4 | 94.93 | 91.27–100.34 | **0.202 s** | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/4 | **3/3** | 10.04 | 10.00–10.39 | **0.000 s** | -4.6% (0.95×) |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.53** | **10.51–12.12** | **0.000 s** | Baseline |
| 4-Metric GeoMean | **Rill/4** | **20/20** | — | — | — | **+16.0% (1.16×)** |

| Protocol | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. Hy2) | Client Total Wire (vs. Hy2) | Server CPU (RSS) | Client CPU (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rill/4** | 327.68 MB | **338.77 MB (+12.0%)** | **28.47 MB** | **367.24 MB (+12.1%, -37.6%)** | **358.61 MB (-36.2%)** | **9.66 s (-23.0%, 57.5 MiB)** | **7.42 s (-55.6%, 61.2 MiB)** |
| Hysteria v2.14.0 | 327.68 MB | 542.71 MB (+79.4%) | 46.12 MB | 588.83 MB (+79.7%, Baseline) | 561.87 MB (Baseline) | 12.54 s (48.7 MiB) | 16.73 s (99.1 MiB) |

## US West Oracle ARM64 — Controlled Bidirectional Random Packet Loss (IPv4)

| Parameter | Configuration |
| :--- | :--- |
| Path & Baseline | Quanzhou Telecom → US West Oracle ARM64 (IPv4), 300 × 1,204 B UDP echo, 5 ms gap, 600 ms timeout, RTT `200.1 ms`, 278/300 |
| Loss Injection | Both nftables `input` chains, independent per-packet drops, `numgen random mod 1000 < P`, cold start per level |
| Empirical `nft` Drop | `+0%` DL 0.00% / UL 0.00% · `+10%` DL 9.96%–10.09% / UL 9.83%–10.25% · `+20%` DL 19.97%–20.05% / UL 20.03%–20.33% · `+30%` DL 29.79%–29.87% / UL 29.99%–30.31% |
| Protocols | Rill/4 (8 UDP lanes) vs. Hysteria v2.14.0 (Salamander, 29 ports) |

| Injected Loss | Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` | Interactive `64 KiB × 5` | Rill/4 | **5/5** | 1.32 | 0.89–1.40 | **0.188 s** | -51.1% (0.49×) |
| `+0%` | Interactive `64 KiB × 5` | **Hysteria v2.14.0** | 5/5 | **2.70** | **1.36–2.72** | 0.192 s | Baseline |
| `+0%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **165.05** | **100.41–206.25** | **0.191 s** | **+126.1% (2.26×)** |
| `+0%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 72.98 | 66.64–89.19 | 0.193 s | Baseline |
| `+0%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **236.71** | **213.21–246.71** | **0.193 s** | **+80.3% (1.80×)** |
| `+0%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 131.26 | 127.21–159.47 | **0.193 s** | Baseline |
| `+0%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 10.63 | 10.38–11.89 | **0.000 s** | -14.6% (0.85×) |
| `+0%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **12.45** | **12.37–12.74** | **0.000 s** | Baseline |
| `+10%` | Interactive `64 KiB × 5` | Rill/4 | **5/5** | 0.90 | 0.90–1.33 | 0.195 s | -1.6% (0.98×) |
| `+10%` | Interactive `64 KiB × 5` | **Hysteria v2.14.0** | 5/5 | **0.92** | **0.64–1.38** | **0.191 s** | Baseline |
| `+10%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **99.66** | **57.80–140.41** | **0.195 s** | **+87.3% (1.87×)** |
| `+10%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 53.22 | 35.84–63.34 | 0.197 s | Baseline |
| `+10%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **174.86** | **174.85–178.21** | 0.359 s | **+171.4% (2.71×)** |
| `+10%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 64.43 | 56.16–100.59 | **0.196 s** | Baseline |
| `+10%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 8.41 | 7.12–8.80 | **0.000 s** | -12.9% (0.87×) |
| `+10%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **9.65** | **8.34–10.55** | **0.000 s** | Baseline |
| `+20%` | Interactive `64 KiB × 5` | **Rill/4** | **5/5** | **0.60** | **0.49–0.63** | 0.414 s | **+12.8% (1.13×)** |
| `+20%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.53 | 0.48–1.35 | **0.188 s** | Baseline |
| `+20%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **122.86** | **66.41–139.56** | 0.202 s | **+294.0% (3.94×)** |
| `+20%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 31.18 | 28.30–39.18 | **0.189 s** | Baseline |
| `+20%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **141.09** | **135.72–154.14** | **0.379 s** | **+147.5% (2.48×)** |
| `+20%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 57.00 | 50.87–59.76 | 0.470 s | Baseline |
| `+20%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 5.86 | 3.01–6.76 | **0.000 s** | -27.4% (0.73×) |
| `+20%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **8.07** | **7.49–8.85** | **0.000 s** | Baseline |
| `+30%` | Interactive `64 KiB × 5` | Rill/4 | 4/5 | 0.38 | 0.21–0.51 | 0.826 s | -28.5% (0.71×) |
| `+30%` | Interactive `64 KiB × 5` | **Hysteria v2.14.0** | 5/5 | **0.53** | **0.29–0.55** | **0.409 s** | Baseline |
| `+30%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **78.60** | **57.48–88.58** | 0.424 s | **+200.0% (3.00×)** |
| `+30%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 26.20 | 23.69–31.21 | **0.423 s** | Baseline |
| `+30%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **87.99** | **84.69–98.53** | 0.586 s | **+60.1% (1.60×)** |
| `+30%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 54.96 | 47.48–66.98 | **0.563 s** | Baseline |
| `+30%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 5.46 | 3.24–5.67 | **0.000 s** | -18.9% (0.81×) |
| `+30%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **6.73** | **6.48–7.79** | **0.000 s** | Baseline |

| Injected Loss | 4-Metric GeoMean | Server Total Wire (Rill/4 vs. Hy2) | Client Total Wire (Rill/4 vs. Hy2) | Server CPU (Rill/4 vs. Hy2) | Client CPU (Rill/4 vs. Hy2) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` | **1.14× (+14.2%)** | **249.25 vs. 250.10 MB (-0.3%)** | **231.01 vs. 282.25 MB (-18.2%)** | **3.59 vs. 9.38 s (-61.7%)** | **3.24 vs. 6.85 s (-52.7%)** |
| `+10%` | **1.44× (+44.5%)** | **272.77 vs. 303.34 MB (-10.1%)** | **256.20 vs. 316.77 MB (-19.1%)** | **4.45 vs. 11.05 s (-59.7%)** | **3.74 vs. 7.67 s (-51.2%)** |
| `+20%` | **1.68× (+68.1%)** | **308.65 vs. 314.72 MB (-1.9%)** | **291.63 vs. 370.88 MB (-21.4%)** | **5.68 vs. 11.67 s (-51.3%)** | **4.43 vs. 7.96 s (-44.3%)** |
| `+30%` | **1.29× (+29.2%)** | **342.23 vs. 355.50 MB (-3.7%)** | **328.15 vs. 407.35 MB (-19.4%)** | **7.10 vs. 12.99 s (-45.3%)** | **5.07 vs. 8.61 s (-41.1%)** |
