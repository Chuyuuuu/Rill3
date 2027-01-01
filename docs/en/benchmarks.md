# Benchmarks

[简体中文](../zh-CN/benchmarks.md) · **English**

| Run | Time Window (UTC+8) | Network Condition | Rill/4 Mode & Version | 5-Site IPv4 GeoMean (vs. Same-Run Hy2) |
| :--- | :--- | :--- | :--- | :--- |
| Run 1 | `2027-01-01 17:05 – 17:47` | Late afternoon (US West baseline UDP loss 7.3%) | `v1.1.1` REALITY (`-cover reality`) | Single **2.01×** · 4-stream **1.26×** · Overall **1.23×** · Wire **-40.1%** |
| Run 2 | `2027-01-01 21:26 – 22:07` | **Evening peak** (US West baseline UDP loss 14.3%) | `v1.1.1` HTTP/3 MASQUE + BWR (`-cover masque -handshake-split bwr`) | Single **2.39×** · 4-stream **1.40×** · Overall **1.31×** · Wire **-40.8%** |

## 2027-01-01 17:05–17:47 UTC+8 (Late Afternoon) — Rill/4 `v1.1.1` REALITY Mode

### Test Environment

| Node Role | Hardware & Kernel | Measured Link Characteristics | Protocol & Test Configuration |
| :--- | :--- | :--- | :--- |
| Quanzhou China Telecom (Client) | 2 vCPU x86-64, 5941 MiB, Debian 11 · Linux 5.10 | Dual stack, 2027-01-01 17:05–17:47 (UTC+8, late afternoon), UDP buffer limits 208 KiB | Randomized within each site, SOCKS5 → HTTP/1.1 loopback origin, SHA-256 |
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

### US West Oracle ARM64 — Dual-Stack 5-Way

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

### France Node (1 vCPU / 1 GiB) — Dual-Stack 5-Way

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

### Hong Kong Asymmetric Dual-Stack — Dual-Stack 5-Way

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

### India Oracle ARM64 — IPv4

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

### RackNerd US West (1 vCPU / 1 GiB) — IPv4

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

### US West Oracle ARM64 — Controlled Bidirectional Random Packet Loss (IPv4)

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

---

## 2027-01-01 21:26–22:07 UTC+8 (Evening Peak) — Rill/4 `v1.1.1` HTTP/3 MASQUE + BWR Mode

### Test Environment

| Node Role | Hardware & Kernel | Measured Link Characteristics | Protocol & Test Configuration |
| :--- | :--- | :--- | :--- |
| Quanzhou China Telecom (Client) | 2 vCPU x86-64, 5941 MiB, Debian 11 · Linux 5.10 | Dual stack, 2027-01-01 21:26–22:07 (UTC+8, evening peak), UDP buffer limits 208 KiB | Randomized within each site, SOCKS5 → HTTP/1.1 loopback origin, SHA-256 |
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
| CSV | [Trials](../assets/rill4-masque-evening-trials.csv) · [Traffic and client CPU](../assets/rill4-masque-evening-traffic.csv) · [Server CPU](../assets/rill4-masque-evening-server.csv) · [Loss](../assets/rill4-masque-evening-loss.csv) · [RTT](../assets/rill4-masque-evening-rtt.csv) |

### US West Oracle ARM64 — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 1.09 | 0.41–1.30 | 0.202 s | Baseline | **+17.5%** |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.93 | 0.63–1.38 | 0.191 s | -14.9% | Baseline |
| Interactive `64 KiB × 6` | **`rill_v4`** | **6/6** | **1.11** | **0.86–1.34** | **0.186 s** | **+2.5%** | **+20.4%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 0.90 | 0.67–1.29 | 0.188 s | -16.8% | -2.3% |
| Interactive `64 KiB × 6` | `rill_dual` | **6/6** | 0.84 | 0.62–1.28 | 0.200 s | -22.5% | -9.0% |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 48.72 | 42.00–64.26 | 0.192 s | Baseline | -8.9% |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 53.48 | 43.79–55.20 | 0.193 s | **+9.8%** | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 116.66 | 103.10–179.66 | 0.193 s | **+139.4%** | **+118.1%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 121.55 | 93.40–158.69 | **0.188 s** | **+149.5%** | **+127.3%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **146.89** | **115.27–155.91** | 0.193 s | **+201.5%** | **+174.7%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 95.94 | 51.11–119.62 | 0.300 s | Baseline | -3.1% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 98.98 | 96.17–106.36 | 0.302 s | **+3.2%** | Baseline |
| 4-stream `4×8 MiB × 4` | **`rill_v4`** | **4/4** | **144.17** | **111.48–170.97** | **0.193 s** | **+50.3%** | **+45.7%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 143.15 | 126.89–163.17 | 0.196 s | **+49.2%** | **+44.6%** |
| 4-stream `4×8 MiB × 4` | `rill_dual` | **4/4** | 135.29 | 119.22–169.01 | 0.198 s | **+41.0%** | **+36.7%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v4` | 3/3 | 9.98 | 9.87–10.50 | **0.000 s** | Baseline | **+4.0%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v6` | 1/3 | 9.60 | 9.60–9.60 | 0.383 s | -3.8% | Baseline |
| Single-stream Upload `16 MiB × 3` | `rill_v4` | **3/3** | 9.65 | 9.39–9.85 | **0.000 s** | -3.3% | **+0.6%** |
| Single-stream Upload `16 MiB × 3` | `rill_v6` | **3/3** | 9.56 | 9.48–9.85 | **0.000 s** | -4.1% | -0.3% |
| Single-stream Upload `16 MiB × 3` | **`rill_dual`** | **3/3** | **20.23** | **19.41–21.04** | **0.000 s** | **+102.8%** | **+110.8%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 15.00 / 14.72 | — | — | Baseline / -1.9% | +1.9% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **20.62** / **19.70** / **24.12** | — | — | **1.37×** / **1.31×** / **1.61×** | **1.40×** / **1.34×** / **1.64×** |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 352.71 MB | 383.97 MB (+27.0%) | 70.88 MB | 454.85 MB (+29.0%, Baseline) | 893.32 MB | 17.21 s (78.9 MiB) | 18.32 s/sess (78.6 MiB, 2 sess) |
| `hy2_v6` | 319.16 MB | 377.36 MB (+24.8%) | **38.91 MB** | **416.26 MB (+30.4%, -8.5%)** | **594.73 MB** | **13.75 s (62.0 MiB)** | ↑ shared server |
| **`rill_v4`** | 352.71 MB | 382.43 MB (+26.5%) | 55.27 MB | **437.71 MB (+24.1%, -3.8%)** | **391.88 MB** | **8.35 s (74.1 MiB)** | **8.71 s/sess (-52.4%, 50.5 MiB, 3 sess)** |
| **`rill_v6`** | 352.71 MB | **376.56 MB (+24.5%)** | 56.03 MB | **432.59 MB (+22.6%, -4.9%)** | **398.44 MB** | **8.36 s (73.8 MiB)** | ↑ shared server |
| **`rill_dual`** | 352.71 MB | 380.92 MB (+26.0%) *(v4 49.8% / v6 50.2%)* | 55.13 MB | **436.05 MB (+23.6%, -4.1%)** | **393.68 MB** | **7.74 s (43.3 MiB)** | ↑ shared server |

### France Node (1 vCPU / 1 GiB) — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 0.71 | 0.31–1.20 | 0.347 s | Baseline | -37.6% |
| Interactive `64 KiB × 6` | **`hy2_v6`** | 6/6 | **1.14** | **0.58–1.19** | 0.230 s | **+60.3%** | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 0.76 | 0.38–1.09 | 0.231 s | **+6.9%** | -33.3% |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 0.75 | 0.48–0.86 | **0.216 s** | **+5.4%** | -34.2% |
| Interactive `64 KiB × 6` | `rill_dual` | **6/6** | 0.71 | 0.42–0.98 | 0.239 s | -0.2% | -37.7% |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 55.28 | 31.70–72.88 | 0.447 s | Baseline | **+29.1%** |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 42.83 | 12.50–57.81 | 0.224 s | -22.5% | Baseline |
| Single-stream `32 MiB × 5` | **`rill_v4`** | **5/5** | **163.41** | **85.83–174.52** | 0.253 s | **+195.6%** | **+281.5%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 114.93 | 85.11–158.12 | **0.214 s** | **+107.9%** | **+168.3%** |
| Single-stream `32 MiB × 5` | `rill_dual` | **5/5** | 139.75 | 97.56–154.80 | 0.240 s | **+152.8%** | **+226.3%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 92.11 | 85.50–109.05 | 0.274 s | Baseline | **+4.4%** |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 88.20 | 75.04–108.48 | 0.355 s | -4.2% | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 158.60 | 110.08–187.25 | 0.269 s | **+72.2%** | **+79.8%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 140.35 | 121.02–159.62 | **0.229 s** | **+52.4%** | **+59.1%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **167.82** | **138.63–187.76** | 0.268 s | **+82.2%** | **+90.3%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 11.48 | 10.37–11.54 | **0.000 s** | Baseline | **+19.5%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 1/3 | 9.61 | 9.61–9.61 | 0.457 s | -16.3% | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 10.03 | 8.59–10.21 | **0.000 s** | -12.7% | **+4.4%** |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 10.38 | 9.88–10.61 | **0.000 s** | -9.6% | **+8.0%** |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **19.66** | **14.21–22.21** | **0.000 s** | **+71.3%** | **+104.7%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 14.29 / 14.27 | — | — | Baseline / -0.1% | +0.1% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **21.09** / **18.83** / **23.93** | — | — | **1.48×** / **1.32×** / **1.68×** | **1.48×** / **1.32×** / **1.68×** |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 327.55 MB | 391.91 MB (+29.6%) | 38.47 MB | 430.39 MB (+31.4%, Baseline) | 524.15 MB | 8.69 s (59.2 MiB) | 8.57 s/sess (68.4 MiB, 2 sess) |
| `hy2_v6` | 310.77 MB | 384.67 MB (+27.2%) | **27.29 MB** | **411.96 MB (+32.6%, -4.3%)** | **511.20 MB** | 9.51 s (58.0 MiB) | ↑ shared server |
| **`rill_v4`** | 327.55 MB | 381.72 MB (+26.2%) | 28.16 MB | **409.88 MB (+25.1%, -4.8%)** | **353.82 MB** | **7.02 s (82.9 MiB)** | **6.76 s/sess (-21.2%, 125.3 MiB, 3 sess)** |
| **`rill_v6`** | 327.55 MB | **374.18 MB (+23.7%)** | 29.01 MB | **403.20 MB (+23.1%, -6.3%)** | **358.07 MB** | **7.26 s (86.8 MiB)** | ↑ shared server |
| **`rill_dual`** | 327.55 MB | 385.32 MB (+27.4%) *(v4 23.3% / v6 76.7%)* | 28.06 MB | **413.38 MB (+26.2%, -4.0%)** | **355.83 MB** | **6.36 s (72.5 MiB)** | ↑ shared server |

### Hong Kong Asymmetric Dual-Stack — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 1.54 | 0.90–1.94 | **0.083 s** | Baseline | **+101.6%** |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.77 | 0.51–0.79 | 0.342 s | -50.4% | Baseline |
| Interactive `64 KiB × 6` | **`rill_v4`** | **6/6** | **1.59** | **1.27–2.53** | 0.102 s | **+3.1%** | **+107.8%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 0.49 | 0.37–0.71 | 0.343 s | -68.4% | -36.3% |
| Interactive `64 KiB × 6` | `rill_dual` | **6/6** | 0.91 | 0.85–1.62 | 0.142 s | -41.3% | **+18.4%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 55.46 | 52.47–63.30 | **0.083 s** | Baseline | **+81.1%** |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 30.63 | 23.45–35.43 | 0.346 s | -44.8% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 108.47 | 75.94–160.03 | 0.084 s | **+95.6%** | **+254.1%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 88.15 | 60.00–95.14 | 0.371 s | **+58.9%** | **+187.7%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **183.00** | **142.39–197.07** | 0.101 s | **+229.9%** | **+497.4%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 100.39 | 90.53–111.55 | **0.082 s** | Baseline | **+64.4%** |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 61.07 | 46.57–67.00 | 0.535 s | -39.2% | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 112.28 | 85.21–142.23 | 0.139 s | **+11.8%** | **+83.9%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 88.37 | 66.02–111.67 | 0.349 s | -12.0% | **+44.7%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **177.19** | **135.56–198.57** | 0.181 s | **+76.5%** | **+190.1%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 10.72 | 10.26–10.92 | **0.000 s** | Baseline | **+960.2%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 2/3 | 1.01 | 0.97–1.05 | **0.000 s** | -90.6% | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 9.32 | 9.15–9.83 | **0.000 s** | -13.0% | **+822.0%** |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 8.48 | 7.61–8.85 | **0.000 s** | -20.9% | **+739.1%** |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **19.58** | **19.45–19.63** | **0.000 s** | **+82.6%** | **+1836.5%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 17/18 | 17.42 / 6.17 | — | — | Baseline / -64.6% | +182.4% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **20.61** / **13.40** / **27.54** | — | — | **1.18×** / 0.77× / **1.58×** | **3.34×** / **2.17×** / **4.46×** |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 327.55 MB | 614.12 MB (+103.1%) | 47.28 MB | 661.40 MB (+101.9%, Baseline) | 584.35 MB | 13.54 s (55.3 MiB) | 20.45 s/sess (59.2 MiB, 2 sess) |
| `hy2_v6` | 319.16 MB | 397.86 MB (+31.6%) | 42.90 MB | **440.76 MB (+38.1%, -33.4%)** | 662.53 MB | **12.26 s (69.9 MiB)** | ↑ shared server |
| **`rill_v4`** | 327.55 MB | 559.91 MB (+85.2%) | 29.86 MB | **589.77 MB (+80.1%, -10.8%)** | **363.61 MB** | **9.65 s (36.0 MiB)** | **16.61 s/sess (-18.8%, 41.9 MiB, 3 sess)** |
| **`rill_v6`** | 327.55 MB | **383.97 MB (+27.0%)** | **29.07 MB** | **413.04 MB (+26.1%, -37.6%)** | **359.92 MB** | **8.53 s (77.0 MiB)** | ↑ shared server |
| **`rill_dual`** | 327.55 MB | 436.12 MB (+44.2%) *(v4 50.4% / v6 49.6%)* | 29.29 MB | **465.40 MB (+42.1%, -29.6%)** | **361.51 MB** | **8.22 s (40.6 MiB)** | ↑ shared server |

### India Oracle ARM64 — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | Rill/4 | **8/8** | 0.44 | 0.31–0.66 | **0.388 s** | -1.9% (0.98×) |
| Interactive `64 KiB × 8` | **Hysteria v2.14.0** | 8/8 | **0.45** | **0.26–0.67** | 0.392 s | Baseline |
| Single-stream `32 MiB × 5` | **Rill/4** | **5/5** | **82.72** | **55.03–92.82** | 0.397 s | **+169.1% (2.69×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 30.74 | 19.36–32.19 | **0.392 s** | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/4** | **4/4** | **76.65** | **72.42–83.85** | 0.547 s | **+61.2% (1.61×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.0 | 4/4 | 47.54 | 43.80–54.92 | **0.396 s** | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/4 | **3/3** | 9.40 | 7.55–9.88 | **0.000 s** | -3.7% (0.96×) |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **9.76** | **9.66–10.29** | **0.000 s** | Baseline |
| 4-Metric GeoMean | **Rill/4** | **20/20** | — | — | — | **+42.3% (1.42×)** |

| Protocol | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. Hy2) | Client Total Wire (vs. Hy2) | Server CPU (RSS) | Client CPU (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rill/4** | 327.68 MB | **374.53 MB (+23.8%)** | **28.73 MB** | **403.26 MB (+23.1%, -5.7%)** | **356.15 MB (-30.4%)** | **8.17 s (-48.7%, 91.9 MiB)** | **6.71 s (-39.8%, 91.6 MiB)** |
| Hysteria v2.14.0 | 327.68 MB | 383.60 MB (+26.8%) | 43.94 MB | 427.54 MB (+30.5%, Baseline) | 511.89 MB (Baseline) | 15.94 s (58.7 MiB) | 11.14 s (86.3 MiB) |

### RackNerd US West (1 vCPU / 1 GiB) — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | Rill/4 | **8/8** | 1.12 | 0.67–1.37 | 0.185 s | -29.3% (0.71×) |
| Interactive `64 KiB × 8` | **Hysteria v2.14.0** | 8/8 | **1.58** | **0.61–3.16** | **0.167 s** | Baseline |
| Single-stream `32 MiB × 5` | **Rill/4** | **5/5** | **94.97** | **88.67–103.69** | 0.183 s | **+109.9% (2.10×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 45.23 | 43.47–75.15 | **0.182 s** | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/4** | **4/4** | **92.92** | **85.78–107.66** | 0.289 s | **+15.2% (1.15×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.0 | 4/4 | 80.69 | 74.97–83.67 | **0.218 s** | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/4 | **3/3** | 10.18 | 10.03–10.47 | **0.000 s** | -1.6% (0.98×) |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.34** | **9.95–11.64** | **0.000 s** | Baseline |
| 4-Metric GeoMean | **Rill/4** | **20/20** | — | — | — | **+13.9% (1.14×)** |

| Protocol | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. Hy2) | Client Total Wire (vs. Hy2) | Server CPU (RSS) | Client CPU (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rill/4** | 327.68 MB | **362.76 MB (+19.9%)** | **28.06 MB** | **390.82 MB (+19.3%, -45.4%)** | **356.96 MB (-36.6%)** | **9.64 s (-31.8%, 74.9 MiB)** | **7.57 s (-54.1%, 68.7 MiB)** |
| Hysteria v2.14.0 | 327.68 MB | 670.35 MB (+121.6%) | 45.46 MB | 715.81 MB (+118.4%, Baseline) | 562.60 MB (Baseline) | 14.13 s (84.1 MiB) | 16.48 s (134.8 MiB) |

### US West Oracle ARM64 — Controlled Bidirectional Random Packet Loss (IPv4)

| Parameter | Configuration |
| :--- | :--- |
| Path & Baseline | Quanzhou Telecom → US West Oracle ARM64 (IPv4), 300 × 1,204 B UDP echo, 5 ms gap, 600 ms timeout, RTT `173.5 ms`, 257/300 |
| Loss Injection | Both nftables `input` chains, independent per-packet drops, `numgen random mod 1000 < P`, cold start per level |
| Empirical `nft` Drop | `+0%` DL 0.00% / UL 0.00% · `+10%` DL 9.92%–9.97% / UL 9.93%–10.01% · `+20%` DL 19.93%–20.07% / UL 19.94%–20.21% · `+30%` DL 29.91%–30.11% / UL 29.93%–30.06% |
| Protocols | Rill/4 (8 UDP lanes) vs. Hysteria v2.14.0 (Salamander, 29 ports) |

| Injected Loss | Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` | Interactive `64 KiB × 5` | Rill/4 | **5/5** | 0.86 | 0.83–1.28 | 0.190 s | -8.5% (0.91×) |
| `+0%` | Interactive `64 KiB × 5` | **Hysteria v2.14.0** | 5/5 | **0.94** | **0.90–1.40** | **0.188 s** | Baseline |
| `+0%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **189.68** | **101.49–209.64** | 0.189 s | **+271.2% (3.71×)** |
| `+0%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 51.10 | 47.88–51.62 | **0.187 s** | Baseline |
| `+0%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **157.40** | **142.76–181.11** | 0.202 s | **+68.1% (1.68×)** |
| `+0%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 93.62 | 91.55–99.83 | **0.192 s** | Baseline |
| `+0%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 11.70 | 10.57–12.30 | **0.000 s** | -4.7% (0.95×) |
| `+0%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **12.28** | **11.88–12.47** | **0.000 s** | Baseline |
| `+10%` | Interactive `64 KiB × 5` | **Rill/4** | **5/5** | **0.83** | **0.62–0.87** | **0.380 s** | **+24.4% (1.24×)** |
| `+10%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.66 | 0.53–0.69 | 0.384 s | Baseline |
| `+10%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **107.19** | **80.02–122.15** | 0.393 s | **+217.7% (3.18×)** |
| `+10%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 33.74 | 29.07–38.30 | **0.192 s** | Baseline |
| `+10%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **144.18** | **142.40–160.66** | **0.198 s** | **+93.7% (1.94×)** |
| `+10%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 74.42 | 67.06–83.86 | 0.430 s | Baseline |
| `+10%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 8.57 | 6.28–8.88 | **0.000 s** | -2.4% (0.98×) |
| `+10%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **8.78** | **8.72–10.41** | **0.000 s** | Baseline |
| `+20%` | Interactive `64 KiB × 5` | Rill/4 | **5/5** | 0.41 | 0.41–0.62 | 0.435 s | -11.9% (0.88×) |
| `+20%` | Interactive `64 KiB × 5` | **Hysteria v2.14.0** | 5/5 | **0.47** | **0.34–0.69** | **0.410 s** | Baseline |
| `+20%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **76.06** | **62.27–106.59** | 0.384 s | **+164.1% (2.64×)** |
| `+20%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 28.80 | 26.94–35.82 | **0.372 s** | Baseline |
| `+20%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **101.30** | **101.03–120.70** | **0.216 s** | **+94.5% (1.95×)** |
| `+20%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 52.07 | 48.29–58.51 | 0.426 s | Baseline |
| `+20%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 6.56 | 1.80–7.33 | **0.000 s** | -19.7% (0.80×) |
| `+20%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **8.18** | **7.94–10.58** | **0.000 s** | Baseline |
| `+30%` | Interactive `64 KiB × 5` | **Rill/4** | **5/5** | **0.38** | **0.15–0.52** | 0.616 s | **+3.8% (1.04×)** |
| `+30%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.36 | 0.25–0.46 | **0.580 s** | Baseline |
| `+30%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **72.62** | **46.42–74.70** | **0.586 s** | **+282.1% (3.82×)** |
| `+30%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 19.00 | 18.23–19.74 | 0.636 s | Baseline |
| `+30%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **69.53** | **66.42–76.09** | **0.415 s** | **+68.5% (1.68×)** |
| `+30%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 41.27 | 34.83–48.39 | 0.616 s | Baseline |
| `+30%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 5.29 | 3.97–5.68 | **0.000 s** | -20.5% (0.80×) |
| `+30%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **6.66** | **6.30–7.37** | **0.000 s** | Baseline |

| Injected Loss | 4-Metric GeoMean | Server Total Wire (Rill/4 vs. Hy2) | Client Total Wire (Rill/4 vs. Hy2) | Server CPU (Rill/4 vs. Hy2) | Client CPU (Rill/4 vs. Hy2) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` | **1.53× (+52.7%)** | **262.04 vs. 277.62 MB (-5.6%)** | **230.83 vs. 278.36 MB (-17.1%)** | **4.39 vs. 11.96 s (-63.3%)** | **3.49 vs. 7.56 s (-53.8%)** |
| `+10%` | **1.65× (+65.4%)** | **294.94 vs. 307.29 MB (-4.0%)** | **257.33 vs. 324.91 MB (-20.8%)** | **5.12 vs. 11.78 s (-56.5%)** | **4.07 vs. 8.10 s (-49.8%)** |
| `+20%` | **1.38× (+38.0%)** | **328.04 vs. 342.81 MB (-4.3%)** | **288.62 vs. 355.04 MB (-18.7%)** | **6.78 vs. 13.09 s (-48.2%)** | **4.91 vs. 8.74 s (-43.8%)** |
| `+30%` | **1.52× (+51.8%)** | **383.46 vs. 399.60 MB (-4.0%)** | **329.79 vs. 401.31 MB (-17.8%)** | **9.25 vs. 15.58 s (-40.6%)** | **5.95 vs. 9.86 s (-39.7%)** |
