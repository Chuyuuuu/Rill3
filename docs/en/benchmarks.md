# Benchmarks

[简体中文](../zh-CN/benchmarks.md) · **English**

## Test Environment

| Node Role | Hardware & Kernel | Measured Link Characteristics | Protocol & Test Configuration |
| :--- | :--- | :--- | :--- |
| Quanzhou China Telecom (Client) | 2 vCPU x86-64, 5941 MiB, Debian 11 · Linux 5.10 | Dual stack, 2026-12-29 (UTC+8), UDP buffer limits 208 KiB | Randomized within each site, SOCKS5 → HTTP/1.1 loopback origin, SHA-256 |
| US West Oracle Node | 2 vCPU arm64, 11925 MiB, Ubuntu 24.04 · Linux 7.0 | Dual stack, UDP buffer limits 8 MiB | 5-way + bidirectional random loss over IPv4 |
| France Node | 1 vCPU x86-64, 967 MiB, Debian 13 · Linux 6.12 | Dual stack, UDP buffer limits 8 MiB | 5-way |
| Hong Kong Asymmetric Node | 2 vCPU x86-64, 7941 MiB, Ubuntu 24.04 · Linux 6.8 | Asymmetric dual stack, UDP buffer limits 8 MiB | 5-way |
| India Oracle Node | 2 vCPU arm64, 11924 MiB, Ubuntu 26.04 · Linux 7.0 | IPv4, UDP buffer limits 8 MiB | IPv4 pair, Rill/4 UDP 8443, Hy2 UDP 443 |
| RackNerd US West Node | 1 vCPU x86-64, 976 MiB, Debian 11 · Linux 5.10 | IPv4, UDP buffer limits 32 MiB | IPv4 pair |

| Protocol | Parameters |
| :--- | :--- |
| Rill/4 | QUIC v1 + TLS 1.3, UDP only, no FEC, racing off · `-cover quic -quic-cc rill -stealth standard -sni www.apple.com -mbps 1000 -no-racing` · Client `-lanes 8 -initial 80 -fast-open -tcp-rail off` |
| Hysteria2 (`v2.14.0`) | Salamander, `fastOpen: true`, 100 Mbps up / 500 Mbps down, stream / connection windows 26,843,545 / 67,108,864 B, 29 ports (30 s), fixed port in India |
| Workload | 5 s startup wait, SHAKE256 payload, 64 KiB gap / timeout 0.5 s / 20 s, other groups 1 s / 90 s, simultaneous four-stream start |
| Measurement | Medians of verified groups, wall time for four streams, equal-weight geometric mean of four median rates, nftables IP TX + RX per endpoint, process CPU time, shared server CPU divided by session count |
| CSV | [Trials](../assets/rill4-trials.csv) · [Traffic and client CPU](../assets/rill4-traffic.csv) · [Server CPU](../assets/rill4-server.csv) · [Loss](../assets/rill4-loss.csv) · [RTT](../assets/rill4-rtt.csv) |

## US West Oracle ARM64 — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | **`hy2_v4`** | 6/6 | **3.03** | **3.02–3.04** | 0.171 s | Baseline | **+8.4%** |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 2.80 | 2.79–2.81 | 0.185 s | -7.8% | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 2.92 | 2.81–3.02 | **0.165 s** | -3.7% | **+4.4%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 2.80 | 2.78–2.88 | 0.173 s | -7.8% | -0.1% |
| Interactive `64 KiB × 6` | `rill_dual` | **6/6** | 2.92 | 2.85–2.94 | **0.165 s** | -3.9% | **+4.2%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 211.42 | 191.08–239.65 | 0.175 s | Baseline | **+8.9%** |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 194.08 | 167.57–217.34 | 0.172 s | -8.2% | Baseline |
| Single-stream `32 MiB × 5` | **`rill_v4`** | **5/5** | **340.49** | **172.96–429.44** | **0.166 s** | **+61.0%** | **+75.4%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 324.25 | 168.87–366.49 | 0.172 s | **+53.4%** | **+67.1%** |
| Single-stream `32 MiB × 5` | `rill_dual` | **5/5** | 340.36 | 205.41–363.40 | 0.172 s | **+61.0%** | **+75.4%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 231.84 | 195.59–244.92 | **0.168 s** | Baseline | **+3.9%** |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 223.18 | 208.41–242.49 | 0.185 s | -3.7% | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 420.59 | 360.03–478.66 | 0.179 s | **+81.4%** | **+88.5%** |
| 4-stream `4×8 MiB × 4` | **`rill_v6`** | **4/4** | **456.89** | **359.87–465.89** | 0.182 s | **+97.1%** | **+104.7%** |
| 4-stream `4×8 MiB × 4` | `rill_dual` | **4/4** | 370.55 | 360.48–429.41 | 0.172 s | **+59.8%** | **+66.0%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v4` | 3/3 | 9.95 | 9.94–10.03 | **0.000 s** | Baseline | **+6.5%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v6` | 1/3 | 9.34 | 9.34–9.34 | 0.368 s | -6.1% | Baseline |
| Single-stream Upload `16 MiB × 3` | `rill_v4` | **3/3** | 10.02 | 10.02–10.11 | **0.000 s** | **+0.7%** | **+7.3%** |
| Single-stream Upload `16 MiB × 3` | `rill_v6` | **3/3** | 9.91 | 9.87–10.16 | **0.000 s** | -0.3% | **+6.2%** |
| Single-stream Upload `16 MiB × 3` | **`rill_dual`** | **3/3** | **21.48** | **20.52–21.54** | **0.000 s** | **+115.9%** | **+130.0%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 34.88 / 32.62 | — | — | Baseline / -6.5% | +6.9% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **45.25** / **45.02** / **53.02** | — | — | **1.30×** / **1.29×** / **1.52×** | **1.39×** / **1.38×** / **1.63×** |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 352.71 MB | 319.81 MB (+5.8%) | 58.68 MB | 378.49 MB (+7.3%, Baseline) | 903.20 MB | 15.71 s (50.7 MiB) | 14.93 s/sess (95.8 MiB, 2 sess) |
| `hy2_v6` | 319.16 MB | 321.89 MB (+6.5%) | **25.49 MB** | **347.39 MB (+8.8%, -8.2%)** | **595.10 MB** | **12.11 s (48.2 MiB)** | ↑ shared server |
| **`rill_v4`** | 352.71 MB | **314.52 MB (+4.0%)** | 53.95 MB | **368.47 MB (+4.5%, -2.6%)** | **382.28 MB** | **6.74 s (55.0 MiB)** | **5.85 s/sess (-60.8%, 89.4 MiB, 3 sess)** |
| **`rill_v6`** | 352.71 MB | 319.15 MB (+5.5%) | 54.83 MB | **373.98 MB (+6.0%, -1.2%)** | **395.57 MB** | **7.02 s (48.7 MiB)** | ↑ shared server |
| **`rill_dual`** | 352.71 MB | 315.29 MB (+4.3%) *(v4 54.1% / v6 45.9%)* | 54.25 MB | **369.54 MB (+4.8%, -2.4%)** | **393.99 MB** | **6.18 s (36.6 MiB)** | ↑ shared server |

## France Node (1 vCPU / 1 GiB) — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 2.29 | 2.28–2.30 | 0.227 s | Baseline | -5.6% |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 2.43 | 2.42–2.44 | 0.214 s | **+5.9%** | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 2.17 | 2.10–2.28 | 0.198 s | -5.6% | -10.9% |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 2.34 | 2.25–2.36 | **0.197 s** | **+1.8%** | -3.9% |
| Interactive `64 KiB × 6` | **`rill_dual`** | **6/6** | **2.45** | **1.21–2.50** | 0.201 s | **+6.9%** | **+0.9%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 289.20 | 204.88–302.17 | 0.205 s | Baseline | **+29.8%** |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 222.78 | 210.55–278.07 | 0.233 s | -23.0% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 293.19 | 133.81–305.42 | 0.200 s | **+1.4%** | **+31.6%** |
| Single-stream `32 MiB × 5` | **`rill_v6`** | **5/5** | **381.07** | **135.00–393.39** | **0.188 s** | **+31.8%** | **+71.1%** |
| Single-stream `32 MiB × 5` | `rill_dual` | **5/5** | 314.55 | 182.31–393.66 | 0.193 s | **+8.8%** | **+41.2%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 313.04 | 283.47–354.08 | **0.197 s** | Baseline | -6.8% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 335.99 | 296.45–350.63 | 0.247 s | **+7.3%** | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 294.31 | 271.43–304.50 | 0.233 s | -6.0% | -12.4% |
| 4-stream `4×8 MiB × 4` | **`rill_v6`** | **4/4** | **385.76** | **336.52–422.06** | 0.218 s | **+23.2%** | **+14.8%** |
| 4-stream `4×8 MiB × 4` | `rill_dual` | **4/4** | 314.61 | 306.92–325.96 | 0.230 s | **+0.5%** | -6.4% |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 10.64 | 10.57–10.70 | **0.000 s** | Baseline | **+9.9%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 1/3 | 9.68 | 9.68–9.68 | 0.417 s | -9.0% | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 10.41 | 10.38–10.61 | **0.000 s** | -2.1% | **+7.6%** |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 10.24 | 9.90–10.39 | **0.000 s** | -3.8% | **+5.8%** |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **21.75** | **21.17–23.39** | **0.000 s** | **+104.4%** | **+124.7%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 38.55 / 36.43 | — | — | Baseline / -5.5% | +5.8% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **37.35** / **43.30** / **47.93** | — | — | 0.97× / **1.12×** / **1.24×** | **1.03×** / **1.19×** / **1.32×** |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 327.55 MB | 318.83 MB (+5.4%) | 29.62 MB | 348.46 MB (+6.4%, Baseline) | 545.26 MB | 6.96 s (50.1 MiB) | 5.79 s/sess (67.4 MiB, 2 sess) |
| `hy2_v6` | 310.77 MB | 321.13 MB (+6.2%) | **15.89 MB** | **337.02 MB (+8.4%, -3.3%)** | **469.18 MB** | **6.75 s (47.1 MiB)** | ↑ shared server |
| **`rill_v4`** | 327.55 MB | 324.36 MB (+7.3%) | 27.64 MB | 352.00 MB (+7.5%, +1.0%) | **354.47 MB** | **5.62 s (62.8 MiB)** | **4.49 s/sess (-22.5%, 103.0 MiB, 3 sess)** |
| **`rill_v6`** | 327.55 MB | **313.40 MB (+3.6%)** | 28.07 MB | **341.47 MB (+4.3%, -2.0%)** | **356.53 MB** | **5.31 s (58.4 MiB)** | ↑ shared server |
| **`rill_dual`** | 327.55 MB | 318.87 MB (+5.5%) *(v4 53.8% / v6 46.2%)* | 27.63 MB | **346.51 MB (+5.8%, -0.6%)** | **352.82 MB** | **4.93 s (50.9 MiB)** | ↑ shared server |

## Hong Kong Asymmetric Dual-Stack — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | **`hy2_v4`** | 6/6 | **6.45** | **5.55–6.54** | 0.079 s | Baseline | **+318.0%** |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 1.54 | 1.54–1.55 | 0.338 s | -76.1% | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 5.76 | 5.55–6.16 | **0.077 s** | -10.8% | **+273.0%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 1.53 | 0.75–1.56 | 0.329 s | -76.2% | -0.6% |
| Interactive `64 KiB × 6` | `rill_dual` | **6/6** | 2.15 | 0.97–2.19 | 0.157 s | -66.7% | **+39.2%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 215.83 | 193.02–251.71 | 0.083 s | Baseline | **+21.3%** |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 177.98 | 111.72–181.75 | 0.330 s | -17.5% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 211.01 | 178.30–242.97 | 0.082 s | -2.2% | **+18.6%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 187.34 | 107.25–203.72 | 0.326 s | -13.2% | **+5.3%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **278.84** | **213.10–307.12** | **0.079 s** | **+29.2%** | **+56.7%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 256.56 | 248.08–288.12 | **0.081 s** | Baseline | **+62.5%** |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 157.92 | 131.34–165.67 | 0.333 s | -38.4% | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 216.24 | 212.03–241.45 | 0.091 s | -15.7% | **+36.9%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 226.49 | 213.37–279.53 | 0.336 s | -11.7% | **+43.4%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **304.03** | **259.26–324.37** | 0.091 s | **+18.5%** | **+92.5%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 10.92 | 10.84–12.61 | **0.000 s** | Baseline | **+986.4%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 1/3 | 1.00 | 1.00–1.00 | 0.001 s | -90.8% | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 10.78 | 10.70–10.85 | **0.000 s** | -1.3% | **+972.7%** |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 8.80 | 8.12–10.06 | **0.000 s** | -19.4% | **+776.1%** |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **21.38** | **21.05–23.20** | **0.000 s** | **+95.9%** | **+2027.7%** |
| 4-Metric GeoMean | `hy2_v4` / `hy2_v6` | 18/18 / 16/18 | 44.44 / 14.45 | — | — | Baseline / -67.5% | +207.5% / Baseline |
| 4-Metric GeoMean | **`rill_v4`** / **`rill_v6`** / **`rill_dual`** | **18/18** each | **41.03** / **27.52** / **44.43** | — | — | 0.92× / 0.62× / 1.00× | **2.84×** / **1.90×** / **3.07×** |

| Mode | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. `hy2_v4`) | Client Total Wire | Client CPU (RSS) | Server CPU/Sess (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hy2_v4` | 327.55 MB | 373.20 MB (+23.4%) | 38.39 MB | 411.58 MB (+25.7%, Baseline) | 569.68 MB | 10.45 s (61.2 MiB) | 13.08 s/sess (59.5 MiB, 2 sess) |
| `hy2_v6` | 310.77 MB | 321.97 MB (+6.5%) | 32.98 MB | **354.96 MB (+14.2%, -13.8%)** | 768.78 MB | 12.32 s (63.3 MiB) | ↑ shared server |
| **`rill_v4`** | 327.55 MB | 359.25 MB (+18.8%) | **27.45 MB** | **386.70 MB (+18.1%, -6.0%)** | **357.24 MB** | **6.93 s (24.4 MiB)** | **9.80 s/sess (-25.1%, 31.4 MiB, 3 sess)** |
| **`rill_v6`** | 327.55 MB | **313.95 MB (+3.8%)** | 28.35 MB | **342.29 MB (+4.5%, -16.8%)** | **357.51 MB** | **6.68 s (25.2 MiB)** | ↑ shared server |
| **`rill_dual`** | 327.55 MB | 362.86 MB (+20.0%) *(v4 78.2% / v6 21.8%)* | 27.68 MB | **390.54 MB (+19.2%, -5.1%)** | **355.94 MB** | **6.56 s (48.4 MiB)** | ↑ shared server |

## India Oracle ARM64 — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | **Rill/4** | **8/8** | **0.96** | **0.63–1.30** | **0.382 s** | **+56.8% (1.57×)** |
| Interactive `64 KiB × 8` | Hysteria v2.14.0 | 8/8 | 0.62 | 0.42–0.66 | 0.401 s | Baseline |
| Single-stream `32 MiB × 5` | **Rill/4** | **5/5** | **177.82** | **83.73–231.09** | **0.378 s** | **+391.7% (4.92×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 36.17 | 32.26–140.17 | 0.400 s | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/4** | **4/4** | **206.39** | **186.86–253.68** | **0.387 s** | **+23.8% (1.24×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.0 | 4/4 | 166.75 | 146.91–190.00 | 0.391 s | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/4 | **3/3** | 9.76 | 8.84–10.18 | **0.000 s** | -6.6% (0.93×) |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.45** | **10.23–11.35** | **0.000 s** | Baseline |
| 4-Metric GeoMean | **Rill/4** | **20/20** | — | — | — | **+72.8% (1.73×)** |

| Protocol | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. Hy2) | Client Total Wire (vs. Hy2) | Server CPU (RSS) | Client CPU (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rill/4** | 327.68 MB | **312.91 MB (+3.4%)** | **27.18 MB** | **340.10 MB (+3.8%, -7.4%)** | **351.73 MB (-27.2%)** | **5.11 s (-62.8%, 85.4 MiB)** | **4.92 s (-48.3%, 67.5 MiB)** |
| Hysteria v2.14.0 | 327.68 MB | 331.99 MB (+9.7%) | 35.20 MB | 367.19 MB (+12.1%, Baseline) | 483.16 MB (Baseline) | 13.74 s (55.3 MiB) | 9.52 s (48.3 MiB) |

## RackNerd US West (1 vCPU / 1 GiB) — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | Rill/4 | **8/8** | 2.91 | 2.81–2.94 | 0.168 s | -7.7% (0.92×) |
| Interactive `64 KiB × 8` | **Hysteria v2.14.0** | 8/8 | **3.15** | **3.02–3.17** | **0.164 s** | Baseline |
| Single-stream `32 MiB × 5` | **Rill/4** | **5/5** | **165.55** | **118.79–190.91** | **0.173 s** | **+39.0% (1.39×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 119.13 | 118.74–136.56 | **0.173 s** | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/4** | **4/4** | **196.83** | **194.20–201.46** | 0.206 s | **+24.5% (1.25×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.0 | 4/4 | 158.08 | 139.03–180.48 | **0.196 s** | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/4 | **3/3** | 10.16 | 9.65–10.37 | **0.000 s** | -2.8% (0.97×) |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.45** | **10.25–11.92** | **0.000 s** | Baseline |
| 4-Metric GeoMean | **Rill/4** | **20/20** | — | — | — | **+11.6% (1.12×)** |

| Protocol | Payload | Server DL Wire (Ov) | Server UL Wire | Server Total Wire (Ov, vs. Hy2) | Client Total Wire (vs. Hy2) | Server CPU (RSS) | Client CPU (RSS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rill/4** | 327.68 MB | **316.03 MB (+4.5%)** | **27.48 MB** | **343.51 MB (+4.8%, -39.3%)** | **356.14 MB (-36.3%)** | **7.24 s (-37.7%, 68.8 MiB)** | **6.85 s (-49.9%, 47.5 MiB)** |
| Hysteria v2.14.0 | 327.68 MB | 528.97 MB (+74.9%) | 36.57 MB | 565.55 MB (+72.6%, Baseline) | 559.02 MB (Baseline) | 11.62 s (81.5 MiB) | 13.67 s (77.9 MiB) |

## US West Oracle ARM64 — Controlled Bidirectional Random Packet Loss (IPv4)

| Parameter | Configuration |
| :--- | :--- |
| Path & Baseline | Quanzhou Telecom → US West Oracle ARM64 (IPv4), 300 × 1,204 B UDP echo, 5 ms gap, 600 ms timeout, RTT `179.4 ms`, 300/300 |
| Loss Injection | Both nftables `input` chains, independent per-packet drops, `numgen random mod 1000 < P`, cold start per level |
| Empirical `nft` Drop | `+0%` DL 0.00% / UL 0.00% · `+10%` DL 10.01%–10.05% / UL 9.43%–9.85% · `+20%` DL 19.97%–20.20% / UL 19.79%–20.15% · `+30%` DL 29.98%–30.01% / UL 30.22%–30.30% |
| Protocols | Rill/4 (8 UDP lanes) vs. Hysteria v2.14.0 (Salamander, 29 ports) |

| Injected Loss | Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` | Interactive `64 KiB × 5` | Rill/4 | **5/5** | 2.92 | 2.91–3.02 | **0.165 s** | -0.6% (0.99×) |
| `+0%` | Interactive `64 KiB × 5` | **Hysteria v2.14.0** | 5/5 | **2.93** | **2.85–2.97** | 0.176 s | Baseline |
| `+0%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **306.35** | **174.24–333.92** | **0.166 s** | **+40.7% (1.41×)** |
| `+0%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 217.74 | 185.28–222.57 | 0.177 s | Baseline |
| `+0%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **471.14** | **370.32–476.03** | 0.176 s | **+111.7% (2.12×)** |
| `+0%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 222.54 | 187.83–223.99 | **0.171 s** | Baseline |
| `+0%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 11.68 | 11.36–12.02 | **0.000 s** | -5.5% (0.94×) |
| `+0%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **12.36** | **11.72–16.80** | **0.000 s** | Baseline |
| `+10%` | Interactive `64 KiB × 5` | **Rill/4** | **5/5** | **1.39** | **0.67–3.02** | **0.166 s** | **+33.0% (1.33×)** |
| `+10%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 1.05 | 0.70–1.57 | 0.169 s | Baseline |
| `+10%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **159.54** | **119.22–179.82** | 0.364 s | **+180.5% (2.80×)** |
| `+10%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 56.88 | 53.85–62.51 | **0.176 s** | Baseline |
| `+10%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **208.57** | **177.03–226.52** | 0.338 s | **+61.6% (1.62×)** |
| `+10%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 129.03 | 121.55–144.21 | **0.181 s** | Baseline |
| `+10%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 6.45 | 6.03–9.57 | **0.000 s** | -36.5% (0.63×) |
| `+10%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.17** | **9.57–10.34** | **0.000 s** | Baseline |
| `+20%` | Interactive `64 KiB × 5` | Rill/4 | **5/5** | 0.93 | 0.54–1.37 | 0.562 s | -8.8% (0.91×) |
| `+20%` | Interactive `64 KiB × 5` | **Hysteria v2.14.0** | 5/5 | **1.02** | **0.66–1.60** | **0.328 s** | Baseline |
| `+20%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **151.08** | **92.99–167.01** | 0.364 s | **+182.5% (2.83×)** |
| `+20%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 53.47 | 50.82–61.49 | **0.166 s** | Baseline |
| `+20%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **124.70** | **119.34–152.79** | 0.377 s | **+38.6% (1.39×)** |
| `+20%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 89.99 | 87.28–91.39 | **0.335 s** | Baseline |
| `+20%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 7.13 | 6.59–7.49 | **0.000 s** | -16.9% (0.83×) |
| `+20%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **8.59** | **8.37–8.99** | **0.000 s** | Baseline |
| `+30%` | Interactive `64 KiB × 5` | **Rill/4** | **5/5** | **0.55** | **0.54–0.91** | **0.176 s** | **+34.6% (1.35×)** |
| `+30%` | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.41 | 0.28–0.69 | 0.357 s | Baseline |
| `+30%` | Single-stream `32 MiB × 3` | **Rill/4** | **3/3** | **54.67** | **42.61–81.72** | 0.370 s | **+97.0% (1.97×)** |
| `+30%` | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 27.76 | 24.42–32.30 | **0.180 s** | Baseline |
| `+30%` | 4-stream `4×8 MiB × 3` | **Rill/4** | **3/3** | **91.20** | **90.50–92.25** | 0.564 s | **+56.0% (1.56×)** |
| `+30%` | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 58.47 | 57.07–71.33 | **0.540 s** | Baseline |
| `+30%` | Upload `4 MiB × 3` | Rill/4 | **3/3** | 3.55 | 1.55–5.30 | **0.000 s** | -48.3% (0.52×) |
| `+30%` | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **6.86** | **6.82–6.88** | **0.000 s** | Baseline |

| Injected Loss | 4-Metric GeoMean | Server Total Wire (Rill/4 vs. Hy2) | Client Total Wire (Rill/4 vs. Hy2) | Server CPU (Rill/4 vs. Hy2) | Client CPU (Rill/4 vs. Hy2) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` | **1.29× (+29.3%)** | **223.60 vs. 228.17 MB (-2.0%)** | **230.00 vs. 275.94 MB (-16.7%)** | **2.71 vs. 8.46 s (-68.0%)** | **2.84 vs. 5.96 s (-52.3%)** |
| `+10%` | **1.40× (+39.9%)** | **249.34 vs. 260.56 MB (-4.3%)** | **254.00 vs. 314.13 MB (-19.1%)** | **3.53 vs. 9.12 s (-61.3%)** | **3.35 vs. 6.80 s (-50.7%)** |
| `+20%` | **1.31× (+31.2%)** | **279.15 vs. 293.34 MB (-4.8%)** | **285.87 vs. 369.76 MB (-22.7%)** | **4.36 vs. 10.74 s (-59.4%)** | **3.63 vs. 7.75 s (-53.2%)** |
| `+30%` | **1.21× (+20.9%)** | **321.56 vs. 335.13 MB (-4.0%)** | **326.82 vs. 420.41 MB (-22.3%)** | **6.99 vs. 12.78 s (-45.3%)** | **5.34 vs. 9.01 s (-40.7%)** |
