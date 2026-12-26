# Benchmarks

[简体中文](../zh-CN/benchmarks.md) · **English**

## Test Environment

| Node Role | Hardware & Kernel | Measured Link Characteristics | Protocol & Test Configuration |
| :--- | :--- | :--- | :--- |
| Quanzhou China Telecom (Client) | 2 vCPU x86_64, Debian 11, Linux 5.10, 16 MiB buffers | Dual-stack; IPv4 & IPv6 uplinks independently capped at ~10 Mbps; downlink ~500 Mbps ceiling | Unified load generator; randomized interleaving; incompressible random streams via loopback `origin.py`; end-to-end SHA-256 verification |
| France Node | 1 vCPU Xeon E5-2680 v4 (AVX2), 967 MiB RAM, Debian 13, Linux 6.12 | IPv4 only; RTT 200–209 ms | Rill/3 (`2df5899`, 8 lanes) vs. Hysteria v2.14.0 (29-port hopping) |
| US West Oracle Node | 2 vCPU ARM64 Neoverse-N1, 11.9 GiB RAM, Ubuntu, Linux 7.0 | Dual-stack; IPv4/IPv6 RTT 170–192 ms (ICMP disabled on OCI) | 5-way dual-stack: Rill/3 (`2df5899`, 8 lanes v4/v6/dual) vs. Hysteria v2.14.0 (29-port hopping) |
| Hong Kong Asymmetric Node | 2 vCPU EPYC 7513, 7.9 GiB RAM, Ubuntu, Linux 6.8, `fq` | Dual-stack; IPv4 RTT 96–99 ms; IPv6 RTT 329–340 ms | 5-way dual-stack: Rill/3 (`2df5899`, 8 lanes v4/v6/dual) vs. Hysteria v2.14.0 (29-port hopping) |

| Protocol | Parameters |
| :--- | :--- |
| Rill/3 (`2df5899`) | `-cover mimic -stealth standard -sni www.apple.com -fallback -probe-site -fast-open`, pure adaptive (`-target-mbps` disabled), 8 lanes |
| Hysteria2 (`v2.14.0`) | Salamander obfuscation, 29-port hopping (`51921–51949` FR/HK; `61921–61949` US, `hopInterval: 30s`), `up: 100 mbps / down: 300 mbps` |

## France Node (1 vCPU / 1 GiB) — IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | **Rill/3 (`2df5899`)** | **8/8** | **2.77** | **2.40–2.78** | **0.189 s** | **+133.3% (2.33×)** |
| Interactive `64 KiB × 8` | Hysteria v2.14.0 | 8/8 | 1.19 | 1.17–1.19 | 0.441 s | Baseline |
| Single-stream `32 MiB × 5` | **Rill/3 (`2df5899`)** | **5/5** | **274.67** | 113.23–**296.03** | **0.190 s** | **+62.0% (1.62×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.0 | 5/5 | 169.50 | **150.44**–170.28 | 0.433 s | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/3 (`2df5899`)** | **4/4** | **345.12** | **245.50–386.44** | **0.217 s** | **+74.3% (1.74×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.0 | 4/4 | 198.00 | 196.10–198.63 | 0.431 s | Baseline |
| Single-stream Upload `8 MiB × 3` | Rill/3 (`2df5899`) | **3/3** | 9.27 | 8.89–9.38 | **0.000 s** | -7.2% |
| Single-stream Upload `8 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **9.99** | **9.80–10.83** | 0.223 s | Baseline |
| 4-Metric GeoMean & CPU | **Rill/3 (`2df5899`)** | **20/20** | — | Server **5.9 s** (109.8 MiB) | Client **5.9 s** | **+57.2% (1.57×)** |
| 4-Metric GeoMean & CPU | Hysteria v2.14.0 | 20/20 | — | Server 6.1 s (60.1 MiB) | Client 7.8 s | Baseline |

## US West Oracle ARM64 — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 1.41 | 1.34–1.44 | 0.371 s | Baseline | +1.0% |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 1.39 | 0.88–1.43 | 0.375 s | -1.0% | Baseline |
| Interactive `64 KiB × 6` | **`rill_v4`** | **6/6** | **2.94** | 2.93–2.94 | 0.178 s | **+108.8%** | **+111.0%** |
| Interactive `64 KiB × 6` | **`rill_v6`** | **6/6** | **3.03** | **2.97–3.03** | **0.172 s** | **+115.1%** | **+117.3%** |
| Interactive `64 KiB × 6` | **`rill_dual`** | **6/6** | **2.87** | 2.80–2.88 | 0.178 s | **+104.4%** | **+106.5%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 156.09 | 127.38–184.52 | 0.383 s | Baseline | +2.5% |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 152.32 | 72.79–167.21 | 0.364 s | -2.4% | Baseline |
| Single-stream `32 MiB × 5` | **`rill_v4`** | **5/5** | **321.34** | 133.34–**445.99** | 0.178 s | **+105.9%** | **+111.0%** |
| Single-stream `32 MiB × 5` | **`rill_v6`** | **5/5** | **209.76** | **134.35**–246.89 | **0.176 s** | **+34.4%** | **+37.7%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **311.98** | 117.62–370.54 | 0.177 s | **+99.9%** | **+104.8%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 182.22 | 154.14–186.07 | 0.387 s | Baseline | +12.2% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 162.44 | 139.53–173.71 | 0.368 s | -10.9% | Baseline |
| 4-stream `4×8 MiB × 4` | **`rill_v4`** | **4/4** | **283.66** | 211.26–328.10 | 0.185 s | **+55.7%** | **+74.6%** |
| 4-stream `4×8 MiB × 4` | **`rill_v6`** | **4/4** | **224.62** | 200.27–254.50 | **0.181 s** | **+23.3%** | **+38.3%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **409.16** | **322.20–427.45** | 0.184 s | **+124.5%** | **+151.9%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v4` | 3/3 | 9.90 | 9.77–10.41 | 0.181 s | Baseline | +4.8% |
| Single-stream Upload `16 MiB × 3` | `hy2_v6` | 1/3 | 9.45 | 9.45–9.45 | 0.518 s | -4.5% | Baseline |
| Single-stream Upload `16 MiB × 3` | `rill_v4` | **3/3** | 9.19 | 7.84–9.75 | **0.000 s** | -7.1% | -2.7% |
| Single-stream Upload `16 MiB × 3` | `rill_v6` | **3/3** | 9.43 | 9.37–9.52 | **0.000 s** | -4.8% | -0.3% |
| Single-stream Upload `16 MiB × 3` | **`rill_dual`** | **3/3** | **19.68** | **15.93–19.91** | **0.000 s** | **+98.8%** | **+108.3%** |
| Server Resource | Rill/3 (3 sessions) / Hy2 (2 sessions) | — | — | **25.9 s CPU (44.2 MiB)** / 28.5 s CPU (65.3 MiB) | — | — | — |

## Hong Kong Asymmetric Dual-Stack — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 3.28 | 3.25–3.29 | 0.157 s | Baseline | +335.0% |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.76 | 0.75–0.76 | 0.693 s | -77.0% | Baseline |
| Interactive `64 KiB × 6` | **`rill_v4`** | **6/6** | **6.32** | **5.52–6.97** | **0.075 s** | **+92.3%** | **+736.5%** |
| Interactive `64 KiB × 6` | `rill_v6` | **6/6** | 1.60 | 1.57–1.60 | 0.328 s | -51.4% | **+111.4%** |
| Interactive `64 KiB × 6` | **`rill_dual`** | **6/6** | **6.54** | 2.60–6.66 | 0.079 s | **+99.0%** | **+765.7%** |
| Single-stream `32 MiB × 5` | **`hy2_v4`** | 5/5 | **187.68** | **172.90**–211.39 | 0.154 s | Baseline | +332.8% |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 43.37 | 37.09–108.04 | 0.668 s | -76.9% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 186.50 | 151.62–200.89 | **0.077 s** | -0.6% | **+330.0%** |
| Single-stream `32 MiB × 5` | `rill_v6` | **5/5** | 144.86 | 92.86–198.70 | 0.326 s | -22.8% | **+234.0%** |
| Single-stream `32 MiB × 5` | `rill_dual` | **5/5** | 181.80 | 144.04–**256.95** | 0.081 s | -3.1% | **+319.2%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 206.71 | 198.59–222.57 | 0.153 s | Baseline | +33.5% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 154.89 | 110.52–167.97 | 0.658 s | -25.1% | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 185.91 | 168.93–190.62 | 0.087 s | -10.1% | **+20.0%** |
| 4-stream `4×8 MiB × 4` | `rill_v6` | **4/4** | 153.12 | 119.10–175.35 | 0.338 s | -25.9% | -1.1% |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **231.76** | **223.08–282.67** | **0.085 s** | **+12.1%** | **+49.6%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 10.71 | 10.54–12.34 | 0.078 s | Baseline | +973.3% |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 2/3 | 1.00 | 0.98–1.01 | 0.334 s | -90.7% | Baseline |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 9.98 | 8.01–10.17 | **0.000 s** | -6.8% | **+900.2%** |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 8.85 | 7.48–8.96 | **0.000 s** | -17.4% | **+786.7%** |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **18.23** | **17.61–19.89** | **0.000 s** | **+70.2%** | **+1727.2%** |
| Server Resource | Rill/3 (3 sessions) / Hy2 (2 sessions) | — | — | 38.7 s CPU (**26.6 MiB**) / **25.6 s CPU** (63.3 MiB) | — | — | — |

## US West Oracle ARM64 — Controlled Bidirectional Random Packet Loss (IPv4)

| Parameter | Configuration |
| :--- | :--- |
| Path & Baseline | Quanzhou Telecom → US West Oracle ARM64 (IPv4); pre-test 300×1204B UDP probe RTT `191.8 ms`, natural RTT loss `0.0%` (~0.0% one-way) |
| Loss Injection | Receiver-side `nftables` `input` hook (`numgen random mod 1000 < P`) on both ends (independent per-packet drop; GSO & `fq_codel` intact); cold client restart per tier |
| Empirical `nft` Drop | `+0%`: `0.00%`; `+10%`: DL `9.97–10.09%` / UL `10.13%`; `+20%`: DL `20.06–20.25%` / UL `20.02–20.52%`; `+30%`: DL `29.86–29.96%` / UL `29.44–30.10%` |
| Protocols | Rill/3 (`2df5899`, 8 lanes, `-cover mimic -stealth standard -sni www.apple.com -fallback -probe-site -fast-open`, pure adaptive) vs. Hysteria v2.14.0 (Salamander, 29-port hopping, `up: 100 / down: 300 mbps`) |

| Injected Loss (Est. 1-Way) | Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` (~0.0%) | Interactive `64 KiB × 5` | **Rill/3 (`2df5899`)** | **5/5** | **2.92** | **2.90–2.93** | **0.179 s** | **+114.4% (2.14×)** |
| `+0%` (~0.0%) | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 1.36 | 1.32–1.37 | 0.383 s | Baseline |
| `+0%` (~0.0%) | Single-stream `32 MiB × 3` | **Rill/3 (`2df5899`)** | **3/3** | **344.82** | **159.75–413.55** | **0.178 s** | **+116.6% (2.17×)** |
| `+0%` (~0.0%) | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 159.21 | 157.54–182.91 | 0.384 s | Baseline |
| `+0%` (~0.0%) | 4-stream `4×8 MiB × 3` | **Rill/3 (`2df5899`)** | **3/3** | **428.11** | **267.57–433.84** | **0.190 s** | **+158.2% (2.58×)** |
| `+0%` (~0.0%) | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 165.78 | 145.12–188.29 | 0.381 s | Baseline |
| `+0%` (~0.0%) | Upload `4 MiB × 3` | Rill/3 (`2df5899`) | **3/3** | 9.88 | 9.08–10.24 | **0.000 s** | -12.4% |
| `+0%` (~0.0%) | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **11.28** | **11.03–13.73** | 0.190 s | Baseline |
| `+10%` (~10.0%) | Interactive `64 KiB × 5` | **Rill/3 (`2df5899`)** | **5/5** | **2.87** | **1.28–2.89** | **0.180 s** | **+193.2% (2.93×)** |
| `+10%` (~10.0%) | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.98 | 0.71–0.98 | 0.357 s | Baseline |
| `+10%` (~10.0%) | Single-stream `32 MiB × 3` | **Rill/3 (`2df5899`)** | **3/3** | **191.43** | **118.33–208.60** | **0.180 s** | **+244.5% (3.44×)** |
| `+10%` (~10.0%) | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 55.57 | 53.15–56.29 | 0.379 s | Baseline |
| `+10%` (~10.0%) | 4-stream `4×8 MiB × 3` | **Rill/3 (`2df5899`)** | **3/3** | **187.15** | **176.21–187.63** | **0.192 s** | **+82.7% (1.83×)** |
| `+10%` (~10.0%) | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 102.45 | 92.11–106.70 | 0.380 s | Baseline |
| `+10%` (~10.0%) | Upload `4 MiB × 3` | Rill/3 (`2df5899`) | **3/3** | 5.61 | 4.96–6.41 | **0.000 s** | -37.9% |
| `+10%` (~10.0%) | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **9.03** | **8.60–9.11** | 0.192 s | Baseline |
| `+20%` (~20.0%) | Interactive `64 KiB × 5` | **Rill/3 (`2df5899`)** | **5/5** | **2.91** | **1.26–2.92** | **0.178 s** | **+456.6% (5.57×)** |
| `+20%` (~20.0%) | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.52 | 0.30–0.88 | 0.580 s | Baseline |
| `+20%` (~20.0%) | Single-stream `32 MiB × 3` | **Rill/3 (`2df5899`)** | **3/3** | **185.96** | **105.48–212.93** | **0.179 s** | **+444.1% (5.44×)** |
| `+20%` (~20.0%) | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 34.18 | 32.04–38.70 | 0.599 s | Baseline |
| `+20%` (~20.0%) | 4-stream `4×8 MiB × 3` | **Rill/3 (`2df5899`)** | **3/3** | **157.38** | **137.13–164.07** | **0.184 s** | **+115.0% (2.15×)** |
| `+20%` (~20.0%) | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 73.22 | 66.73–77.80 | 0.383 s | Baseline |
| `+20%` (~20.0%) | Upload `4 MiB × 3` | Rill/3 (`2df5899`) | **3/3** | 7.55 | 7.42–**9.33** | **0.000 s** | -7.7% |
| `+20%` (~20.0%) | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **8.18** | **8.15**–9.01 | 0.180 s | Baseline |
| `+30%` (~30.0%) | Interactive `64 KiB × 5` | **Rill/3 (`2df5899`)** | **5/5** | **2.87** | **0.37–2.91** | **0.181 s** | **+614.5% (7.14×)** |
| `+30%` (~30.0%) | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.40 | 0.28–0.51 | 0.859 s | Baseline |
| `+30%` (~30.0%) | Single-stream `32 MiB × 3` | **Rill/3 (`2df5899`)** | **3/3** | **166.45** | **48.67–179.13** | **0.181 s** | **+613.0% (7.13×)** |
| `+30%` (~30.0%) | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 23.35 | 21.75–26.37 | 0.598 s | Baseline |
| `+30%` (~30.0%) | 4-stream `4×8 MiB × 3` | **Rill/3 (`2df5899`)** | **3/3** | **169.23** | **99.23–172.52** | **0.184 s** | **+242.4% (3.42×)** |
| `+30%` (~30.0%) | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 49.42 | 48.69–53.24 | 0.852 s | Baseline |
| `+30%` (~30.0%) | Upload `4 MiB × 3` | Rill/3 (`2df5899`) | **3/3** | 5.91 | **5.21–7.06** | **0.000 s** | -4.5% |
| `+30%` (~30.0%) | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **6.19** | 4.78–6.97 | 0.645 s | Baseline |
