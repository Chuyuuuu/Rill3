# Benchmarks

[简体中文](../zh-CN/benchmarks.md) · **English**

## Test Environment

| Node Role | Hardware & Kernel | Measured Link Characteristics | Protocol & Test Configuration |
| :--- | :--- | :--- | :--- |
| Quanzhou China Telecom (Client) | 2 vCPU x86_64, Debian 11, Linux 5.10, 16 MiB buffers | Dual-stack; IPv4 & IPv6 uplinks independently capped at ~10 Mbps; downlink ~500 Mbps ceiling | Unified load generator; randomized interleaving; incompressible random streams via loopback `origin.py`; end-to-end SHA-256 verification |
| France Node | 1 vCPU Xeon E5-2680 v4 (AVX2), 967 MiB RAM, Debian 13, Linux 6.12 | IPv4 only; RTT 188–211 ms; daytime return UDP loss 15%–22% | Rill/3 (`adea5df`, 8 lanes) vs. Hysteria v2.14.1 (port-hopping) |
| US West Oracle Node | 2 vCPU ARM64 Neoverse-N1, 11.9 GiB RAM, Ubuntu, Linux 7.0 | Dual-stack; IPv4/IPv6 RTT 168–180 ms (ICMP disabled on OCI) | 5-way dual-stack: Rill/3 (8 lanes v4/v6/dual) vs. Hysteria v2.14.0 (port-hopping) |
| Hong Kong Asymmetric Node | 2 vCPU EPYC 7513, 7.9 GiB RAM, Ubuntu, Linux 6.8, `fq` | Dual-stack; IPv4 RTT 76–92 ms (~60% daytime UDP loss); IPv6 RTT 332–340 ms | 5-way dual-stack: Rill/3 (8 lanes v4/v6/dual) vs. Hysteria v2.14.1 (port-hopping) |

| Protocol | Parameters |
| :--- | :--- |
| Rill/3 | `-cover mimic -stealth standard -sni www.apple.com -fallback -probe-site`, pure adaptive (`-target-mbps` disabled), 8 lanes |
| Hysteria2 | Salamander obfuscation, port-hopping (`61001–61949`), `up: 100 mbps / down: 300 mbps` |

## France Node (1 vCPU / 1 GiB) — Daytime IPv4

| Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | **Rill/3 (`adea5df`)** | **8/8** | **2.75** | 1.26–**2.78** | **0.188 s** | **+439.2% (5.39×)** |
| Interactive `64 KiB × 8` | Hysteria v2.14.1 | 8/8 | 0.51 | 0.41–0.72 | 0.487 s | Baseline |
| Single-stream `32 MiB × 5` | **Rill/3 (`adea5df`)** | **5/5** | **219.17** | **200.79–233.01** | **0.188 s** | **+353.7% (4.54×)** |
| Single-stream `32 MiB × 5` | Hysteria v2.14.1 | 5/5 | 48.31 | 37.76–66.57 | 0.482 s | Baseline |
| 4-stream `4×8 MiB × 4` | **Rill/3 (`adea5df`)** | **4/4** | **190.61** | **154.67–239.52** | **0.209 s** | **+140.8% (2.41×)** |
| 4-stream `4×8 MiB × 4` | Hysteria v2.14.1 | 4/4 | 79.17 | 70.52–82.49 | 0.456 s | Baseline |
| Single-stream Upload `8 MiB × 3` | **Rill/3 (`adea5df`)** | **3/3** | 10.17 | **9.86–10.37** | **0.000 s** | -0.5% |
| Single-stream Upload `8 MiB × 3` | Hysteria v2.14.1 | 3/3 | 10.22 | 9.43–10.22 | 0.227 s | Baseline |
| 4-Metric GeoMean & CPU | **Rill/3 (`adea5df`)** | **20/20** | — | Server **6 s** (127 MiB) | Client **7 s** | **+176.7% (2.77×)** |
| 4-Metric GeoMean & CPU | Hysteria v2.14.1 | 20/20 | — | Server 7 s (55 MiB) | Client 10 s | Baseline |

## France Node (1 vCPU / 1 GiB) — Off-Peak IPv4 (03:30)

| Workload | Rill/3 (`d0725d1`) | Hysteria v2.14.1 | vs. Hysteria2 |
| :--- | :---: | :---: | :---: |
| Interactive `64 KiB × 8` | **2.53 Mbps** | 1.27 Mbps | **+99.2% (1.99×)** |
| Single-stream `32 MiB × 5` | **355.56 Mbps** (peak 363.96) | 146.62 Mbps | **+142.5% (2.43×)** |
| 4-stream `4×8 MiB × 4` | **344.80 Mbps** (peak 369.90) | 195.88 Mbps | **+76.0% (1.76×)** |
| Single-stream Upload `8 MiB × 3` | 10.06 Mbps | 10.09 Mbps | -0.3% |
| Pass Rate / 4-Metric GeoMean / Server CPU | **20/20** / **2.03×** / **4 s** | 20/20 / 1.00× / 5 s | **+103.0%** |

## US West Oracle ARM64 — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 0.63 | 0.48–1.00 | 0.350 s | Baseline | -33.7% |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.95 | 0.57–0.96 | 0.369 s | +50.8% | Baseline |
| Interactive `64 KiB × 6` | **`rill_v4`** | **6/6** | **3.09** | **2.96–3.10** | **0.168 s** | **+390.5%** | **+225.3%** |
| Interactive `64 KiB × 6` | **`rill_v6`** | **6/6** | **2.86** | 1.30–2.97 | **0.177 s** | **+354.0%** | **+201.1%** |
| Interactive `64 KiB × 6` | **`rill_dual`** | **6/6** | **2.83** | 1.33–3.01 | **0.174 s** | **+349.2%** | **+197.9%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 60.84 | 53.35–64.25 | 0.373 s | Baseline | -0.5% |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 61.14 | 44.56–70.14 | 0.365 s | +0.5% | Baseline |
| Single-stream `32 MiB × 5` | **`rill_v4`** | **5/5** | **228.10** | **178.86**–242.99 | **0.168 s** | **+274.9%** | **+273.1%** |
| Single-stream `32 MiB × 5` | **`rill_v6`** | **5/5** | **173.98** | 118.18–**260.80** | **0.176 s** | **+186.0%** | **+184.6%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **231.21** | 149.53–253.60 | **0.173 s** | **+280.0%** | **+278.2%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 99.51 | 81.47–113.66 | 0.524 s | Baseline | +14.2% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 87.14 | 85.02–104.45 | 0.386 s | -12.4% | Baseline |
| 4-stream `4×8 MiB × 4` | **`rill_v4`** | **4/4** | **231.65** | 212.50–**253.03** | **0.174 s** | **+132.8%** | **+165.8%** |
| 4-stream `4×8 MiB × 4` | **`rill_v6`** | **4/4** | **208.31** | 201.67–219.45 | **0.187 s** | **+109.3%** | **+139.1%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **240.81** | **230.55**–244.78 | **0.182 s** | **+142.0%** | **+176.3%** |
| Single-stream Upload `16 MiB × 3` | `hy2_v4` | 3/3 | 9.80 | 9.80–10.02 | 0.186 s | Baseline | +3.6% |
| Single-stream Upload `16 MiB × 3` | `hy2_v6` | 1/3 | 9.46 | 9.46–9.46 | 0.539 s | -3.5% | Baseline |
| Single-stream Upload `16 MiB × 3` | `rill_v4` | **3/3** | 9.85 | 9.83–9.94 | **0.000 s** | +0.5% | +4.1% |
| Single-stream Upload `16 MiB × 3` | `rill_v6` | **3/3** | 9.75 | 9.60–9.75 | **0.000 s** | -0.5% | +3.1% |
| Single-stream Upload `16 MiB × 3` | **`rill_dual`** | **3/3** | **17.40** | **17.12–18.18** | **0.000 s** | **+77.6%** | **+83.9%** |
| Server Resource | Rill/3 (3 sessions) / Hy2 (2 sessions) | — | — | **28 s CPU (96.6 MiB)** / 32 s CPU (69.9 MiB) | — | — | — |

## Hong Kong Asymmetric Dual-Stack — Dual-Stack 5-Way

| Workload | Mode | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. `hy2_v4` | vs. `hy2_v6` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Interactive `64 KiB × 6` | `hy2_v4` | 6/6 | 1.19 | 0.90–1.50 | 0.153 s | Baseline | +205.1% |
| Interactive `64 KiB × 6` | `hy2_v6` | 6/6 | 0.39 | 0.38–0.52 | 0.673 s | -67.2% | Baseline |
| Interactive `64 KiB × 6` | `rill_v4` | **6/6** | 0.68 | 0.60–1.48 | **0.077 s** | -42.9% | +74.4% |
| Interactive `64 KiB × 6` | **`rill_v6`** | **6/6** | **1.57** | **1.54**–1.58 | 0.332 s | **+31.9%** | **+302.6%** |
| Interactive `64 KiB × 6` | **`rill_dual`** | **6/6** | **2.15** | 0.55–**2.50** | 0.162 s | **+80.7%** | **+451.3%** |
| Single-stream `32 MiB × 5` | `hy2_v4` | 5/5 | 54.16 | 45.88–63.15 | 0.161 s | Baseline | +69.6% |
| Single-stream `32 MiB × 5` | `hy2_v6` | 5/5 | 31.93 | 21.26–37.98 | 0.671 s | -41.0% | Baseline |
| Single-stream `32 MiB × 5` | `rill_v4` | **5/5** | 45.90 | 31.17–50.83 | **0.077 s** | -15.3% | +43.8% |
| Single-stream `32 MiB × 5` | **`rill_v6`** | **5/5** | **136.62** | **106.22–175.79** | 0.332 s | **+152.3%** | **+327.9%** |
| Single-stream `32 MiB × 5` | **`rill_dual`** | **5/5** | **96.73** | 84.91–129.86 | 0.240 s | **+78.6%** | **+202.9%** |
| 4-stream `4×8 MiB × 4` | `hy2_v4` | 4/4 | 97.75 | 94.34–109.61 | 0.218 s | Baseline | +52.6% |
| 4-stream `4×8 MiB × 4` | `hy2_v6` | 4/4 | 64.05 | 55.06–69.53 | 0.697 s | -34.5% | Baseline |
| 4-stream `4×8 MiB × 4` | `rill_v4` | **4/4** | 37.80 | 30.33–41.93 | 0.094 s | -61.3% | -41.0% |
| 4-stream `4×8 MiB × 4` | **`rill_v6`** | **4/4** | **186.96** | 139.91–**206.61** | 0.344 s | **+91.3%** | **+191.9%** |
| 4-stream `4×8 MiB × 4` | **`rill_dual`** | **4/4** | **185.85** | **164.01**–200.27 | **0.086 s** | **+90.1%** | **+190.2%** |
| Single-stream Upload `8 MiB × 3` | `hy2_v4` | 3/3 | 10.68 | 10.63–11.93 | 0.080 s | Baseline | — |
| Single-stream Upload `8 MiB × 3` | `hy2_v6` | 0/3 | Failed | — | — | Failed | — |
| Single-stream Upload `8 MiB × 3` | `rill_v4` | **3/3** | 7.18 | 6.12–8.83 | **0.000 s** | -32.8% | — |
| Single-stream Upload `8 MiB × 3` | `rill_v6` | **3/3** | 6.10 | 3.95–8.37 | **0.000 s** | -42.9% | — |
| Single-stream Upload `8 MiB × 3` | **`rill_dual`** | **3/3** | **15.58** | 8.51–**15.64** | **0.000 s** | **+45.9%** | — |

## US West Oracle ARM64 — Controlled Bidirectional Random Packet Loss (IPv4)

| Parameter | Configuration |
| :--- | :--- |
| Path & Baseline | Quanzhou Telecom → US West Oracle ARM64 (IPv4); pre-test 300×1204B UDP probe RTT `184.6 ms`, natural RTT loss `16.7%` (~8.3% one-way) |
| Loss Injection | Receiver-side `nftables` `input` hook (`numgen random mod 1000 < P`) on both ends (independent per-packet drop; GSO & `fq_codel` intact); cold client restart per tier |
| Empirical `nft` Drop | `+0%`: `0.00%`; `+10%`: DL `9.95–9.99%` / UL `9.40–10.10%`; `+20%`: DL `19.98–20.00%` / UL `19.69–20.35%`; `+30%`: DL `29.89–29.98%` / UL `29.85–29.98%` |
| Protocols | Rill/3 (`0ac556a`, 8 lanes, `-cover mimic -stealth standard -sni www.apple.com -fallback -probe-site`, pure adaptive) vs. Hysteria v2.14.0 (Salamander, 29-port hopping, `up: 100 / down: 300 mbps`) |

| Injected Loss (Est. 1-Way) | Workload | Protocol | Pass | Median (Mbps) | Range (Worst–Best) | TTFB | vs. Hysteria2 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `+0%` (~8.3%) | Interactive `64 KiB × 5` | **Rill/3 (`0ac556a`)** | **5/5** | **2.93** | **2.85–2.99** | **0.174 s** | **+211.7% (3.12×)** |
| `+0%` (~8.3%) | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.94 | 0.47–0.99 | 0.355 s | Baseline |
| `+0%` (~8.3%) | Single-stream `32 MiB × 3` | **Rill/3 (`0ac556a`)** | **3/3** | **112.40** | **67.92–160.10** | **0.165 s** | **+128.5% (2.29×)** |
| `+0%` (~8.3%) | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 49.19 | 43.06–54.51 | 0.357 s | Baseline |
| `+0%` (~8.3%) | 4-stream `4×8 MiB × 3` | **Rill/3 (`0ac556a`)** | **3/3** | **190.64** | **187.55–219.62** | **0.175 s** | **+97.5% (1.97×)** |
| `+0%` (~8.3%) | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 96.55 | 85.13–123.65 | 0.394 s | Baseline |
| `+0%` (~8.3%) | Upload `4 MiB × 3` | Rill/3 (`0ac556a`) | **3/3** | 8.25 | 7.95–8.36 | **0.000 s** | -27.0% |
| `+0%` (~8.3%) | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **11.30** | **10.50–11.39** | 0.378 s | Baseline |
| `+10%` (~17.5%) | Interactive `64 KiB × 5` | **Rill/3 (`0ac556a`)** | **5/5** | **2.85** | **1.32–2.90** | **0.169 s** | **+418.2% (5.18×)** |
| `+10%` (~17.5%) | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.55 | 0.28–0.71 | 0.553 s | Baseline |
| `+10%` (~17.5%) | Single-stream `32 MiB × 3` | **Rill/3 (`0ac556a`)** | **3/3** | **90.39** | **66.05–107.34** | **0.169 s** | **+137.4% (2.37×)** |
| `+10%` (~17.5%) | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 38.07 | 35.78–38.89 | 0.375 s | Baseline |
| `+10%` (~17.5%) | 4-stream `4×8 MiB × 3` | **Rill/3 (`0ac556a`)** | **3/3** | **180.92** | **144.72–189.01** | **0.174 s** | **+191.7% (2.92×)** |
| `+10%` (~17.5%) | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 62.02 | 55.66–69.22 | 0.785 s | Baseline |
| `+10%` (~17.5%) | Upload `4 MiB × 3` | Rill/3 (`0ac556a`) | **3/3** | 8.09 | 7.51–8.51 | **0.000 s** | -19.9% |
| `+10%` (~17.5%) | Upload `4 MiB × 3` | **Hysteria v2.14.0** | 3/3 | **10.10** | **8.94–10.31** | 0.190 s | Baseline |
| `+20%` (~26.7%) | Interactive `64 KiB × 5` | **Rill/3 (`0ac556a`)** | **5/5** | **2.86** | **0.86–2.94** | **0.178 s** | **+550.0% (6.50×)** |
| `+20%` (~26.7%) | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.44 | 0.31–0.55 | 0.628 s | Baseline |
| `+20%` (~26.7%) | Single-stream `32 MiB × 3` | **Rill/3 (`0ac556a`)** | **3/3** | **78.30** | **50.60–101.20** | **0.169 s** | **+176.5% (2.76×)** |
| `+20%` (~26.7%) | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 3/3 | 28.32 | 24.17–31.68 | 0.563 s | Baseline |
| `+20%` (~26.7%) | 4-stream `4×8 MiB × 3` | **Rill/3 (`0ac556a`)** | **3/3** | **128.95** | **94.28–129.61** | **0.180 s** | **+205.6% (3.06×)** |
| `+20%` (~26.7%) | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 42.20 | 36.27–56.78 | 0.737 s | Baseline |
| `+20%` (~26.7%) | Upload `4 MiB × 3` | **Rill/3 (`0ac556a`)** | **3/3** | **7.39** | **6.91–9.22** | **0.000 s** | **+20.9% (1.21×)** |
| `+20%` (~26.7%) | Upload `4 MiB × 3` | Hysteria v2.14.0 | 3/3 | 6.11 | 4.25–6.86 | 0.397 s | Baseline |
| `+30%` (~35.8%) | Interactive `64 KiB × 5` | **Rill/3 (`0ac556a`)** | **5/5** | **2.74** | **1.35–2.89** | **0.176 s** | **+953.8% (10.54×)** |
| `+30%` (~35.8%) | Interactive `64 KiB × 5` | Hysteria v2.14.0 | 5/5 | 0.26 | 0.14–0.46 | 0.650 s | Baseline |
| `+30%` (~35.8%) | Single-stream `32 MiB × 3` | **Rill/3 (`0ac556a`)** | **3/3** | **63.10** | **46.25–65.14** | **0.168 s** | **+184.4% (2.84×)** |
| `+30%` (~35.8%) | Single-stream `32 MiB × 3` | Hysteria v2.14.0 | 2/3 | 22.19 | 20.60–23.78 | 0.633 s | Baseline |
| `+30%` (~35.8%) | 4-stream `4×8 MiB × 3` | **Rill/3 (`0ac556a`)** | **3/3** | **96.89** | **74.86–103.30** | **0.181 s** | **+133.5% (2.33×)** |
| `+30%` (~35.8%) | 4-stream `4×8 MiB × 3` | Hysteria v2.14.0 | 3/3 | 41.50 | 36.18–56.57 | 1.124 s | Baseline |
| `+30%` (~35.8%) | Upload `4 MiB × 3` | **Rill/3 (`0ac556a`)** | **3/3** | **6.06** | **5.22–6.28** | **0.000 s** | **+27.3% (1.27×)** |
| `+30%` (~35.8%) | Upload `4 MiB × 3` | Hysteria v2.14.0 | 3/3 | 4.76 | 4.33–6.33 | 0.400 s | Baseline |
