# OrthoGuard-XDP v2

**Two-tier in-kernel eBPF/XDP + TC Egress intrusion detection with zero-reload Moving Target Defense (GBDT-MTD), bit-exact Python–C–BPF integer parity, and verifiable live Linux kernel receipts.**

![Linux kernel 6.18.58.1 verifier PASS](https://img.shields.io/badge/Linux%20kernel-6.18.58.1%20verifier%20PASS-brightgreen)
![C parity 0/200,000](https://img.shields.io/badge/C--parity-0%2F200%2C000-brightgreen)
![BPF harness 5,264/5,264](https://img.shields.io/badge/BPF%20harness-5%2C264%2F5%2C264-brightgreen)
![Paper audit 93/93](https://img.shields.io/badge/paper%20audit-93%2F93-brightgreen)
![Scope WSL2 generic XDP + TC](https://img.shields.io/badge/scope-WSL2%20generic%20XDP%20%2B%20TC-blue)
![Cross-layer audit 10/10 PASS](https://img.shields.io/badge/cross--layer%20audit-10%2F10%20PASS-brightgreen)

> **Provenance:** branch `main`. Frozen canonical ABI SHA-256
> `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c` (30 integer features `f0..f29`).

---

## Why OrthoGuard-XDP v2 Stands Out

### 1. Three-stage in-kernel cascade (`Tier-0.5 -> Tier-1 -> Tier-2`)

- **Tier-0.5 early gate:** median `44.5 ns/pkt` (IQR `17.25`), processed `1,925` verifier instructions.
  Tier-0.5 buckets hold `102,810` Tier-0.5 flows + `85,097` Tier-0.5 short flows = `187,907`
  of `200,051` flows (`93.9%`) — the short-flow-heavy regime.
- **Tier-1:** exact 3-state leaf-class routing (64-entry vector; `CLEAR_ATTACK` leaves `[23,29,39]`,
  `CLEAR_BENIGN` `[17]`, 60 `ESCALATE`); clear-benign fast-pass median `26.0 ns/pkt` (IQR `2`),
  `483` verifier instructions.
- **Tier-1 holdout offload:** all-stage `0.001621` (`0.16%`, `43/26,524` benign rows;
  `attack_escape` `6e-06`) and Tier-1-eligible stage-3/4 cohort `0.166667` (`16.67%`, `43/258`;
  `attack_escape` `6.8e-05`, `clear_attack_benign_fpr 0.0`). Exported training-time views
  `offload_benign 0.2479` / `attack_escape 0.0` are **training-time**, NOT holdout.
- **Epoch-salted Tier-2 (`GBDT-MTD`):** expert weights `24:13:13`, weighted vote divisor `50`.

### 2. Zero-reload in-kernel Moving Target Defense (`GBDT-MTD` `24:13:13` vs `TinyMLP-int8`)

- Atomic salt rotation and `GBDT <-> MLP` engine swap via pinned `og_models_map` / `PROG_ARRAY`:
  live R5 `rotations 1, reloads 0` (new salt `0x3c6ef372`); live R6 `engine_swaps 2, reloads 0`,
  history `gbdt(slot2) -> mlp(slot3) -> gbdt(slot2)`; live R7 `tailcall_fail` all `0`.
- `GBDT-MTD` runs `5.96×` faster in-kernel (`202.5 ns/pkt` median, IQR `58.75`, `4,614` verifier
  instructions) than `TinyMLP-int8` (`1206.0 ns/pkt`, IQR `108`, `32,361` verifier instructions);
  ratio `1206.0 / 202.5 = 5.9556` (`5.96×`).
- Outperforms `TinyMLP-int8` under offline white-box EoT B4 at threshold: detection `0.87`
  (salt-unaware) vs `0.863333`; clean ROC-AUC `0.951675` vs `0.92419`. (Offline frozen-model
  sampled stress, `n=1,200` min-of-5 — no live ASR claim.)

### 3. Bidirectional visibility & two real kernel fixes

- Shared `og_flow_map` updated by `tc_og_v2_egress` (clsact TC egress): median `29.0 ns/pkt`
  (IQR `2.75`), `487` verifier instructions; egress raises `TC_ACT_SHOT` on flagged replies and
  increments the egress-drop counter.
- **Fix 1 — non-linear `skb` payload length:** TCP replies at clsact egress can carry payload in
  non-linear fragments; the extractor uses `skb->len - l4_off` so payload length is correct.
- **Fix 2 — `BPF_MAP_TYPE_PROG_ARRAY` pin retention:** upstream Linux commit `c9da161c6517`
  (program-array pin-retention behaviour; source comments in `tools/og_v2_dataplane/og_v2_ctl.c`,
  commit `af58d47`). Live `tailcall_fail` is `0` in R1–R7/T4 and was also `0` in the Before
  4B-3 receipt, so no receipt shows a nonzero value driven to zero; the unpinned failure mode was
  not re-tested ([`phase3b-summary.md`](docs/receipts/v2/phase3b/phase3b-summary.md)
  Unverified-or-Mock).

### 4. Bit-exact cross-layer determinism

- Frozen canonical ABI `47c3eec2...`
  (`47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`), 30 integer features
  (`f0..f29`), all `int32`, no floats.
- `0 / 200,000` Python–C mismatches: 10 exported models × 20,000 rows (`C_PARITY: PASS`;
  `TOTAL comparisons=200000 mismatches=0`).
- `5,264 / 5,264` `BPF_PROG_TEST_RUN` harness checks, 0 failures (`HARNESS: PASS`); 6 BPF
  programs build `rc1..rc4 = 0,0,0,0`, all verifier-loaded on Linux
  `6.18.58.1-microsoft-standard-WSL2` (clang `18.1.3`, gcc `13.3.0`).

### 5. Full evidence-to-manuscript traceability

- Numeric claims trace to committed receipts under `docs/receipts/v2/` (master manifest
  [`paper-numbers-manifest.md`](docs/receipts/v2/phase5/paper-numbers-manifest.md), plus the
  Phase 5A/5B/6 summaries; see [`phase6-summary.md`](docs/receipts/v2/phase6/phase6-summary.md)).
  Kernel-fix / root-cause provenance is source-inspected and partially dispatch-recorded: Fix 1
  (`skb->len`) per [`phase4c-summary.md`](docs/receipts/v2/phase4c/phase4c-summary.md)
  Unverified-or-Mock; Fix 2 (`PROG_ARRAY` pin retention) per
  [`phase3b-summary.md`](docs/receipts/v2/phase3b/phase3b-summary.md) Unverified-or-Mock and
  `og_v2_ctl.c` comments (commit `af58d47`). Neither is backed by a stored source diff or receipt
  field.
- 6 publication-grade 300-DPI figures under `docs/receipts/v2/phase5/figures/`; two previews are
  embedded below.
- Compiled LaTeX manuscript [`paper_v2/main.tex`](paper_v2/main.tex) (IEEEtran, Tectonic `0.17.0`
  `rc=0`, 16 pages total, `334,082` bytes, SHA-256
  `f6174ead78d40c9a45b9b74ff30b5137d388b3775b51e60b78a1386fb9e685c5`;
  `PHASE6_REFERENCES_START_PAGE: 11`, 10 main-body pages; 8 main-body tables + 11 appendix
  tables; 6 figures; 64 labels / 75 refs / 32 bib entries; 93/93 numeric token checks pass;
  0 errors / 0 undefined refs-or-cites / 0 overfull / 0 font-shape warnings; 5 underfull log
  lines / 21 stdout mentions) + reproducibility guide
  [`paper_v2/REPRODUCIBILITY.md`](paper_v2/REPRODUCIBILITY.md).

![Kernel latency and verifier instructions](docs/receipts/v2/phase5/figures/fig3_kernel_latency_and_verifier.png)

*Figure 3 — verifier instructions at load and 10-trial WSL2 `BPF_PROG_TEST_RUN` latency (ns/pkt) for the
7 paths. This is NOT a native-NIC, line-rate, or Mpps claim; the harness measures the generic XDP/TC path
under WSL2 only.*

![Live NetNS R1–R6 functional red-team summary](docs/receipts/v2/phase5/figures/fig5_live_redteam_summary.png)

*Figure 5 — live NetNS R1–R6 functional red-team summary (WSL2 NetNS veth, generic XDP ingress + clsact
TC egress; functional counters only; R7 is teardown and not plotted).*

---

## Interactive Web Visualizer (Client-Side C-Parity Engine)

A static, zero-backend browser workbench ships with the repository and is deployed automatically
via GitHub Actions on `main`:

**Live URL:** <https://datnguyentien2006.github.io/OrthoGuard-XDP/>

The workbench is built from `web/` with Vite and ships as a single minified asset whose JS gzip
size is strictly `<= 150 KiB` (the W8C/W8D budget gate is 153,600 bytes). It makes no network
calls to a backend; only four frozen JSON artifacts under `web/public/data/` are fetched.

### 5-tab workbench

1. **Live Pipeline** (`tab-pipeline`, default): kernel-faithful `og_xdp_v2.bpf.c` stage-gating
   replay for the frozen sample flows, including the TC Egress reply path, lane-by-lane packet
   snapshots, and the Live Kernel / Offline Full-Cascade switch.
2. **Random Stress Lab** (`tab-random-lab`): generates 10 fresh, protocol-valid stochastic flows
   per click at three difficulty levels — Best / Clean ±5–10%, Average / Noisy Enterprise
   ±20–35%, Worst / Stealth Evasion ±45–75% — always stratified as 3 Benign + 7 Attack across
   the available families with a reproducible batch seed and `10/10 × 30/30 PASS` invariant
   badge. It executes the real integer `ogEval` engine live in the browser and renders two
   pure-SVG proof charts (batch outcome/routing and before→after score shift against the active
   threshold), a 10-flow result table, top-6 feature-delta bars, and **Inspect in Model Anatomy**
   hand-off. Stress variants test robustness and do not replace the paper holdout benchmarks.
3. **Holdout Replay** (`tab-holdout-replay`): replays all 240 unseen stratified
   `og_modern_cia / heldout_eval` rows through the same integer engine and renders three pure-SVG
   proof charts (cascade exit funnel, benign-vs-attack score histogram with visible `τ` marker,
   and per-family Benign-Pass / Attack-Drop rates paired with the 4-salt MTD stability strip),
   an exact confusion matrix, the live `pkt 6+` window subset, and a filterable sample explorer
   with **Inspect in Model Anatomy**. Scope is `og_modern_cia` zero-shot only (excluded from
   public LODO folds); Gate-2 `0.610890` is kept distinct from R1 rescore `0.648641`; live
   `pkt 1/2/3` verdicts are deferred awaiting `pkt 6+`, with `202/240` rows affected.
4. **Model Anatomy** (`tab-anatomy`): interactive pure-SVG decision-tree path, GBDT-MTD /
   TinyMLP-int8 signal-flow diagram, tree inspector, and flow-sticky MTD epoch-salt sandbox.
5. **Paper Receipts** (`tab-receipts`): direct-to-receipt dashboard for latency, verifier,
   robustness and live red-team numbers in English and Vietnamese.

### Accuracy and browser scope

- The browser engine in `web/src/engine/ogEval.ts` is bit-exact against the independent C oracle
  `tools/og_eval_v2/og_eval_v2.c`: **61,418 / 61,418** comparisons with **0 mismatches**
  (`PARITY_SUMMARY` 61,000 + `SAMPLE_FLOW_PARITY` 418 in the Vitest suite).
- The 240-row holdout cross-check against the C oracle covers all 4 salts and both Tier-2 slots:
  **8,405 / 8,405** checks with **0 mismatches**.
- Real headless Chromium acceptance exercises all five tabs under the `/OrthoGuard-XDP/` subpath
  at desktop `1440×900` and mobile `390×844` with zero console/HTTP errors and zero horizontal
  overflow; screenshots and reports live under `docs/receipts/v2/web_w8d/`.
- **Scope note:** browser replay executes the integer-parity TypeScript engine on frozen
  bundle/dataset artifacts; it does not execute live kernel XDP, and it makes no latency,
  verifier, throughput, or hardware claim. The measured kernel costs remain the WSL2 Generic
  XDP + TC `BPF_PROG_TEST_RUN` receipts above.

### Local preview

```bash
cd web
npm ci
npm test
npm run dev       # local dev server (Vite BASE_URL = /OrthoGuard-XDP/)
npm run build
npm run preview   # static production preview
```

---

## Model Architecture & Parameter Summary

All structural counts below are extracted programmatically from
`web/public/data/models_v2_bundle.json` and the exported `.bin` containers under
`control_plane/v2/models/` (saved alongside the W8D receipt as
`docs/receipts/v2/web_w8d/model_params_summary.json`). BPF instruction counts and medians come
from the frozen Phase 4C/Phase 5 receipts. Every threshold is checked against
`common/og_models_v2_exported.h`.

| Stage / Slot | Model Family | Quantization | Structure (Trees / Depth / Layers) | Exact Parameters / Active Nodes | Decision Threshold | Binary Size (KiB) | Measured BPF Cost (insns / median ns/pkt) |
|---|---|---|---|---|---:|---:|---:|
| **Tier-0.5 (GBDT)** | GBDT early gate (`og_model_tier0_5`) | `int32` thresholds & leaf scores; `uint8` feature/child indices | 8 trees · max depth 3 · max 15 nodes/tree | **120 nodes** | `tau_05 = -2965` | `2.39` (`2,448 B`, `tier0_5.bin`) | `1,925` / `44.5` |
| **Tier-1 (3-Class GBDT Router)** | 3-class GBDT leaf router (`og_model_tier1_eps05`) | `int32` thresholds & leaf scores; `uint8` feature/child indices | 1 tree · depth 5 · 41 nodes · 64-entry leaf-class table (60 ESCALATE / 1 CLEAR_BENIGN / 3 CLEAR_ATTACK) | **41 nodes** + **64** leaf-class entries | leaf class (no scalar τ) | `0.82` (`840 B`, `tier1_eps05.bin`) | `483` / `26.0` |
| **Tier-2 Slot A (GBDT-MTD, 3 Experts)** | GBDT-MTD (`og_model_expert_0` / `_1` / `_2`) | `int32` thresholds & leaf scores; `uint8` feature/child indices | 3 experts × 6 trees = 18 trees · max depth 4 · max 31 nodes/tree | **554 nodes** (E0 `182` / E1 `186` / E2 `186`); weights `24:13:13`, divisor `50` | `tau_2_gbdt = 558` | `10.94` (`11,200 B`; `3.59` + `3.67` + `3.67` KiB) | `4,614` / `202.5` |
| **Tier-2 Slot B (TinyMLP-int8)** | TinyMLP-int8 (`og_model_tiny_mlp_int8`) | `int8` weights; `int32` accumulators & biases; integer right-shifts | 3 layers: `30 → 16 → 8 → 1`; shifts `6 / 6 / 2`; `score_shift = 10` | **701 runtime params**: `616` int8 weights (`480+128+8`) + `25` int32 biases (`16+8+1`) + `60` input scaler (`30 mean_q4 + 30 inv_std_q8`) | `tau_2_mlp = 599` | `0.99` (`1,012 B`, `tiny_mlp_int8.bin`) | `32,361` / `1,206.0` |

Additional exact footprint and count facts:

- **Active runtime GBDT nodes:** Tier-0.5 + Tier-1 + Tier-2 GBDT-MTD = `715` nodes across `27`
  trees. Including all exported comparison/ablation GBDT models in the bundle (`vanilla`,
  `advtrain`, `static_gbdt`, `tier1_alt_eps0`) the total is `1,372` nodes across `42` trees.
- **All 6 BPF programs:** `77,599` total verified/processed instructions (entry `37,729`,
  Tier-0.5 `1,925`, Tier-1 `483`, GBDT `4,614`, TinyMLP `32,361`, TC egress `487`).
- **Model binary footprint:** the 9 active runtime `.bin` blobs total `27,924 B` = `27.27 KiB`;
  the auxiliary duplicate `tier1_eps0.bin` (`840 B` = `0.82 KiB`) is excluded from that 9-blob
  total, and all 10 exported `.bin` files total `28,764 B` = `28.09 KiB`. The six model blobs
  executed by the live eBPF slots (Tier-0.5, Tier-1-eps05, 3 experts, TinyMLP) total
  `15,500 B` = `15.14 KiB`.
- **Measured cost scope:** instruction counts and nanosecond medians are the frozen WSL2
  Generic XDP + TC `BPF_PROG_TEST_RUN` receipts, not native-NIC hardware claims, not
  line-rate, and not Mpps. Latency medians shown are `tier05 = 44.5 ns/pkt`,
  `tier1_clear_benign = 26.0 ns/pkt`, `tier1_to_t2_gbdt_mtd = 202.5 ns/pkt`, and
  `tier1_to_t2_tinymlp = 1,206.0 ns/pkt`.

### Why Real In-Kernel AI Models Are Sized in KiB (Not GB)

1. **Tabular Flow Domain (`30` features `f0..f29`):** Network intrusion detection operates on
   compact 30-feature numeric flow statistics rather than natural-language token vocabularies;
   shallow GBDTs and quantized TinyMLPs are standard for this tabular problem space.
2. **Linux eBPF/XDP Hard Constraints:** models execute directly inside the Linux kernel data
   path with **no GPU, no floating-point unit** (integer-only `int32`/`int8` arithmetic), a
   **512-byte per-function BPF stack cap**, and strict **BPF verifier instruction budgets**
   (`77,599` total verified instructions across all 6 programs).
3. **Nanosecond Latency Budget:** achieving `202.5 ns/pkt` median execution for GBDT-MTD
   (`1,206.0 ns/pkt` for TinyMLP-int8 in WSL2 Generic XDP + TC) requires compact,
   cache-resident lookup tables sized in tens of KiB rather than megabytes or gigabytes.
4. **Repository Hygiene:** raw multi-gigabyte PCAP/Parquet training and evaluation corpora are
   intentionally gitignored; the repository tracks only source code, training/audit scripts,
   frozen receipts, and exported quantized model weights (`control_plane/v2/models/*.bin`).

---

## Architecture Pipeline

`packet -> xdp_og_v2_entry (generic XDP ingress) -> Tier-0.5 / Tier-1 / Tier-2 tail-calls -> verdict block/pass + shared og_flow_map <-> tc_og_v2_egress (clsact TC egress) -> TC_ACT_SHOT / egress-drop`

| Program | Slot | Role | Processed insns at load |
|---|---|---|---:|
| `xdp_og_v2_entry` | entry (no slot) | Packet parse, flow state, 30 integer features, stage dispatch | `37,729` |
| `xdp_og_v2_t05` | 0 | Tier-0.5 early gate (short-flow / cleartext) | `1,925` |
| `xdp_og_v2_tier1` | 1 | Tier-1 exact 3-state leaf-class filter | `483` |
| `xdp_og_v2_gbdt` | 2 | Tier-2 `GBDT-MTD` (`24:13:13`, epoch-salted) | `4,614` |
| `xdp_og_v2_mlp` | 3 | Tier-2 `TinyMLP-int8` (`OG_MLP_MAX_*` integer MLP) | `32,361` |
| `tc_og_v2_egress` | clsact TC | Egress reply visibility into shared `og_flow_map`; `TC_ACT_SHOT` / egress-drop | `487` |

---

## At-a-Glance Verified Metrics

### Table A — Kernel verifier & 10-trial WSL2 latency

Measured with `BPF_PROG_TEST_RUN`, `--bench-repeat 100000`, 10 independent harness trials, WSL2
generic XDP/TC path, units `ns/pkt`. **This is NOT a native-NIC, line-rate, or Mpps claim; all
kernel numbers are generic XDP/TC `BPF_PROG_TEST_RUN` ns/pkt in WSL2.**

| Program | Verifier processed insns at load (limit `1,000,000`) |
|---|---:|
| `xdp_og_v2_entry` | `37,729` |
| `xdp_og_v2_t05` | `1,925` |
| `xdp_og_v2_tier1` | `483` |
| `xdp_og_v2_gbdt` | `4,614` |
| `xdp_og_v2_mlp` | `32,361` |
| `tc_og_v2_egress` | `487` |

Builds `rc1..rc4 = 0,0,0,0`; harness `5,264` checks / 0 failures (`HARNESS: PASS`).

| Path | Median (ns/pkt) | IQR (ns/pkt) |
|---|---:|---:|
| `entry_cached_drop` | `45` | `1.5` |
| `entry_cached_pass` (amortized) | `53.5` | `5.25` |
| `tier05` (Tier-0.5) | `44.5` | `17.25` |
| `tier1_clear_benign` | `26.0` | `2` |
| `tier1_to_t2_gbdt_mtd` | `202.5` | `58.75` |
| `tier1_to_t2_tinymlp` | `1206.0` | `108` |
| `tc_egress` | `29.0` | `2.75` |

Speedup: `1206.0 / 202.5 = 5.9556` (`5.96×`). Source: verifier from
[`bpf-build-verifier-harness-receipt.txt`](docs/receipts/v2/phase4c/bpf-build-verifier-harness-receipt.txt);
10-trial latency from [`latency-10trial-stats.json`](docs/receipts/v2/phase5/latency-10trial-stats.json).

### Table B — Offline detection, EoT & live NetNS R1–R7

Shipped thresholds: `tau_05=-2965`, `tau_2=558`, `tau_2_mlp=599` (unpatched shipped bundle; source
`common/og_models_v2_exported.h`).

| Offline / evaluation item | Value |
|---|---|
| Corpus | `1,021,190` rows from `180/180` shards (train `706,659` / cal `102,310` / test `205,608`; effective cap `3,200,000`) |
| Clean Balanced AUC (ROC-AUC, `og_v2_gbdt_mtd`, n `198,267`, pos `179,084`) | `0.979616` |
| Macro ROC-AUC over two-class datasets | `0.969103` |
| Headline cascade (strict Tier-2, flows `200,051`) | recall `0.648641`; F1 `0.784707`; overall FPR `0.031073`; PR-AUC `0.996316`; short-flow recall `0.625780`; short-flow FPR `0.029350`; clean-non-MAWI FPR `0.103628` |
| EoT B4 (Table 7, `n=1,200`, min-of-5, offline frozen-model sampled stress) | GBDT-MTD salt-unaware detection at threshold `0.870000` (salt-known `0.875000`); B2 `0.875000` |
| Modern scorecard | `22` populated scenarios; compound attack rate `0.580219`, compound benign FPR `0.003138` |
| LODO | 6 folds, teacher macro ROC-AUC `0.821125`, PR-AUC `0.98015`, recall@op `0.455431` |

Live NetNS R1–R7 (WSL2 NetNS veth, generic XDP ingress + clsact TC egress; functional counters
only):

| Scenario | Receipt-verbatim values |
|---|---|
| R1 benign hard negatives | seen/parsed `73/67`, block `16` / pass `57`, packet block rate `0.219178`; requests `13` (11 ok / 2 failed, failure rate `0.1538`); flows `26`, cache `14` |
| R2 flood availability | seen/parsed `18,408/18,408`, blocked `8,109`, pass `10,299`, flows `9,030`, cache `540`; egress `9,110` pkts / `20` B / `65` drops (egress-drop counter, `TC_ACT_SHOT` path); stages t05 `8,410`, t1 `107`, t2g `107`, t2m `0`; server alive `true`; workload: 9,000 raw SYN (8,383 unique sports, 0 errors), 30-conn Slowloris, 320 TCP + 300 UDP random-dport |
| R3 confidentiality | DNS tunnel `24/24` blocked (rate `1.0`) vs CDN DNS `0/24` (rate `0.0`, diff `1.0`); bidir exfil seen/parsed `61/61`, block `34`, pass `27`; rx-only `69/68`, block `0` (Rule-3 ablation: RX-only does not block) |
| R4 portscan | seen/parsed `214/214`, block `38`, pass `176`, flows `42`, cache `37`; 41 attempts / 41 ports / 40 UDP probes |
| R5 salt rotation | `rotations 1, reloads 0`, new salt `0x3c6ef372` |
| R6 engine swap | `engine_swaps 2, reloads 0`, history `gbdt(slot2) -> mlp(slot3) -> gbdt(slot2)` |
| R7 teardown | teardown clean, `netns_remaining []`, bpffs lists `[]`, `tailcall_fail` all `0` |
| T4 5+5 (`exfil_sustained`) | bidir completed `4/5` (`268,990 B` / `260` rows, 0 blocked); trial 5 `stopped_at_ping` at `16` rows / `16,534 B` / `14` blocked; rx-only completed `5/5` (`268,990 B` / `260` rows, 0 blocked); paired RX-minus-bidir median `0 B`, mean `50,491.2 B`, max `252,456 B` (pair 3). No defense-benefit, loss, or mode-superiority claim. |

Sources: [`phase2-errata-rescore.json`](docs/receipts/v2/phase4c/phase2-errata-rescore.json),
[`live-redteam-metrics.json`](docs/receipts/v2/phase4c/live-redteam-metrics.json),
[`phase2-full-run-eval.json`](docs/receipts/v2/phase4a2/phase2-full-run-eval.json),
[`t4-5trial-stats.json`](docs/receipts/v2/phase5/t4-5trial-stats.json).

---

## Honest Scope & Limitations

Receipt-audit gaps recorded in [`paper-numbers-manifest.md`](docs/receipts/v2/phase5/paper-numbers-manifest.md)
§12 Honesty Lists and the Anti-Paperware Rules (no new measurements; receipt audit only):

- **Scope:** all live/latency numbers are WSL2 (`Linux 6.18.58.1-microsoft-standard-WSL2`, x86_64)
  NetNS veth generic XDP + clsact TC and `BPF_PROG_TEST_RUN` kernel durations; NOT native-XDP /
  native-NIC hardware, NOT line-rate, NOT Mpps; live red-team counters are functional
  stage/egress counters, not detection-quality measurements.
- **Corpus cap:** `1,021,190` rows from `180/180` shards (effective cap `3,200,000`); train
  `706,659` / cal `102,310` / test `205,608`; short-flow skew: `190,713` of `205,608` test rows
  are 1–5 packets.
- **Tier-1 offload cohorts & gate evaluation:** all-stage holdout offload `0.001621` (`0.16%`,
  `43/26,524`) vs eligible stage-3/4 `0.166667` (`16.67%`, `43/258`); Gate-1 all-stage
  `offload_gt_0.15=false`; quality gates `5/6 PASS` — R7 gate-2 cascade recall is `0.610890` vs
  `0.65` target (FAIL; shortfall `0.03911`), while the final Phase 4C rescore headline is
  `0.648641` vs `0.65` (short by `0.00136`; NOT the gate evaluation value; manifest cautions not
  to mix the two).
- **R1 denominators:** no flow-level FPR exists; only packet-level `0.219178` (`16/73`) and
  request-level `0.1538` (`2/13`); the `26` flow-table entries cannot be turned into a per-flow
  block ratio (no per-flow blocked count in receipt).
- **Rule-3 / T4 ablation:** RX-only R3 exfil `0/69` blocked vs bidir `34/61`; T4 5+5 shows `4/5`
  bidir completed vs `5/5` rx-only with paired median `0 B` (mean `50,491.2 B`, max
  `252,456 B`) — timing-dependent, supports no defense-benefit/loss/superiority claim.
- **EoT:** offline frozen-model sampled stress (`n=1,200`, min-of-5; separate full-run draw
  `n=3,000`), not live ASR. Offline quality gates are `5/6 PASS`.
- **Rule 2 (clear-traffic target):** the 80–90% clear-traffic target is NOT met — recorded holdout
  offload is all-stage `0.001621` (eligible stage-3/4 `0.166667`) and training-time spec views
  `0.2479`; shipped Tier-1 depth 5 vs the depth<=4 target (see design exception below).
- **Rule 4 (continual adaptation):** no label-noise eta sweep, 10-wave active-poisoning, or RQ3
  continual-adaptation receipts exist in this v2 evidence set (Not-done).
- **Rule 6 (self-defense cost):** no standalone LRU-eviction, ringbuf/CPU-starvation, or
  tail-call-overhead cost sweep (R2/R4/R5/R6/R7 give functional counters only).
- **Rule 7 (hot-swap loss):** no 90–95% load drop-rate measurement during hot swap (R5/R6 give
  functional counters only; no zero-loss claim).
- **Rule 3 (unidirectional vs bidirectional):** no full unidirectional-vs-bidirectional benchmark
  beyond the R3 ablation and T4 5+5.
- **R2 stage-summary attribution gap:** `stage_summary.stage_tier05` `8,410` vs component rows
  raw-SYN `8,383` + slowloris `26` = `8,409`; the receipt gives no explanation and the numbers are
  not adjusted.
- **Retained earlier-run variance:** `live-redteam-run3-prefix-tc-fix.log` differs from the final
  4C receipt (e.g. T4 bidir run3 completed `260` rows / `268,990` B while the final stopped at
  `16` / `16,534` B); the final receipt is reported and the variance is disclosed.
- **Null/unreadable fields:** f28/f29 flow dumps are null (ctl has no dump-flows subcommand); f27
  fanout is not read directly (`og_src_rate_map` not pinned); zero egress bytes with non-zero
  egress packets are recorded (R3 `2` pkts, R4 `164`, T4 `2`; R1 `15` pkts/`78` B; R2 `9,110`
  pkts/`20` B).
- **Kernel-fix / root-cause provenance:** Fix 1 (`skb->len`) is dispatch-recorded per
  [`phase4c-summary.md`](docs/receipts/v2/phase4c/phase4c-summary.md) Unverified-or-Mock; Fix 2
  (`PROG_ARRAY` pin retention) is described in `tools/og_v2_dataplane/og_v2_ctl.c` (commit
  `af58d47`) and its unpinned failure mode was not re-tested
  ([`phase3b-summary.md`](docs/receipts/v2/phase3b/phase3b-summary.md) Unverified-or-Mock). Neither
  is backed by a stored source diff or receipt field; live `tailcall_fail` is `0` in R1–R7/T4 and
  was also `0` in the Before 4B-3 receipt, so no receipt shows a nonzero value driven to zero.
- **Known design exception:** shipped Tier-1 tree depth is 5 (`OG_V2_T1_MAX_DEPTH 5`) vs the
  original depth<=4 target; operator-authorized (documented in
  [`phase4a2-summary.md`](docs/receipts/v2/phase4a2/phase4a2-summary.md)).

---

## Quickstart & 3-Tier Reproducibility Commands

### Tier 1 (~30 s, no root, offline)

From the repo root:

```bash
python3 scripts/v2_gen_abi_hash.py --check
python3 control_plane/v2/abi_v2.py --check
python3 -m pytest tests/v2/test_phase5b_paper.py tests/v2/test_phase5_figures.py -q
python3 scripts/v2_phase5b_audit_tex.py --tex paper_v2/main.tex --bib paper_v2/references.bib
python3 scripts/cross_layer_audit.py   # OVERALL: PASS (10/10 checks passed)
```

> **Warning:** `cross_layer_audit.py` is not read-only — it overwrites the tracked receipts
> `docs/receipts/phase7f-cross-layer-audit.json` and `.txt`. Restore them with
> `git checkout -- docs/receipts/phase7f-cross-layer-audit.json docs/receipts/phase7f-cross-layer-audit.txt`.

### Tier 2 (~2 min, Linux root / WSL2, libbpf 1.3, clang 18.1.3, gcc 13.3.0)

Exact build commands from the Phase 4C receipt:

```bash
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -I common -I data_plane/v2 -Wall -Wextra -Werror -c data_plane/v2/og_xdp_v2.bpf.c -o data_plane/v2/og_xdp_v2.bpf.o
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -I common -I data_plane/v2 -Wall -Wextra -Werror -c data_plane/v2/og_tc_egress_v2.bpf.c -o data_plane/v2/og_tc_egress_v2.bpf.o
gcc -O2 -std=gnu11 -Wall -Wextra -Werror -I common -I data_plane/v2 tools/og_v2_dataplane/og_v2_ctl.c -o tools/og_v2_dataplane/og_v2_ctl -lbpf -lelf -lz
gcc -O2 -std=gnu11 -Wall -Wextra -Werror -I common -I data_plane/v2 tools/og_v2_dataplane/og_v2_test_harness.c -o /tmp/og_4c_harness -lbpf -lelf -lz
sudo python3 -B tests/v2/test_phase4b2_live_redteam.py
```

### Tier 3 (manuscript PDF build, Tectonic 0.17.0)

```bash
cd paper_v2 && tectonic --keep-logs -o "$TEMP\og_v2_build" main.tex   # Windows/PowerShell
cd paper_v2 && tectonic --keep-logs -o /tmp/og_v2_build main.tex     # bash with Tectonic on PATH
```

Build output stays outside `paper_v2/` (source-only); see
[`paper_v2/REPRODUCIBILITY.md`](paper_v2/REPRODUCIBILITY.md).

---

## Repository Layout

| Path | Contents |
|---|---|
| `common/` | Frozen canonical ABI headers (`og_abi_v2.h`, `og_abi_v2_hash.h`), exported model header `og_models_v2_exported.h` |
| `data_plane/v2/` | BPF C sources: `og_xdp_v2.bpf.c` (entry, Tier-0.5, Tier-1, GBDT, MLP), `og_tc_egress_v2.bpf.c`, `og_maps_v2.h` |
| `tools/og_v2_dataplane/` | `og_v2_ctl.c` (`attach`/`detach`/`stats`/`rotate-salt`; `rotate-salt --tier2` performs the engine swap), `og_v2_test_harness.c` (`BPF_PROG_TEST_RUN` + parity harness) |
| `control_plane/v2/` | Python v2: ABI check, dataset hygiene, feature pipeline, distillation/export, integer parity |
| `tests/v2/` | Phase 0–6 test suites incl. `test_phase4b2_live_redteam.py`, `test_phase5_figures.py`, `test_phase5b_paper.py` |
| `docs/receipts/v2/` | Committed receipts: `phase{2..6}/` incl. `phase4c/`, `phase5/` manifest + figures, `phase6/` manuscript build/audit |
| `paper_v2/` | `main.tex`, `references.bib`, `REPRODUCIBILITY.md` (source only; no build clutter) |
| `paper/` | Frozen v1 manuscript and figures preserved for provenance |

---

## Citation

```bibtex
@misc{orthoguardxdpv2_2026,
  title        = {OrthoGuard-XDP v2: Two-Tier In-Kernel eBPF/XDP + TC Egress
                  Intrusion Detection with Zero-Reload Moving Target Defense},
  author       = {OrthoGuard-XDP Project},
  year         = {2026},
  howpublished = {Artifact repository, v2-next branch},
  note         = {Commit c186605; ABI SHA-256
                  47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c},
  url          = {https://github.com/datnguyentien2006/OrthoGuard-XDP}
}
```

---

## Legacy v1 Frozen Provenance

<details>
<summary>OrthoGuard-XDP v1 README (frozen historical record — click to expand)</summary>

# OrthoGuard-XDP

**A Cascaded Cost-Aware Mixture-of-Experts Defense at the XDP Ingress Point with Guarded Continual Adaptation.**

![Linux eBPF/XDP](https://img.shields.io/badge/Linux-eBPF%2FXDP-blue?logo=linux&logoColor=white)
![Kernel 6.18 WSL2 verified](https://img.shields.io/badge/kernel-6.18%20WSL2%20verified-green)
![Python-C parity 0/6000](https://img.shields.io/badge/Python--C%20parity-0%2F6000-brightgreen)
![Cross-layer audit 10/10](https://img.shields.io/badge/cross--layer%20audit-10%2F10%20PASS-brightgreen)
![Paper IEEEtran](https://img.shields.io/badge/paper-IEEEtran-informational)

## Why OrthoGuard-XDP?

Single-tree in-kernel ML filters look great on a held-out CSV and then break in
production, because three pressures arrive at once: the **eBPF verifier budget**
caps what a filter can compute, **problem-space adaptive attackers** defeat any
static tree and keep victim workers exhausted even when packets are silently
dropped, and the **defense itself becomes the target** (flow-table eviction by
SYN/ACK floods, TLS collateral damage from blunt RSTs, poisoned online updates).
OrthoGuard-XDP is a cascaded cost-aware mixture-of-experts defense that lives
entirely at the XDP ingress point of a single victim NIC, pairs a shallow
one-sided robust Tier-1 with a disjoint-view Tier-2, and adds the unglamorous
infrastructure that makes an in-kernel detector survivable: stateless Layer-0
self-defense, bidirectional feature extraction from `XDP + tc`, tiered RST/soft
mitigation, and a guarded continual learner behind a live circuit breaker.
Every number in this README is receipt-backed under `docs/receipts/`; the
honest limitations section is as important as the headline table.

![OrthoGuard-XDP v2 architecture](paper/figures/fig1_v2_architecture.png)

---

## Core idea and five architectural innovations

### 1. Layer-0 stateless self-defense (before any ML)

The ML tiers are useless if an attacker can evict their state. OrthoGuard-XDP
puts a stateless gate in front of the `65,536`-entry `flow_table`:
a `16,384`-entry SYN cache, an unsolicited-ACK filter, a per-`/24`
`16,384`-entry subnet rate limiter and a `16,384`-entry two-bank Count-Min
Sketch, with flagged flows isolated in a separate `16,384`-entry
`suspect_flow_map` so a quarantine never evicts clean state.
**Verified (7B-4):** `44872` stateless SYNs admitted via the SYN path and
`22277` unsolicited ACKs filtered with `0` flow-table allocations
(`flow_creates` delta `0`, flow count `1085 -> 1085`), 20/20 tracked
victim workers still served; `37,751` unsolicited ACKs were filtered during
the compound attack (7D-1).

### 2. Single-host bidirectional sliding-window EWMA engine

One victim interface (`veth_vic`), two hooks: XDP ingress plus tc egress
feeding `egress_reply_map`. The engine extracts **18 integer features**
(`0-14` client-to-server ingress, `15-17` server-reply bidirectional) from
sliding-window counters and EWMAs, never payloads.
**Verified parity:** `0` Python-to-C mismatches across `0/6000` real-PCAP
flows, `0/6000` live flows, `0/914` MTD unit comparisons and `0/2000`
Wave-0/1 rows. Seeds are split with a fixed, prime, distinct set
(`104729`, `224737`, `350377`, `479909`, `611953`).

### 3. Two-tier cost-aware cascade and flow-sticky MTD

Most packets never reach the expensive model. An inline shallow **one-sided
robust Tier-1** tree fast-passes or fast-drops only high-purity leaves (Pareto
demotion keeps the low-cost leaves worth keeping), and tail-calls **Tier-2**:
three experts trained on strictly disjoint feature views (`5+6+6` for the
PCAP model, `4+5+5` live), scored with an epoch-salted, flow-sticky weighted
vote (sticky `30` : other `10`; canonical unit-case norm `200` in the parity
receipt). Expert choice is pinned per flow for an epoch, so an attacker cannot
shop for a favourable expert mid-flow.

### 4. Tiered mitigation: in-place TCP RST vs. TLS-safe soft limit

Silently dropping Slowloris/RUDY/SlowRead packets leaves victim worker sockets
pinned open. **Active TCP RST teardown** rebuilds checksums in place
(RFC 1624 incremental update) and frees server slots.
**Verified (7B-2, HARD_DROP vs ACTIVE_TEARDOWN probe survival):**
Slowloris `0.3810 -> 0.9375`, RUDY `0.3810 -> 1.0000`, SlowRead
`0.0952 -> 0.9524`, with every injected RST checksum-valid (e.g.
`138/138` Slowloris frames). On the shared TLS port `:8443` the kernel
instead enforces `SOFT_RATE_LIMIT`: `0` dump-attributed RSTs, `6/6` benign
curl requests served and `23` soft throttles in the 7D-1 section
(`221` soft throttles with `0` attributed RSTs in the 7D-2 C2 wave).

### 5. Guarded continual adaptation with a live circuit breaker

Forensic victim-outcome telemetry (zero payload DPI, zero hardcoded port
rules) feeds a guarded learner: confidence gating, a Golden Canary, held-out
`replay_val` recall, and paced double-buffered shadow hot-swap
(`26.9-51.7 ms` shadow write, `1-2 us` atomic flip, 7D-2 receipt). A
**live runtime circuit breaker** watches the data plane and rolls back a bad
bank: in the staged-failure experiment it tripped in `1009.1 ms`, rolled back
in `7643 us` (verified), and recovered generator completion from `0.5789`
(with `1548` post-flip RSTs) to `0.9869`, with the post-burn-in probe at
`1.0000`.

---

## Comparison with related approaches

### Table A - Architectural capabilities by defense paradigm

Qualitative comparison of *design classes*. External systems are compared on
mechanism and threat-model coverage only; no fabricated numbers are attributed
to them. "Partial" means the capability exists in some deployments but is not
the paradigm's defining property.

| Capability | Stateless volumetric XDP filters (SYN-cookie / ACL / rate-limit) | Single-tree in-kernel XDP ML (Vanilla-XDP, AdvTrain-XDP, static eBPF trees) | Userspace NIDS / DPI (Zeek/Bro, Suricata) | Unguarded online / continual ML IDS | **OrthoGuard-XDP v2** |
|---|---|---|---|---|---|
| Execution hook | XDP, stateless | XDP, one tree | userspace, full stream | varies (often userspace) | **XDP ingress + tc egress, 5 verified BPF programs** |
| Bidirectional features on 1 NIC | No | No (client-side only) | Yes | varies | **Yes (`egress_reply_map`, 18 features)** |
| Layer-0 state-flood protection | Yes (its whole job) | No | No | No | **Yes (SYN cache, ACK filter, subnet RL, CMS; 0 flow creates under flood)** |
| Slow-attack socket rescue (active RST) | No | No (silent drop) | No (detect only) | No | **Yes (RFC 1624 in-place RST, probe survival up to 1.0000)** |
| TLS-safe mitigation without DPI | Partial | Partial | Yes but needs DPI | varies | **Yes (soft rate limit on `:8443`, 0 attributed RSTs)** |
| Adaptive problem-space MTD | No | No | No | No | **Yes (flow-sticky disjoint experts, epoch-salted) + guarded updates + breaker** |
| Guarded live updates + circuit breaker | No | No | No | No (unguarded) | **Yes (canary + replay_val + 1009.1 ms trip / 7643 us rollback)** |
| Primary trade-off | blind to state; no L7 awareness | brittle under adaptation; no state defense | too slow to drop at line rate; huge footprint | poisoning / drift without guardrails | **more maps/memory (~1.43x vanilla) and a two-tier budget** |

### Table B - Head-to-head against implemented baselines (exact receipt numbers)

All values are from the Phase 7 receipts (`phase7d1-live-align.json`,
`phase7d1-pcap-rq1.json`, `phase7f-rq4-eval.json`). `n/a` = the baseline has
no Tier-1, so offload is not applicable.

| Metric | **OG-Bidir (ours)** | OG-NoMTD | Vanilla-XDP (18-feat) | AdvTrain-XDP (18-feat) | CostAware-Static |
|---|---|---|---|---|---|
| Live white-box EoT `B2` probe survival | **0.8750** | 0.8125 | 0.0909 | 0.3571 | - |
| Live white-box EoT `B4` probe survival | **0.5455** | 0.2727 | 0.1250 | 0.1667 | - |
| Live Slowloris rescue probe | **1.0000** | 0.9565 | 0.4348 | 0.4348 | - |
| Live RUDY rescue probe | **0.9130** | 0.9130 | 0.4348 | 0.1739 | - |
| Real-PCAP evaluated-subset F1 | 0.9238 | 0.9345 | **0.9923** | 0.2635 | 0.4446 |
| Real-PCAP evaluated-subset recall | 0.8765 | 0.8928 | **1.0000** | 0.1527 | 0.2884 |
| Tier-1 offload (evaluated / all) | **25.95% / 3.01%** | - | n/a | n/a | n/a |
| Kernel latency median | **314 ns Fast / 461 ns Slow; L_eff 400.2-458.2 ns** | same kernel | 72 ns | 80 ns | - |
| Verifier (processed / xlated) | **176683 / 2947** (tier1) | same kernel | 18502 / 908 | 18502 / 908 | n/a |
| Memory footprint | **40,946.457 KB** | same kernel | 28,686.824 KB (~1.43x less) | 28,686.824 KB | n/a |

Honest reading: Vanilla-XDP wins on clean-PCAP evaluated-subset F1 because it
is a single strong tree with no cascade budget; OrthoGuard-XDP's advantage is
robustness under adaptation, attack, and self-targeting, not raw clean F1.

---

## Headline receipt-backed results

Every claim below is reproducible from `docs/receipts/` (RQ1: `phase7d1-pcap-rq1.json`;
RQ2: `phase7b-dataplane-verify.json`, `phase7d1-live-align.json`;
RQ3: `phase7d2-rq3-eval.json`; RQ4: `phase7f-rq4-eval.json`).

### RQ1 - Real-PCAP classification on CTU-13

Six-file CTU corpus (scenarios 2/3/13/42/43/45 + normal capture, SHA-256s in
`ARTIFACT.md`), flow-level splits disjoint with zero overlap. Final 7D-1 run:
`22,965` malware test flows and `872` benign test flows; `21,734` malware
flows (`94.6%`) are **short** (below `min_pkts = 6`) and predict `0` for
every model, so the primary definition mostly measures short-flow handling.
The evaluated-subset view is the meaningful one:

| Model | Primary F1 | Primary recall | Evaluated-subset F1 | Evaluated-subset recall |
|---|---|---|---|---|
| Vanilla-XDP | **0.1017** | 0.0536 | **0.9923** | **1.0000** |
| OG-NoMTD | 0.0913 | 0.0479 | 0.9345 | 0.8928 |
| OG-Bidir | 0.0897 | 0.0470 | 0.9238 | 0.8765 |
| OG-Unidir | 0.0886 | 0.0464 | 0.9185 | 0.8652 |
| CostAware-Static | 0.0304 | 0.0155 | 0.4446 | 0.2884 |
| AdvTrain-XDP | 0.0162 | 0.0082 | 0.2635 | 0.1527 |

Tier-1 offload for the cascade is `25.95%` on the evaluated subset
(`425` clear-benign evaluated flows) and `3.01%` over all test flows.

### RQ2 - Live attack mitigation and evasion

![Active teardown and flood defense](paper/figures/fig3_active_teardown_and_flood.png)

HARD_DROP vs ACTIVE_TEARDOWN victim-probe survival in the 7B-2 window
(Slowloris / RUDY / SlowRead): `0.3810 -> 0.9375`, `0.3810 -> 1.0000`,
`0.0952 -> 0.9524`. In the 7D-1 rescue window with OG-Bidir:
Slowloris `1.0000`, RUDY `0.9130`; OG-NoMTD `0.9565 / 0.9130`; Vanilla
`0.4348 / 0.4348`; AdvTrain `0.4348 / 0.1739`.

![White-box EoT and modern benign](paper/figures/fig4_whitebox_eot_and_modern_benign.png)

White-box evasion (EoT, adaptive attacker with a model substitute) probe
survival, budget B2 / B4: OG-Bidir `0.8750 / 0.5455`, OG-NoMTD
`0.8125 / 0.2727`, AdvTrain `0.3571 / 0.1667`, Vanilla `0.0909 / 0.1250`.
Offline full-denominator clean FPR: OG-Bidir `0.0083`, Vanilla `0.0000`,
AdvTrain `0.0017`, CostAware `0.0057`, OG-NoMTD `0.0024`, OG-Unidir
`0.0105`. Mimicry runs reached `epoch >= 1` for every model with no setup
error. Modern-benign live subgroups for OG-Bidir: chaos noise `0.0146`,
chunked upload `0.0`, flash `0.0179`, HTTP/2 `0.4135`, normal `0.0192`,
SSE `0.0` (live FPR proxy).

### RQ3 - Zero-day waves, poisoning, breaker and hot-swap

![RQ3 zero-day and circuit breaker](paper/figures/fig5_rq3_zero_day_and_circuit_breaker.png)

- **ExpA (wave adaptation):** SlowRead probe `0.1818` at Wave-0 -> `0.9130`
  at Wave-2; learner decision ACCEPT with Golden FPR `0.0014` and
  `replay_val` recall `0.9968`; Wave-2 `:8443` dump-attributed RSTs `0`
  with soft throttling active.
- **ExpB0 (natural FAR):** `0.0` gated and ungated under chaos
  (`350` events), severe chaos (`292`) and flash (`0`).
- **ExpB1 (label-noise sweep):** guarded breaking point `None` in the tested
  range (binding worst-subgroup canary FPR `0.1235` rejects `10/10` waves;
  final Golden FPR `0.0165`, `replay_val` `0.9399`); unguarded breaks at
  eta `0.05` (replay recall `0.0844`, worst FPR `0.3333`).
- **ExpB2 (poison sweep):** guarded `None`, unguarded `None` by the Golden-FPR
  criterion; unguarded `replay_val` recall collapses to `0.0` at poison
  `0.1` and returns `0.9984` at `0.25` (non-monotonic, recorded).
- **ExpC (circuit breaker):** no-breaker completion `0.5789` with `1548`
  post-flip RSTs vs breaker trip `1009.1 ms`, rollback flip `7643 us`
  verified, completion `0.9869`, final probe `1.0000`.
- **ExpD (5 paced hot-swaps):** keep-alive survival `1/10` with swaps vs
  `0/10` baseline (swap-attributable loss `-1`, gate <= 1; absolute survival
  is model-dominated and recorded as such); shadow write `26.9-51.7 ms`,
  atomic flip `1-2 us`.
- `zeroday_recall = None`: the zero-day attack pool was unavailable, so it is
  reported as not measured rather than guessed.

### RQ4 - Kernel cost, memory, verifier and CPU isolation

![RQ4 kernel benches and CPU isolation](paper/figures/fig7_rq4_kernel_and_isolation.png)

Stateful bench (Phase 7F): `og-bench --reseed-every 24 --batches 4000`
restores the captured flow/egress snapshot (and rolls back suspect promotion)
outside the kernel timer before each batch, so the 32-packet window never
rolls over mid-measurement. 96,000 timed packets per trial, 5 trials.

| Path | Kernel median (IQR) ns | Tier-2 execs |
|---|---|---|
| noop | 5 (1) | - |
| Vanilla-XDP | 72 (15) | - |
| AdvTrain-XDP | 80 (5) | - |
| OG-Fast pure Tier-1 (`audit_mask=0`) | 262 (34) | **0 / 96,000** |
| OG-Fast production (`audit_mask=31`) | 314 (6) | **2,159 (2.2%)** |
| OG-Slow (escalated Tier-2) | 461 (123) | **96,000 / 96,000** |
| egress TC | 53 | - (single legacy attempt, no IQR recorded) |

Effective cascaded kernel latency `L_eff = r*314 + (1-r)*461`:
**400.2 ns** (http2, r=0.4135), **422.9 ns** (real PCAP, r=0.2595),
**458.2 ns** (mixed normal, r=0.0192) - monotonically decreasing with offload.

Verifier consistency for all five programs - `processed_insns` (verifier log)
and `xlated_insns` (`bpf_prog_info.nr_prog_insns`):

| Program | processed | xlated | xlated bytes |
|---|---|---|---|
| tier1 | **176683** | 2947 | 24240 |
| tier2 | 7104 | 1693 | 15808 |
| egress_tc | 1862 | 307 | 2600 |
| vanilla | 18502 | 908 | 7240 |
| noop | 2 | 2 | 16 |

(The old "516" was the pre-v2 vanilla `nr_prog_insns`, not a processed count.)
Memory: OrthoGuard-XDP `40,946.457 KB` vs Vanilla `28,686.824 KB`
(`~1.43x`, per-map table in the receipt).

CPU isolation, 12 s per condition, `ab -t 12 -c 50` HTTP/1.1, victim nginx and
the load client pinned to data-plane cores `0-7` (verified affinities):

| Condition | req/s | Completion | p50 / p95 (ms) | CP iterations | CP affinity |
|---|---|---|---|---|---|
| Idle (DP 0-7) | 97.72 | 100% | 3 / 1026 | 0 | - |
| Isolated CP (12-15) | 94.97 | 100% | 2 / 1025 | 35 | [12,13,14,15] |
| Co-located CP (0-7) | 116.73 | 100% | 2 / 1030 | 32 | [0..7] |
| Unpinned CP (0-15) | 102.90 | 100% | 2 / 1028 | 29 | [0..15] |

Zero drops in all four; a single run per condition, so the spread is within
run variance and **no ordering claim is made**. The HTTP/2 generator sanity
check in the same receipt records completion `1.0` after the Phase-7F path fix.

---

## Honest limitations and negative findings

- **Environment:** all live numbers come from WSL2/veth/NetNS with generic
  SKB-mode XDP+TC (kernel `6.18.58.1-microsoft-standard-WSL2`, 16 CPUs). No
  native-XDP or line-rate claim is made anywhere.
- **RQ1 short-flow gate:** `21,734` of `22,965` malware test-split flows
  (`94.6%` in the final 7D-1 run; the Phase-7C run recorded `6,673` on the
  same split and gate before an extractor change) are shorter than
  `min_pkts = 6`, collapsing primary recall for all six models. On the
  evaluated subset, Vanilla-XDP (`0.9923` F1) still beats the cascade
  (`0.9185-0.9345`).
- **RQ3 guarded sweep boundary:** the guarded learner accepted `0/10` waves in
  both sweeps (worst-subgroup canary `0.1235`), so `zeroday_recall` stays
  `None`; the ExpA Wave-2 gain (`0.1818 -> 0.9130`) came from a pool with
  `0` new attack rows. Unguarded learner replay recall collapses at eta
  `>= 0.05`.
- **RQ4 caveats:** egress TC `53 ns` comes from one legacy-bench attempt (no
  IQR); CPU isolation is one 12 s run per condition; keep-alive absolute
  survival in ExpD (`1/10` vs `0/10`) is model-dominated rather than
  swap-induced; the constructed OG-Slow seed parameters (`pkt_len 200`,
  `srv_pkts 4`, `srv_bytes 800` on a label-1 template) are disclosed in the
  receipt.
- **Scope:** the system is evaluated on one host with synthetic veth
  topologies and CTU-13 flows; multi-host, real-NIC, and production TLS
  deployment are out of scope for this artifact.

---

## Repository structure

```
data_plane/        C/eBPF: tier1, tier2, egress_tc, vanilla, noop, og_loader, shared headers
control_plane/     Python: trainer, continual learner, circuit breaker, telemetry, seed hygiene
attack_engine/     Live attack generators (slowloris, RUDY, SlowRead, EoT, multi-profile benign)
experiments/       Receipt-producing experiment drivers (phase7a ... phase7f)
paper/             IEEEtran manuscript (.tex/.md), references.bib, 7 v2 figures
docs/receipts/     Every number in this README lives here (phase7*.json/.txt)
scripts/           cross_layer_audit.py, reproduce_all.sh
testbed/           NetNS/veth setup, victim nginx config
```

## Quick start

```bash
# Build all BPF objects and userspace tools (Linux, root for BPF ops)
make clean && make all

# Smoke verification: unit tests, figure regeneration, cross-layer audit
bash scripts/reproduce_all.sh --smoke

# Run the audited cross-layer gate directly
python3 scripts/cross_layer_audit.py    # expect OVERALL: PASS (10/10 checks passed)
```

The full live RQ4 suite is `/home/usertiendat/.venvs/orthoguard/bin/python experiments/run_phase7f_rq4.py`
(WSL2 root, testbed up via `testbed/setup_testbed.sh`, teardown via
`testbed/teardown_testbed.sh`). See `ARTIFACT.md` for the complete smoke/full
reproduction contract.

## Paper and citation

- `paper/orthoguard_xdp_paper.tex` (IEEEtran) and `paper/orthoguard_xdp_paper.md`
- `paper/references.bib` (32 entries, all cited)
- `ARTIFACT.md` - artifact evaluation checklist, environment, reproduction

```bibtex
@misc{orthoguardxdp2026,
  title  = {OrthoGuard-XDP: A Cascaded Cost-Aware Mixture-of-Experts Defense
            at the XDP Ingress Point with Guarded Continual Adaptation},
  author = {OrthoGuard-XDP Project},
  year   = {2026},
  note   = {Artifact repository, v2.0},
  url    = {https://github.com/datnguyentien2006/OrthoGuard-XDP}
}
```

## Project history

<details>
<summary>Phase log (0 -> 7F)</summary>

| Phase | Summary |
|---|---|
| 0-3 | Environment, dataplane skeleton, trainer, systems verification |
| 4-5B | Live RQ2, real-world hardening, root-cause fixes, honest negative results |
| 6 | RQ4 systems/CPU benchmarks, publication figures, IEEE manuscript |
| 7A | Testbed physics/seeds/traffic integrity (zero `.bpf.c` changes) |
| 7B | Single-host XDP+tc kernel redesign, Layer-0, teardown, MTD |
| 7C | v2 classifier, clean PCAP RQ1, unified live RQ2 |
| 7D-1 | `:8443` RST policy, kernel vanilla 18-feature alignment, calibration/offload |
| 7D-2 | Forensic telemetry, bounded continual learning, live circuit breaker, RQ3 v2 |
| 7E | Final RQ4 rerun, 7 receipt-driven figures, manuscript, audit gate |
| 7F | Stateful bench reseeding, http2 generator fix, disjoint-core CPU isolation, consistent verifier metrics |

</details>

---

*Built to be audited, not admired: every claim above traces to a receipt, and
the limitations are part of the deliverable.*

</details>
