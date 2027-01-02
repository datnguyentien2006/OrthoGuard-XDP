# Phase W8D — Verification, Docs Receipts & Real-Browser Final Acceptance

Base HEAD: `c63ecc4a7de6bcf6f5353a578bdea60bfaaf7af1` (uncommitted W8D code/README changes).
No `git add`, `git commit`, or `git push` was performed; frozen paths were not edited.
All numbers below come from the copied receipts in `docs/receipts/v2/web_w8d/`.

## Stage 0 — Cumulative gates (WSL Ubuntu-24.04)

- **Frozen-path delta vs `c63ecc4`:** `FROZEN_DIFF_LINES_C63ECC4=0` across `data_plane/ common/ tools/ control_plane/ paper/ paper_v2/ scripts/ .github/workflows/ .opencode/agents/ docs/receipts/phase7* docs/receipts/v2/phase* docs/receipts/v2/web_w1..w8c web/public/data web/src/engine/ogEval.ts web/src/engine/kernelReplay.ts web/src/engine/batchReplay.ts`.
- **Cumulative legacy frozen-path delta vs `5b5864ce`:** `FROZEN_LEGACY_DIFF_LINES_5B5864CE=0`; `PAPER_TRACKED_DIFF_LINES=0`; the 5 pre-existing untracked `paper/` drafts remain untouched.
- **ABI:** `ABI_RC=0`, `ABI_HASH_CHECK: PASS`, `canonical_sha256 = 47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c` (both `og_abi_v2_hash.h` and `abi_v2.py` OK).
- **README audit:** 48,453 bytes, 18 relative links (13 unique), 7 relative images, 0 broken links, 0 lexical violations, **99 / 99** number checks passed with 0 drift, legacy tokens 8/8, 0 failures, `PHASE7_README_AUDIT: PASS`.
- **Model-params README audit:** `readme_section_chars=4687`, **53 / 53** checks passed, 0 failed, `MODEL_PARAMS_README_AUDIT: PASS`.
- **TeX audit:** **93 / 93** numeric token checks passed, 0 failed, `PHASE5B_TEX_AUDIT: PASS`.
- **Cross-layer audit:** **10 / 10** checks passed, `OVERALL: PASS (10/10 checks passed)`.
- **Typecheck / Vitest / parity / build:** `TYPECHECK_RC=0`; `TEST_RC=0`, **7 test files / 91 tests passed**; parity **61,000 + 418 = 61,418 comparisons, 0 mismatches** (`PARITY_SUMMARY: vectors=500 salts=4 comparisons=61000 mismatches=0`, `SAMPLE_FLOW_PARITY: snapshots=11 salt_runs=22 comparisons=418 mismatches=0`); `BUILD_RC=0` (Vite 8.4.6, single JS asset `index-D3rd8iBA.js`, 524.99 kB / gzip 154.60 kB displayed; CSS `index-C4WhFyoR.css`, 61.59 kB / gzip 10.64 kB).
- **Web audit:** **375 numeric checks passed, 0 failed**; 0 lexical violations, 0 disclosure failures, 32 scanned files, 1 dist JS file, 4 dist data JSONs, favicon present, 0 failures, `WEB_W3_AUDIT: PASS`; exact **`gzipped_js_bytes: 152473`** (≤ 153,600 B budget).
- **Pytest:** **124 passed, 6 skipped** in 103.25 s (`PYTEST_RC=0`).
- **Stage 1 C-oracle holdout cross-check:** fresh `gcc 13.3.0 -O3 -std=c11 -Wall -Wextra -Werror` oracle/probe builds (rc=0); 240 rows × 4 salts, 960 probe queries; **8,405 checks, 0 mismatches**, `CORACLE_HOLDOUT_CHECK: PASS`; holdout SHA-256 `eede0bbe1190d275b1f5e3f24a122f5a61c2f2df7fc06fd3b8f43688be570775`.

## Stage 2 — Real-browser final run on built `web/dist` under `/OrthoGuard-XDP/`

Served `C:\OrthoGuard-XDP\web\dist` only under `/OrthoGuard-XDP/` at `http://127.0.0.1:18084/` via `serve_subpath.py`; stale server stopped and logs/screenshots cleared before the run. Headless Chromium (Playwright-core, Chromium 1254) exercised all five tabs at desktop `1440×900` and mobile `390×844`; the server was stopped afterwards and port 18084 confirmed not listening (stderr 0 bytes).

| Area | Checks | Mismatches | Evidence |
|---|---:|---:|---|
| Subpath/network cleanliness (4 JSONs HTTP 200, 0 console/page/http errors) | 49 | 0 | `w8d-core-report.json` |
| Probe A (4-salt UI rotations, existing/new/contribution/pipeline pins) | 122 | 0 | `w8d-core-report.json` |
| Probe B (Keep-Alive pkt 3/38/70 zero-drift across all salts) | 64 | 0 | `w8d-core-report.json` |
| Probe C (DNS/flood/keepalive/exfil × Live/Offline × both slots, TC/f28/Tier-1 honesty) | 374 | 0 | `w8d-core-report.json` |
| Full 44-state matrix (6 scenarios / 11 snapshots × 2 modes × 2 slots) | 655 (44 states) | 0 | `w8d-core-report.json` |
| FeatureControls (collapsed default, 30 number + 30 range, validation, EN/VI) | 20 | 0 | `w8d-core-report.json` |
| Holdout Replay / AI Proof Lab (**16 EN combos + 4 VI combos**, 3 proof SVGs content) | 3,347 | 0 | `w8d-lab-anatomy-report.json` |
| Random Stress Lab (**9 clicks / 9 distinct seeds**, 3 levels × 3 clicks) | 320 | 0 | `w8d-lab-anatomy-report.json` |
| Cross-tab Inspect (TP `h005` → Tier-1 path `0,1,11,12,13,14`, variant base `h168`) | 33 | 0 | `w8d-lab-anatomy-report.json` |
| Anatomy SVG trace parity / GBDT-MLP views / threshold bars / unreached badges | 56 | 0 | `w8d-lab-anatomy-report.json` |
| Paper Receipts dashboard direct-to-raw-receipt comparison (EN+VI) | 381 | 0 | `w8d-receipts-report.json` |
| Layout overflow / clipped text (1440×900 & 390×844, 5 tabs) | 34 | 0 | `w8d-layout-report.json` |
| Calm palette computed-style audit (5 tabs × 2 viewports) | 10 | 0 | `w8d-layout-report.json` |
| Real SVG geometry (3 Holdout + 3 Random Lab + Anatomy trees/Tier2 × 2 viewports) | 78 | 0 | `w8d-layout-report.json` |

- Core section total: **1,284 checks, 0 mismatches** (49+122+64+374+655+20); console/page/http errors 0. Network saw `responseCount: 8` and all four JSONs HTTP 200.
- Holdout Replay: all **16 EN combos** (`offline_cascade`/`live_kernel` × `gbdt`/`mlp` × 4 salts) and **4 VI combos** (`offline_cascade`/`live_kernel` × `gbdt`/`mlp` at salt 0) passed; 3 pure-SVG proof charts (funnel, histogram, family-MTD) have non-zero area, no outside-viewBox text and no severe collisions at both viewports; histogram panel toggle 3 → 1 → 2 → 3; confusion/family/window subset/salt sweep/scope EN+VI all matched. Single-fetch check: `holdout_fetch_count: 1`, status 200, `single_fetch_pass: true`, 0 console/page errors, all 8 requests HTTP 200 (`w8d-single-fetch-report.json`).
- Random Stress Lab 9 distinct batch seeds: `0x4d8323e5`, `0x6b2be3b7`, `0x8a83dee4`, `0xa5093995`, `0x54ae05ac`, `0xc706038c`, `0x16470db1`, `0x7fb8c44b`, `0x49bab7a1`; each click produced 10 table rows, 7 attack + 3 benign KPI split, 8 routing rows, 10 shift rows, 6 delta rows, `10/10 × 30/30 PASS` invariant badge, finite integer bounds, and EN/VI Anti-Paperware disclaimers.
- Receipts dashboard: 7 raw receipt files compared directly; 6 verifier programs (37,729 + 1,925 + 483 + 4,614 + 32,361 + 487 = 77,599 insns); T4 pair 3 difference 252,456 B; Gate-2 `0.610890` kept distinct from R1 `0.648641`; EN and VI both passed.
- Subpath HTTP: **48 browser requests, all HTTP 200, all under `/OrthoGuard-XDP/`** (`w8d-http-log.jsonl`, `w8d-subpath-http-report.json`); JSON 200 counts: `holdout_replay.json` 5, `models_v2_bundle.json` 6, `receipts_summary.json` 6, `sample_flows.json` 6. Root probe `http://127.0.0.1:18084/data/holdout_replay.json` returned **404** (`not found (subpath only)`), recorded in `w8d-subpath-404-check.json` and `w8d-subpath-http-report.json` (`intentional_root_probe.status: 404`).
- Screenshots (10 fresh, full-page):
  - `C:\tmp\og_w8d_verify\screenshots\w8d_desktop_pipeline.png`
  - `C:\tmp\og_w8d_verify\screenshots\w8d_desktop_random-lab.png`
  - `C:\tmp\og_w8d_verify\screenshots\w8d_desktop_holdout-replay.png`
  - `C:\tmp\og_w8d_verify\screenshots\w8d_desktop_anatomy.png`
  - `C:\tmp\og_w8d_verify\screenshots\w8d_desktop_receipts.png`
  - `C:\tmp\og_w8d_verify\screenshots\w8d_mobile_pipeline.png`
  - `C:\tmp\og_w8d_verify\screenshots\w8d_mobile_random-lab.png`
  - `C:\tmp\og_w8d_verify\screenshots\w8d_mobile_holdout-replay.png`
  - `C:\tmp\og_w8d_verify\screenshots\w8d_mobile_anatomy.png`
  - `C:\tmp\og_w8d_verify\screenshots\w8d_mobile_receipts.png`
  - Durable mirror: `docs/receipts/v2/web_w8d/screenshots/`.

## Model Architecture & Parameter Summary (README table + audit)

`model_params_summary.json` (schema `orthoguard-w8d-model-params-summary/1`) was extracted from `web/public/data/models_v2_bundle.json` and `control_plane/v2/models/*.bin`; README section chars 4687, audit **53 / 53** passed, 0 failed, `MODEL_PARAMS_README_AUDIT: PASS`.

| Stage / Slot | Model | Quantization | Structure | Params / Nodes | Threshold | Binary KiB | BPF insns / median ns |
|---|---|---|---|---|---:|---:|---:|
| Tier-0.5 (GBDT) | `og_model_tier0_5` | `int32` thresholds & leaf scores; `uint8` feature/child indices | 8 trees · max depth 3 · max 15 nodes/tree | 120 nodes | `tau_05 = -2965` | 2.39 (2,448 B) | 1,925 / 44.5 |
| Tier-1 (3-class router) | `og_model_tier1_eps05` | `int32` thresholds & leaf scores; `uint8` feature/child indices | 1 tree · depth 5 · 41 nodes · 64-entry leaf-class table (60 ESCALATE / 1 CLEAR_BENIGN / 3 CLEAR_ATTACK) | 41 nodes + 64 entries | leaf class (no scalar τ) | 0.82 (840 B) | 483 / 26.0 |
| Tier-2 Slot A (GBDT-MTD) | `og_model_expert_0/1/2` | `int32` thresholds & leaf scores; `uint8` feature/child indices | 3 experts × 6 trees = 18 trees · max depth 4 · max 31 nodes/tree | 554 nodes (E0 182 / E1 186 / E2 186); weights 24:13:13, divisor 50 | `tau_2_gbdt = 558` | 10.94 (11,200 B) | 4,614 / 202.5 |
| Tier-2 Slot B (TinyMLP-int8) | `og_model_tiny_mlp_int8` | `int8` weights; `int32` accumulators & biases; integer right-shifts | 3 layers 30 → 16 → 8 → 1; shifts 6 / 6 / 2; `score_shift = 10` | 701 runtime params: 616 int8 weights (480+128+8) + 25 int32 biases (16+8+1) + 60 input scaler (30 mean_q4 + 30 inv_std_q8) | `tau_2_mlp = 599` | 0.99 (1,012 B) | 32,361 / 1,206.0 |

- Active runtime GBDT nodes: **715** nodes across **27** trees; including all exported comparison/ablation GBDT models: **1,372** nodes across **42** trees.
- Model binaries: 9 active runtime blobs total **27,924 B = 27.27 KiB**; auxiliary `tier1_eps0.bin` 840 B = 0.82 KiB; all 10 exported `.bin` files total **28,764 B = 28.09 KiB**; verifier total **77,599** instructions across 6 programs.
- Stage 1/Stage 0 consistency: gate2 recall `0.61089`, R1 recall `0.648641`, T4 pair 3 difference 252,456 B, and the 6 verifier instruction counts match the raw receipts in `w8d-receipts-report.json`.

## Honesty List

- **Verified:** Stage 0 gates executed and logged (`w8d-stage0.log`, `w8d-readme-audit.log`, `w8d-model-params-audit.log`, `w8d-tex-audit.log`, `w8d-cross-layer-audit.log`, `w8d-web-audit.log`, `w8d-vitest.log`, `w8d-parity-markers.txt`); Stage 1 fresh C-oracle compile/run and 8,405 checks (`w8d-stage1.log`); real headless Chromium run against built `web/dist` under `/OrthoGuard-XDP/` on port 18084 with zero mismatches and zero console/page/http errors, documented in `w8d-core-report.json`, `w8d-lab-anatomy-report.json`, `w8d-layout-report.json`, `w8d-receipts-report.json`, `w8d-single-fetch-report.json`, `w8d-subpath-http-report.json`, `w8d-http-log.jsonl`; root probe 404 (`w8d-subpath-404-check.json`); 10 fresh screenshots captured and copied to durable mirror; server stopped and port 18084 not listening; all durable text receipts normalized to LF.
- **Unverified-or-Mock:** browser checks and screenshots are automated (no human aesthetic/visual sign-off); "Live Kernel" in Holdout Replay is the TypeScript kernel-faithful replay model, not live kernel/XDP execution; Random Stress flows are synthetic stochastic protocol-valid flows, not real traffic or real-world evasion evidence; jsdom Vitest suite is separate from the real-browser gate; BPF cost numbers and model param counts are parsed from frozen receipts and shipped bundle/.bin artifacts, not re-measured in this phase.
- **Not-done-or-Blocked:** no live kernel/NetNS/XDP execution, no real network traffic, no `git add`/`git commit`/`git push`; frozen paths and the 5 pre-existing untracked `paper/` drafts were not touched; build/tests were not rerun beyond the Stage 0 log (Stage 0 log already records all checks passing).
