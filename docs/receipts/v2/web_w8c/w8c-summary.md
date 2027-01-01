# Phase W8C — Independent Real-Browser Acceptance, SVG Geometry Audit & Visual Calmness

Base commit: `897db7583b2a46ebaeb63fd354fd6caf0287546c` (branch `main`, no push).
This Phase W8C fix commit applies the real defects found during independent headless Chromium acceptance; all raw harnesses, binaries, JSON reports, logs, and screenshots remain under `/tmp/og_w8c_audit/` (Windows mirror: `C:\tmp\og_w8c_audit\`).

## Stage 0 — Cumulative integrity, parity & budget (WSL Ubuntu-24.04)

- Cumulative frozen-tree diff `5b5864ce..HEAD` across `data_plane/ common/ tools/ control_plane/ docs/receipts/phase7* docs/receipts/v2/phase* paper_v2/ README.md .opencode/agents/`: **0 lines**; tracked `paper/` diff **0 lines**; only the 5 pre-existing untracked `paper/` drafts remain.
- `python3 scripts/v2_gen_abi_hash.py --check`: **`ABI_HASH_CHECK: PASS`** (`47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`).
- `npm run typecheck`: rc=0. `npm test`: **7 files, 98 tests passed**; explicit verbose parity markers: `PARITY_SUMMARY: vectors=500 salts=4 comparisons=61000 mismatches=0` and `SAMPLE_FLOW_PARITY: snapshots=11 salt_runs=22 comparisons=418 mismatches=0`.
- `npm run build`: rc=0; `python3 scripts/v2_web_audit.py --dist web/dist`: **375 numeric passed, 0 failed**, lexical 0, disclosure 0, exactly 4 runtime JSONs, parity file absent, dist failures 0, **`WEB_W3_AUDIT: PASS`**.
- Exact JS gzip: **147,676 B** (`gzipped_js_bytes: 147676`; Vite rounded display 149.71 kB) — below the 153,600 B ceiling and 149,000 B target.
- `python3 -m pytest -q tests/`: **124 passed, 6 skipped** (WSL).

## Stage 1 — Independent C-oracle cross-check (on `web/dist/data/holdout_replay.json`)

- Fresh `gcc 13.3.0 -O3 -std=c11 -Wall -Wextra -Werror` builds of `tools/og_eval_v2/og_eval_v2.c` and `w8c_probe.c`: both rc=0.
- All **240 rows × 4 salts × both slots** scored: **8,405 checks, 0 mismatches** against shipped JSON oracle fields; `CORACLE_HOLDOUT_CHECK: PASS`; holdout SHA-256 `eede0bbe1190d275b1f5e3f24a122f5a61c2f2df7fc06fd3b8f43688be570775`.
- Exact expected metrics written to `/tmp/og_w8c_audit/w8c_expected.json`; spot values: offline GBDT@0 TP=30 FP=3 TN=69 FN=138 (recall 0.178571, FPR 0.041667); offline MLP@0 TP=25 FP=3 TN=69 FN=143 (recall 0.148810, FPR 0.041667); live GBDT@0 TP=8 FP=1 TN=71 FN=160 (recall 0.047619, FPR 0.013889); offline sweep ΔRecall=0.005952, ΔFPR=0; live sweep ΔRecall=0, ΔFPR=0.

## Stage 2 — Real headless Chromium under `http://127.0.0.1:18083/OrthoGuard-XDP/`

All checks below were re-run from scratch after the W8C fixes; **zero mismatches / zero defects** in the final run.

| Area | Checks | Mismatches | Evidence |
|---|---:|---:|---|
| Subpath/network cleanliness (4 JSONs HTTP 200 under subpath, 0 console/pageerror/HTTP>=400, no forbidden `NaN`/`Infinity`/`undefined`/`[object Object]`/`TODO`/`TBD`/`placeholder`) | 41 | 0 | `report_core.json`, `subpath_http_report.json`, `subpath_404_check.json` |
| Probe A (4-salt UI rotations, existing/new/contribution/pipeline pins) | 122 | 0 | `report_core.json` |
| Probe B (Keep-Alive pkt 3/38/70 zero-drift across all salts) | 64 | 0 | `report_core.json` |
| Probe C (DNS snap0/1, flood pkt2, keepalive pkt38, exfil pkt38 × Live/Offline × both slots, TC/f28/Tier-1 honesty) | 374 | 0 | `report_core.json` |
| Full 44-state matrix (6 scenarios / 11 snapshots × 2 modes × 2 slots) | 655 (44 states) | 0 | `report_core.json` |
| FeatureControls (collapsed default, 30 number + 30 range, Enter/blur, `12.7` EN/VI alert, hexError EN↔VI) | 20 | 0 | `report_core.json` |
| AI Proof Lab (16 EN combos + 4 VI combos: confusion, funnel, histogram bins/legend/τ/view toggle, per-family, window subset, 4-salt sweep, scope EN+VI) | 3,347 | 0 | `report_lab_anatomy.json` |
| Perturbation Stress Lab (mild/moderate/severe × 3 random clicks = 9 unique seeds/vectors, 30/30 invariants, integer bounds, EN+VI disclaimers) | 303 | 0 | `report_lab_anatomy.json` |
| Cross-tab Inspect (TP sample `h005` → C tier-1 path `0,1,11,12,13,14`; variant base `h210` parity disabled/no fake MATCH; Return restores DNS snap0 & creation salt 0) | 33 | 0 | `report_lab_anatomy.json` |
| DecisionTree/Tier2FlowSvg trace parity + GBDT/MLP views, threshold bars, activation strips, unreached badges | 56 | 0 | `report_lab_anatomy.json` |
| Paper Receipts raw-file direct comparison (7 raw files, B2/B4, 22/6/16 filters, all 7 latency paths, 6 verifier programs, T4 pair 3 252,456 B, Gate-2 0.610890 FAIL gap 0.03911 vs R1 0.648641, `0.00136` absent, ABI SHA, EN+VI) | 381 | 0 | `report_receipts.json` |
| Layout overflow / clipped text (1440×900 & 390×844, 4 tabs) | 28 | 0 | `report_layout.json` |
| Calm palette computed-style audit (dark legacy surfaces, saturated bg/text/SVG/borders, purple/cyan/pink leaks, gradients) | 8 | 0 | `report_layout.json` |
| Real SVG geometry (DecisionTree Tier-0.5/Tier-1/GBDT E0–E2, Tier2 GBDT/MLP, funnel, histogram; text collisions, outside-viewBox text, zero-area) at both viewports | 54 | 0 | `report_layout.json` |

- Subpath server mounts `web/dist/` only at `/OrthoGuard-XDP/`: `http_log_browser.jsonl` has 42 browser requests, all HTTP 200 under the subpath, including all four JSONs (`models_v2_bundle.json`, `receipts_summary.json`, `sample_flows.json`, `holdout_replay.json`); root `/data/holdout_replay.json` intentionally returns **404** (`subpath_404_check.json`).
- Screenshots (8): `/tmp/og_w8c_audit/screenshots/w8c_{desktop,mobile}_{pipeline,proof-lab,anatomy,receipts}.png`.

## Stage 3 — Real defects found and fixed

1. **Legacy dark/rainbow receipt subpanels** — `web/src/components/LatencyVerifierPanel.tsx`, `RobustnessModernPanel.tsx`, `LiveRedTeamPanel.tsx` still rendered `#0B0F19/#111827/#1F2937` dark cards and a purple `#8B5CF6` SVG fill (`SERIES_COLOURS` / `colourFor`). Restyled to the calm `90/8/2` tokens/semantic palette with all values, text, ARIA, testids and data attributes preserved.
2. **Mobile anatomy horizontal overflow** — at 390×844 the anatomy page scroll width was 409 px because `.og-offb` and `.og-pill-*` badges were `nowrap`. Added mobile wrapping rules in `web/src/index.css`; overflow now 0.
3. **Tier2FlowSvg TinyMLP label collision** — the h1 label overlapped the h2 label inside the SVG at 1440×900 and 390×844. Split h1/h2 labels into three short lines inside their own boxes in `web/src/components/Tier2FlowSvg.tsx`; collision now 0.
4. **Selected scorecard filter lost base class** (found by W8C code QA) — selected filter rendered only `og-seg-on` without `og-seg` padding/border/font. Fixed to `og-seg og-seg-on` in `web/src/components/RobustnessModernPanel.tsx` and added regression assertions in `web/src/components/W3Dashboard.test.tsx`; all Stage 0/2 checks were re-run from scratch after this fix.

Post-fix receipts: `w8b` baseline receipts remain untouched; W8C Stage 0/2 checks were fully re-run after these edits and are the numbers reported above (42 browser requests, all HTTP 200 under `/OrthoGuard-XDP/`).

## Honesty List

- **Verified:** all Stage 0 WSL commands were executed and logged under `/tmp/og_w8c_audit/` (`stage0.log`, `parity_markers.txt`, `web_audit.log`, `pytest.log`); Stage 1 C compile/run and 8,405 oracle checks (`stage1.log`, `w8c_expected.json`); real headless Chromium (Playwright, Chromium 1254) at 1440×900 and 390×844 under `/OrthoGuard-XDP/` with zero console/page errors; all counts above come from actual runs and are stored in `/tmp/og_w8c_audit/report_*.json`.
- **Unverified-or-Mock:** screenshots and palette/geometry checks are automated (no human aesthetic sign-off); "Live Kernel Single-Packet" in AI Proof Lab is the TypeScript replays model, not live kernel/XDP execution; jsdom unit tests remain separate from the real-browser gate.
- **Not-done-or-Blocked:** no live kernel/testbed/NetNS/XDP execution, no real network traffic, no `git push`; `LiveRedTeamPanel`/`LatencyVerifierPanel` numbers remain receipt-derived (not re-measured in this phase); the 5 pre-existing untracked `paper/` drafts remain untouched.
