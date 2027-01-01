# Phase W8A summary — web holdout replay and deterministic proof engines

Phase W8A adds a real held-out replay dataset to the web bundle and two
pure-TypeScript proof engines over it: batch replay of all 240 samples
through the frozen cascade (offline and live-kernel-faithful), an MTD
salt sweep, and a protocol-invariant-preserving perturbation lab. This
summary cites only numbers recorded in the receipts under
`docs/receipts/v2/web_w8a/` and fields present in
`web/public/data/holdout_replay.json` itself. Base HEAD for the phase:
`9e815235671559b07a4ea4ba1cb4953c001685eb` (which already contains the
committed CI Node-24 fix on `.github/workflows/deploy-web.yml`; W8A did
not modify it). ABI SHA-256:
`47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`.

## 1. Holdout provenance and composition

Artifact: `web/public/data/holdout_replay.json`, schema
`orthoguard-v2-web-holdout-replay/1`, 286,573 bytes
(≤ 286,720 bytes = 280 KiB), SHA-256
`eede0bbe1190d275b1f5e3f24a122f5a61c2f2df7fc06fd3b8f43688be570775`.
Both the size and the hash are recorded identically in
`docs/receipts/v2/web_w8a/w8a-determinism-receipt.txt` and
`docs/receipts/v2/web_w8a/w8a-coracle-receipt.txt`.

Provenance (fields inside the JSON `provenance` object):

| Field | Value |
|---|---|
| dataset / split | `og_modern_cia` / `heldout_eval` |
| source glob | `datasets/v2_shards/ingest_v3/shards/og_modern_cia/og_modern_cia__*__heldout_eval__00000.parquet` |
| source files | 20 shard files (`provenance.source_files`, each with `name`, `rows_selected`, `rows_total`, `sha256`) |
| source rows | 3,495 held-out rows (`source_rows_total`); 2,711 distinct flow uids (per the JSON `scope_note`) |
| aggregate `source_files_sha256` | `b8521c972ac749d15047106bd1d8bfeb8d14d51b6c907e533eac13616a6bd26d` |
| stratification seed | 20261229 (`stratification_seed`; `random.Random(20261229)`) |
| selection | 12 real held-out rows per `y_subtype` × 20 subtypes = 240 rows (`target_per_subtype` 12), allocated across kernel dispatch stages by proportional D'Hondt (≥1 per non-empty stage), shuffled within (subtype, stage) preferring distinct feature vectors; selection never inspected scores, verdicts or correctness |
| scope | stratified subset of the 240 rows above; explicitly **not** the full 1,021,190-row corpus and not a uniform random sample (rare attack subtypes are deliberately balanced) |
| flow keys | `flow_key_hex` values are deterministic synthetic 44-byte IPv4 keys (seed 20261229 + row proto) used only for salted MTD hashing; the source schema carries only an anonymized `host_pair_hash`, no raw endpoints. Labels, features and oracle scores are the real held-out values |

Composition (top-level `families` / `summary` in the JSON):

| Family | id | n_samples | n_benign | n_attack |
|---|---|---|---|---|
| benign | 0 | 72 | 72 | 0 |
| availability_dos | 1 | 60 | 0 | 60 |
| confidentiality_exfil_c2 | 2 | 48 | 0 | 48 |
| integrity_scan_abuse | 3 | 60 | 0 | 60 |
| **Total** | | **240** | **72** | **168** |

- Subtypes: 20 subtypes × 12 rows each — 14 attack subtypes
  (`modern_atk_bulk_tls_exfil`, `modern_atk_cred_stuffing_api`,
  `modern_atk_dns_tunnel_exfil`, `modern_atk_fast_portscan`,
  `modern_atk_http2_rapid_reset`, `modern_atk_http_sqli_abuse`,
  `modern_atk_https_c2_beacon`, `modern_atk_keepalive_mimicry`,
  `modern_atk_reverse_shell_dump`, `modern_atk_rudy`,
  `modern_atk_slowloris`, `modern_atk_slowread`,
  `modern_atk_stealth_portscan`, `modern_atk_syn_ack_udp_flood`) and
  6 benign subtypes (`modern_benign_chunked_upload`,
  `modern_benign_dns_cdn_high_entropy`, `modern_benign_dns_normal`,
  `modern_benign_http2_tls`, `modern_benign_keepalive_burst`,
  `modern_benign_lossy_mobile`), all recorded in
  `provenance.subtype_counts`.
- Kernel dispatch stages (`provenance.dispatch_stage_counts`):
  `early_pkt1` 18, `early_pkt3` 131, `window_first` 15,
  `window_periodic` 23, `none_unevaluated` 53 (total 240);
  live kernel eval points: 187 (`summary.n_live_kernel_eval_points`).
- Eval stages (`provenance.eval_stage_counts`): 1 → 18, 2 → 184,
  3 → 15, 4 → 23.
- Packet indices (`provenance.pkt_idx_counts`): 1 → 31, 2 → 40,
  3 → 131, 6 → 15, 38 → 15, 70 → 7, 102 → 1.
- Overlap with the shipped sample scenarios: exactly 12 rows,
  `h036`–`h047`, all `modern_atk_fast_portscan`
  (`summary.n_overlap_with_sample_scenarios` 12;
  `provenance.overlap_with_sample_scenarios.sample_ids` lists them).
  Every one of that subtype's 407 source held-out rows shares one
  identical feature vector equal to the sample-scenario vector, so
  no non-overlapping rows exist for it; the other 228 selected rows
  have zero exact sample-scenario feature-vector overlap.
- Salts (top-level `salts[]`, in oracle-csv order): `0x00000000` (0),
  `0x3c6ef372` (1013904242), `0xdeadbeef` (3735928559), `0xffffffff`
  (4294967295). The comma-separated oracle fields
  (`gbdt_score_by_salt`, `offline_verdict_gbdt_by_salt`) are in this
  order (`provenance.field_encoding`).
- Thresholds: `tau_05` −2965, `tau_2_gbdt` 558, `tau_2_mlp` 599
  (identical in the dataset and in `web/public/data/models_v2_bundle.json`;
  both equalities are checked with 0 mismatches in the C-oracle receipt).
- Routing counts over the 240 oracle rows (counted from the oracle
  score/leaf fields in the JSON): Tier-0.5 drops (`tier05_score > tau_05`):
  27; Tier-1 leaf classes: ESCALATE (0) 239, CLEAR_BENIGN (1) 0,
  CLEAR_ATTACK (2) 1.

## 2. Deterministic engines and APIs

The frozen scoring engines are unchanged: `web/src/engine/ogEval.ts`
and `web/src/engine/kernelReplay.ts` show a 0-line working-tree diff
against HEAD in `docs/receipts/v2/web_w8a/w8a-nonregression-receipt.txt`.
W8A adds wrappers that call those real functions; no scoring math is
reimplemented.

New types appended to `web/src/engine/ogTypes.ts` (additive only):
`HoldoutFamilyCount`, `HoldoutProvenanceSourceFile`,
`HoldoutProvenance`, `HoldoutOracle`, `HoldoutSample`,
`HoldoutReplayDataset`, `BatchExecutionMode`, `BatchReplayOptions`,
`ConfusionMatrix`, `CascadeFunnel` (with `FunnelBucket`),
`ScoreHistogram` (with `ScoreHistogramBin`, `ScoreHistogramModel`),
`BatchSampleOutcome` (with `BatchSampleScores`), `BatchReplayResult`,
`MtdSaltSweepEntry`, `MtdSaltSweepResult`, `PerturbationLevel`,
`FeatureInvariantViolation`, `FeatureInvariantReport`,
`PerturbationOptions`, `FeatureDelta`, `PerturbationEvaluation`,
`PerturbationResult`.

`web/src/engine/batchReplay.ts` (pure TypeScript, zero external
dependencies, no randomness):

- `runHoldoutBatch(bundle, dataset, {activeSlot, epochSalt, executionMode, boundaryWindow?})`
  → `BatchReplayResult` (`options`, `total`, `confusion`, `funnel`,
  `histograms`, `outcomes`). Per sample: offline mode calls
  `runCascade` at the epoch salt with the sample flow key; live mode
  calls `runKernelPacket` with `priorFlowVerdict: 'NONE'`,
  `creationSalt === currentEpochSalt === epochSalt`, and the sample
  `pkt_idx`/`eval_stage`. Per-sample scores always come from direct
  `evalTier05`/`evalTier1`/`evalGbdtMtd`/`evalTinyMlpInt8` calls, so
  all three histograms (`tier05`, `gbdt_mtd`, `tiny_mlp_int8`) have a
  score for every sample. Confusion ratios are `null` on a zero
  denominator (never NaN); margins are score − threshold at the
  terminal tier (null for Tier-1/entry terminals) with
  `isBoundary` at `boundaryWindow` (default 25). Histograms use
  2 × 6 half-open bins with the threshold as a bin boundary
  (`score === threshold` falls on the above/pass side, matching the
  strict `>` drop rule); exported helpers/constants:
  `buildScoreHistogram`, `CASCADE_FUNNEL_BUCKETS`,
  `SCORE_HISTOGRAM_BINS_PER_SIDE`.
- `runMtdSaltSweep(bundle, dataset, salts, executionMode)` →
  `MtdSaltSweepResult`: GBDT slot per salt via `runHoldoutBatch`,
  with per-salt counts/confusion and max/min/delta recall and FPR
  over non-null values, in deterministic field order.

`web/src/engine/perturbationLab.ts` (pure TypeScript, zero external
dependencies):

- `mulberry32(seed)` — deterministic u32 PRNG returning values in
  [0, 1); `createRandomSeed()` — `crypto.getRandomValues` when
  available with a nonzero-u32 fallback (a drawn zero is remapped to
  a fixed nonzero constant); `formatSeedHex(seed)` — `"0x"` + 8
  lowercase hex digits.
- `validateFeatureInvariants(features)` → `FeatureInvariantReport`
  (`ok`, `featureCount`, `violations[]` with `code`/`message`/
  `feature`): checks the full `common/og_features_v2.h` invariant set
  (length 30; finite integers in [0, 2147483647]; `f2 ≤ f1 ≤ f3`,
  `f4 = f3 − f2`, window-bytes range, small-packet rules, single-packet
  equalities, IAT ordering/EWMA range/spans, duration bounds
  `(f6−1)·f9 ≤ f7 ≤ (f6−1)·f10 + (f6−2)` and `f10 ≤ f7` for `f6 ≥ 2`,
  flag bounds with `f13 ≤ f25`, server-window zero rule,
  `f17 = floor(f6·100/(f15+1))`, early/cleartext ranges,
  `f23 ≤ 1 ⇒ f24 = 0`, rate/fanout bounds, cumulative-ratio bounds).
- `generatePerturbedSample(bundle, dataset, {level, seed, baseSampleIndex?, activeSlot?, epochSalt?, executionMode?})`
  → `PerturbationResult`: base index from `mulberry32(seed)` unless
  given (validated); level jitter mild ±5–10%, moderate ±20–35%,
  severe ±45–75% with targeted pressure at severe (payload/size
  padding upward, rate/fanout throttling downward, symmetric timing
  shifts; rate/fanout already throttled from moderate up); `f6` and
  cleartext `f21..f23` fixed, flag counts fixed up to bounds repair,
  `f24` jittered only when nonzero; then every derived/structural
  invariant is repaired exactly (including the cumulative up/down
  ratio recomputed from a server-byte denominator derived from the
  base `f28`/`f29` pair, capped at 1,000,000). The result is
  validated (generation throws, listing violations, if repair ever
  failed) and both base and perturbed vectors are evaluated with the
  real engine (direct tier scores, both Tier-2 cascade verdicts, and
  `runKernelPacket` in live mode), giving `flippedVerdict` for the
  active slot/mode and `tier2Disagreement` between the perturbed
  GBDT/MLP verdicts. Identical seed + options give a byte-identical
  result.

Export determinism is receipt-backed:
`docs/receipts/v2/web_w8a/w8a-determinism-receipt.txt` records
`python3 scripts/v2_export_web_bundle.py` rerun into a separate output
root with 5/5 files byte-identical by SHA-256 (including
`holdout_replay.json` at 286,573 bytes).

## 3. Verification results

| Check | Source receipt | Recorded result |
|---|---|---|
| Export determinism (repo vs `--out-root` rerun) | `docs/receipts/v2/web_w8a/w8a-determinism-receipt.txt` | `DETERMINISM_5_FILES: PASS` — 5/5 files byte-identical SHA-256; holdout 286,573 bytes |
| Fresh C compile of `tools/og_eval_v2/og_eval_v2.c` (+ probe), gcc 13.3.0, `-O3 -std=c11 -Wall -Wextra -Werror` | `docs/receipts/v2/web_w8a/w8a-coracle-receipt.txt` | both compiles `rc=0`, 0 stdout/stderr bytes |
| C-oracle vs holdout JSON (240 rows × 4 salts; Tier-0.5/Tier-1/MLP/GBDT scores, offline verdicts, live GBDT salt-0 verdict/terminal, salts, thresholds, ABI, dispatch; plus 960 probe queries) | `docs/receipts/v2/web_w8a/w8a-coracle-receipt.txt` | `TOTAL_CHECKS: 7925`, `TOTAL_MISMATCHES: 0`, `CORACLE_HOLDOUT_CHECK: PASS` |
| `batchReplay.ts` vs C-derived expected outcomes (16 runs = 4 salts × 2 slots × 2 modes × 240 samples) | `docs/receipts/v2/web_w8a/w8a-coracle-receipt.txt` | `runs=16 checks=26896 mismatches=0`, `BATCHREPLAY_CORACLE_CHECK: PASS` |
| Web typecheck / tests / build | `docs/receipts/v2/web_w8a/w8a-build-test-receipt.txt` | `npm run typecheck rc=0`; `npm test`: 6 test files passed, 72 tests passed, `rc=0`; `npm run build rc=0`; `BUILD_TEST_RECEIPT: PASS` |
| Frozen-engine parity inside the web suite | `docs/receipts/v2/web_w8a/w8a-build-test-receipt.txt` | `PARITY_SUMMARY vectors=500 salts=4 comparisons=61000 mismatches=0`; `SAMPLE_FLOW_PARITY snapshots=11 salt_runs=22 comparisons=418 mismatches=0` (61,418 checks total, 0 mismatches) |
| Web bundle audit (`--dist`) | `docs/receipts/v2/web_w8a/w8a-web-audit-receipt.txt` | `WEB_W3_AUDIT: PASS` — 375 numeric checks passed / 0 failed; lexical 0; disclosure 0; 1 dist JS file; `gzipped_js_bytes 137290 ≤ 153600`; dist/data JSONs exactly 4 (`holdout_replay.json`, `models_v2_bundle.json`, `receipts_summary.json`, `sample_flows.json`); dist failures 0 |
| Full-repository non-regression (WSL: Linux 6.18.58.1-microsoft-standard-WSL2, Python 3.12.3, gcc 13.3.0) | `docs/receipts/v2/web_w8a/w8a-nonregression-receipt.txt` | `pytest -q tests/`: 124 passed, 6 skipped, `rc=0`; `ABI_HASH_CHECK: PASS`; phase7 README audit 99/99 PASS; phase5b TeX audit 93/93 PASS; cross-layer audit 10/10 PASS; `NONREGRESSION_RECEIPT: PASS` |
| Frozen-surface preservation | `docs/receipts/v2/web_w8a/w8a-nonregression-receipt.txt` | diff vs `5b5864ce` = 0 lines across `common`, `data_plane`, `tools`, `control_plane`, `README.md`, `paper`, `paper_v2`, `scripts/cross_layer_audit.py`, `docs/receipts/phase7*`, `docs/receipts/v2/phase*`, `docs/receipts/v2/web_w1`–`web_w4`, `.opencode/agents`; diff vs HEAD = 0 lines for `.github/workflows/`, `web/src/engine/ogEval.ts`, `web/src/engine/kernelReplay.ts` |

Notes on the non-regression receipt, recorded there verbatim in
substance: the cross-layer audit rewrote
`docs/receipts/phase7f-cross-layer-audit.json` /
`docs/receipts/phase7f-cross-layer-audit.txt` as a side effect; the
frozen receipts were restored and the post-restore status recorded as
clean. The build receipt shows Vite's rounded gzip figure (139.14 kB)
for the JS bundle; the exact audit value is 137,290 bytes (table above).

## 4. Honest confusion matrices (this 240-row subset only)

Derivation: ground truth vs. predicted drop per row. Offline rows use
the stored oracle routing (Tier-0.5 score vs `tau_05`, Tier-1 leaf,
then the slot score — GBDT per salt from `gbdt_score_by_salt`, MLP from
`mlp_score` — vs its threshold); every oracle score/verdict/terminal
behind these counts was validated against the independent C oracle
with 0 mismatches (Section 3). Live rows are single-packet
kernel-faithful replays with `priorFlowVerdict: 'NONE'` for every row
(packet gating per dispatch stage; no flow-state carry-over).

Offline cascade:

| Slot / salts | TP | FP | TN | FN | Precision | Recall | FPR | Accuracy |
|---|---|---|---|---|---|---|---|---|
| GBDT `0x00000000`, `0xdeadbeef` | 30 | 3 | 69 | 138 | 0.909091 | 0.178571 | 0.041667 | 0.412500 |
| GBDT `0x3c6ef372`, `0xffffffff` | 29 | 3 | 69 | 139 | 0.906250 | 0.172619 | 0.041667 | 0.408333 |
| MLP (all salts; salt-invariant) | 25 | 3 | 69 | 143 | 0.892857 | 0.148810 | 0.041667 | 0.391667 |

Live kernel, single packet, `NONE` prior (identical for all 4 salts and both slots):

| TP | FP | TN | FN | Precision | Recall | FPR | Accuracy |
|---|---|---|---|---|---|---|---|
| 8 | 1 | 71 | 160 | 0.888889 | 0.047619 | 0.013889 | 0.329167 |

Reading these numbers honestly:

- **False negatives dominate.** Offline, 138–143 of the 168 attacks are
  missed (FN column); live single-packet replay misses 160 of 168.
  Recall is therefore low (offline GBDT 0.173–0.179, MLP 0.149, live
  0.048) even though precision is high — high precision here only means
  drops are rare on benign rows (FP 3 offline, FP 1 live, out of 72
  benign), not that attacks are caught.
- The mechanism is visible in the routing counts (Section 1): only 27
  of 240 rows drop at Tier-0.5, and Tier-1 clears almost nothing in
  this subset (239 ESCALATE, 0 CLEAR_BENIGN, 1 CLEAR_ATTACK), so
  offline outcomes rest almost entirely on Tier-2 scores vs threshold,
  which most attack rows in this subset do not exceed.
- Live recall is mechanically lower: 53 rows are `none_unevaluated`
  and auto-PASS single-packet replay, early-packet rows (pkt 1/3) can
  only ever terminate at Tier-0.5, and only the 38 window rows
  (`window_first` + `window_periodic`) enter at Tier-1. The live table
  is a per-packet gating measurement with no prior flow verdict, not a
  stateful multi-packet flow-detection result.
- These are metrics on a subtype-balanced stratified sample of 240
  held-out rows (Section 1), selected without inspecting scores. They
  are **not** prevalence-weighted deployment estimates and must not be
  quoted as full-corpus cascade performance.

## 5. MTD salt-sweep stability

GBDT slot, 4 salts (`0x00000000`, `0x3c6ef372`, `0xdeadbeef`,
`0xffffffff`), from `runMtdSaltSweep`:

| Mode | Recall range | Recall delta (max−min) | FPR range | FPR delta (max−min) |
|---|---|---|---|---|
| offline_cascade | 0.172619 – 0.178571 | 0.005952 | 0.041667 – 0.041667 | 0 |
| live_kernel | 0.047619 – 0.047619 | 0 | 0.013889 – 0.013889 | 0 |

In aggregate-confusion terms the sweep is nearly flat: offline, salt
rotation moves exactly one attack between TP and FN (30 vs 29 TP,
Section 4) with FP unchanged at 3; live, the aggregate confusion is
identical at every salt. This is an aggregate statement only — the
per-salt GBDT scores themselves do vary (each is separately validated
against the C oracle in Section 3), so flat aggregates must not be
read as "salt rotation changes nothing per flow".

## 6. Updated tests

- `web/tests/w8a_proof_engines.test.ts` (new; 19 tests in the build
  receipt): dataset sanity (schema, salt order, thresholds, 72/168
  counts, dispatch recomputation); batch oracle parity over all 16
  runs with confusion/funnel/histogram consistency and a no-NaN/
  no-Infinity scan; MTD sweep determinism and per-salt equality with
  `runHoldoutBatch`; histogram edges + option validation (empty
  entries, integer/threshold-equal/fractional bin placement including
  the fractional below-threshold index case, out-of-range bin-index
  throw, non-finite `epochSalt`/`boundaryWindow`/sweep salts, invalid
  slot/mode, custom `boundaryWindow` behavior, empty-dataset batch and
  sweep handling); `mulberry32`/`createRandomSeed`/`formatSeedHex`
  behavior; invariant-validator acceptance/rejection (negative,
  non-finite, bad span, bad flags, bad ratio, wrong length, the
  `f6 === 0` empty-window per-feature rule, and the IAT/duration,
  small-packet, single-packet, flag-order, server-window-zero,
  DNS-entropy-zero, rate/fanout and cumulative-ratio families) and
  periodic-row repair plus synthetic `f6 === 0` generator repair; and
  the perturbation stress test — 300 seeds ×
  3 levels with invariants holding 900/900, 300 distinct perturbed
  vectors per level, delta arithmetic, and raw scores matching direct
  `evalTier05`/`evalTier1`/`evalGbdtMtd`/`evalTinyMlpInt8` calls —
  plus JSON-identical repeats, live/MLP evaluations, and expanded
  invalid-option rejection (NaN seed/`epochSalt`/`baseSampleIndex`,
  bogus slot/mode, empty dataset). All 19 passed in
  `docs/receipts/v2/web_w8a/w8a-build-test-receipt.txt` (suite total:
  6 files, 72 tests passed).
- `tests/v2/test_web_w8a_holdout.py` (new; 9 test functions): committed
  artifact determinism/canonical generation from
  `scripts/v2_holdout_seed.py`, schema/ABI/thresholds/salts/summary,
  provenance, zero parity fixture-marker leakage,
  dispatch recomputation, samples/oracle shapes, overlap
  sample-scenario vectors, seed-module parity, and W3-auditor
  integration. Included in the passing full suite (124 passed,
  6 skipped) in `docs/receipts/v2/web_w8a/w8a-nonregression-receipt.txt`.
- `tests/v2/test_web_w3_audit.py` (updated): holdout artifact added to
  the frozen set; dist checks use a synthetic 4-JSON dist; a holdout
  mutation test (bad schema in the dist copy must fail as a holdout
  error).
- `tests/v2/test_web_w4_deploy.py` (updated): expected runtime JSONs
  now include `holdout_replay.json` (4 files) and the workflow Node
  expectation is `'24'`.
- `tests/v2/test_web_w1_export.py`: unchanged (generic over the export
  defaults; its no-corpus scan remains strict).

W8A file inventory (new / modified): `scripts/v2_holdout_seed.py` (new),
`scripts/v2_export_web_bundle.py`, `scripts/v2_web_audit.py`,
`web/public/data/holdout_replay.json` (new), `web/src/engine/ogTypes.ts`,
`web/src/engine/batchReplay.ts` (new), `web/src/engine/perturbationLab.ts`
(new), `web/tests/w8a_proof_engines.test.ts` (new),
`tests/v2/test_web_w8a_holdout.py` (new),
`tests/v2/test_web_w3_audit.py`, `tests/v2/test_web_w4_deploy.py`, and the
receipts in `docs/receipts/v2/web_w8a/` including this summary.

## 7. Honesty List

### Verified

- Holdout artifact identity and provenance: schema, 286,573-byte size,
  SHA-256 `eede0bbe…570775`, ABI SHA-256 `47c3eec2…93390c`, 20 source
  shards / 3,495 source rows / 2,711 flow uids, seed 20261229,
  12-per-subtype stratification, families 72/60/48/60, dispatch and
  eval-stage counts, 12 tagged overlap rows — all fields of
  `web/public/data/holdout_replay.json`, cross-checked by
  `docs/receipts/v2/web_w8a/w8a-determinism-receipt.txt` (5/5 files
  byte-identical on rerun) and
  `docs/receipts/v2/web_w8a/w8a-coracle-receipt.txt` (ABI, salts,
  thresholds vs header and models: 0 mismatches).
- Oracle correctness: independent fresh C-oracle compile (gcc 13.3.0,
  `rc=0`) reproducing every stored score/verdict/terminal on 240 rows ×
  4 salts plus 960 probe queries — 7,925 checks, 0 mismatches
  (`docs/receipts/v2/web_w8a/w8a-coracle-receipt.txt`).
- Engine correctness on this dataset: `batchReplay.ts` vs C-derived
  expectations over 16 runs — 26,896 checks, 0 mismatches (same
  receipt); web typecheck/tests/build all `rc=0` with 72/72 tests
  passed including 61,418 frozen-parity checks at 0 mismatches
  (`docs/receipts/v2/web_w8a/w8a-build-test-receipt.txt`).
- Perturbation lab behavior: 900/900 invariant-clean generations over
  300 seeds × 3 levels, distinct vectors per level, scores matching
  direct engine evaluation (same build/test receipt).
- Bundle audit: 375 numeric checks passed / 0 failed, lexical 0,
  disclosure 0, gzipped JS 137,290 ≤ 153,600 bytes, exactly 4 dist JSONs
  (`docs/receipts/v2/web_w8a/w8a-web-audit-receipt.txt`).
- Non-regression: full pytest 124 passed / 6 skipped, ABI hash PASS,
  README audit 99/99, TeX audit 93/93, cross-layer audit 10/10, frozen
  surfaces 0-line diffs as listed in Section 3
  (`docs/receipts/v2/web_w8a/w8a-nonregression-receipt.txt`).
- Confusion matrices and sweep ranges in Sections 4–5: derived from the
  C-validated oracle fields of `web/public/data/holdout_replay.json`
  (offline routing and live packet gating as described there); the
  underlying scores/verdicts carry the 0-mismatch C-oracle backing above.

### Unverified-or-Mock

- Source shards are gitignored and not committed; re-deriving the
  selection from the raw shards cannot be reproduced from committed
  files alone. What is committed and verified is the seed module
  (`scripts/v2_holdout_seed.py`) embedding the 240 selected real rows
  plus provenance, and the byte-identical export rerun. No score,
  label, feature or verdict in the artifact is mocked.
- `flow_key_hex` endpoints are synthetic by design (deterministic
  44-byte keys, seed 20261229 + proto): the source held-out schema has
  only `host_pair_hash`, no raw endpoints. The keys affect only salted
  MTD hashing, and every salted score is C-oracle-validated (above).
- "Live" results are the TypeScript kernel-faithful packet model
  (`runKernelPacket` in `web/src/engine/ogEval.ts`) replayed
  single-packet with no prior flow verdict — not measurements from an
  executing kernel/XDP program.
- Generalization beyond the 240-row stratified subset (full corpus,
  prevalence-weighted deployment, other dispatch mixes) is unverified
  by anything in these receipts.

### Not-done-or-Blocked

- No git push was performed in Phase W8A.
- No UI/CSS changes in Phase W8A: the new engines are library code plus
  tests only; no page/panel consumes `batchReplay.ts` or
  `perturbationLab.ts` yet.
- No live kernel/XDP execution (no NetNS/veth/tc/`bpftool` load/attach)
  was performed for W8A verification; verification is engine-, oracle-
  and static-audit-based only.
- Full-corpus holdout replay (the 3,495 source held-out rows, let alone
  the 1,021,190-row corpus) was not done; only the stratified 240-row
  subset is shipped and measured.
- Blocked: nothing blocks the verified items above. Re-extraction from
  raw source shards would require the gitignored shard files (see
  Unverified-or-Mock).
