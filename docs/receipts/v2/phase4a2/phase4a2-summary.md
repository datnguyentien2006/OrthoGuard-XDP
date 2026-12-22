# OrthoGuard-XDP v2 - Phase 4A-2 summary

Compiled from the receipts in `docs/receipts/v2/phase4a2/`:
`phase2-full-run-eval.json`, `phase2-errata-rescore.json`,
`full-run-receipt.txt`, `rescore-receipt.txt`, `c-parity-receipt.txt`,
`bpf-rebuild-receipt.txt`, `shipped-netns-receipt.txt`, `cleanup-receipt.txt`,
`nonregression-receipt.txt`. Before references: commit `7f0861c`,
`docs/receipts/v2/phase2-final-bakeoff-summary.md`, and commit `2f33c86`,
`docs/receipts/v2/phase4a/phase4a-summary.md`. Every number below is copied
verbatim from those receipts or Before documents; nothing is re-derived or
invented. Where a source does not carry a number, the cell says so.

Environment (full run and rescore): WSL2 Ubuntu-24.04 on Windows, 1021190-row
capped local corpus (train 706659 / cal 102310 / test 205608), python 3.12.3,
lightgbm 4.7.0, sklearn 1.10.0, pyarrow 26.0.1, xgboost unavailable. The live
NetNS receipt runs on kernel `6.18.58.1-microsoft-standard-WSL2` with generic
XDP + clsact TC egress - not native NIC - so no line-rate/Mpps claim is made.

## 1. Run identity

| item | Before (`7f0861c`) | Phase 4A (`2f33c86`) | Phase 4A-2 |
|---|---|---|---|
| rows (snapshots) | 1021190 | 1021190 | 1021190 |
| train / cal / test rows | 706659 / 102310 / 205608 | 706659 / 102310 / 205608 | 706659 / 102310 / 205608 |
| wall time | 566.3 s | 1421.1 s | 2524.2 s |
| peak RSS | 1.51 GB | 1498.8 MB = 1.46 GB | 1535.3 MB = 1.50 GB |
| exit code | not stated | `RUN_RC=0` | `RUN_RC=0` |
| in-run C parity | 10 models x 20000 rows = 0 mismatches | 10 models x 20000 rows = 0 mismatches | 10 models x 20000 rows = 0 mismatches |

The 4A-2 full-run receipt notes: "the operator's 2400 s wrapper was exceeded
at 39 min 16 s under heavy external load (unrelated cargo build), so the run
was relaunched with a 3600 s budget; the successful run took 2524.2 s." Its
console shows `modern_cohort_share=0.100` and `teacher: _fit_xgb unavailable
(No module named 'xgboost') [x7]`.

Rescore (`phase2-errata-rescore.json`, `generated_utc
2026-12-22T21:13:39Z`): `is_smoke_run: false`, `rows_loaded: 1021190`,
`wall_s: 1191.7` (the same `wall_s: 1191.7` is printed in
`rescore-receipt.txt`), command
`/usr/bin/python3 scripts/v2_rescore_frozen_phase2.py --shards-dir
datasets/v2_shards/ingest_v3 --models-dir control_plane/v2/models --out
docs/receipts/v2/phase4a2/phase2-errata-rescore.json`.

## 2. Modern hard-negative scorecard - Before -> After

`og_modern_cia` heldout_eval rows only, 22 populated scenarios. Before is
Table 6 of `phase2-final-bakeoff-summary.md`; After is
`phase2c_modern_holdout_scorecard` in the 4A-2 full-run eval.

Caveat: the two columns do not use the same decision rule. The Before Table 6
reports end-to-end (`mtd > 0`) rates per scenario (its own note: "the
scorecard reports end-to-end (`mtd > 0`) rates"), while the After scorecard
uses `e2e_rule: "cascade: t05 > t05_thr OR mtd > 0 (tau_2 default)"`. The
e2e deltas (exfil 0.000000 -> 0.043478, tunnel_e2e 0.000000 -> 0.498792,
compound 0.000000 -> 0.203282) therefore mix model and decision-rule changes
and are not pure model deltas; the tier05 columns are the like-for-like
comparison.

| scenario | Before (`7f0861c`) | After (4A-2) |
|---|---|---|
| bulk_exfil_vs_chunked_upload.chunked_upload_e2e_fpr | 0.000000 | 0.0 |
| bulk_exfil_vs_chunked_upload.exfil_e2e_rate | 0.000000 | 0.043478 |
| compound.any_modern_attack_rate | 0.000000 | 0.203282 |
| compound.any_modern_benign_fpr | 0.000000 | 0.0 |
| compound_and_modern_dos.http2_rapid_reset | 0.000000 | 0.0 |
| compound_and_modern_dos.https_c2_beacon | 0.000000 | 0.0 |
| compound_and_modern_dos.keepalive_mimicry | 0.000000 | 0.0 |
| compound_and_modern_dos.rudy | 0.000000 | 0.0 |
| compound_and_modern_dos.slowloris | 0.000000 | 0.0 |
| compound_and_modern_dos.slowread | 0.000000 | 0.0 |
| dns_tunnel_vs_cdn.cdn_dns_e2e_fpr | 0.000000 | 0.0 |
| dns_tunnel_vs_cdn.cdn_dns_tier05_fpr | 0.292308 | 0.0 |
| dns_tunnel_vs_cdn.normal_dns_tier05_fpr | 0.000000 | 0.0 |
| dns_tunnel_vs_cdn.tunnel_e2e_rate | 0.000000 | 0.498792 |
| dns_tunnel_vs_cdn.tunnel_tier05_rate | 0.859903 | 0.001208 |
| extra_regimes.cred_stuffing_api | 0.000000 | 0.0 |
| extra_regimes.http_sqli_abuse | 0.000000 | 0.0 |
| extra_regimes.reverse_shell_dump | 0.000000 | 0.0 |
| extra_regimes.syn_ack_udp_flood | 0.000000 | 0.070485 |
| keepalive_survival | 1.000000 | 1.0 |
| portscan_regimes.fast_recall | 0.000000 | 0.0 |
| portscan_regimes.stealth_recall | 0.000000 | 0.0 |

After metadata: `tau_05: 2384`, `tau_2: null`, `e2e_rule: "cascade: t05 >
t05_thr OR mtd > 0 (tau_2 default)"`. Against the Phase 4A summary
(`2f33c86`), the largest movers are tunnel_tier05_rate 0.859903 -> 0.001208,
tunnel_e2e_rate 0.859903 -> 0.498792, compound any_modern_attack_rate
0.474476 -> 0.203282, cred_stuffing_api 0.550562 -> 0.0, http_sqli_abuse
0.54023 -> 0.0 and syn_ack_udp_flood 0.513216 -> 0.070485.

## 3. Core metrics

**Tier-0.5 balanced AUC.** From the balanced diagnostic
(cal/golden benign vs test attack, `n 198267`, `pos 179084`):
`roc_auc 0.840726`, `pr_auc 0.974902`, `f1 0.712927`,
`recall_at_0.5pct_fpr 0.5423711777713252`,
`recall_at_1pct_fpr 0.5423711777713252`, `alert_rate_at_0 0.5035885951772106`.
0.840726 is above the 0.78 target set in the Phase 4A-2 operator dispatch
(the target is not recorded in any repository document).

**Tier-1 offload / replay match.** Specs reattached with `mapping:
export_order` over `n_models_in_specs: 10`; `threshold_source: spec`,
`tier1_views_source: spec`. Tier-1 offload: frozen **0.2479**, spec
**0.2479**, rescore **0.2479** (`tier1_offload_frozen_minus_rescore: 0.0`,
`tier1_offload_spec_minus_rescore: 0.0`); views `attack_escape 0.0`,
`clear_attack_benign_fpr 0.0`, `n_clear_benign_leaves 1`. tau_05: frozen
**-6360**, spec **2384**, rescore **2384** (`tau_05_spec_minus_rescore: 0`,
`tau_05_frozen_minus_rescore: -8744`). tau_2: frozen 387 vs rescore
**558**.

**strict_tier2 Table 4.** The headline cascade reports
`thresholds.strict_tier2: true`, `tau_05: 2384`, `tau_2: 558`,
`tau_2_short: null`, with `flows 200051`, `f1 0.758183`, `recall 0.61089`,
`fpr 0.003865`, `short_flow_recall 0.584688`,
`clean_non_mawi_fpr 0.012627`, per-family recall A `0.803586`, C
`0.431947`, I `0.606316`. The operating curve is strict at every target:
`short_flow_recall 0.584688` is identical for `og_v2_gbdt_mtd`,
`og_v2_nomtd` and `tiny_mlp_int8` at target_0.5pct, 1.0pct, 1.5pct and
2.0pct, with clean calibration counts `stage12 12149`, `stage34 117`.
Tau-2 calibration: `cal_fpr_at_tau 0.008547`, `tau_sum -1`,
`tau_sum_cal_fpr 0.008807`, `tau_tie -7408`, `sum_scale
[4692.585076, 3656.128722]`, `n_cal_benign_excluded_modern 304`.

**6-fold LODO macro** (`og_modern_cia` excluded): `n_folds 6`,
`n_folds_nonnull 6`, `macro_roc_auc_teacher 0.821125`,
`macro_pr_auc_teacher 0.98015`,
`macro_recall_at_operating_point_teacher 0.455431`,
`macro_roc_auc_tier0_5 0.586486`.

**EoT B2/B4.** Source: `phase2c_eot_salt_aware` in
`phase2-full-run-eval.json` (min-of-5, per-flow salt
`splitmix64(flow_uid_hash) % 3`, histogram `{"0": 1041, "1": 984, "2":
975}`, `n_sample 3000`, 5 candidates, sample 500 per family / 1500 attack /
1500 benign):

| budget | model | ROC-AUC clean | ROC-AUC adv | det adv @ thr | thr (1.5% cal FPR) |
|---|---|---|---|---|---|
| B2 | og_v2_gbdt_mtd (salt_unaware) | 0.951123 | 0.943243 | 0.872667 | -3569 |
| B2 | og_v2_gbdt_mtd (salt_known) | 0.954245 | 0.947739 | 0.873333 | -5355 |
| B2 | og_v2_nomtd | 0.951122 | 0.943406 | 0.872667 | -4016 |
| B2 | tiny_mlp_int8 | 0.920156 | 0.92997 | 0.867333 | 145 |
| B2 | static_gbdt | 0.968682 | 0.969533 | 0.894667 | -5545 |
| B2 | vanilla | 0.952674 | 0.942721 | 0.882 | -5569 |
| B2 | advtrain | 0.928948 | 0.848622 | 0.768 | -5271 |
| B4 | og_v2_gbdt_mtd (salt_unaware) | 0.951123 | 0.938703 | 0.868667 | -1506 |
| B4 | og_v2_gbdt_mtd (salt_known) | 0.954245 | 0.942833 | 0.872 | -4228 |
| B4 | og_v2_nomtd | 0.951122 | 0.939209 | 0.872667 | -2968 |
| B4 | tiny_mlp_int8 | 0.920156 | 0.936969 | 0.86 | 247 |
| B4 | static_gbdt | 0.968682 | 0.968158 | 0.896667 | -5545 |
| B4 | vanilla | 0.952674 | 0.938693 | 0.881333 | -5569 |
| B4 | advtrain | 0.928948 | 0.857112 | 0.768 | -5271 |

B2 uses `eps_frac 0.15`, `chaff_max 2`; B4 `eps_frac 0.35`, `chaff_max 6`.
For comparison with Phase 4A (`2f33c86`), MTD salt_unaware detection was
0.882667 at B2 and 0.882667 at B4 (salt_known 0.886 / 0.884667); here it is
0.872667 / 0.868667 (salt_known 0.873333 / 0.872).

The rescore receipt's own `table7_eot_salt_aware` in
`phase2-errata-rescore.json` is a separate, smaller stress draw: `n_sample
1200` (600 attack / 600 benign, 200 per family; salt histogram
`{"0": 425, "1": 389, "2": 386}`) with a fresh candidate set, versus
`n_sample 3000` here. Same min-of-5 statistic and 1.5%-benign-FPR threshold
calibration, different sample draw - so its per-model rates differ slightly
(e.g. B2 salt_unaware 0.875 vs 0.872667 here; B2 salt_known 0.878333 vs
0.873333). Neither table contradicts the other.

**Round/floor skew status.** The floor fix is in code
(`students.quantize_tree` now exports `int(floor(t))`, the integer-exact
form of sklearn's `x <= t_float`) and 4A-2 is a full re-export (10 models,
`total_bytes 28764`). Receipt-level evidence at the operating point:
`tau_05_spec_minus_rescore: 0` and `tier1_offload_spec_minus_rescore: 0.0`
(no +/-1 rounding-class delta); the only tau_05 delta is `-8744` against the
pre-retrain frozen receipt, which `rounded_threshold_row_crossing` reports
as `allowed: false` (`tau_05_delta: -8744`, `tier1_offload_delta: 0.0`) -
a real operating-point change, not rounding. The floor itself is not
independently observable in the exported receipts.

**0/200k C parity.** In-run: 10 models x 20000 rows = 0 mismatches.
Independent gate (`c-parity-receipt.txt`): `og_eval_v2` vs a fresh Python
reader on the 20000-row real holdout CSV, every model `mismatches=0`,
`TOTAL comparisons=200000 mismatches=0`, `C_PARITY: PASS`. The rescore's own
C parity: 64 rows per model, 0 mismatches for all 10 models.

**Verifier / test-run** (`bpf-rebuild-receipt.txt`): both clang BPF objects
and both gcc user binaries `rc=0`. Verified instructions: `program[0]:
38061`, `program[1]: 1925`, `program[2]: 422`, `program[3]: 4614`,
`program[4]: 32361`, `program[5]: 510`. Sizes: xdp entry 360 bytes, t05 40,
tier1 40, gbdt 144, mlp 208, tc egress 144 bytes.
`== summary: 4942 checks, 0 failures ==`, `HARNESS: PASS`.

## 4. Live shipped-bundle NetNS (real unpatched bundle)

From `shipped-netns-receipt.txt` - `OG_V2_CTL=<tmp>/og_v2_ctl python -B
tests/v2/test_phase4a_shipped_netns.py` as root, "thresholds: the shipped
bundle as-is (no test-side patches)". Shipped thresholds `{"tau_05": 512,
"tau_2": 256, "tau_2_mlp": 64}`: the receipt's `bundle_before` /
`bundle_after` blocks match in S2 (salt `2654435769` = `0x9E3779B9`,
slot 2) and in S3 (salt rotates `2654435769` -> `1013904242`, tau values
unchanged), and the final `shipped_thresholds` block records the same
512/256/64. The receipt carries no per-scenario bundle block for S1 (its
block is truncated) or S4, so "unchanged for every scenario" is not
claimed.

- **S1 benign pass** (`p4a_s1_benign_pass`): keepalive 11 ok / 1 failed
  (`timeout_at: ping`) + upload ping timeout (`final_ping_ok: false`,
  12 chunks / 96 rows sent); `pkts_seen_delta 48`, `pkts_parsed_delta 43`,
  `verdict_pass_delta 32`, `verdict_block_delta 16`,
  `flows_created_delta 2`, `tailcall_fail_delta 0`.
- **S2 short-flow flood** (`p4a_s2_short_flow_flood`): `tcp_ok 64`,
  `tcp_fail 0`, `udp_sent 64`; `stage_tier05_delta 65`,
  `stage_tier1_delta 65`, `stage_tier2_gbdt_delta 0`,
  `stage_tier2_mlp_delta 0`, `verdict_block_delta 187`,
  `verdict_pass_delta 197`, `cache_hits_delta 122`,
  `tailcall_fail_delta 0`; `rotations 0`, `engine_swaps 0`.
- **S3 salt rotation** (`p4a_s3_salt_rotation`): `attach_calls 1`,
  `rotations 1`, `new_salt 0x3c6ef372`, kernel readback
  `mtd_epoch_salt 1013904242`, salt_history `applied 0x3c6ef372`,
  `reload false`, `detach_ok true`, `daemon_errors []`. Benign drops:
  total 12 requests / 11 ok / 1 failed (rate 0.0833, budget 2);
  pre-rotation 7 requests / 0 failed (budget 1); post-rotation 5 requests /
  1 failed, rate 0.2 (budget 1). Packets: pre 16 seen / 0 blocked (rate
  0.0); post 11 seen / 3 blocked (rate 0.272727); aggregate
  `packets_total` 27 seen / 3 blocked (rate 0.111111). Post and total
  packet windows are below `window_min_packets_for_block_rate_assertion:
  30`, so they are recorded and folded into the aggregate cap; the request
  windows are below `window_min_requests_for_separate_assertion: 10` and
  are folded into the aggregate request budget.
- **S4 teardown**: `clean: true`, `netns_remaining []`, `bpffs_files []`,
  `bpffs_dirs []`, `detach_errors []`, `teardown_errors []`.

Runner tail: `TEST test_phase4a_shipped_live_netns PASS`,
`TEST test_shipped_bundle_provenance PASS`, `SUMMARY: 2 passed, 0 skipped,
0 failed`. Cleanup receipt: no `og_v2` NetNS, no `og_v2` pins,
`verdict: PASS`.

## 5. Quality gates - 5/6 PASS (gate2 FAIL)

| gate | verdict | supporting values |
|---|---|---|
| gate1_tier1 | PASS | offload_rate 0.2479, attack_escape_rate 0.0 |
| gate2_cascade_recall | **FAIL** | recall **0.61089** (target 0.65), f1 0.758183, short_flow_recall 0.584688, tiers `{"fallback_any": 0.002, "no_decision": 0.0061, "tier05": 0.4573, "tier05_short": 0.4795, "tier1_fastdrop": 0.0393, "tier1_fastpass": 0.0002, "tier2": 0.0157}` |
| gate3_tinymlp | PASS | balanced_auc 0.944527, kaggle_dos_pcaps_auc 0.954461, float32_vs_int8_abs_auc_delta 0.007168, parity_mismatches 0 |
| gate4_public_lodo | PASS | folds_nonnull 6 (target 6), macro_roc_auc_teacher 0.821125 |
| gate5_modern_scorecard | PASS | populated_scenarios 22 (target 12) |
| gate6_eot | PASS | null_cells 0, mtd_b4_salt_unaware_det 0.868667, mtd_b4_salt_known_det 0.872, prior_det 0.201 |

`gates_passed: 5`, `gates_total: 6`. The strict headline cascade lowers recall
below the 0.65 target: the flow cascade reports recall 0.61089 / f1 0.758183
on the rescore, and gate2 reads 0.61089 on the in-run block. Phase 4A
(`2f33c86`) had 6/6 PASS with gate2 recall 0.685233.

## 6. Non-regression

`nonregression-receipt.txt`: `16 passed, 2 skipped in 3.95s`;
`5 passed, 3 skipped in 51.44s`; `SUMMARY: 26 passed, 0 failed`;
`SUMMARY: 19 passed, 0 failed`; `PARITY: rows=507 features_compared=15210
mismatches=0`; `SUMMARY: 9 passed, 0 failed`; `ABI_HASH_CHECK: PASS`;
`ABI_V2_CHECK: PASS`; `OVERALL: PASS (10/10 checks passed)`. The receipt
still appends a historical note about an earlier `full_pipeline_500k`
wall-clock flake (28.51 s vs the 25 s budget under heavy external machine
load, "a known environment flake, not a correctness regression"); the
current run reports `SUMMARY: 26 passed, 0 failed`, so that note is kept
as history only. Phase 4A had `SUMMARY: 21 passed, 0 failed` for the same
suite.

## 7. Honesty lists

### Verified (backed by the receipts above)

- Full local distillation completed: 1021190 rows, `RUN_RC=0`,
  `wall_s=2524.2`, `rss_mb=1535.3`; 5/6 quality gates as listed.
- C parity: in-run 10 models x 20000 rows = 0 mismatches; independent gate
  200000 comparisons, 0 mismatches (`C_PARITY: PASS`); rescore parity 64
  rows x 10 models, 0 mismatches.
- BPF verifier: 6 programs verified (`38061`, `1925`, `422`, `4614`,
  `32361`, `510` instructions), `4942 checks, 0 failures`, `HARNESS: PASS`.
- Errata rescore on the full capped 1021190-row corpus with `threshold_source: spec` and
  `tier1_views_source: spec`; Tier-1 offload 0.2479 = spec = rescore =
  frozen; tau_05 2384 = spec = rescore; strict headline cascade
  (`strict_tier2: true`) and short-flow recall invariant across the 3
  Tier-2 scorers.
- Live shipped-bundle NetNS: `2 passed, 0 skipped, 0 failed`; shipped
  thresholds 512/256/64 identical in the S2/S3 bundle blocks and the final
  `shipped_thresholds` block; S2 blocked 187 packets with 122 cached
  drops; S3 rotated the salt once with 0 reloads, `0x3c6ef372` read back;
  S4 teardown clean.
- Cleanup: no `og_v2` NetNS and no `og_v2` bpffs pins (`verdict: PASS`).
- Non-regression `OVERALL: PASS (10/10 checks passed)` with the ABI checks
  passing.

### Unverified-or-Mock

- WSL2/veth with generic XDP + clsact TC egress, not a native-NIC XDP
  path: no Mpps, line-rate or hardware claim.
- XGBoost teacher backend unavailable; the teacher ensemble is LightGBM +
  sklearn HistGB only.
- The run is the capped local corpus (1021190 rows after per-dataset caps
  and the 3.2M row budget), not the entire raw corpus.
- The `modern_cohort_share=0.100` weighting targets an effective gradient
  share; the specs export records `achieved_share: 0.1` for the weighting,
  but the post-training gradient share is not measured in the receipts, so
  the 8-12% band is not independently verified here.
- The benign false positives are budgeted, not eliminated: with min-sample
  rules (10 requests / 30 packets) the small windows are folded, and the
  20% request envelope is a conservative compounding envelope for a 1.5%
  per-row detector, not a statistical power calculation.
- EoT is a sampled white-box stress (3000 flows, min-of-5), not an
  exhaustive adversarial search.
- The frozen Phase-2 receipt documents the ORIGINAL run; the models were
  retrained twice since, so tau_05 -6360 vs 2384 is a real operating-point
  change (`rounded_threshold_row_crossing.allowed: false`), not rounding.
- `control_plane/v2/models/og_models_v2_specs.json` is the Phase 4A-2
  export (`modern_cohort_upweight.achieved_share: 0.1`), and the 4A-2
  full-run receipt records `cal_rows_in_tau: 138` with `tau_calibration:
  "cal benign INCLUDING modern cal hard negatives"` - a legacy in-tau count
  from the pre-exclusion tau calibration. The uncommitted code now excludes
  the modern cohort from tau and renames the field to `n_cal_hard_neg_rows`,
  so 0 is expected after a re-export, but no receipt records 0. The 304
  (`n_cal_benign_rows_excluded_from_tau` in the specs,
  `n_cal_benign_excluded_modern` in the rescore) is the separately recorded
  excluded modern count.
- The round/floor skew is fixed in code and re-exported, but the floor is
  not independently observable in the exported receipts.

### Not-done-or-Blocked

- No native-XDP hardware / line-rate benchmark; all measured numbers are
  WSL2.
- This summary was compiled by a worker from receipts; it did not run the
  full pipeline, the rescore or the live NetNS testbed.
- The deployed data-plane bundle uses the C defaults 512/256/64, while the
  distilled models export tau_05 2384; `og_v2_ctl` exposes no threshold
  option, so the calibration-to-shipping gap stays open.
- Gate2 (cascade recall 0.61089 < 0.65) is an open failing gate under the
  strict headline, not a pass.
- Rule 3 bidirectional-vs-unidirectional comparison not run: every
  evaluation here is the Linux NetNS veth bidirectional middlebox mode
  (generic XDP ingress + clsact TC egress); the unidirectional end-host
  RX-only mode was not benchmarked, so no comparison between the two modes
  is claimed.
- No git commit was made (dispatch instruction); the tree is left
  uncommitted.

### Operator-authorized exceptions

- **Rule 2 depth exception (operator-authorized):** `docs/project-memory.md`
  Rule 2 ("Quantified two-tier trade-off") states "Tier-1 runs strictly
  **inline** (decision-tree depth <= 4, no `bpf_tail_call`)". The shipped v2
  Tier-1 tree is **depth 5** (`OG_V2_T1_MAX_DEPTH 5` in
  `data_plane/v2/og_maps_v2.h`), exceeding that bound. This is the explicit
  operator-authorized exception from Phase 2M-1 (depth-5 ingress tree, "DO
  NOT break Tier-1"), restated from
  `docs/receipts/v2/phase4a/phase4a-summary.md` - not an oversight; no code
  was changed for it.
