# OrthoGuard-XDP v2 - Phase 4A summary

Compiled from the receipts in `docs/receipts/v2/phase4a/`:
`phase2-full-run-eval.json`, `phase2-errata-rescore.json`,
`full-run-receipt.txt`, `rescore-receipt.txt`, `c-parity-receipt.txt`,
`bpf-rebuild-receipt.txt`, `shipped-netns-receipt.txt`, `cleanup-receipt.txt`,
`nonregression-receipt.txt`, plus
`docs/receipts/v2/phase2-eval-errata/phase2-errata-rescore.json` for the
Before column of the trade-off table in section 3. "Before" reference:
commit `7f0861c`, `docs/receipts/v2/phase2-final-bakeoff-summary.md`. Every
number below is copied verbatim from those receipts or that Before
document; nothing is re-derived or invented. Where a receipt does not carry a number, the cell
says so instead of being filled.

Environment for every compute receipt: WSL2 Ubuntu-24.04 on Windows (not
bare metal), 1021190-row capped local corpus (train 706659 / cal 102310 /
test 205608). The live NetNS receipt runs on kernel
`6.18.58.1-microsoft-standard-WSL2` with generic XDP + clsact TC egress -
not native NIC - so no line-rate/Mpps claim is made (project-memory Rule 9).

## 0. Changes since the first draft

- The XDP/TC tier threshold predicates are now **strict** (`score >
  threshold`), matching the Python calibration's strict alarm rule; the
  receipts were refreshed from a rebuild (`bpf-rebuild-receipt.txt`).
- The shipped-bundle live suite now passes **2/2** with documented
  **min-sample FPR-budget rules**: request windows below 10 and packet
  windows below 30 are recorded but folded into the aggregate budget
  assertion instead of being judged alone.
- The non-regression gate is fully green, including **21/21** distillation
  cases (`SUMMARY: 21 passed, 0 failed`).
- Still open: the **round-vs-floor exported-threshold skew** (see Honesty
  Lists, Not-done-or-Blocked).

## 1. Run identity

| item | Before (`7f0861c`) | After (Phase 4A) |
|---|---|---|
| rows (snapshots) | 1021190 | 1021190 |
| train / cal / test rows | 706659 / 102310 / 205608 | 706659 / 102310 / 205608 |
| wall time | 566.3 s | 1421.1 s (`full-run-receipt.txt`) |
| peak RSS | 1.51 GB | 1498.8 MB = 1.46 GB (8 GB WSL2 budget) |
| exit code | not stated in Before doc | `RUN_RC=0` |
| in-run C parity | 10 models x 20000 rows = 0 mismatches | 10 models x 20000 rows = 0 mismatches |
| modern split routing | train 2625 / cal 672 / heldout-test 2349 flows, seed overlap 0 | train_pool_train_flows 2625, train_pool_cal_flows 672, heldout_eval_test_flows 2349, seed_overlap_train_test 0, split_flow_overlap `{"cal__test": 0, "train__cal": 0, "train__test": 0}` |
| quality gates | 6/6 PASS | 6/6 PASS (section 6) |

After environment: `python 3.12.3, lightgbm 4.7.0, sklearn 1.10.0, pyarrow
26.0.1, xgboost unavailable`; console shows `teacher: _fit_xgb unavailable
(No module named 'xgboost') [x7 folds]` and `DONE wall_s=1421.1
rows=1021190 rss_mb=1498.8 parity_mismatches=0 parity_rows=20000
models=10`.

Rescore run (`phase2-errata-rescore.json`): `is_smoke_run: false`,
`rows_loaded: 1021190`, `wall_s: 87.9`, command
`python3 scripts/v2_rescore_frozen_phase2.py --shards-dir
datasets/v2_shards/ingest_v3 --models-dir control_plane/v2/models --out
docs/receipts/v2/phase4a/phase2-errata-rescore.json`.

## 2. Modern hard-negative scorecard - Before vs After

`og_modern_cia` heldout_eval rows only; 22 populated scenarios in both runs.
Before values are Table 6 of `phase2-final-bakeoff-summary.md`; After values
are `phase2c_modern_holdout_scorecard` in `phase2-full-run-eval.json`.

| scenario | Before | After |
|---|---|---|
| bulk_exfil_vs_chunked_upload.chunked_upload_e2e_fpr | 0.000000 | 0.0 |
| bulk_exfil_vs_chunked_upload.exfil_e2e_rate | 0.000000 | 0.0 |
| compound.any_modern_attack_rate | 0.000000 | 0.474476 |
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
| dns_tunnel_vs_cdn.tunnel_e2e_rate | 0.000000 | 0.859903 |
| dns_tunnel_vs_cdn.tunnel_tier05_rate | 0.859903 | 0.859903 |
| extra_regimes.cred_stuffing_api | 0.000000 | 0.550562 |
| extra_regimes.http_sqli_abuse | 0.000000 | 0.54023 |
| extra_regimes.reverse_shell_dump | 0.000000 | 0.0 |
| extra_regimes.syn_ack_udp_flood | 0.000000 | 0.513216 |
| keepalive_survival | 1.000000 | 1.0 |
| portscan_regimes.fast_recall | 0.000000 | 0.0 |
| portscan_regimes.stealth_recall | 0.000000 | 0.0 |

After metadata: `tau_05: -639`, `tau_2: null`, `e2e_rule: "cascade: t05 >
t05_thr OR mtd > 0 (tau_2 default)"`. The Before note reads: "The
hard-negative nature shows in the tier05 columns: DNS tunnel 0.859903 vs
CDN DNS FPR 0.292308, i.e. the early head is sensitive but not specific on
CDN DNS." After the upweight the CDN-DNS Tier-0.5 FPR reads 0.0 while the
DNS-tunnel Tier-0.5 rate stays 0.859903.

## 3. Hard-negative upweight (1.5x) and its trade-off

From `modern_hard_negative_upweight` in `phase2-full-run-eval.json`:

- upweight: **1.5**
- prefixes: `modern_benign_chunked`, `modern_benign_dns_cdn`,
  `modern_benign_keepalive`, `modern_benign_compound`, `compound`
- students: `tier0_5`, `expert_0`, `expert_1`, `expert_2`, `tiny_mlp_int8`
- train rows: **603**; cal rows in the tau set: **138**
- heldout_eval rows never used: **498**
- tau calibration: "cal benign INCLUDING modern cal hard negatives (stage
  filter widened, never heldout_eval)"

The trade-off is visible on the same cascade rule
(`cascade: t05 > t05_thr OR mtd > tau_2 OR tier1 CLEAR_ATTACK`) between the
frozen-model errata (`docs/receipts/v2/phase2-eval-errata/phase2-errata-rescore.json`,
tau_05 -6360, tau_2 387) and this run (`phase4a/phase2-errata-rescore.json`,
tau_05 -639, tau_2 -1757):

| scenario | Before (frozen models) | After (Phase 4A models) |
|---|---|---|
| bulk_exfil_vs_chunked_upload.chunked_upload_e2e_fpr | 0.909091 | 0.0 |
| dns_tunnel_vs_cdn.cdn_dns_e2e_fpr | 0.292308 | 0.0 |
| dns_tunnel_vs_cdn.cdn_dns_tier05_fpr | 0.292308 | 0.0 |
| bulk_exfil_vs_chunked_upload.exfil_e2e_rate | 0.869565 | 0.043478 |
| compound.any_modern_attack_rate | 0.910665 | 0.486782 |
| compound.any_modern_benign_fpr | 0.217573 | 0.003138 |

Read plainly: the benign chunked-upload and CDN-DNS false positives are
fixed (0.909091 -> 0.0 and 0.292308 -> 0.0), but the upload-like bulk-TLS
exfil attack e2e rate drops 0.869565 -> 0.043478, and the compound attack rate
0.910665 -> 0.486782 - the cost of making upload-shaped traffic a hard
negative. The named Before Table 6 prints both chunked and exfil at
0.000000 (its e2e rule is the raw `mtd > 0` cut), so the trade-off is only
measurable on the calibrated errata pair above.

## 4. Tier-1 offload / replay match

From `frozen_model_load` and `frozen_receipt_cross_check` in
`phase2-errata-rescore.json`:

- specs reattached: `mapping: export_order`, `n_models_in_specs: 10`,
  `abi_sha256` matches the current ABI.
- `threshold_source: spec`, `tier1_views_source: spec` - the exported
  operating point is used verbatim, not re-derived.
- tau_05: frozen **-6360**, spec **-639**, rescore **-639**
  (`tau_05_spec_minus_rescore: 0`; `tau_05_frozen_minus_rescore: -5721`;
  `tau_05_frozen_minus_spec: -5721`).
- Tier-1 offload: frozen **0.2479**, spec **0.2479**, rescore **0.2479**
  (`tier1_offload_frozen_minus_rescore: 0.0`,
  `tier1_offload_spec_minus_rescore: 0.0`) - spec = rescore = frozen.
- Tier-1 views: `attack_escape 0.0`, `clear_attack_benign_fpr 0.0`,
  `n_clear_benign_leaves 1`, `offload_benign 0.2479`.
- tau_05 calibration set: `n_cal_benign_stage12: 12453`,
  `n_cal_benign_modern_hard_neg: 138`, `tau_05_cal_fpr: 0.010279`.
- tau_2: frozen 387 vs rescore **-1757** - a real operating-point change,
  not rounding.
- `rounded_threshold_row_crossing`: `allowed: false`, `tau_05_delta:
  -5721`, `tier1_offload_delta: 0.0`.
- tunnel Tier-0.5 rate: frozen 0.859903 = rescore 0.859903; tunnel e2e:
  frozen (bug) 0.0 vs rescore 0.859903.

Before Table 3 for comparison: eps 0 and eps 05 both `1` clear-benign leaf,
offload rate `0.2479`, attack escape `0.0000`, clear-attack FPR `0.0000`,
min_samples_leaf `300`.

## 5. White-box EoT B2/B4

Sample in both runs: 500 attacks per C-I-A family (1500 attack), 1500
benign from test. After statistic: `min_of_5`, salt
`splitmix64(flow_uid_hash) % 3`, histogram `{"0": 1041, "1": 984, "2":
975}` over `n_sample: 3000`, threshold calibrated at 1.5% benign FPR on the
same min-of-5 statistic. Before rows are the bake-off Table 7 summary as
printed; After rows are `phase2c_eot_salt_aware` in
`phase2-full-run-eval.json` (`det` = `det_rate_adv_at_thr`).

### B2

| model | Before clean | Before adv | Before det | After clean | After adv | After det | After thr |
|---|---|---|---|---|---|---|---|
| og_v2_gbdt_mtd (salt_unaware) | 0.9799 | 0.9791 | 0.8827 | 0.977132 | 0.973841 | 0.882667 | -7349 |
| og_v2_gbdt_mtd (salt_known) | 0.9795 | 0.9793 | 0.8820 | 0.979912 | 0.977352 | 0.886 | -8473 |
| og_v2_nomtd | 0.9799 | 0.9791 | 0.8827 | 0.978664 | 0.975336 | 0.886 | -7856 |
| tiny_mlp_int8 | 0.9334 | 0.9256 | 0.8687 | 0.930244 | 0.91859 | 0.871333 | 10 |

### B4

| model | Before clean | Before adv | Before det | After clean | After adv | After det | After thr |
|---|---|---|---|---|---|---|---|
| og_v2_gbdt_mtd (salt_unaware) | 0.9799 | 0.9737 | 0.8873 | 0.977132 | 0.968928 | 0.882667 | -7159 |
| og_v2_gbdt_mtd (salt_known) | 0.9795 | 0.9744 | 0.8867 | 0.979912 | 0.973278 | 0.884667 | -8029 |
| og_v2_nomtd | 0.9799 | 0.9737 | 0.8873 | 0.978664 | 0.971096 | 0.884667 | -7675 |
| tiny_mlp_int8 | 0.9334 | 0.9161 | 0.8673 | 0.930244 | 0.915015 | 0.869333 | 15 |

After B2/B4 also carry `n_candidates: 5`, `eps_frac` 0.15/0.35 and
`chaff_max` 2/6. AdvTrain remains the weak spot (Before B4 adv 0.4819;
After B4 `roc_auc_adv` 0.481878, det 0.214667).

## 6. Quality gates - 6/6 PASS

After (`quality_gates` in `phase2-full-run-eval.json`; `gates_passed: 6`,
`gates_total: 6`):

| gate | verdict | supporting values |
|---|---|---|
| gate1_tier1 | PASS | offload_rate 0.2479, attack_escape_rate 0.0 (minima offload > 0.15, escape <= 0.025) |
| gate2_cascade_recall | PASS | recall 0.685233, f1 0.810695, short_flow_recall 0.664411 (target 0.65) |
| gate3_tinymlp | PASS | balanced_auc 0.952677, kaggle_dos_pcaps_auc 0.848355, float32_vs_int8_abs_auc_delta 0.005143, parity_mismatches 0 |
| gate4_public_lodo | PASS | folds_nonnull 6 (target 6), macro_roc_auc_teacher 0.821125 |
| gate5_modern_scorecard | PASS | populated_scenarios 22 (target 12) |
| gate6_eot | PASS | null_cells 0, mtd_b4_salt_unaware_det 0.882667, mtd_b4_salt_known_det 0.884667, prior_det 0.201 |

Before: `6/6 PASS (gate1 Tier-1, gate2 cascade 0.686626, gate3 TinyMLP,
gate4 LODO 6/6, gate5 modern 22, gate6 EoT 0 nulls)`.

## 7. Live shipped-bundle NetNS (real unpatched bundle)

From `shipped-netns-receipt.txt` - `OG_V2_CTL=<tmp>/og_v2_ctl python -B
tests/v2/test_phase4a_shipped_netns.py` as root, "thresholds: the shipped
bundle as-is (no test-side patches)". Shipped thresholds read back from the
pinned bundle: `{"tau_05": 512, "tau_2": 256, "tau_2_mlp": 64}`, unchanged
before and after every scenario (salt `2654435769` = `0x9E3779B9`, slot 2).

- **S1 benign pass** (`p4a_s1_benign_pass`): keepalive 11 ok / 1 failed
  (`timeout_at: ping`) + upload ping timeout (`final_ping_ok: false`,
  12 chunks / 96 rows sent); `pkts_seen_delta 50`, `pkts_parsed_delta 43`,
  `verdict_pass_delta 34`, `verdict_block_delta 16`,
  `flows_created_delta 2`, `tailcall_fail_delta 0`.
- **S2 short-flow flood** (`p4a_s2_short_flow_flood`): `tcp_ok 64`,
  `tcp_fail 0`, `udp_sent 64`; `stage_tier05_delta 65`,
  `stage_tier1_delta 40`, `stage_tier2_gbdt_delta 0`,
  `stage_tier2_mlp_delta 0`, `verdict_block_delta 198`,
  `verdict_pass_delta 146`, `cache_hits_delta 133`,
  `tailcall_fail_delta 0`; `rotations 0`, `engine_swaps 0`.
- **S3 salt rotation** (`p4a_s3_salt_rotation`): `attach_calls 1`,
  `rotations 1`, `new_salt 0x3c6ef372`, kernel readback
  `mtd_epoch_salt 1013904242` (= `0x3c6ef372`), salt_history `applied
  0x3c6ef372`, `reload false`, `detach_ok true`, `daemon_errors []`.
  Benign drops: total 12 requests / 11 ok / 1 failed (rate 0.0833, budget
  2); pre-rotation 10 requests / 0 failed (budget 2); post-rotation 2
  requests / 1 failed, rate 0.5 (budget 1). Packets: pre 46 seen / 3
  blocked (rate 0.065217); post 9 seen / 6 blocked (rate 0.666667) - below
  `window_min_packets_for_block_rate_assertion: 30`, so it is recorded and
  folded into the aggregate packet block-rate cap instead of being judged
  alone (aggregate `packets_total`: 55 seen / 9 blocked, rate 0.163636).
- **S4 teardown**: `clean: true`, `netns_remaining []`, `bpffs_files []`,
  `bpffs_dirs []`, `detach_errors []`, `teardown_errors []`.

Runner tail: `TEST test_phase4a_shipped_live_netns PASS`, `TEST
test_shipped_bundle_provenance PASS`, `SUMMARY: 2 passed, 0 skipped, 0
failed`.

Min-sample FPR-budget rules in the S3 block: request windows below
`window_min_requests_for_separate_assertion: 10` and packet windows below
`window_min_packets_for_block_rate_assertion: 30` are recorded but folded
into the aggregate assertions (`requests_total` budget / `packets_total`
block-rate cap).

Note (honesty): the shipped C bundle's thresholds are the compile-time
defaults 512/256/64 from `data_plane/v2/og_maps_v2.h`, not the Python
calibrated `tau_05 = -639` used by the distillation scorecards - `og_v2_ctl`
has no threshold option, so the two operating points are different objects.

## 8. Build, verifier, C parity, non-regression, cleanup

- **BPF rebuild + verifier** (`bpf-rebuild-receipt.txt`): both clang BPF
  objects and both gcc user binaries `rc=0` (clang 18.1.3 / gcc 13.x,
  libbpf 1.3.0). Verified instructions: `program[0]: 38061`,
  `program[1]: 1925`, `program[2]: 422`, `program[3]: 4614`,
  `program[4]: 32361`, `program[5]: 510`. Attached sizes: xdp entry 360
  bytes, t05 40, tier1 40, gbdt 144, mlp 208, tc egress 144 bytes.
  `== summary: 4942 checks, 0 failures ==`, `HARNESS: PASS`.
- **C parity** (`c-parity-receipt.txt`): `og_eval_v2` rebuilt from source vs
  a fresh Python reader on the saved 20000-row real holdout CSV, all 10
  models x 20000 rows: every model `mismatches=0`,
  `TOTAL comparisons=200000 mismatches=0`, `C_PARITY: PASS`.
- **Non-regression** (`nonregression-receipt.txt`): `16 passed, 2 skipped
  in 15.22s`; `5 passed, 3 skipped in 16.07s`; `SUMMARY: 21 passed, 0
  failed`; `SUMMARY: 19 passed, 0 failed`; `PARITY: rows=507
  features_compared=15210 mismatches=0`; `SUMMARY: 9 passed, 0 failed`;
  `ABI_HASH_CHECK: PASS`; `ABI_V2_CHECK: PASS`;
  `OVERALL: PASS (10/10 checks passed)`.
- **Cleanup / leak check** (`cleanup-receipt.txt`): empty `ip netns list`
  and empty `/sys/fs/bpf` og_v2 listing; "no og_v2 NetNS, no og_v2 pins";
  `verdict: PASS`.

## 9. Honesty lists

### Verified (backed by the receipts above)

- Full local distillation completed: 1021190 rows (train 706659 / cal
  102310 / test 205608), `RUN_RC=0`, `wall_s=1421.1`, `rss_mb=1498.8`.
- Quality gates 6/6 PASS with the values in section 6.
- C parity: in-run 10 models x 20000 rows = 0 mismatches; independent
  rebuild 200000 comparisons, 0 mismatches (`C_PARITY: PASS`).
- BPF verifier: 6 programs verified (instruction counts in section 8),
  harness `4942 checks, 0 failures`, `HARNESS: PASS`.
- Non-regression fully green: `OVERALL: PASS (10/10 checks passed)`,
  including `SUMMARY: 21 passed, 0 failed` (distillation),
  `SUMMARY: 19 passed, 0 failed` (phase-1 pipeline),
  `SUMMARY: 9 passed, 0 failed` (phase-0 parity),
  `ABI_HASH_CHECK: PASS` and `ABI_V2_CHECK: PASS`.
- Errata rescore on the full 1021190 rows with `threshold_source: spec`
  and `tier1_views_source: spec` (export-order mapping over 10 models);
  tau_05 -639 = spec = rescore and Tier-1 offload 0.2479 = spec = rescore
  = frozen.
- Live shipped-bundle NetNS: `2 passed, 0 skipped, 0 failed`; shipped
  thresholds 512/256/64 unchanged before/after; S2 blocked 198 packets
  with 133 cached drops; S3 rotated the salt once with 0 reloads and the
  kernel readback `0x3c6ef372`; S4 teardown clean.
- Cleanup: no `og_v2` NetNS and no `og_v2` bpffs pins (`verdict: PASS`).

### Unverified-or-Mock

- WSL2/veth with generic XDP + clsact TC egress
  (`6.18.58.1-microsoft-standard-WSL2`), not a native-NIC XDP path: no
  Mpps, line-rate or hardware claim.
- XGBoost teacher backend unavailable (`No module named 'xgboost'`); the
  teacher ensemble is LightGBM + sklearn HistGB only.
- The run is the capped local corpus (1021190 rows after per-dataset caps
  and the 3.2M row budget), not the entire raw corpus.
- Benign false positives are budgeted, not eliminated: the 20% request
  envelope is a conservative compounding envelope for a 1.5% per-row
  detector, not a statistical power calculation, and min-sample windows
  (10 requests / 30 packets) are folded rather than judged. Observed: S1
  keepalive 11/12 ok plus one upload ping timeout; S3 post-rotation 2
  requests with 1 failed (budget 1) and 9 packets with 6 blocked (rate
  0.666667).
- EoT is a sampled white-box stress (3000 flows, min-of-5); it is not an
  exhaustive adversarial search.
- The frozen Phase-2 receipt documents the ORIGINAL run; the current models
  were retrained, so tau_05 -6360 vs -639 is a real operating-point change
  (`rounded_threshold_row_crossing.allowed: false`), not a rounding delta.
- The 1.5x upweight trade-off is a single-run observation without a
  confidence interval; the causal attribution to the upweight is not
  isolated by an ablation in these receipts.

### Not-done-or-Blocked

- No native-XDP hardware / line-rate benchmark; all measured numbers are
  WSL2.
- This summary was compiled by a worker without running the live NetNS
  testbed; the live numbers are the primary agent's shipped-netns receipt.
- The deployed data-plane bundle uses the C defaults 512/256/64, while the
  distilled models are calibrated at tau_05 -639; closing that
  calibration-to-shipping gap is not part of these receipts (`og_v2_ctl`
  exposes no threshold option).
- **Open defect - round-vs-floor threshold quantization:**
  `students.quantize_tree` stores `int(round(t_float))` for a split
  threshold, while sklearn decides `x <= t_float`, whose integer-exact
  form for integer features is `x <= floor(t_float)`. A row with
  `x == floor(t_float) + 1` can therefore be routed left by the exported
  model but right by the trained tree. The affected outputs are the
  Tier-1 leaf views and the Tier-1 offload (leaf classes are looked up on
  the quantized tree), and the same skew can move rows tied at the
  Tier-0.5 cut (`rounded_threshold_row_crossing` in the rescore receipt).
  Planned fix: floor the threshold at quantization time plus a full
  re-export. Documented, not resolved by these receipts.
- No git commit was made (dispatch instruction); the tree is left
  uncommitted.

### Operator-authorized exceptions

- **Rule 2 depth exception (operator-authorized):** `docs/project-memory.md`
  Rule 2 ("Quantified two-tier trade-off") states "Tier-1 runs strictly
  **inline** (decision-tree depth <= 4, no `bpf_tail_call`)". The shipped
  v2 Tier-1 tree is **depth 5** (`OG_V2_T1_MAX_DEPTH 5` in
  `data_plane/v2/og_maps_v2.h`), exceeding that bound. This is an explicit
  operator-authorized exception from Phase 2M-1 (depth-5 ingress tree, "DO
  NOT break Tier-1"), not an oversight - no code was changed for it.

## 10. Receipt index

| receipt | content |
|---|---|
| `phase2-full-run-eval.json` | signed full-run evaluator manifest (pillars, scorecards, EoT, gates) |
| `phase2-errata-rescore.json` | frozen-model errata rescore (spec-verbatim thresholds/views, Tables 4/6/7) |
| `full-run-receipt.txt` | run command, environment, telemetry, gate list |
| `rescore-receipt.txt` | rescore command and headline thresholds/checks |
| `c-parity-receipt.txt` | independent C-vs-Python parity over 20000 rows x 10 models |
| `bpf-rebuild-receipt.txt` | BPF/user rebuild, verifier instruction counts, harness result |
| `shipped-netns-receipt.txt` | live unpatched-bundle NetNS output (S1-S4) |
| `cleanup-receipt.txt` | NetNS/bpffs leak check |
| `nonregression-receipt.txt` | full non-regression and ABI checks |
