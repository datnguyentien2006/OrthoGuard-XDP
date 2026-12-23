# OrthoGuard-XDP v2 - Phase 4B-1 summary

Compiled from the receipts in `docs/receipts/v2/phase4b1/`:
`branch-a-probe.txt`, `recal-or-train-receipt.txt`, `recalibration.json`,
`rescore-receipt.txt`, `rescore-run.log`, `phase2-errata-rescore.json`,
`c-parity-receipt.txt`, `bpf-rebuild-receipt.txt`,
`shipped-netns-receipt.txt`, `cleanup-receipt.txt`,
`nonregression-receipt.txt`. Every number below is copied verbatim from
those receipts, or from the cited 28119bf Phase 4A-2 receipts where this
summary compares against them; nothing is re-derived or invented. This
worker ran none of the commands - it only compiled receipts.

Environment as recorded in the receipts: WSL2 Ubuntu-24.04, Linux
`6.18.58.1-microsoft-standard-WSL2`; clang 18.1.3, gcc 13.x, libbpf 1.3.0
(`bpf-rebuild-receipt.txt`); python 3.12.3, numpy 2.5.5
(`phase2-errata-rescore.json`). This is veth/NetNS with generic XDP +
clsact TC egress, not a native NIC - no line-rate/Mpps claim is made
(Rule 9).

Run identity: rescore `rows_loaded=1021190`, `shards=180/180`,
`effective_row_cap=3200000`, `train=706659 cal=102310 test=205608`,
`wall_s=85.2`, `rss_mb=1382.0` (`rescore-run.log`,
`phase2-errata-rescore.json`); recalibration wall 62.6 s, tau_05 computed
at 55.5 s, full 180-shard cal load (`recal-or-train-receipt.txt`,
`recalibration-run.log`; header/spec sha256 before/after recorded in
`recalibration.json` `artifact_hashes`, unchanged true).

## 1. Branch decision - Branch A (zero retrain)

`branch-a-probe.txt` asks: do the 28119bf weights already separate modern
benign vs attack on the cal split (Branch A, zero retrain), or is a
balanced retrain required (Branch B)? Decision rule: **Branch A if
within-modern cal ROC-AUC >= 0.78 for Tier-0.5 OR GBDT-MTD.**

The probe loads all 180 shards, routes the Phase-2 splits, loads the
frozen `.bin` models, scores the cal split and computes
within-`og_modern_cia` ROC-AUC with `evaluator.roc_auc` (cal modern rows
954 = 304 benign + 650 attack; shards 180, rows 1021190, cal 102310):

| model | modern cal ROC-AUC |
|---|---|
| `tier0_5` | 0.970772 |
| `og_v2_gbdt_mtd` | 0.960463 |
| `og_v2_nomtd` | 0.965984 |
| `tiny_mlp_int8` | 0.773712 |
| `tier1_eps05` | 0.334456 (leaf-routing tree; receipt: AUC not meaningful) |

Result: **BRANCH A (zero retrain)** - the weights separate modern traffic;
the Phase 4A-2 collapse was calibration, not representation.

`recal-or-train-receipt.txt` records the consequence: **no model was
trained**; the OGM2 weights are the 28119bf ones, with a byte-exact round
trip verified at load and the `.bin` files unchanged in git status (as
recorded in the receipt). The recalibration command was:

```
python3 scripts/v2_rescore_frozen_phase2.py \
  --shards-dir datasets/v2_shards/ingest_v3 \
  --models-dir control_plane/v2/models --recalibrate-models \
  --header-out common/og_models_v2_exported.h \
  --out docs/receipts/v2/phase4b1/recalibration.json
```

## 2. Shipped thresholds - -2965 / -5971 / 117 replacing 512 / 256 / 64

Rule (`recal-or-train-receipt.txt`):
`tau = min(calibrate_tau(clean cal benign, target 0.015),
calibrate_tau(modern cal benign, 1 - 0.985))` (tie-safe index quantile
for both components; the guard bounds tau from above and is not an FPR
cap at the final tau). Cohorts: clean stage1/2 benign
12149, clean stage3/4 benign 117, modern cal benign 304. `target_fpr`
0.015, `guard_q` 0.985 (`recalibration.json`).

| threshold | shipped tau | clean component | clean FPR at clean component | guard quantile (q=0.985) | guard active | realized clean FPR at shipped tau |
|---|---|---|---|---|---|---|
| `tau_05` | -2965 | 2384 | 0.002963 | -2965 | true | 0.029714 |
| `tau_2_gbdt` | -5971 | 558 | 0.008547 | -5971 | true | 0.264957 |
| `tau_2_mlp` | 117 | 599 | 0.008547 | 117 | true | 0.247863 |

Legacy placeholders replaced (`recalibration.json`,
`"legacy_placeholders"`): `tau_05` 512 -> -2965, `tau_2` 256 -> -5971,
`tau_2_mlp` 64 -> 117.

Exported: `common/og_models_v2_exported.h` carries
`OG_EXPORTED_TAU_05 -2965`, `OG_EXPORTED_TAU_2_GBDT -5971`,
`OG_EXPORTED_TAU_2_MLP 117`, total 28764 bytes
(`recal-or-train-receipt.txt`: unchanged model byte arrays plus the
thresholds). `og_v2_ctl` and `og_v2_test_harness` now compile against the
exported macros (`recal-or-train-receipt.txt`, `bpf-rebuild-receipt.txt`).

Kernel readback in the live NetNS test (`shipped-netns-receipt.txt`,
`og_models_map`): `tau_05=-2965 tau_2=-5971 tau_2_mlp=117` - the receipt
states `= OG_EXPORTED_TAU_05 / TAU_2_GBDT / TAU_2_MLP, NOT 512/256/64`.

Receipt honesty notes on the guarded point: `target_fpr` 0.015 bounds only
the unguarded clean component - the guard is active on all three heads. The
realized FPRs at the shipped point are: clean 0.029714 / 0.264957 / 0.247863
and modern benign 0.013158 / 0.006579 / 0.013158 for `tau_05` / `tau_2`
GBDT / `tau_2` MLP, and the guard's own realized FPRs are 0.013158 /
0.006579 / 0.013158 (`recalibration.json`, `rescore-receipt.txt`). The
clean stage-3/4 cohort is only 117 rows, so its FPR is a coarse estimate;
the guard, not that cohort, sets `tau_2`.

Rescore headline at this point (`rescore-receipt.txt`, Table 4,
`strict_tier2=True`, `tier2_model=og_v2_gbdt_mtd`): flows 200051,
recall 0.654156, f1 0.788642, fpr 0.032596, short_flow_recall 0.626842,
short_flow_fpr 0.02935, clean_non_mawi_fpr 0.104354, pr_auc 0.996316;
per-CIA family recall A 0.880511 / C 0.464821 / I 0.611167;
`og_modern_cia` test-split flows 2349, attacks 1703, caught 875,
recall 0.513799. The receipt's own honesty note: the operating point
moved far below the 28119bf one (`tau_05` 2384 -> -2965, `tau_2`
558 -> -5971), headline FPR is now 0.032596 (was 0.003865) and clean
non-MAWI FPR 0.104354 - the documented cost of the 1.5% target with the
modern-cal guard.

Tier-1 on the evaluated split (`rescore-receipt.txt`,
`phase2-errata-rescore.json` `table6_modern_scorecard.
tier1_holdout_metrics`, recomputed from the frozen tree): 205608 test
rows (benign 26524, attack 179084); CLEAR_BENIGN 43 benign + 1 attack;
CLEAR_ATTACK 12 benign. Measured holdout `offload_benign` 0.001621
(43/26524), `attack_escape` 6e-06 (1/179084),
`clear_attack_benign_fpr` 0.000452 (12/26524), `clear_attack_tpr`
0.104186. By stage: stage1 0.0 (3454 benign), stage2 0.0 (22812),
stage3 0.19697 (198), stage4 0.066667 (60); stage3/4 combined 43/258 =
0.166667. The exported-spec Tier-1 views (`offload_benign 0.2479`,
`attack_escape 0.0`, `clear_attack_benign_fpr 0.0`, 1 CLEAR_BENIGN
leaf) are carried training-time Phase-4A views, NOT holdout evidence,
and are classified `unverified_or_mock` in the JSON. Tier-1 fast-pass is
0.02% of flows (`decision_tiers.tier1_fastpass 0.0002`,
`tier1_fastdrop 0.0374`), far below the 80-90% clear-traffic Rule-2
role. The modern scorecard's `keepalive_survival 1.0` also does not hold
in the live S1 run (1/12 keepalive request timeout, blocked at the
Tier-1 CLEAR_ATTACK leaf; `shipped-netns-receipt.txt`).

## 3. Six-gate checklist (each component's source)

From `rescore-receipt.txt` ("quality-gate checklist (source of each
component stated)"):

| gate | verdict | components | source |
|---|---|---|---|
| gate1 tier1 | **FAIL** | test-split offload 0.001621 NOT > 0.15; attack_escape 6e-06 <= 0.025 | this run, `table6.tier1_holdout_metrics` (the carried spec views 0.2479 / 0.0 / 0.0 are training-time values, not holdout evidence) |
| gate2 cascade | PASS | recall 0.654156 >= 0.65 (margin 0.004156) | this run |
| gate3 tinymlp | PASS | parity mismatches 0 (200000 comparisons) | this run; balanced-AUC / delta components carried from the 28119bf Phase 4A-2 receipt (same model bytes) |
| gate4 public LODO | PASS | 6 folds | carried from the 28119bf Phase 4A-2 receipt; a frozen rescore does not recompute LODO |
| gate5 modern | PASS | populated_scenarios 22 >= 12 | this run |
| gate6 EoT | PASS | B4 `og_v2_gbdt_mtd` salt_unaware `det_rate_adv_at_thr` 0.87 > `prior_det` 0.201 | 0.87 this run; `prior_det` 0.201 carried from the 28119bf Phase 4A-2 receipt (`quality_gates.gates.gate6_eot.prior_det`) |

Carried spec views (training-time, NOT holdout evidence) record
`attack_escape 0.0`, `clear_attack_benign_fpr 0.0`,
`n_clear_benign_leaves 1`, `offload_benign 0.2479`
(`phase2-errata-rescore.json`; `frozen_receipt_cross_check.
tier1_offload_spec_echo 0.2479`). Gate 1 therefore fails on the evaluated
split; gates 2-6 pass with the sources listed above. The Rule-2 Tier-1
inline-share shortfall (fast-pass 0.0002 of flows) is disclosed here and
in `rescore-receipt.txt`.

Carried components, for reference from `docs/receipts/v2/phase4a2/phase2-full-run-eval.json`
(`quality_gates.gates`): gate3 `balanced_auc` 0.944527,
`kaggle_dos_pcaps_auc` 0.954461,
`float32_vs_int8_abs_auc_delta` 0.007168, `parity_mismatches` 0;
gate4 `folds_nonnull` 6, `macro_roc_auc_teacher` 0.821125. In that same
28119bf receipt gate2 was **FAIL** at recall 0.61089 (target 0.65); the
4B-1 rescore reports gate2 PASS at 0.654156, a margin of 0.004156 over
the target.

## 4. Modern scorecard vs 28119bf

`og_modern_cia` heldout scorecard. The 28119bf column is
`phase2c_modern_holdout_scorecard` in
`docs/receipts/v2/phase4a2/phase2-full-run-eval.json` (the Phase 4A-2 run,
whose Table 4 operating point - `tau_05` 2384, `tau_2` 558 - matches the
one the 4B-1 receipt calls "28119bf"). The 4B-1 column is `rescore-receipt.txt`
Table 6 / `table6_modern_scorecard` in `phase2-errata-rescore.json`.

| scenario metric | 28119bf (Phase 4A-2) | Phase 4B-1 |
|---|---|---|
| bulk_exfil_vs_chunked_upload.chunked_upload_e2e_fpr | 0.0 | 0.090909 |
| bulk_exfil_vs_chunked_upload.exfil_e2e_rate | 0.043478 | 0.347826 |
| compound.any_modern_attack_rate | 0.203282 | 0.834549 |
| compound.any_modern_benign_fpr | 0.0 | 0.00523 |
| compound_and_modern_dos.http2_rapid_reset | 0.0 | 0.210526 |
| compound_and_modern_dos.https_c2_beacon | 0.0 | 0.0 |
| compound_and_modern_dos.keepalive_mimicry | 0.0 | 0.047619 |
| compound_and_modern_dos.rudy | 0.0 | 0.5 |
| compound_and_modern_dos.slowloris | 0.0 | 0.410256 |
| compound_and_modern_dos.slowread | 0.0 | 0.0 |
| dns_tunnel_vs_cdn.cdn_dns_e2e_fpr | 0.0 | 0.002198 |
| dns_tunnel_vs_cdn.cdn_dns_tier05_fpr | 0.0 | 0.002198 |
| dns_tunnel_vs_cdn.normal_dns_tier05_fpr | 0.0 | 0.0 |
| dns_tunnel_vs_cdn.tunnel_e2e_rate | 0.498792 | 1.0 |
| dns_tunnel_vs_cdn.tunnel_tier05_rate | 0.001208 | 0.492754 |
| extra_regimes.cred_stuffing_api | 0.0 | 0.449438 |
| extra_regimes.http_sqli_abuse | 0.0 | 0.448276 |
| extra_regimes.reverse_shell_dump | 0.0 | 0.047619 |
| extra_regimes.syn_ack_udp_flood | 0.070485 | 0.986784 |
| keepalive_survival | 1.0 | 1.0 |
| portscan_regimes.fast_recall | 0.0 | 1.0 |
| portscan_regimes.stealth_recall | 0.0 | 0.333333 |
| populated_scenarios | 22 | 22 |
| `tau_05` | 2384 | -2965 |
| `tau_2` | null in the scorecard (558 in Table 4) | -5971 |
| e2e rule | `cascade: t05 > t05_thr OR mtd > 0 (tau_2 default)` | `cascade: t05 > t05_thr OR mtd > tau_2 OR tier1 CLEAR_ATTACK` |

Caveat on `keepalive_survival 1.0`: the offline modern scorecard reports
1.0, but the live S1 shipped-bundle run shows 1/12 keepalive request
timeouts (2/13 total benign request failures) blocked at the Tier-1
CLEAR_ATTACK leaf (`shipped-netns-receipt.txt`); the live result is the
operational one and the offline 1.0 is not a survival guarantee.

Caveat, stated from the receipts: the two columns do not use the same
decision rule or thresholds. `phase2-errata-rescore.json` `bug_fixes`
records BUG1 (the e2e rate used the raw uncalibrated `mtd > 0` cut; after:
`e2e = cascade decision t05 > tau_05 OR mtd > tau_2 OR (optional) Tier-1
CLEAR_ATTACK`), BUG2 (short-flow fallback used per-model `tau_2`/fused/tie
thresholds instead of strict Tier-2), BUG3 (`salt_unaware == NoMTD` by
symmetry in EoT) and BUG4 (exported specs lacked thresholds/views). The
model weights are identical between the two columns (Branch A, zero
retrain), so the scorecard deltas mix evaluation-rule fixes and a changed
operating point - they are not model-quality deltas.

Also from the 4B-1 receipt: consistency checks `tunnel_e2e>=tier05 True |
short-flow invariant True | salt_unaware != nomtd True`; Tier-1 code
distribution 0:186894 / 1:44 / 2:18670 (legend 0 = no Tier-1 decision
(ESCALATE), 1 = CLEAR_BENIGN, 2 = CLEAR_ATTACK); `tunnel_tier05_rate` on
heldout 0.492754 - a holdout shift in Tier-0.5 scores, measured not tuned.

## 5. C parity - 0 mismatches in 200000 comparisons

`c-parity-receipt.txt`: `og_eval_v2` (C) vs the Python integer evaluator
(`model.predict_int`) on a fresh 20,000-row real-holdout CSV written from
the test split, all 10 exported models, via
`scripts/v2_rescore_frozen_phase2.py --parity-rows 20000`
(`evaluator.parity_check`; source `phase2-errata-rescore.json`,
`frozen_model_load.c_parity`):

- each model (`advtrain`, `expert_0`, `expert_1`, `expert_2`,
  `static_gbdt`, `tier0_5`, `tier1_eps0`, `tier1_eps05`, `tiny_mlp_int8`,
  `vanilla`): `rows=20000 mismatches=0`.
- `TOTAL comparisons=200000 mismatches=0`; **C_PARITY: PASS**.

## 6. Verifier - 4942 checks, 0 failures

`bpf-rebuild-receipt.txt` (root, WSL2; all builds rc=0: two clang BPF
objects, the gcc harness and `og_v2_ctl`):

- verified instructions per program: `program[0]: 38061`,
  `program[1]: 1925`, `program[2]: 422`, `program[3]: 4614`,
  `program[4]: 32361`, `program[5]: 510`.
- program sizes: xdp entry 360 bytes, t05 40, tier1 40, gbdt 144,
  mlp 208, tc egress 144 bytes.
- `== summary: 4942 checks, 0 failures ==`, `HARNESS: PASS`.
- test-run stats (`og_stats_map`, CPU 0): `pkts_seen=200403
  pkts_parsed=200403 malformed=0`, flows 53, stages t05=50 t1=3140
  t2g=100006 t2m=100003, `verdict_block=100023 verdict_pass=500380
  cache_hits=196961`, `tailcall_fail=0`, egress pkts=100037
  bytes=2402896.
- `BPF_PROG_TEST_RUN` benchmark (generic XDP/TC path under WSL2; **NOT
  native line rate**, Rule 9), repeat=100000, ns/pkt: entry_cached_drop 42,
  entry_cached_pass (amortized) 49, tier05 40, tier1_clear_benign 24,
  tier1_to_t2_gbdt_mtd 143, tier1_to_t2_tinymlp 893, tc_egress 26.
- The receipt states the verifier instruction counts are identical to the
  Phase 4A-2 receipt (the models header feeds runtime maps, not the BPF
  object): no data-plane regression.

## 7. Live shipped-bundle NetNS - 2 passed

`shipped-netns-receipt.txt`: `python3 -B tests/v2/test_phase4a_shipped_netns.py`
as root on WSL2, veth pair, generic XDP ingress + clsact TC egress.
Result: `TEST test_phase4a_shipped_live_netns PASS`,
`TEST test_shipped_bundle_provenance PASS`,
`SUMMARY: 2 passed, 0 skipped, 0 failed`.

Scope of section 7: this is a functional smoke in the **bidirectional
middlebox mode** (veth pair, generic XDP ingress + clsact TC egress) only.
The Rule-3 comparison against the unidirectional end-host RX-only mode was
not run in this phase (nor in the 28119bf Phase 4A-2 receipt:
`phase4a2-summary.md` lines 336-339), so no mode-comparison or RX-only
number is claimed here.

- **S1 benign keep-alive/upload**: 11 requests ok, 2 failed (1 keepalive
  ping timeout + 1 upload `final_ping`), within the documented 20% request
  budget (`request_failure_budget` 2 of 13 requests,
  `request_failure_rate` 0.1538; packet block rate 0.319149 = 15 blocked of
  47 seen, 42 parsed, 32 passed; `model_target_row_fpr` 0.015). Recorded
  stage deltas: `stage_tier05_delta 2`, `stage_tier1_delta 2`,
  `stage_tier2_gbdt_delta 0`, `stage_tier2_mlp_delta 0`,
  `tailcall_fail_delta 0`, `cache_hits_delta 13`, `flows_created_delta 2`.
  The `--tau-05 INT32_MAX` diagnostic
  (`s1-tau05-never-diagnostic.log`) reproduced the same keepalive timeout
  with Tier-2 never evaluated, so the blocking stage is the **Tier-1
  CLEAR_ATTACK leaf, not a threshold placeholder**. Keepalive: 11 ok /
  1 failed at ping; upload: 12 chunks / 96 rows sent,
  `final_ping_ok: false`.
- **S2 short-flow flood**: `tcp_ok=64`, `tcp_fail=0`, `udp_sent=64`;
  `verdict_block_delta=126`, `verdict_pass_delta=194`,
  `stage_tier05_delta=65`, `stage_tier1_delta=64`,
  `stage_tier2_gbdt_delta=0`, `stage_tier2_mlp_delta=0`,
  `cache_hits_delta=61`, `tailcall_fail_delta=0`, `rotations=0`,
  `engine_swaps=0`.
- **S3 salt rotation**: `attach_calls=1`, `rotations=1`, new salt
  `0x3c6ef372` read back from the kernel (`reload: false`), 11 requests
  ok / 1 failed across the windows (`requests_total` 12, failure rate
  0.0833, budget 2), block rates 0.0 (25 pkts pre-rotation), 0.30 (30 pkts
  post-rotation), 0.163636 total (55 pkts, 9 blocked);
  `verdict_block_delta=9`, `detach_ok: true`, `daemon_errors: []`.
- **S4 teardown** (`cleanup-receipt.txt`, same run): `netns_remaining=[]`,
  `bpffs files=[]`, `bpffs dirs=[]`, `teardown_errors=[]`,
  `detach_errors=[]`, `clean=true`.

## 8. Non-regression

`nonregression-receipt.txt` (WSL2, root; pytest from
`/home/usertiendat/.venvs/orthoguard/bin/pytest`):

- `pytest tests/v2/test_phase4a_shipped_netns.py tests/v2/test_phase3b_live_netns.py tests/v2/test_daemon_v2.py -q` -> `18 passed, 2 warnings in 39.67s`.
- `pytest tests/v2/test_phase3_bpf.py -q` -> `7 passed, 1 skipped in 17.17s`.
- `python3 -B tests/v2/test_phase2_distill.py` -> `SUMMARY: 31 passed, 0 failed` (includes `calibrate_tau`, `calibrate_guarded`, `tier1_holdout_metrics`, `export_threshold_agreement`, `phase2_parity_skip_exit`, `rescore_modern_exclusion` PASS).
- `python3 -B tests/v2/test_phase1_pipeline.py` -> `SUMMARY: 19 passed, 0 failed`.
- `python3 -B tests/v2/test_phase0_parity.py` -> `CASE fuzz PASS`, `SUMMARY: 9 passed, 0 failed`.
- `python3 scripts/v2_gen_abi_hash.py --check` -> `abi_v2.py = 47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c OK`, `ABI_HASH_CHECK: PASS`.
- `python3 control_plane/v2/abi_v2.py --check` -> `TIER05_INDICES = OK`, `ABI_V2_CHECK: PASS`.
- `python3 scripts/cross_layer_audit.py` -> `OVERALL: PASS (10/10 checks passed)`.

Receipt notes: `cross_layer_audit.py` regenerates
`docs/receipts/phase7f-cross-layer-audit.{json,txt}` as a side effect and
both were restored to HEAD afterwards (frozen Phase 7F receipts must not
change); the Phase 4A-2 receipt recorded a known environment flake in the
`full_pipeline_500k` wall-clock case - it passed in this run.

## 9. Honesty List

### Verified

- Branch A decision: within-modern cal ROC-AUC tier0_5 0.970772, GBDT-MTD
  0.960463, both >= 0.78 (`branch-a-probe.txt`).
- Zero retrain: no model trained, OGM2 weights are the 28119bf ones with a
  byte-exact round trip at load (`recal-or-train-receipt.txt`).
- Recalibrated and exported thresholds -2965 / -5971 / 117, replacing
  placeholders 512 / 256 / 64, and kernel readback of the same values
  (`recalibration.json`, `recal-or-train-receipt.txt`,
  `shipped-netns-receipt.txt`).
- Gates 2-6 PASS with each component's source as listed in section 3;
  **gate 1 FAILS on the evaluated split** (test-split Tier-1 offload
  0.001621 not > 0.15; attack_escape 6e-06 <= 0.025;
  `table6.tier1_holdout_metrics`), while the carried training-time spec
  views (0.2479 / 0.0 / 0.0) are `unverified_or_mock` (`rescore-receipt.txt`).
- C parity: 10 models x 20000 rows, 200000 comparisons, 0 mismatches
  (`c-parity-receipt.txt`).
- BPF verifier: 6 programs, 4942 checks, 0 failures, `HARNESS: PASS`
  (`bpf-rebuild-receipt.txt`).
- Live shipped-bundle NetNS: 2 passed, 0 skipped, 0 failed; S1 2/13
  request failures inside the documented budget with the Tier-1
  CLEAR_ATTACK cause diagnosed; S2/S3 counters and salt rotation; S4
  clean teardown (`shipped-netns-receipt.txt`, `cleanup-receipt.txt`).
- Non-regression suites, ABI hash/ABI v2 checks and cross-layer audit
  10/10 PASS (`nonregression-receipt.txt`).

### Unverified-or-Mock

- The 28119bf scorecard column is read from
  `docs/receipts/v2/phase4a2/phase2-full-run-eval.json`; the 4B-1 receipts
  name the 28119bf operating point (tau_05 2384, tau_2 558) but do not
  reproduce its scorecard, and the comparison mixes decision-rule fixes
  and threshold changes - it is not a model-quality delta (weights
  unchanged).
- The rescore's `frozen_receipt_cross_check` compares against the ORIGINAL
  Phase-2 receipt `docs/receipts/v2/v2-phase2-distillation-eval.json`
  (tau_05 -6360), not the 28119bf run; its deltas
  (`tau_05_frozen_minus_rescore -3395`,
  `tier1_offload_frozen_minus_spec_echo 0.0`) describe that older receipt.
  The Tier-1 delta compares `tier1_offload_frozen 0.2479` with
  `tier1_offload_spec_echo 0.2479` (the carried training-time view), NOT
  the measured rescore `table6.tier1_holdout_metrics.offload_benign`
  0.001621.
- Gate 6 `prior_det` 0.201 is carried from the 28119bf Phase 4A-2 receipt
  (`docs/receipts/v2/phase4a2/phase2-full-run-eval.json`
  `quality_gates.gates.gate6_eot.prior_det`); only the 0.87 detection rate
  is measured in this run.
- Gate3 balanced-AUC / delta components and gate4 public LODO are carried
  from the 28119bf Phase 4A-2 receipt; the frozen rescore does not
  recompute them.
- The exported-spec Tier-1 views (offload_benign 0.2479, attack_escape
  0.0, clear_attack_benign_fpr 0.0) are training-time Phase-4A views used
  verbatim, not holdout measurements; the measured test-split values are
  0.001621 / 6e-06 / 0.000452 and Tier-1 fast-pass is 0.02% of flows
  (Rule-2 inline-share shortfall disclosed; gate 1 FAIL).
- The modern scorecard's `keepalive_survival 1.0` is contradicted by the
  live S1 run (1/12 keepalive request timeout at a Tier-1 CLEAR_ATTACK
  leaf, 2/13 total benign request failures); the live result is the
  operational one.
- No Rule-3 bidirectional-vs-RX-only mode comparison exists for this
  phase; the live NetNS result is bidirectional/veth functional smoke
  only.
- The realized Tier-2 clean FPR (0.264957 GBDT, 0.247863 MLP) comes from
  only 117 stage-3/4 benign rows; the guard, not that cohort, sets tau_2.
- `target_fpr` 0.015 bounds only the unguarded clean component: at the
  shipped point the realized clean FPRs are 0.029714 / 0.264957 / 0.247863
  and the modern benign FPRs 0.013158 / 0.006579 / 0.013158 (tier0_5 /
  tau_2 GBDT / tau_2 MLP), so the guard, not the target, sets the
  operating point.
- WSL2/veth with generic XDP + clsact TC egress, not a native-NIC XDP
  path: no Mpps, line-rate or hardware claim; the ns/pkt benchmark is
  generic XDP/TC under WSL2 (Rule 9).
- EoT is a sampled white-box stress (`n_sample` 1200 in this rescore,
  min-of-5), not an exhaustive adversarial search.
- The S1 request budget (20%, 2 of 13) is a conservative compounding
  envelope for a 1.5% per-row detector, not a statistical power
  calculation; the 2 benign request failures are budgeted, not
  eliminated.
- The corpus is the capped local corpus (1021190 rows after per-dataset
  caps and the 3200000 row budget), not the entire raw corpus.
- `tunnel_tier05_rate` 0.492754 on heldout is much lower than the
  within-modern cal ROC-AUC would suggest: a holdout shift in Tier-0.5
  scores, measured not tuned.

### Not-done-or-Blocked

- No native-XDP hardware / line-rate benchmark; every measured number is
  WSL2.
- This summary was compiled by a worker from receipts; it did not run the
  recalibration, the rescore, the BPF rebuild, the live NetNS testbed or
  the non-regression suite.
- No kernel/XDP execution or NetNS/BPF mutation was performed by this
  worker (kernel execution is owned by the primary agent).
- No receipt in this directory benchmarks the unidirectional end-host
  RX-only mode against the bidirectional middlebox mode (Rule 3
  comparison not made here).
- No git commit was made; the tree is left uncommitted (dispatch
  instruction).
