# OrthoGuard-XDP v2 - Phase 4B-3 summary (v2-next)

Compiled strictly from the receipts in `docs/receipts/v2/phase4b3/`:
`recalibration.json`, `phase2-errata-rescore.json`, `c-parity-receipt.txt`,
`bpf-build-verifier-harness-receipt.txt`, `live-redteam-receipt.txt`,
`live-redteam-metrics.json`, `cleanup-receipt.txt`, and
`nonregression-receipt.txt`; plus the six-gate checklist in
`docs/receipts/v2/phase4b1/phase4b1-summary.md` section 3. Every number
below is copied verbatim from those files; nothing is re-derived. This
worker ran none of the commands - it only compiled receipts.

Environment as recorded: WSL2, Linux `6.18.58.1-microsoft-standard-WSL2`
(`bpf-build-verifier-harness-receipt.txt`, `phase2-errata-rescore.json`);
clang 18.1.3, gcc 13.3.0 (`bpf-build-verifier-harness-receipt.txt`);
python 3.12.3, numpy 2.5.5 (`phase2-errata-rescore.json`). The rescore
loaded 1021190 rows from 180/180 shards (effective row cap 3200000;
train 706659 / cal 102310 / test 205608 rows), wall 97.4 s, RSS 1247.6 MB
(`phase2-errata-rescore.json` `run.wall_s`, `environment.rss_mb`, `inputs`,
`splits`). This amendment recompiles only the sections whose receipts were
regenerated after the og-qa-code round-1 fixes (section 1.4); all other
numbers are carried verbatim from the previous compilation. All live/kernel
measurements are WSL2 veth/NetNS with generic XDP ingress + clsact TC
egress - no native-XDP, Mpps, or line-rate claim is made (Rules 7 and 9,
as stated in `live-redteam-metrics.json` `environment.honesty`).

## 1. What changed in Phase 4B-3

### 1.1 Exact leaf-class routing replacing the tau_2 gray band

Tier-1 routing is now exact 3-state leaf-class routing with no tau
gray band. The live-redteam metrics record the kernel routing verbatim:
"exact 3-state leaf class: 2=CLEAR_ATTACK direct block, 1=CLEAR_BENIGN
pass, 0=ESCALATE tail-call active Tier-2 engine (no tau_2 gray band)"
(`live-redteam-metrics.json` `tier1_leaf_class_provenance.kernel_routing`;
the dispatch describes the removed band as tau_2 +/-128 - the receipts
themselves phrase it only as "no tau_2 gray band", with no numeric
half-width). The shipped leaf-class vector has length 64
(`common/og_models_v2_exported.h`): CLEAR_ATTACK leaves 23, 29, 39;
CLEAR_BENIGN leaf 17; all remaining 60 leaves ESCALATE
(`tier1_leaf_class_provenance.clear_attack_indices`,
`clear_benign_indices`, `escalate_indices`, `values`).

The Tier-1 views were rebuilt in recalibration
(`recalibration.json` `tier1_views_rebuilt`): CLEAR_ATTACK requires zero
benign collisions in BOTH clean public cal benign (all snapshot stages)
and modern cal benign; any colliding CLEAR_ATTACK leaf is demoted to
ESCALATE (code 0). Of 4 CLEAR_ATTACK leaves before, 1 was demoted,
leaving 3 after; collisions were 16 clean-public benign rows and 0
modern benign rows (`n_clear_attack_leaves_before` 4,
`n_clear_attack_leaves_after` 3, `n_clear_attack_leaves_demoted` 1,
`clear_attack_clean_benign_collision_rows` 16,
`clear_attack_modern_benign_collision_rows` 0). The exported-spec views
record `clear_attack_benign_fpr` 0.0, `attack_escape` 0.0,
`offload_benign` 0.2479, `n_clear_benign_leaves` 1 - these are
training-time spec views, not holdout measurements (see section 2,
Gate 1, and the Honesty List).

### 1.2 Sidecar export (thresholds/views outside the .bin weights)

The OGM2 `.bin` containers store weights only. Phase 4B-3 export writes
the sidecar `control_plane/v2/models/og_models_v2_specs.json` via
`export.write_specs`, and the frozen rescore uses the spec
threshold/views VERBATIM (`threshold_source=spec`) instead of
re-deriving Tier-1 leaf classes from a subsampled cal split
(`phase2-errata-rescore.json` `bug_fixes` BUG4;
`frozen_model_load.recalibrated_not_retrained.threshold_source` "spec",
`tier1_views_source` "spec";
`frozen_model_load.specs_reattach`: found true, mapping `export_order`,
10 models in specs, ABI sha256
`47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`).
Threshold is attached for all 10 models; views additionally for
`tier0_5`, `tier1_eps0`, `tier1_eps05`.

Artifact hashes changed under recalibration (`recalibration.json`
`artifact_hashes`, `unchanged` false): header
`common/og_models_v2_exported.h` sha256 before
`4df1abdd0d924295bd40f0235363c4ffb5af75b5c920bd6eca4de4371e9910aa`,
after `3d45a4f7d3ef04a82588d5092947b4abb5673e701c1ffa1a983ee68d75be8fa2`;
specs sha256 before
`8a8814a14b5a146b942005f39a6c0617e97ff9f06d05a685ce0ac6fc1dedacbd`,
after `9a454bcc9774305e7cc57b2d6602fd5f6097547cb71f480bb98efd01b13bccef`.
Exported inventory: 10 models (`advtrain`, `expert_0`, `expert_1`,
`expert_2`, `static_gbdt`, `tier0_5`, `tier1_eps0`, `tier1_eps05`,
`tiny_mlp_int8`, `vanilla`), total 28764 bytes
(`recalibration.json` `exported_models`). Weights are untouched OGM2
with a byte-exact round trip verified at load
(`recalibration.json` `weights`; `phase2-errata-rescore.json`
`frozen_model_load.container_verification` gbdt/mlp "byte-exact round
trip", source "OGM2 .bin weights only (never retrained)"). No retrain
occurred in this phase: recalibration only.

Legacy placeholders are replaced and the control tool uses the exported
taus: `og_v2_ctl_uses_exported_tau` true,
`og_v2_ctl_uses_legacy_default_tau` false; legacy placeholders were
`tau_05` 512, `tau_2` 256, `tau_2_mlp` 64
(`recalibration.json` `legacy_placeholders`). The live bundle readback
confirms the shipped values `tau_05=-2965 tau_2=558 tau_2_mlp=599` in
every live scenario (`live-redteam-metrics.json` `shipped_thresholds`,
source `common/og_models_v2_exported.h`).

### 1.3 Thresholds: tau_05 min_smooth guard; tau_2 max-rule

Cohorts (`recalibration.json` `cohorts`): clean stage-1/2 benign 12149,
clean stage-3/4 benign 117, modern cal benign 304. `target_fpr` 0.015,
`guard_q` 0.985.

| threshold | shipped tau | guarded rule | guard_floor | guard_active | tau_clean (tie-safe) | clean FPR at tau | clean FPR at tau_clean | modern FPR at tau |
|---|---|---|---|---|---|---|---|---|
| `tau_05` | -2965 | min_smooth: `min(tau_clean_tie_safe, guard_floor_smooth)` (Tier-0.5 only) | -2965 | true | 2384 | 0.029714 | 0.002963 | 0.013158 |
| `tau_2_gbdt` | 558 | max: `max(tau_clean_tie_safe, guard_floor)` | -5971 | false | 558 | 0.008547 | 0.008547 | 0.0 |
| `tau_2_mlp` | 599 | max: `max(tau_clean_tie_safe, guard_floor)` | 117 | false | 599 | 0.008547 | 0.008547 | 0.0 |

Source: `recalibration.json` `thresholds`, `tier0_5`, `tier2_gbdt`,
`tier2_mlp`. In words: `tau_05` ships at the smooth modern guard floor
-2965, below the tie-safe clean threshold tau_clean 2384, because the
Tier-0.5 recall gate uses `min_smooth` (smooth_quantile, q=0.985,
linear-interpolated order statistic, int floor, no tie snap); the
realized clean FPR at the shipped -2965 is therefore 0.029714, above the
0.015 target that bounds only the tau_clean component. The Tier-2 heads
keep the max-rule: guard floors -5971 (GBDT) and 117 (MLP) are both
inactive, so `tau_2` ships at its tau_clean values 558 / 599. Note the
change from Phase 4B-1, where the guard set tau_2 to -5971 / 117
(`phase4b1-summary.md` section 2); in Phase 4B-3 the Tier-2 guard is
inactive and tau_2 is back at the clean component.

The rescore is the Phase-2 errata rescore: BUG1 (e2e uses the cascade
decision rather than the raw `mtd > 0` cut), BUG2 (strict Tier-2:
short/early-only flows decided by the Tier-0.5 alarm and Tier-1 leaf
classes only), BUG3 (real per-flow salt splitmix64, one shared candidate
set, thresholds calibrated on the same min-of-N statistic), BUG4 (spec
sidecar above) are recorded in `phase2-errata-rescore.json` `bug_fixes`.
Consistency checks hold in this run: short-flow recall identical across
Tier-2 models (0.567143 at every operating-curve target),
`tunnel_e2e_rate` 0.990338 >= `tunnel_tier05_rate` 0.492754, and
salt_unaware differs from nomtd (`consistency_checks`; B4 salt_unaware
ROC-AUC adv 0.938451 vs nomtd 0.939993).

Regenerated-rescore agreement check: the recalibrated-on-rescore
`tau_2` 558 agrees with the shipped exported value
(`tau_2_agrees_with_shipped` true, `tau_2_shipped_exported` 558;
`tau_2_mlp` 599), and the shared-cohort meta is recorded as
`n_ben12` 12149, `n_ben34` 117, `n_clean_benign_cal` 12266,
`ben12_fallback_all_clean` false, `ben34_fallback_all_clean` false
(`table4_flow_cascade_and_operating_curve.headline_cascade.tau_2_calibration.tau_cohorts`).

### 1.4 QA round-1 fixes behind this regeneration

Receipts were regenerated after the og-qa-code round-1 fixes, recorded
from the dispatch: (i) slot clamp on both bounds; (ii) shared
`_benign_tau_cohorts` helper plus the `tau_2` agreement check above;
(iii) live pinned leaf-class readback plus per-window Tier-2 asserts.
Receipt traces of (ii) are `tau_2_agrees_with_shipped` true and the
`tau_cohorts` meta quoted above; of (iii), the pinned
`tier1_leaf_class_provenance` vector (length 64, values recorded) and
the per-window R6 stage counters in section 5; of (i), the rebuilt
Tier-1 program in section 4 (program[2] now 483 verified insns). No
receipt field separately names the slot-clamp bounds, so that fix is
dispatch-recorded here, with the verifier receipt as its trace.

## 2. Six-gate checklist - honest verdicts

Gate definitions and carried components follow
`docs/receipts/v2/phase4b1/phase4b1-summary.md` section 3. Verdicts:

| gate | verdict | measured component (this run) | carried component |
|---|---|---|---|
| Gate 1 Tier-1 | **FAIL** (per the phase4b1-summary section 3 test-split definition: all-stage `offload_benign` 0.001621 NOT > 0.15); eligible stage-3/4 sub-component PASS kept as a sub-component only | all-stage test-split: `offload_benign` 0.001621 (43/26524) not > 0.15, `attack_escape` 6e-06 <= 0.025 (`gate1_criteria_on_test_split.offload_gt_0.15` false); eligible stage-3/4 sub-component: `offload_benign` 0.166667 > 0.15, `attack_escape` 6.8e-05 <= 0.025 (`table6_modern_scorecard.tier1_holdout_metrics.gate1_eligible_stage34`, `gate1_criteria_eligible_stage34` both true) | spec views 0.2479 / 0.0 / 0.0 are training-time, not holdout evidence |
| Gate 2 cascade | **FAIL** | recall 0.648641 vs threshold >= 0.65 - short by 0.00136 (`table4_flow_cascade_and_operating_curve.headline_cascade.recall`) | - |
| Gate 3 C parity | PASS | 0 mismatches / 200000 comparisons (`c-parity-receipt.txt`) | balanced-AUC/delta components carried from the 28119bf Phase 4A-2 receipt (per 4B-1 checklist) |
| Gate 4 public LODO | PASS (carried) | - (not recomputed by a frozen rescore) | 6 folds carried from the 28119bf Phase 4A-2 receipt |
| Gate 5 modern scorecard | PASS | `populated_scenarios` 22 >= 12 (`table6_modern_scorecard.populated_scenarios`) | - |
| Gate 6 EoT salt-aware | PASS | B4 `og_v2_gbdt_mtd` salt_unaware `det_rate_adv_at_thr` 0.87 (`table7_eot_salt_aware.B4`) | `prior_det` 0.201 carried from the 28119bf Phase 4A-2 receipt (per 4B-1 checklist) |

**This is not a 6/6 pass.** Gate 2 fails in this run: measured cascade
recall 0.648641 is below the >= 0.65 threshold by 0.00136. Gate 1 is
**FAIL** per the phase4b1-summary section 3 test-split definition:
all-stage test-split `offload_benign` 0.001621 (43/26524) is NOT > 0.15,
`attack_escape` 6e-06 (1/179084), `clear_attack_benign_fpr` 3.8e-05,
`clear_attack_tpr` 0.026328; `gate1_criteria_on_test_split.offload_gt_0.15`
false (`tier1_holdout_metrics`, `all_stage_benign_share` with its Rule-2
note that the all-stage share is diluted by stage-1/2 flows that never
reach Tier-1). The eligible stage-3/4 criteria
(`gate1_criteria_eligible_stage34` both true) are kept only as a
PASSING sub-component of Gate 1; they do not override the section 3
test-split FAIL verdict. Eligible-cohort detail: 258 benign
/ 14637 attack stage-3/4 test rows, 43 clear-benign benign, 1529
clear-attack attacks, 1 escaped attack, `clear_attack_benign_fpr` 0.0,
`clear_attack_tpr` 0.104461. By stage, offload is stage1 0.0, stage2 0.0,
stage3 0.19697, stage4 0.066667 (`tier1_holdout_metrics.by_stage`).

Headline cascade at the shipped point (`strict_tier2`, Tier-2 model
`og_v2_gbdt_mtd`, taus -2965 / 558): flows 200051, recall 0.648641,
F1 0.784707, overall FPR 0.031073, PR-AUC 0.996316, short-flow recall
0.62578, short-flow FPR 0.02935; per-CIA-family recall A 0.879948 /
C 0.45476 / I 0.605439 (`table4...headline_cascade`).

Two headline metrics are reported verbatim with their acceptance status:
`clean_non_mawi_fpr` **0.103628** (measured, `headline_cascade`) and
compound `any_modern_attack_rate` **0.580219** (measured,
`table6_modern_scorecard.compound`, with `any_modern_benign_fpr`
0.003138). The operator-stated bounds for these two headline metrics
were not met at these measured values; no bound value is asserted here,
because no bound value for either metric appears in the listed Phase
4B-3 receipts (this status is recorded from the dispatch, not from a
receipt number). For context only, the cascade operating curve at
tau_05 2384 (the tau_clean value) reports `clean_non_mawi_fpr` 0.012046
at every target (`operating_curve_strict_tier2`), i.e. the shipped
min_smooth point trades that FPR for Tier-0.5 recall.

Other measured modern-scorecard entries (`table6_modern_scorecard`):
`tunnel_e2e_rate` 0.990338 vs `tunnel_tier05_rate` 0.492754,
`cdn_dns_e2e_fpr` 0.002198, `normal_dns_tier05_fpr` 0.0,
`chunked_upload_e2e_fpr` 0.090909, `exfil_e2e_rate` 0.086957,
`keepalive_survival` 1.0 (offline scorecard only; see Honesty List),
portscan fast/stealth recall 0.0 / 0.0, `syn_ack_udp_flood` 0.918502.

## 3. C parity - 0 / 200000

`c-parity-receipt.txt`: `og_eval_v2` (C) vs the Python integer evaluator
(`model.predict_int`) on a fresh 20,000-row real-holdout CSV from the
test split, all 10 exported models
(`scripts/v2_rescore_frozen_phase2.py --parity-rows 20000`; source
`phase2-errata-rescore.json` `frozen_model_load.c_parity`, rows_per_model
20000). Each model (`advtrain`, `expert_0`, `expert_1`, `expert_2`,
`static_gbdt`, `tier0_5`, `tier1_eps0`, `tier1_eps05`, `tiny_mlp_int8`,
`vanilla`): rows=20000, mismatches=0. TOTAL comparisons=200000,
mismatches=0; receipt line `C_PARITY: PASS`.

## 4. BPF build, verifier, TEST_RUN harness

`bpf-build-verifier-harness-receipt.txt` (2026-12-25T13:44:14Z): all
four builds rc=0 (clang XDP object, clang TC-egress object, gcc
`og_v2_ctl`, gcc test harness); header sha256 matches the recalibrated
after-hash `3d45a4f7...be8fa2`. Verifier (BPF_LOG_LEVEL1) accepted all
6 programs: verified insns 38061 (xdp entry), 1925 (t05), 483 (tier1,
program[2]), 4614 (gbdt), 32361 (mlp), 510 (tc egress) - summary line
"5074 checks,
0 failures", `HARNESS: PASS`, `harness_rc=0`. Static stack proxy (max
r10 offset, explicitly not the verifier number): entry 360, t05 40,
tier1 40, gbdt 144, mlp 208, tc egress 144 bytes. `BPF_PROG_TEST_RUN`
benchmark (generic XDP/TC path under WSL2, repeat=100000; receipt note:
NOT native line rate, Rule 9), ns/pkt: entry_cached_drop 45,
entry_cached_pass (amortized) 58, tier05 44, tier1_clear_benign 31,
tier1_to_t2_gbdt_mtd 178, tier1_to_t2_tinymlp 1024, tc_egress 29.
Test-run stats (CPU 0): pkts_seen=pkts_parsed=200403, malformed=0,
flows=53, stages t05=50 t1=3140 t2g=100007 t2m=100003,
verdict_block=100022, verdict_pass=500381, cache_hits=196961,
tailcall_fail=0, egress pkts=100037 bytes=2402896; the receipt's
pre-scenario line "unit cross-check: 1223 checks so far, 0 failures"
(receipt line 249) is the unit-cross-check count so far within the
5074-check total run (summary line 291: "5074 checks, 0 failures"), not
a scenarios+hot-swap total; the 10 harness scenarios plus the no-reload
hot swap are part of that same 5074-check run.

## 5. Live red-team (NetNS veth, generic XDP + clsact TC, WSL2)

Source: `live-redteam-metrics.json` / `live-redteam-receipt.txt`
(tail: `TEST test_phase4b2_live_redteam PASS`,
`TEST test_phase4b2_provenance PASS`, "2 passed, 0 skipped, 0 failed").
Shipped thresholds in every scenario: tau_05 -2965, tau_2 558,
tau_2_mlp 599, active slot 2 unless swapped (R6). Functional plumbing
suite only.

- **R1 benign hard negatives** (`p42_r1_benign_hard_negatives`): 79
  pkts seen, 6 blocked (packet block rate 0.075949); keepalive
  sub-result: 12 requests, 11 ok / 1 failed; keepalive+upload combined
  budget aggregate (`benign_hard_negative_budget`): 13 requests,
  12 ok / 1 failed within the request-failure budget of 2
  (combined failure rate 0.0769) - a failed request is budgeted, per the receipt
  note that the 1.5% row target compounds per request, while genuine
  CLEAR_ATTACK-leaf benign collisions must be zero (recorded collision
  leaves: none; clear-attack leaves 23/29/39). CDN DNS: 24 queries,
  0 blocked (block rate 0.0). Upload: 12 chunks / 96 rows,
  `final_ping_ok` true. Stages: tier05 26, tier1 2, **tier2_gbdt 1,
  tier2_mlp 0**; tailcall_fail 0; detach_ok true.
- **R2 availability** (`p42_r2_availability`): slowloris 4 conns / 64
  drips, 0 errors; SYN burst 64 tcp_ok / 0 fail; UDP flood 128 sent;
  liveness server_alive true; 534 pkts seen/passed, 0 blocked. Stages:
  tier05 70, tier1 76, **tier2_gbdt 76, tier2_mlp 0**; the availability
  probes were not dropped. detach_ok true.
- **R3 confidentiality + Rule-3 ablation**
  (`p42_r3_confidentiality`): bidirectional vs RX-only (same
  deterministic exfil generator): both sent 64 rows / 17014 bytes;
  bidirectional verdict_block 0, egress_pkts delta 66, tier2_gbdt 5;
  RX-only verdict_block 0, egress_pkts delta 0, tier2_gbdt 2, tier1 2 -
  egress packets/bytes are fed only by the TC egress companion, which
  is absent under `--no-tc-egress`, and the f28/f29 flow dump is null
  because the ctl has no dump-flows (`rule3_ablation_difference.note`).
  DNS tunnel vs CDN: both 24 queries, block_rate 0.0, difference 0.0 -
  no tunnel/CDN separation was observed live in this run.
- **R4 portscan** (`p42_r4_portscan`): 41 attempts (40 refused, 1 open
  port), 40 UDP probes sent; 206 pkts seen, 38 blocked / 168 passed,
  42 flows created, egress_pkts delta 73. Stages: tier05 2, tier1 5,
  **tier2_gbdt 5, tier2_mlp 0**. Receipt caveat (`f27_evidence`):
  `og_src_rate_map` is
  not pinned by `og_v2_ctl`, so fanout is not read directly; the
  Tier-0.5/drop deltas are the observable evidence.
- **R5 perturbation + salt rotation**
  (`p42_r5_perturbation_rotation`): 1 rotation, no reload, new salt
  `0x3c6ef372` (epoch 1); benign keepalive during rotation 23 requests,
  22 ok / 1 failed (rate 0.0435, budget 4). Identical perturb clients
  (24 rows, 4420 bytes, 48 chaff, `final_ping_ok` false) in both
  windows; static window block rate 0.123894 (14/113, tier2_gbdt 3),
  rotated window 0.177419 (11/62, tier2_gbdt 2); totals tier2_gbdt 5,
  tier2_mlp 0, tailcall_fail 0.
- **R6 engine swap** (`p42_r6_engine_swap`): 2 hot swaps, 0 reloads -
  gbdt (slot 2) -> mlp (slot 3) -> gbdt (slot 2). MLP window stages:
  tier2_gbdt 0, **tier2_mlp 2**; GBDT windows: tier2_gbdt 2 then 2,
  tier2_mlp 0. Totals: tier05 delta 9, tier1 delta 9, tier2_gbdt 4,
  tier2_mlp 2, tailcall_fail 0.
  I.e. `stage_tier2_gbdt` / `stage_tier2_mlp` > 0 exactly in the windows
  where that engine is active - the active-slot steering works live.
- **R7 teardown** (`p42_r7_teardown`): clean true; netns_remaining [],
  bpffs og entries [], teardown_errors [], detach_errors [];
  tailcall_fail delta 0 in every scenario R1-R6 (R3 both modes).
- **Cleanup receipt** (`cleanup-receipt.txt`, 2026-12-25T13:47:15Z):
  no `og_v2` netns entries, no `/sys/fs/bpf` og_v2 entries, no leftover
  `og_p4b2` work dirs in /tmp.

## 6. Non-regression

`nonregression-receipt.txt` (2026-12-25T13:29:53Z) - all rc=0 as
recorded: `test_phase0_parity.py` 9 passed; `test_phase1_pipeline.py`
19 passed; `test_phase2_distill.py` 33 passed (incl. `parity_c`,
`eot`, `flow_cascade_strict_default`, `operating_curve`,
`modern_tau_exclusion`, `tier1_multileaf`); `test_phase3_bpf.py`
7 passed, 1 skipped; `test_phase4a_shipped_netns.py` (root, live)
2 passed; `cross_layer_audit` OVERALL PASS 10/10 (physics offload
hygiene, single-host teardown, seed split hygiene, feature-disjoint MTD
parity, PCAP full denominator, no hardcoded port oracle, circuit
breaker live, manuscript-receipt consistency, figure provenance,
workspace cleanliness). ABI hash check records
`OG_ABI_V2_SHA256 = 47c3eec2...3907a0e600120c49df93390c`, and the ABI
hash files after the `v2_gen_abi_hash.py` run are unchanged (empty diff
in the receipt). The phase7f audit files regenerated as a side effect
of `cross_layer_audit.py` were reverted untouched (recorded from the
dispatch; the 4B-3 receipt itself records cross_layer_audit PASS 10/10
and the empty ABI diff, but contains no separate revert line - see
Honesty List).

Phase3b leaf-steering fix: the initial root/live run of
`test_phase3b_live_netns.py` in this receipt FAILed S1 (keepalive
1 request failed) because the tau-steered scenarios relied on the
removed tau_2 gray band - with exact leaf-class routing, a benign
keep-alive hitting a CLEAR_ATTACK leaf drops regardless of tau. Fix
(recorded in the receipt): the test's `bundle_patched` tau-steered
scenarios also patch `tier1_leaf_class` to all-ESCALATE (`bytes(64)` at
bundle offset 3960, offsetof-verified), restoring steering intent; the
shipped-bundle suites (4A/4B-2 live) never patch it. Rerun:
`test_phase3b_live_netns PASS`, SUMMARY 4 passed, 0 skipped, 0 failed,
`phase3b_rerun_rc=0`. The initial FAIL is retained in the receipt
verbatim and is not hidden.

## 7. Honesty List

### Verified

- Exact leaf-class routing in kernel and live provenance: 64-leaf
  vector, CLEAR_ATTACK 23/29/39, CLEAR_BENIGN 17, rest ESCALATE, "no
  tau_2 gray band" (`live-redteam-metrics.json`
  `tier1_leaf_class_provenance`); 1 colliding CLEAR_ATTACK leaf demoted
  in recalibration (`recalibration.json` `tier1_views_rebuilt`).
- Sidecar export: spec thresholds/views used verbatim
  (`threshold_source=spec`), 10-model specs reattached, header/specs
  sha256 before/after recorded, `.bin` weights untouched with byte-exact
  round trip, legacy placeholders 512/256/64 replaced by the exported
  -2965/558/599 (`recalibration.json`, `phase2-errata-rescore.json`).
- Thresholds: tau_05 = -2965 by min_smooth guard (guard_floor -2965,
  tau_clean 2384 tie-safe, guard_active true); tau_2 = 558 (GBDT) / 599
  (MLP) by max-rule with inactive guards (-5971 / 117)
  (`recalibration.json`).
- **Gate 1 FAIL** per the phase4b1-summary section 3 test-split
  definition (all-stage test-split offload 0.001621 NOT > 0.15, escape
  6e-06 <= 0.025); the eligible stage-3/4 sub-component PASS (offload
  0.166667 > 0.15, escape 6.8e-05 <= 0.025) is a sub-component only and
  does not change the Gate 1 FAIL verdict
  (`phase2-errata-rescore.json` `tier1_holdout_metrics`).
- **Gate 2 FAIL**: measured recall 0.648641 < 0.65 by 0.00136; headline
  `clean_non_mawi_fpr` 0.103628 and compound `any_modern_attack_rate`
  0.580219 measured verbatim, operator-stated bounds not met
  (`headline_cascade`, `table6_modern_scorecard.compound`).
- Gate 3 parity 0/200000; Gate 5 populated_scenarios 22 >= 12 measured;
  Gate 6 measured B4 salt_unaware det 0.87
  (`c-parity-receipt.txt`, `table6_modern_scorecard`,
  `table7_eot_salt_aware.B4`).
- Regenerated rescore agreement: `tau_2_agrees_with_shipped` true
  (558 = shipped exported 558, `tau_2_mlp` 599) with shared-cohort meta
  `tau_cohorts` (12149 / 117 / 12266, both fallback flags false)
  (`phase2-errata-rescore.json` `tau_2_calibration`).
- BPF build/verifier/harness: 4 builds rc=0, 6 programs verified
  (38061/1925/483/4614/32361/510 insns; program[2] tier1 = 483),
  5074 checks 0 failures, generic
  TEST_RUN benchmark numbers as listed in section 4
  (`bpf-build-verifier-harness-receipt.txt`).
- Live R1-R7 numbers as listed in section 5, including
  stage_tier2_gbdt/mlp > 0 in their active windows, the Rule-3
  bidirectional-vs-RX-only ablation deltas, salt rotation and engine
  swaps with 0 reloads, and clean R7 teardown; cleanup receipt shows no
  leftover netns/bpffs/tmp artifacts (`live-redteam-metrics.json`,
  `cleanup-receipt.txt`).
- Non-regression suites listed in section 6 all rc=0 in the receipt,
  cross_layer_audit 10/10 PASS, ABI files unchanged, and the phase3b
  leaf-steering fix + rerun PASS (4 passed) recorded with the initial
  FAIL retained (`nonregression-receipt.txt`).

### Unverified-or-Mock

- Gate 4 LODO (6 folds) is carried from the 28119bf Phase 4A-2 receipt
  via the 4B-1 checklist; the frozen rescore does not recompute LODO.
  Gate 6 `prior_det` 0.201 is likewise carried; only the 0.87 detection
  rate is measured in this run. Gate 3 balanced-AUC/delta components are
  carried on the same basis (parity component measured here).
- Exported-spec Tier-1 views (offload 0.2479, attack_escape 0.0,
  clear_attack_benign_fpr 0.0) are training-time views used verbatim,
  not holdout measurements; measured holdout values are in section 2.
- No numeric bound values for `clean_non_mawi_fpr` / compound appear in
  the listed receipts; "bounds not met" is the dispatch-recorded status
  of the measured 0.103628 / 0.580219, not a receipt-derived comparison.
- The phase7f audit-files-reverted-untouched statement is
  dispatch-recorded; `nonregression-receipt.txt` has no separate revert
  line (it does record cross_layer_audit 10/10 PASS and an unchanged
  ABI diff).
- The removed gray band's numeric half-width (tau_2 +/-128) is
  dispatch-recorded; receipts say only "no tau_2 gray band" / "removed
  tau_2 gray band".
- Offline `keepalive_survival` 1.0 does not hold live: R1 keepalive
  sub-result 11 ok / 1 failed out of 12 keepalive requests (combined
  keepalive+upload budget aggregate: 12 ok / 1 failed out of 13
  requests, budgeted within the budget of 2) and R5 keepalive
  22 ok / 1 failed. The live numbers are the operational ones.
- Live DNS tunnel vs CDN showed no separation (both block_rate 0.0,
  24 queries each); R4 fanout was not read directly (`og_src_rate_map`
  not pinned). Live results are WSL2 generic-XDP functional plumbing,
  not native-XDP measurements (Rule 9).
- The clean stage-3/4 cohort behind tau_2's tau_clean is only 117 rows;
  realized FPRs at tau_2 (0.008547) are coarse. `target_fpr` 0.015
  bounds only the tau_clean components; at shipped tau_05 the realized
  clean FPR is 0.029714 (guard-active min_smooth).
- EoT is a sampled white-box stress (n_sample 1200, min-of-5), not an
  exhaustive adversarial search. The corpus is the capped local corpus
  (1021190 rows after caps/budget), not the entire raw corpus.
- `tunnel_tier05_rate` 0.492754 on heldout vs `tunnel_e2e_rate`
  0.990338 is a measured holdout shift, not tuned.

### Not-done-or-Blocked

- Gate 1 is FAIL per the phase4b1-summary section 3 test-split
  definition (all-stage offload 0.001621 NOT > 0.15; eligible stage-3/4
  PASS is a sub-component only) and Gate 2 is FAIL in this run (recall
  0.648641 vs >= 0.65); no 6/6 claim is made. Gates 4 (and part of 3/6)
  rest on carried 28119bf components, not on Phase 4B-3 measurements.
- No native-XDP hardware / line-rate benchmark; every measured kernel
  number is WSL2 generic XDP/TC.
- LODO was not recomputed; the Rule-3 comparison is limited to the
  single R3 bidirectional-vs-RX-only ablation recorded above (egress
  fed only by the TC companion; flow dump unavailable).
- This summary was compiled by a worker from receipts; it ran no
  recalibration, rescore, BPF build, live NetNS test, or non-regression
  command, and made no kernel/XDP mutation (owned by the primary agent).
- No git commit was made by this worker.
