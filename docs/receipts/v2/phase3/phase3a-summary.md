# OrthoGuard-XDP v2 - Phase 3A summary (data-plane verifier, harness, errata)

Environment (`docs/receipts/v2/phase3/env-receipt.txt`): WSL2 Ubuntu-24.04 on
Windows, kernel `6.18.58.1-microsoft-standard-WSL2` (generic XDP/TC path, NOT
native NIC), clang 18.1.3, gcc 13.3, libbpf 1.3.0, ABI
`47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`.
Every number below is copied verbatim from the current receipts named in
each section; no number was re-typed from memory.

Built objects (`docs/receipts/v2/phase3/build-receipt.txt`):
`data_plane/v2/og_xdp_v2.bpf.c` XDP_BUILD_RC=0,
`data_plane/v2/og_tc_egress_v2.bpf.c` TC_BUILD_RC=0,
`tools/og_v2_dataplane/og_v2_test_harness.c` HARNESS_BUILD_RC=0.

## 1. Kernel verifier (real load)

Source: `docs/receipts/v2/phase3/verifier-receipt.txt` and the verbatim log
`docs/receipts/v2/phase3/phase3a-harness-full.log`. Command: the harness run
as root (`wsl -d Ubuntu-24.04 -u root -- <tmp>/og_v2_test_harness --xdp
<tmp>/og_xdp_v2.bpf.o --tc <tmp>/og_tc_egress_v2.bpf.o`); `bpf_object__load
rc=0` for BOTH objects (all programs accepted), kernel 6.18.58.1-microsoft-standard-WSL2.

| program | verified insns | stack proxy bytes | load rc |
|---|---|---|---|
| xdp_og_v2_entry | 38487 | 344 | 0 |
| xdp_og_v2_t05 | 1911 | 40 | 0 |
| xdp_og_v2_tier1 | 394 | 40 | 0 |
| xdp_og_v2_gbdt | 4571 | 136 | 0 |
| xdp_og_v2_mlp | 33191 | 208 | 0 |
| tc_og_v2_egress | 510 | 144 | 0 |

A successful load is itself the kernel stack-limit check: the verifier
rejects any program whose stack use exceeds 512 B, so every row above is
enforced `<= 512 B` by the kernel. The stack column is a **static r10-offset
proxy (max r10 offset)**, NOT the verifier's own stack accounting - the
receipt says so explicitly: "the per-program numbers above are a static
r10-offset proxy, not the verifier's number".

## 2. BPF_PROG_TEST_RUN parity, hot-swap and latency

Source: `docs/receipts/v2/phase3/test-run-parity-receipt.txt` (same harness
invocation as the verifier receipt). Mode: `BPF_PROG_TEST_RUN` on the generic
XDP/TC path under WSL2 - **NOT native-XDP line rate, no Mpps claim** (Rule 9).

Harness result: `== summary: 4940 checks, 0 failures ==` and `HARNESS: PASS`.

Latency (all 7 paths, `repeat=100000`; generic XDP/TC path under WSL2, not
native line rate):

| path | retval | repeat | ns/pkt |
|---|---|---|---|
| entry_cached_drop | 1 | 100000 | 114 |
| entry_cached_pass(amortized) | 2 | 100000 | 189 |
| tier05 | 2 | 100000 | 116 |
| tier1_clear_benign | 2 | 100000 | 77 |
| tier1_to_t2_gbdt_mtd | 2 | 100000 | 619 |
| tier1_to_t2_tinymlp | 2 | 100000 | 2704 |
| tc_egress | 0 | 100000 | 110 |

Hot-swap proof (no reload), verbatim:
```
-- hot swap (no reload) --
   salt 9e3779b9 -> 9e3779ba: key assignment 0 -> 2
   slot flow tier1 score=0 tau_2=3015 prog_id=3
   slot flow tier1 score=0 tau_2=3015 prog_id=4
```

Why these numbers are not comparable to the Phase-2 model-only costs: the
Phase-2 "estimated eBPF ops" are a static instruction-count estimate of the
model arithmetic alone (tree walks / MLP MACs). The `BPF_PROG_TEST_RUN`
numbers above time the whole kernel program execution through the generic
XDP/TC path on constructed packets - skb setup, header parsing, map lookups,
tail calls into the next program, and the test-run harness overhead included
- on WSL2, not a NIC. They measure a different quantity (end-to-end kernel
path time, not model cost) in a different environment (generic path, not
native driver), so they must not be compared with the Phase-2 model-only
estimates or with each other across environments.

## 3. Corrected Phase 2 zero-retrain errata

Source: `docs/receipts/v2/phase2-eval-errata/phase2-errata-rescore.json`
(recorded run metadata: `generated_utc 2026-12-22T11:07:30Z`) and its
console receipt `rescore-receipt.txt`:
```
shards=180/180 row_cap=3200000 effective_cap=3200000 rss_mb=124.7
rows=1021190 train=706659 cal=102310 test=205608
tau_05=-6360 tier1_offload=0.0 (156.9s)
scored (224.0s)
table4 done (281.8s)
table6 done (282.7s)
table7 done (288.9s)
wrote docs/receipts/v2/phase2-eval-errata/phase2-errata-rescore.json (289.0s, rss_mb=1371.0)
checks: tunnel_e2e>=tier05=True short_invariant=True salt!=nomtd=True
RESCORE_RC=0
```
The frozen models were loaded from `control_plane/v2/models/*.bin` (OGM2
weights only, never retrained); the C-reference parity block is 0
mismatches on 64 rows for each of the 10 loaded models. The rescore
reproduces the frozen Phase-2 thresholds exactly: `tau_05` frozen -6360 vs
rescore -6360, `tau_2` frozen 387 vs rescore 387, and the loaded row count
1021190 equals the frozen run.

### Table 4 - 4-point operating curve with strict_tier2

Source: `table4_flow_cascade_and_operating_curve.operating_curve_strict_tier2`.
In `strict_tier2` mode early-only flows are decided only by the shared
Tier-0.5 alarm (tau_05) and Tier-1 leaf classes, so all 3 Tier-2 candidates
share the exact same short-flow decision at each FPR target. Short-flow
recall, quoted per target for all 3 models:

| target cal FPR | tau_05 | og_v2_gbdt_mtd | og_v2_nomtd | tiny_mlp_int8 |
|---|---|---|---|---|
| 0.5pct | -3625 | 0.183696 | 0.183696 | 0.183696 |
| 1.0pct | -5260 | 0.183709 | 0.183709 | 0.183709 |
| 1.5pct | -6360 | 0.189499 | 0.189499 | 0.189499 |
| 2.0pct | -6360 | 0.189499 | 0.189499 | 0.189499 |

(Identical short-flow recall across the 3 Tier-2 models at every target is
the fix: the frozen Phase-2 receipt had 0.630514 / 0.197514 / 0.80048 at
0.5pct for the same three models.)

Headline cascade (`table4_flow_cascade_and_operating_curve.headline_cascade`,
standard non-strict cascade, tau_05=-6360, tau_2=387, Tier-2 model
og_v2_gbdt_mtd): flows 200051, F1 0.810917, recall 0.686632, FPR 0.046571,
short-flow recall 0.666207, clean non-MAWI FPR 0.028157; decision tiers
fallback_any 0.0021, no_decision 0.0052, tier05 0.1641, tier05_short 0.7759,
tier1_fastdrop 0.0375, tier2 0.0153. Per C-I-A family recall: A 0.951326
(n=65805), C 0.47285 (n=69872), I 0.622623 (n=38757).

### Table 6 - modern hard-negative scorecard (og_modern_cia heldout_eval)

Source: `table6_modern_scorecard`. e2e rule:
`cascade: t05 > t05_thr OR mtd > tau_2 OR tier1 CLEAR_ATTACK` with
tau_05=-6360, tau_2=387. The DNS-tunnel block now shows
**tunnel_e2e_rate 0.859903 >= tunnel_tier05_rate 0.859903** (frozen buggy
receipt: tunnel_e2e_rate 0.0 vs tunnel_tier05_rate 0.859903); cdn_dns_e2e_fpr
0.292308 = cdn_dns_tier05_fpr 0.292308; normal_dns_tier05_fpr 0.0.

| scenario | value |
|---|---|
| bulk_exfil_vs_chunked_upload.exfil_e2e_rate | 0.869565 |
| bulk_exfil_vs_chunked_upload.chunked_upload_e2e_fpr | 0.909091 |
| portscan_regimes.fast_recall | 1.0 |
| portscan_regimes.stealth_recall | 0.0 |
| keepalive_survival | 1.0 |
| compound_and_modern_dos.http2_rapid_reset | 0.894737 |
| compound_and_modern_dos.slowloris | 0.782051 |
| compound_and_modern_dos.rudy | 0.933333 |
| compound_and_modern_dos.slowread | 0.9 |
| compound_and_modern_dos.https_c2_beacon | 0.837838 |
| compound_and_modern_dos.keepalive_mimicry | 0.904762 |
| extra_regimes.cred_stuffing_api | 0.977528 |
| extra_regimes.reverse_shell_dump | 0.857143 |
| extra_regimes.syn_ack_udp_flood | 0.969163 |
| extra_regimes.http_sqli_abuse | 0.977011 |
| compound.any_modern_attack_rate | 0.910665 |
| compound.any_modern_benign_fpr | 0.217573 |
| populated_scenarios | 22 |

Tier-1 code distribution over the heldout rows: {0: 186939, 1: 0, 2: 18669}
(legend: 0 = no Tier-1 decision (ESCALATE), 1 = CLEAR_BENIGN, 2 =
CLEAR_ATTACK).

### Table 7 - white-box EoT B2/B4 (corrected, paired statistic)

Source: `table7_eot_salt_aware`. Sample: 600 benign / 600 attack (200 per
C-I-A family), salt `splitmix64(flow_uid_hash) % 3` histogram {0: 425,
1: 389, 2: 386}; statistic `min_of_5` for ALL models, thresholds calibrated
at 1.5% benign FPR on the same min-of-5 statistic with a fresh candidate
set. Columns are ROC-AUC (clean / adv) and detection rate at the calibrated
threshold (det@cal thr).

| budget | model | ROC-AUC clean | ROC-AUC adv | det@cal thr | threshold |
|---|---|---|---|---|---|
| B2 | MTD salt_unaware (24:13:13) | 0.97741 | 0.976733 | 0.88 | -7740 |
| B2 | MTD salt_known | 0.979444 | 0.979467 | 0.881667 | -8122 |
| B2 | NoMTD (1:1:1) | 0.978994 | 0.978656 | 0.881667 | -7739 |
| B2 | Static | 0.960935 | 0.964413 | 0.88 | -5478 |
| B2 | Vanilla | 0.952172 | 0.942332 | 0.88 | -5569 |
| B2 | AdvTrain | 0.928861 | 0.464942 | 0.218333 | -6583 |
| B2 | TinyMLP-int8 | 0.935376 | 0.93416 | 0.876667 | 27 |
| B4 | MTD salt_unaware (24:13:13) | 0.97741 | 0.977271 | 0.88 | -6930 |
| B4 | MTD salt_known | 0.979444 | 0.979278 | 0.88 | -7675 |
| B4 | NoMTD (1:1:1) | 0.978994 | 0.978215 | 0.88 | -7228 |
| B4 | Static | 0.960935 | 0.962374 | 0.878333 | -5478 |
| B4 | Vanilla | 0.952172 | 0.938668 | 0.88 | -5569 |
| B4 | AdvTrain | 0.928861 | 0.473719 | 0.213333 | -6583 |
| B4 | TinyMLP-int8 | 0.935376 | 0.918586 | 0.875 | 23 |

(det@cal thr column: MTD salt_unaware B2 0.88 / B4 0.88; salt_known B2
0.881667 / B4 0.88; NoMTD B2 0.881667 / B4 0.88; Static B2 0.88 / B4
0.878333; Vanilla B2 0.88 / B4 0.88; AdvTrain B2 0.218333 / B4 0.213333;
TinyMLP-int8 B2 0.876667 / B4 0.875.)

`salt_unaware != NoMTD` (the per-flow secret salt is real, no longer
mathematically identical to the equal-weight mean): B2 clean 0.97741 vs
0.978994, B2 adv 0.976733 vs 0.978656; B4 clean 0.97741 vs 0.978994, B4 adv
0.977271 vs 0.978215. The receipt's consistency check records
`table7_salt_unaware_differs_from_nomtd: differs=true,
salt_unaware_roc_auc_clean=0.97741, nomtd_roc_auc_clean=0.978994,
salt_unaware_roc_auc_adv=0.977271, nomtd_roc_auc_adv=0.978215`.

## 4. Honesty Lists

### Verified (backed by the receipts above)
- Both v2 BPF objects and the harness build with rc=0 (build-receipt.txt).
- `bpf_object__load rc=0` for both objects on kernel
  6.18.58.1-microsoft-standard-WSL2; verified insns 38487/1911/394/4571/
  33191/510 for entry/t05/tier1/gbdt/mlp/tc_egress (verifier-receipt.txt).
- Harness: 4940 checks, 0 failures; BPF_PROG_TEST_RUN parity and the
  hot-swap lines (test-run-parity-receipt.txt, phase3a-harness-full.log).
- Frozen-model rescore (zero retraining): OGM2 `.bin` models parsed with
  byte-exact GBDT round trip and 0/64 C-parity mismatches per model;
  full-corpus row count 1021190 and tau_05=-6360 / tau_2=387 reproduce the
  frozen Phase-2 run exactly (phase2-errata-rescore.json, rescore-receipt.txt).
- Non-regression gate (nonregression-receipt.txt): pytest
  tests/v2/test_phase3_bpf.py 5 passed, 3 skipped; test_phase1_pipeline.py
  19 passed, 0 failed; test_phase0_parity.py 9 passed, 0 failed (rows=507,
  features_compared=15210, mismatches=0); ABI hash checks PASS; cross-layer
  audit 10/10 checks passed.

### Unverified-or-Mock
- The stack column in Section 1 is a static r10-offset proxy, not the
  verifier's stack accounting; only the successful load enforces <= 512 B.
- All ns/pkt numbers are BPF_PROG_TEST_RUN on the generic XDP/TC path under
  WSL2 with constructed packets - not native-XDP, not hardware, not a NIC.
  On that same path TinyMLP-int8 costs 2704 ns/pkt vs 619 ns/pkt for the
  GBDT-MTD path (~4.4x, 2704/619), which matters for the winner trade-off
  even though neither is a line-rate number.
- The rescore's Tier-1 offload replay is 0.0 vs 0.2479 in the frozen Phase-2
  receipt (the `.bin` stores weights only, so leaf views are recalibrated
  from the frozen tree + cal split); the errata cascade is therefore
  indicative for Tier-1-mediated decisions.
- AdvTrain-Depth6 remains brittle under the physical EoT operator (adv
  ROC-AUC 0.464942 at B2 / 0.473719 at B4) despite a high clean ROC-AUC
  (0.928861): this is model-intrinsic and no retraining was done.
- The `full_pipeline_500k` wall-clock case fails at 16.97 s vs its 15 s
  budget on this loaded WSL instance even with HEAD code (HEAD reproduces
  17.20 s; the same code measured 5.8-6.5 s during Phase 2M-2) - a
  machine-load-dependent timing assertion, not a correctness property.

### Not-done-or-Blocked
- No native-NIC XDP hardware, no line-rate and no Mpps claim; everything is
  BPF_PROG_TEST_RUN on WSL2 (Rule 9).
- The XGBoost teacher backend is unavailable in this environment (teacher is
  LightGBM + sklearn HistGB only).
- The 3 root/CAP_BPF-gated kernel tests in tests/v2/test_phase3_bpf.py are
  skipped in the non-root pytest run; the kernel harness itself is run as
  root in test-run-parity-receipt.txt.
- Live NetNS/XDP testbed execution and Git commits stay with the primary
  agent; this worker never runs or commits them.

OG-WORK-IMPL-B: DONE
