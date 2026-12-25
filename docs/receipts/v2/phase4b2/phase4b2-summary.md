# Phase 4B-2 — Live red-team on the shipped bundle + guard/leaf fixes (v2)

Branch `v2-next`, on top of `efa920a` (Phase 4B-1). Zero retraining: OGM2
weights byte-exact at load (see `recalibration.json`, "weights" field).
All gate numbers below come from the receipts in this directory;
earlier-run history (runs 1–4) is session history — see the Honesty
list (run-3/run-4 logs retained here; run-1/run-2 logs were lost with
a WSL restart).

## What changed

- `control_plane/v2/distill/students.py`,
  `scripts/v2_rescore_frozen_phase2.py`: guard direction is now
  `tau = max(tau_clean, guard_floor)` (the modern-cal guard can only
  RAISE tau, never lower it) — including the no-specs rescore fallback,
  which now routes through the same guarded calibration and the same
  Tier-1 cal cohort (`clean stage-3/4 | modern benign`) as the rebuild
  path; `recalibrate_and_export` rebuilds the
  `tier1_eps05` views from the frozen tree over cal rows so a
  CLEAR_ATTACK leaf colliding with EITHER clean public cal benign or
  modern cal benign is demoted to ESCALATE.
- `common/og_models_v2_exported.h`,
  `control_plane/v2/models/og_models_v2_specs.json`: re-export at the
  recalibrated operating point `tau_05=2384, tau_2=558, tau_2_mlp=599`
  (header sha256 `c107ff5e…`, specs sha256 `68fe9ef4…`, before/after
  hashes in `recalibration.json`).
- `tools/og_v2_dataplane/og_v2_ctl.c`: new `attach --no-tc-egress`
  (Rule-3 RX-only ablation; no clsact qdisc created) and `detach`
  tolerates an instance attached without TC.
- `tests/v2/test_phase4b2_live_redteam.py` (new): R1–R7 live NetNS
  red-team, unpatched shipped bundle only, thresholds parsed from the
  exported header and asserted against the live pinned bundle before
  and after every scenario.
- `tests/v2/test_phase2_distill.py`: updated for the guard/leaf rules.

## Recalibration receipt (`recalibration.json`, `rescore-run.log`)

- Cohorts: clean stage-1/2 benign 12149, clean stage-3/4 benign 117,
  modern cal benign 304; `guard_q=0.985`, `target_fpr=0.015`.
- Guard floors (max rule, tie-safe, same score grid):
  t05 floor −2965 (inactive, tau_clean 2384), tier-2 GBDT floor −5971
  (inactive, 558), MLP floor 117 (inactive, 599). All three
  `guard_active=false`; `modern_fpr_at_tau=0.0` for all three.
- Clean FPR at tau: 0.002963 (t05), 0.008547 (tier-2 GBDT and MLP).
- Tier-1 views: 4 CLEAR_ATTACK leaves before → 3 after, 1 demoted
  (16 clean public collision rows, 0 modern collisions). Remaining
  CLEAR_ATTACK leaves are 23/29/39; `clear_attack_benign_fpr=0.0`.

## Live red-team (R1–R7) — `live-redteam-run.log`, `live-redteam-metrics.json`

Final verdict from run 5 below (`live-redteam-run.log`). Earlier runs
this phase are session history (details in the Honesty list): a
30-request-floor FAIL and a bpffs SKIP whose logs were lost with a WSL
restart, a retained run-3 FAIL (`live-redteam-run3.log`: the then-hard
`stage_tier2_gbdt_delta > 0` assertion — the structural gray-band
finding below, which is why the assertion is now band-conditional),
and a retained run-4 PASS (`live-redteam-run4.log`) before the
`og-qa-code` findings were fixed. Verdict:
**2 passed, 0 skipped, 0 failed** (`test_phase4b2_live_redteam`,
`test_phase4b2_provenance`).

- R1 benign: keep-alive cut at the 12th request (11 ok, 1 failed,
  ~1.2 s in) — the same Tier-1 benign cut Phase 4A S1 documented and
  budgeted (`../phase4b1/s1-tau05-never-diagnostic.log` proves Tier-0.5
  was not the blocker); the same 11-ok/1-failed cut appears in the
  retained run-4 log (session history for runs 1–3). Upload
  sent all 96 rows but its final liveness ping timed out (1 failed).
  Budget: 13 requests, 2 failed ≤ budget 2; packet block rate 0.208333
  (15/72); CDN DNS 24/24 sent, 0 blocked. Stage deltas: tier05=26,
  tier1=2, tier2=0, tailcall_fail=0.
- R2 availability: 64/64 short conns, 128 UDP flood datagrams,
  Slowloris 4 conns / 64 drips / 0 errors; server process alive and the
  liveness ping answered; verdict_block=204, stage_tier05=70.
- R3 confidentiality/Rule-3: DNS tunnel vs CDN 0 blocked in both (24
  queries each; no live differentiation at this operating point);
  exfil generator completed 64 rows / 17014 bytes in BOTH modes, 9 vs 9
  packets blocked, TC egress companion 10 vs 0 egress packets (the
  ablation moved the plumbing, not the outcome — recorded, not claimed).
- R4 integrity: 41-port scan (40 refused + open server port last),
  41 flows created, 1 live drop, stage_tier05=1.
- R5 perturbation + rotation: 1 salt rotation (0x3c6ef372 applied,
  reload=false), 0 reloads; keep-alive during rotation 11 ok + 1 failed
  (≤ budget 2); perturbed traffic (padding + jitter + chaff) block rate
  0.633333 static vs 0.868852 rotated — the perturbation did NOT evade.
- R6 engine swap: live pinned-bundle slot readback 2 → 3 (mlp) → 2
  (gbdt), engine history [mlp, gbdt], 0 reloads.
- R7 teardown: clean, no og_v2 NetNS, zero /sys/fs/bpf/og_v2* pins,
  tailcall_fail delta 0 in every scenario.

## Headline red-team finding: Tier-2 is unreachable at the shipped point

The kernel Tier-1 program blocks directly above
`tau_2 + OG_V2_T1_GRAY_MARGIN` (= 686) and passes below `tau_2 − 128`
(= 430); only scores INSIDE [430, 686] tail-call the active Tier-2
engine. The shipped frozen tree has 16 distinct leaf scores — benign
side ≤ −1029, attack side ≥ 1089 — so **no leaf score lies in the band
and neither Tier-2 engine (GBDT-MTD experts, TinyMLP) can run live at
tau_2=558**. Measured stage_tier2_gbdt/mlp deltas were 0 in every
scenario, and the suite now asserts exactly that (band computed from
the shipped `tier1_eps05.bin`, assertion flips if a future operating
point puts a leaf score inside the band). MTD expert assignment is
consequently inert in the live path today; Tier-2 remains reachable
only with a forced/patched tau (C harness, phase-3B) or after moving
tau_2 within ±128 of a leaf score (an FPR decision, not taken here).

## Gates (all re-run after the final edit; receipts in this directory)

| Gate | Result | Receipt |
| --- | --- | --- |
| `tests/v2/test_phase4b2_live_redteam.py` | 2 passed, 0 failed | `live-redteam-run.log`, `live-redteam-metrics.json` |
| `tests/v2/test_phase4a_shipped_netns.py` (nonregression) | 2 passed, 0 failed | `phase4a-nonregression-run.log` |
| `tests/v2/test_phase2_distill.py` | 32 passed, 0 failed | `phase2-distill-run.log` |
| BPF test harness (rebuilt from the current header, verifier + TEST_RUN parity + bench) | 4942 checks, 0 failures | `bpf-harness-run-20261225.txt` (Dec-25 rebuild run), `bpf-harness-receipt.txt` (Dec-24 run), `bpf-harness-build-receipt.txt` (build provenance) |
| Recalibration + rescore | thresholds 2384/558/599, hashes recorded | `recalibration.json`, `recalibration-run.log`, `rescore-run.log`, `phase2-errata-rescore.json` |

Harness rebuild + run (both receipts on disk): the Dec-25 rebuild is
compile-provenance in `bpf-harness-build-receipt.txt` (exact gcc command,
`rc=0`, `-Werror`, gcc 13.3.0, WSL2 kernel, header sha256
`c107ff5e…`):
`gcc -O2 -std=gnu11 -Wall -Wextra -Werror -I common -I data_plane/v2
tools/og_v2_dataplane/og_v2_test_harness.c -o /tmp/og_4b2_harness
-lbpf -lelf -lz`.
The rebuilt binary was then RUN on 2026-12-25 with argv
`/tmp/og_4b2_harness --xdp data_plane/v2/og_xdp_v2.bpf.o
--tc data_plane/v2/og_tc_egress_v2.bpf.o --bench-repeat 100000`
(`rc=0`, 4942 checks, 0 failures) — full output in
`bpf-harness-run-20261225.txt`. The earlier Dec-24 run against the
identical header sha256 is retained as `bpf-harness-receipt.txt`.
The BPF objects and `og_v2_ctl` are the Dec-24 builds against this same
header (the live suite asserts the pinned bundle equals the shipped
header values before and after every scenario; the harness inventory is
28764 bytes = `OG_EXPORTED_TOTAL_BYTES`).

## Honesty list

Verified (command run, output on disk):
- Everything in the gates table above, on 2026-12-24/25 in WSL2 (the
  live gates run as root per the P3B preflight policy; the uid itself
  is not recorded in the receipts).
- Live bundle readback equals `OG_EXPORTED_TAU_*` in every scenario
  (in `live-redteam-metrics.json`, `bundle_before`/`bundle_after`).
- Tier-2 gray band [430, 686] and the 16 leaf scores
  (`live-redteam-metrics.json` → `r5/r6 tier2_escalation_band`).

Unverified-or-Mock:
- Session history with no receipt in this directory: live runs 1–2
  (a hard 30-request keep-alive floor FAIL contradicting the Phase-4A
  budget protocol, then a `/sys/fs/bpf`-unmounted SKIP after a WSL
  restart) — both logs were lost with the restart; a separate
  lost-log attempt then hit a `_window()` 1-tuple `ValueError` (suite
  bug, fixed). Run 3's retained log (`live-redteam-run3.log`) shows
  the actual run-3 failure: the then-hard Tier-2 assertion
  (`stage_tier2_gbdt_delta=0` under perturbation + rotation), and
  run 4 (PASS) is retained (`live-redteam-run4.log`). The `og-qa-code`
  rounds (9 minors, then 1 minor, then PASS) and the `/sys/fs/bpf`
  remounts after restarts are likewise session history, not receipts.
- `tc_action_dropped` counts in R3 are `None`: the helper could not
  read them in this environment and the ctl has no dump-flows
  subcommand; per-flow f28/f29 dumps are null for the same reason.
- WSL2 veth generic-XDP only: no native-XDP, Mpps or latency claim
  (project-memory Rules 7 and 9).

Not-done-or-Blocked:
- No retraining, no Kaggle, no threshold move into the Tier-2 band
  (decision left to the operator; see the headline finding).
