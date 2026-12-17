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
