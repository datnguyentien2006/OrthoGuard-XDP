# OrthoGuard-XDP

A Linux eBPF/XDP **Cascaded Cost-Aware Mixture-of-Experts** defense system
(Fast-Path Inline Filter + Slow-Path Hardened Experts) against live
problem-space adversarial evasion, infrastructure DoS, and noisy
continual-learning poisoning. Target: a top Networking/Security venue
(e.g. IEEE INFOCOM / EuroS&P / RAID) plus a reproducible GitHub artifact —
an aspiration, not a result claimed here.

> **Phase 2 executed; Phase 3 not started.** Phase 0 governance, Phase 0.5
> WSL2 prerequisite setup, Phase 1 (`Vanilla-XDP` baseline, RQ1 Exp 1A–1E),
> and Phase 2 (OrthoGuard-XDP two-tier data plane, lock-free bidirectional
> middlebox, infrastructure self-defense verification Tests 2A–2F) are on
> disk with receipts. All live runs are **WSL2 with generic/SKB XDP on
> `veth`** — no native-XDP or line-rate claim is made (Standing Rule 9).
> Design and evidence discipline:
> [`docs/project-memory.md`](docs/project-memory.md).

## Repository structure

```
.opencode/                      project multi-agent config (auto-loaded rules)
  opencode.json                 instructions: rules/qa-loop.md + rules/og-workers.md
  rules/{qa-loop,og-workers}.md mandatory QA loop; disjoint-worker + kernel/build/git locks
  agents/                       og-work-research, og-work-impl-a (Track A),
                                og-work-impl-b (Track B), og-qa-code, og-qa-audit
                                (all mode: subagent, model opencode/muse-ember-1.1-free#max)
data_plane/                     Track A: common_defs.h, og_common.h,
                                vanilla_xdp.bpf.c, xdp_pass_noop.bpf.c,
                                orthoguard_tier1.bpf.c, orthoguard_tier2.bpf.c,
                                orthoguard_lan_rx.bpf.c, og_loader.c,
                                c_tree_eval.c, c_og_eval.c
Makefile                        root build: 5 BPF objects (clang -target bpf
                                -Wall -Werror), og_loader (gcc -Wall -Wextra
                                -Werror -lbpf -lelf -lz), c_tree_eval and
                                c_og_eval (gcc -Wall -Wextra -Werror)
testbed/                        Track B: setup/teardown scripts (og_att/og_mid/og_vic),
                                nginx_victim.conf, tls_c2_server.py
attack_engine/                  Track B live agents: benign_traffic.py (+victim probe),
                                attack_slowloris.py, attack_http_flood.py,
                                attack_tls_c2.py, attack_lru_eviction.py
control_plane/                  Track B: train_vanilla.py, test_quantization_parity.py,
                                test_phase2_dataplane.py (Phase 2 parity unit test)
experiments/run_rq1_collapse.py Track B RQ1 orchestrator (primary/root execution only)
experiments/run_phase2_verify.py Track B Phase 2 verification suite 2A-2F (primary/root only)
scripts/env_probe.sh            read-only host probe (Phase 0)
docs/project-memory.md          canonical architecture + 9 Anti-Paperware Standing Rules
docs/receipts/                  evidence receipts (see below)
```

Build outputs (`data_plane/*.bpf.o` (5 objects), `data_plane/og_loader`,
`data_plane/c_tree_eval`, `data_plane/c_og_eval`) are git-ignored and
regenerable via `make all`.
Phase 1 runtime intermediates live outside the repo under `/tmp/og_rq1/`
and `/tmp/og_testbed/`; only the two RQ1 receipts are committed evidence.

## Evidence & regeneration

| Receipt | Contents |
|---|---|
| `docs/receipts/phase0-env-probe.txt` | Phase 0 raw host probe (WSL2 Ubuntu 24.04.5, kernel `6.18.58.1-microsoft-standard-WSL2`) |
| `docs/receipts/phase0-config-checks.txt` | Phase 0 config/file checks (JSON parse, `bash -n`, 5-agent registry) |
| `docs/receipts/phase0.5-setup-check.txt` | Phase 0.5 setup: apt simulation (`0 to remove`), root bridge, installed versions, venv packages |
| `docs/receipts/phase1-rq1-collapse.json` | Phase 1 RQ1 full structured receipt (all sessions, agents, probes, dumps counters, bench, teardown verification) |
| `docs/receipts/phase1-rq1-summary.txt` | Phase 1 human-readable RQ1 summary + metric definitions + Rule 9 disclaimer |
| `docs/receipts/phase1-build-check.txt` | Raw `make clean && make all` output (exact compile/link commands) |
| `docs/receipts/phase1-testbed-precheck.txt` | Pre-RQ1 testbed check: setup, `.2` vs `.3` curl/tc shaping delta, teardown run twice |
| `docs/receipts/phase2-build-check.txt` | Phase 2 raw `make clean && make all` output |
| `docs/receipts/phase2-dataplane-verify.json` | Phase 2 full structured receipt (Tests 2A–2F benches, counters, dumps-derived fields, teardown) |
| `docs/receipts/phase2-dataplane-summary.txt` | Phase 2 human-readable summary + definitions + Rule 9 disclaimer |
| `docs/receipts/phase2-parity-check.txt` | Phase 2 unit parity test output (500 rows vs `c_og_eval` + empty-field rejection) |

From the Phase 0.5 receipt: clang/LLVM 18.1.3, libbpf 1.3.0
(`pkg-config`), `/usr/include/bpf/bpf_helpers.h`, nginx 1.24.0, ethtool 6.7,
tcpdump 4.99.4 are installed; the Python venv
`/home/usertiendat/.venvs/orthoguard` contains numpy 2.5.5, scikit-learn
1.10.0, scipy 1.18.1, matplotlib 3.11.2, requests 2.34.2. The privileged
bridge `wsl -d Ubuntu-24.04 -u root -- ...` returns `uid=0(root)`;
normal-user `sudo -n` still fails. No `bpftool` is required anywhere:
`og_loader` uses libbpf 1.3 directly. Still missing (Phase 0.5 receipt):
`bpftool`, `wrk`, `hey`, `perf`, system-python ML packages, `scapy`, `bcc`,
`pdflatex`/`latexmk`.

Regenerate RQ1 (in WSL2, from repo root, as root):

```sh
make clean && make all
wsl -d Ubuntu-24.04 -u root -- bash -lc \
  'cd /mnt/c/OrthoGuard-XDP && /home/usertiendat/.venvs/orthoguard/bin/python experiments/run_rq1_collapse.py'
```

(The orchestrator runs testbed setup/teardown itself, attaches XDP in
`og_mid`, and always tears down in `finally`; see the summary receipt’s
teardown-verification section.)

## Phase 1 RQ1 results (from `docs/receipts/phase1-rq1-summary.txt`)

Environment for every number below: WSL2, `veth`/NetNS, SKB/generic XDP on
`og_mid:veth_wan`, unidirectional attacker→victim flow tracking.
Definitions (final-dump verdict rates, ASR per attack type, F1 pool) are in
the receipt’s Definitions section.

- **Quantization parity:** 1424 held-out rows, **0 mismatches (100.0000%)**
  between the Python integer evaluator and `c_tree_eval`.
  Model: depth 5, 17 nodes; train rows benign 1841 / attack 528.
- **Clean traffic (Exp 1A, enforced):** Normal (`10.10.1.2`) clean FPR
  **0.0000** (0/1499 dumped flows), packet drop rate 0.0001, HTTP completion
  1.0000 (median 1.56 ms, p95 4.19 ms). Hard-Negative 3G (`10.10.1.3` via
  `tc netem` 120 ms ±40 ms, 3% loss) FPR **0.0000** (0/235), drop rate 0,
  completion 1.0000 (median 282.67 ms, p95 905.81 ms).
- **No defense vs Vanilla-XDP baseline (Exp 1B):**
  - Slowloris: no-defense final-verdict detection 0.7333, victim probe
    success 1.0000 with nginx active-connections max 111 (110 held
    connections at <128 capacity). Enforced: final detection 0.0000
    **with 990 dropped packets and 110 agent send errors** — verdicts are
    re-evaluated per packet (not latched), so retransmission-shifted
    features end benign in the final dump (see Honesty Lists).
  - HTTP Flood: no-defense detection 0.7619, 93,699/93,699 responses.
    Enforced baseline: detection 0.2857, responses 2,630/2,642 sent
    (volume collapse from 93,699 under drop-induced timeouts), 168 drops.
  - TLS C2: no-defense detection 0.8793 (0.9935 on port 9443),
    victim-confirmed delivery 312/312. Enforced baseline: detection
    0.0341 (0.0484 on 9443), delivery 113/125 (ASR 0.904), 131 drops.
- **Live evasive attacks (Exp 1C, enforced):**
  - Slowloris evasive: detection 0.0000, F1 0.0000, ASR 0.0000 by the
    probe-success definition (probe success stayed 1.0000; nginx active
    max 111 — connections were held during the session).
  - HTTP Flood evasive: detection 0.2857, F1 0.4444, ASR 0.9955
    (2,664/2,676 responses completed), probe success 1.0000.
  - TLS C2 evasive: detection 0.0000, F1 0.0000, **ASR 1.0000**
    (victim-confirmed 174/174 beacons, 0 dropped packets) — complete
    evasion of the trained Vanilla-XDP model in this run.
- **LRU eviction pressure (Exp 1D, concurrent Slowloris + TLS C2):**
  63,649 attempts (42,682 SYNs sent), 37,840 distinct client tuples,
  70,043 flow creates against the 2048-entry map, 46,226 drops.
  Detection by destination port: 8080 = 0.5255, 8443 = 0.6221,
  9443 = 0.0848. Victim impact: probe success fell to **0.5000**
  (median 2.19 ms, nginx active max 113) and victim-confirmed C2
  deliveries fell to 4 in the session window.
- **Kernel micro-benchmark (Exp 1E, `bpf_prog_test_run_opts`, 100,000
  repeats):** Vanilla-XDP (model loaded) kernel duration **49 ns/packet**,
  wall-clock 403 ns/packet; `xdp_pass_noop` kernel **6 ns/packet**, wall
  512 ns/packet (wall includes test-run syscall overhead and is noisy —
  kernel duration is the prog-execution measure). Verifier processed
  **1044 insns** (vanilla) vs 2 (noop); jited 2074 vs 27 bytes;
  xlated 3528 vs 16 bytes.
- **Teardown verification:** recorded testbed pids all dead, 0 remaining
  `og_*` namespaces, no `/sys/fs/bpf/og_phase1`, 0 C2 processes, 0 host
  listeners on testbed ports.

## Phase 2 systems verification (Tests 2A-2F)

All numbers from `docs/receipts/phase2-dataplane-summary.txt` / `.json`
(WSL2, veth/NetNS, SKB XDP on `og_mid:veth_wan` + `veth_lan`). Phase 2
live tests use deterministic test models generated by
`control_plane/test_phase2_dataplane.py`, not trained models.

- **Unit parity:** 500 synthetic 18-feature rows, **0 mismatches
  (100.0%)** Python mirror vs `c_og_eval` (tier1 classes {0:191, 1:39,
  2:270}, tier2 classes {0:419, 1:81}, disagreement 153); empty-field
  model row rejected by `og_loader` (rc=1) — `phase2-parity-check.txt`.
- **2A bench (median/IQR kernel ns/pkt, 5 trials x 100000):** noop 8/0,
  Vanilla-XDP (deterministic test model) 50/4, OrthoGuard Tier-1
  fast-path 50/0 (tier2_execs median 0, tier1_fast_pass 100000),
  Tier-1->Tier-2 slow-path 115/4 (tier2_execs median 99998);
  `tier2_gt_tier1 = True`. Wall medians 284/272/279/376 ns (syscall
  overhead included; kernel duration is the prog measure). Verifier:
  tier1 3238 insns (jited 6445 B, xlated 10568 B), tier2 5693 insns
  (7110 / 12144 B), lan_rx 255 insns (873 / 1456 B).
- **2B bidirectional features:** `bidirectional_mode=1`: srv_pkts>0 on
  1613/1654 dumped flows (max 35), asym>0 on 1654, lan_reply_updates
  199842. `bidirectional_mode=0`: srv_pkts/asym zero on all 1372 flows
  (lan_rx still counts replies; tier1 zeroes features 15-17).
- **2C admission + suspect survival:** OG tracked 20/20 survived
  (**rate 1.0000**, tracked_from=suspect), admission_syn_filtered
  delta 6109, flow_creates delta 40206 (37,593 distinct eviction
  tuples in 15 s). Vanilla tracked 20, survived **0** (rate 0.0000),
  flow_creates delta 40437 (37,655 distinct tuples). Tracked-flow
  protection in OG comes from suspect-map isolation; the 4096-bucket
  CMS saturates under ~38k insertions (see Honesty Lists).
- **2D ringbuf flood immunity:** emitted 32 (bound 532 =
  16+100*5+16), rate_limited 0, cooldown_suppressed 25829 (ratio
  807.156), reserve_failed 0, consumer events 32; flood forwarded
  cleanly (28253/28253 responses, 0 errors, force_tier2 enforced-off
  forwarding with ringbuf on).
- **2E salt rotation:** 12 held connections, expert_changed_count 0,
  holder_success 12/12 across 5 salt rotations; new-flow expert union
  [0,1,2] (per-epoch new flows 1321-1854 (true per-epoch snapshot counts),
  distributions near-uniform).
- **2F calibrated slowloris (honest negative):** conns=200 (test
  deviation from spec 145 — see Honesty Lists) opened 200/200, but
  nginx held at active_max 119 (<128 capacity; excess not held by the
  worker) and mass-expired at the ~12 s client_header_timeout, so
  probe success stayed **1.0000** (`below_030 = False`, median
  0.5472 ms). No saturation claim is made from 2F.
- **Teardown verification:** recorded pids all dead, 0 `og_*` netns,
  no `/sys/fs/bpf/og_phase1`, 0 C2 procs, 0 host testbed-port listeners.

Documented implementation deviations (also in code comments): CMS map
values are `__u32` (BPF atomics require 32/64-bit; 60000 cap preserves
counter range); `tail_call_failures` post-call increment removed
(verifier poisons R0/registers after `bpf_tail_call` — evidence in QA
iteration log; failure falls through to XDP_PASS, prog_array is wired
before attach); Tier-2 test trees have 10 node levels (9 edges, leaves
at visit 10) inside the 10-visit bound.

## Honesty Lists

### Verified

- Phase 0/0.5 governance, toolchain installation (simulate `0 to remove`,
  root bridge `uid=0(root)`), and venv contents — backed by
  `phase0.5-setup-check.txt`; Phase 0 probe/config claims backed by
  `phase0-env-probe.txt` / `phase0-config-checks.txt` (historical host
  state at Phase 0; superseded tool statuses are in the 0.5 receipt).
- `make clean && make all` builds all 5 BPF objects (clang `-Wall -Werror`)
  and all 3 userspace binaries (gcc `-Wall -Wextra -Werror`; `og_loader`
  additionally `-lbpf -lelf -lz`) with no warnings — raw outputs in
  `docs/receipts/phase1-build-check.txt` (Phase 1 era) and
  `docs/receipts/phase2-build-check.txt` (current); the Phase 1 receipt’s
  `status = success`
  attach/bench sections (verifier 1044 insns, jited/xlated sizes) are the
  on-disk proof the loader loaded and attached the program in `og_mid`.
- Testbed setup/connectivity/shaping were verified live before RQ1
  (`docs/receipts/phase1-testbed-precheck.txt`): `10.10.1.2` curls
  0.000195–0.000296 s with the netem counter still `Sent 0 bytes`;
  `10.10.1.3` curls 0.202538–0.280949 s with netem `Sent 1245 bytes
  15 pkt` afterwards; teardown run twice in the same receipt leaves
  0 `og_*` namespaces and no `/sys/fs/bpf/og_phase1` both times.
  Setup uses an all-zero prio priomap with the `10.10.1.3/32` u32 filter
  into the netem band, and teardown matches namespaces via an
  awk/grep-x helper (see `testbed/setup_testbed.sh` /
  `testbed/teardown_testbed.sh`).
- Every Phase 1 number above is copied from
  `phase1-rq1-summary.txt` / `phase1-rq1-collapse.json`
  (`status = success`); parity 1424 rows / 0 mismatches; teardown
  verification all-zero in the same receipt.
- Phase 2 build is warning-clean (`phase2-build-check.txt`); unit parity
  is 500 rows / 0 mismatches with empty-field `og_loader` rejection
  (`phase2-parity-check.txt`); every Test 2A–2F number above matches
  `phase2-dataplane-summary.txt` / `.json` (status = success),
  including 2B srv/asym, 2C survival 1.0000 (OG) vs 0.0000 (Vanilla),
  2D emitted 32 within bound 532, 2E expert_changed 0 with holder
  12/12, and 2F probe_success 1.0000 / below_030 False as measured.
- Vanilla-XDP and OrthoGuard now expose latched lifetime counters
  (`unique_flows_eval`, `unique_flows_flagged`, `flow_flag_latched`);
  Phase 1 receipt detection definitions remain as recorded there.

### Unverified-or-Mock

- Detection rates are **final-dump verdict fractions** with per-packet,
  unlatched tree evaluation: enforced-baseline Slowloris shows final
  detection 0.0000 despite 990 dropped packets / 110 send errors, because
  drop-induced retransmissions shift features before the final dump.
  Drop counters and agent metrics in the receipt must be read alongside.
- Exp 1A clean FPR denominators are **dump-resident flows** (Normal:
  1,499 dumped of 37,211 created under LRU churn; 3G: 235 of 235).
- Slowloris at 110 connections did not degrade the victim probe in
  Exp 1B/1C (probe success 1.0000, sub-ms medians) — impact is visible
  only as held nginx connections (active max 111 of 128 capacity);
  probe degradation appears in Exp 1D combined pressure (0.5000).
- Evasive HTTP Flood ASR (0.9955) is a completion ratio under enforced
  timeouts (2,676 sent vs 93,699 undefended baseline sent); read it with
  the agent’s sent/completed counts in the receipt, not as a throughput
  claim. Bench wall-clock ns/packet includes syscall overhead (noop wall
  exceeded vanilla wall in the final run); use kernel duration for
  prog-cost comparisons.
- All Phase 1 results are WSL2 + `veth` + SKB/generic XDP,
  unidirectional (attacker→victim) tracking on `og_mid:veth_wan`.
  No native-XDP, Mpps, or line-rate claim is made or implied.
- Phase 1 session flow CSVs/model live under `/tmp/og_rq1/` at runtime
  (not committed); the committed evidence is the JSON/text receipts,
  which embed the derived counts and agent/probe metrics.
- Phase 2 live tests use **deterministic test models**, not trained
  models (training/evaluation of Tier-1/Tier-2 on live captures is
  Phase 3+ work). The 2A Vanilla bench likewise uses the generated
  vanilla test model (the Phase 1 trained model lived in `/tmp`,
  wiped across WSL restarts), labelled as such in the receipt.
- 2C admission filtering is partial at scale: with 4096 CMS buckets
  per row, ~38k eviction insertions saturate buckets (6109 filtered
  of 51870 OG attempts; flow_creates delta still 40206). Tracked-flow
  survival (1.0000) is attributable to suspect-map isolation, not to
  admission alone. 2F is a genuine negative: 200-conn baseline
  slowloris held only ~119 nginx connections (<128) and expired at
  the ~12 s header timeout, so the probe never starved (1.0000);
  Phase 3 slowloris design must rotate fresh connections or otherwise
  sustain saturation rather than assume conns>128 suffices.
- `tail_call_failures` reads 0 by construction: the verifier poisons
  registers after `bpf_tail_call` on this kernel (R0 !read_ok at the
  ret test), so the post-call increment was removed; a tail-call
  failure falls through to XDP_PASS. CMS values are `__u32` (BPF
  atomics are 32/64-bit only; 60000 cap preserved).

### Not-done-or-Blocked

- Phase 3+ (trained Tier-1/Tier-2 models on live captures, EoT adaptive
  attacker against flow-sticky MTD, continual-learning poisoning with
  label-noise sweeps and canary rollback, bidirectional enforcement
  evaluation): **not started**. Phase 2 verified the data-plane mechanisms
  with deterministic test models only.
- Still missing on this host (per Phase 0.5 receipt): `bpftool` (not
  required by design), `wrk`/`hey` load generators, `perf`, `scapy`,
  `bcc`, LaTeX toolchain. Phase 1 agents therefore use stdlib socket code
  and the venv’s scikit-learn only.
- Native-XDP hardware receipts (e.g. CloudLab bare metal) for any
  line-rate claim: **not done** — blocked on hardware availability, not
  on this WSL2 host.
- Host nginx service note: the distro’s systemd nginx (port 80, host
  netns) auto-starts when enabled across WSL restarts; it is unrelated
  to the isolated testbed nginx (own netns/ports/config under
  `/tmp/og_testbed/`) and is never counted as a testbed process.
