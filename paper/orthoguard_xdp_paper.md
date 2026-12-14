# OrthoGuard-XDP: A Cascaded Cost-Aware Mixture-of-Experts Defense at the XDP Ingress Point with Guarded Continual Adaptation

Anonymous Authors

> Environment note: all live results reported here were obtained under WSL2 using veth/NetNS with SKB/generic XDP (and TC on the victim interface); no line-rate or native-XDP claim is made from these results. Every metric below is copied from a named receipt under `docs/receipts/`.

## Abstract

In-network machine-learning filters must decide under three simultaneous pressures: a bounded eBPF verifier budget, an attacker who adapts traffic in the problem space while preserving attack impact, and infrastructure attacks directed at the defense itself (flow-table eviction, control-plane starvation, poisoned updates). OrthoGuard-XDP is a two-tier cascaded cost-aware mixture-of-experts system implemented with Linux eBPF/XDP. A Layer-0 admission path (stateless SYN handling, unsolicited-ACK filtering, subnet rate limiting, and a Count-Min Sketch gate) protects flow state before any learned decision. A sliding-window EWMA feature engine feeds a one-sided robust Tier-1 tree that fast-passes or fast-drops only high-purity leaves and escalates everything else to three Tier-2 experts over disjoint feature subsets with flow-sticky moving-target assignment. Tiered mitigation separates hard drops, active TCP RST teardown, and soft rate limiting (the latter being the only sanctioned action against the TLS port 8443). A guarded continual-learning loop---victim-telemetry oracle, confidence gating, golden-set canary rollback, circuit breaker, and paced shadow hot-swap---adapts the model live. On held-out real-PCAP flows the final evaluated run is dominated by short flows below the evaluation gate (465 benign and 21734 malware test-split flows excluded from the evaluated subset), which collapses primary recall for all six models; on the evaluated subset the cascade variants reach F1 $0.9185$--$0.9345$ while vanilla reaches $0.9923$ and adversarially trained trees collapse to $0.2635$. Live, active teardown rescues victim probe success where hard dropping does not (Slowloris $0.3810 → 0.9375$), white-box EoT B4 probe success is $0.5455$ for OG-Bidir versus $0.1250$ for vanilla, and a guarded wave lifts SlowRead probe success from $0.1818$ to $0.9130$ with zero dump-attributed RSTs on port 8443. Stateful-reseed kernel bench medians ($5$ trials, Phase 7F) are $5$ ns (noop), $72$ ns (vanilla single tree), $262$ ns (OG-Fast pure Tier-1), $314$ ns (OG-Fast with audit mask $31$), and $461$ ns (OG-Slow), giving effective cascaded latencies of $400.2$ ns, $422.9$ ns, and $458.2$ ns in the http2, pcap-evaluated, and mixed-normal regimes---below the OG-Slow bound at every measured offload. All live numbers were obtained under WSL2/veth/NetNS with SKB/generic XDP; no line-rate claim is made.

**Keywords:** XDP, eBPF, cascaded inference, mixture of experts, adversarial ML, problem-space attacks, continual learning, DoS defense

> Markdown mirror of `paper/orthoguard_xdp_paper.tex` (canonical v2 text, Phase 7F). Section, table, figure, and equation numbers below follow the order of appearance in the tex. Figures are referenced as `figures/figN_*.pdf` (the PDF files under `paper/figures/`); each figure caption and table mirrors its tex counterpart, and every number is copied from the named receipt under `docs/receipts/` cited with it.
## I. Introduction

Programmable packet processing in the kernel, as exemplified by eXpress Data Path (XDP) [hoiland2018xdp], makes it possible to run a learned decision tree on the receive path before a packet traverses the full network stack. That placement is attractive for defense---malicious flows can be dropped or torn down early---but it imposes constraints that a conventional offline classifier does not face. The program must pass the eBPF verifier; XDP observes ingress/receive traffic only, so bidirectional features require an explicit reply-state design; per-packet work must stay small; and the filter must not itself become the easiest denial-of-service target: a flooded flow table, a starved control plane, or a poisoned online update can disable the filter faster than an evasion payload can slip past it [sommer2010closed, arp2022dos].

OrthoGuard-XDP addresses those pressures with a cascade rather than a single monolithic tree. Tier-1 is a shallow tree executed inline. It is restricted to ingress-computable features and either passes traffic as clearly benign, drops traffic it can label as attack with high purity, or escalates the flow. Tier-2 is reached only for escalated flows, via `bpf_tail_call`, and consists of three experts trained over disjoint feature subsets, including bidirectional features made available by an egress reply program (Section III). A flow is assigned to one expert when it is created and keeps that assignment for its lifetime, which both enables moving-target diversity against an adaptive attacker and prevents mid-flow expert switching from invalidating latched decisions. Tree ensembles and expert mixtures have a long pedigree in classification [breiman1984cart, quinlan1993c45, dietterich2002ensembles, breiman1996bagging]; the contribution here is their placement under kernel verifier, admission, and update constraints, evaluated live.

Three further mechanisms are integral, not optional add-ons. First, the data plane defends itself at Layer 0: stateless SYN handling so that unanswered SYNs do not create flow state, unsolicited-ACK filtering, subnet rate limiting, and a two-bank Count-Min Sketch admission gate [cormode2005improved] limit eviction by disposable source identities. Second, mitigation is tiered by port and confidence: hard drop and active RST teardown apply to the HTTP service, while the TLS port 8443 is protected by soft rate limiting only, so a false positive cannot RST legitimate encrypted sessions. Third, adaptation is outcome-driven rather than label-driven: a victim-telemetry oracle derives training labels from server-visible outcomes, applies confidence gating so ambiguous events abstain, and a golden benign set acts as a canary that can roll back a candidate update; a circuit breaker provides a second, runtime rollback path if a promoted bank misbehaves.

The evaluation is organized around four research questions:

- **RQ1 (held-out real traffic).** On flow-disjoint held-out real-PCAP flows, how do vanilla, adversarially trained, cost-aware static, and the three OrthoGuard-XDP cascade variants compare under the primary (all test flows) and secondary (evaluated-subset) metric definitions, cohorts, and Tier-1 offload?
- **RQ2 (adaptive problem-space attack).** Against a white-box expectation-over-transformation (EoT) attacker, a compound eviction-plus-evasion attack, and live Slowloris-family attacks, does the cascade retain victim-visible service where single-tree baselines and hard-drop-only mitigation do not, and what does flow-sticky expert diversity contribute?
- **RQ3 (guarded adaptation).** Can victim-telemetry labeling plus canary-guarded continual learning learn held-out SlowRead-family variants within a small number of waves, and where are the breaking points under label noise and active poisoning over 10 waves? Does the circuit breaker contain a bad promoted bank, and do hot-swaps preserve keep-alive flows?
- **RQ4 (cost accounting).** What are the kernel-time costs of each execution path, the effective cascaded latency at measured offload rates, the verifier counts, the BPF map memory footprint, and the effect of isolating control-plane retraining to dedicated CPU cores?

This paper makes five contributions, each tied to a receipt-backed evaluation rather than a design claim alone. (1) A two-tier cascade that respects XDP ingress physics: a sliding-window EWMA feature engine, a one-sided robust Tier-1 with purity-demotion Pareto calibration, and disjoint Tier-2 experts with flow-sticky moving-target assignment, including a normalization sketch showing that flipping non-sticky experts alone cannot move the canonical weighted score across zero. (2) Data-plane self-defense and tiered mitigation---Layer-0 stateless SYN/admission handling, unsolicited-ACK filtering, subnet rate limiting, RST teardown with checksum-valid injection, and soft-rate-limit-only handling of the TLS port--- evaluated against SYN/ACK floods, fragmentation-class pressure, and live Slowloris/RUDY/SlowRead attacks. (3) Integer implementation accounting at final scale: verifier counts for all five programs, a per-map memory audit, and Python-to-C parity gates with zero mismatches. (4) A guarded continual-learning loop (outcome oracle, confidence gating, golden canary, circuit breaker, paced shadow hot-swap) evaluated end-to-end live, including its negative results: label noise at $η ≥ 0.05$ collapses unguarded replay recall, the guarded sweep accepts $0$ of $10$ waves at every recorded noise rate, and zero-day recall is recorded as `None` (pool unavailable) throughout the 7D2 sweeps. (5) A measurement discipline in which every reported metric is copied from a named receipt under `docs/receipts/`; Section VII lists the cases where the system did not work as intended, with the same numeric prominence as the positive results.

The remainder of the paper is organized as follows. Section II summarizes processing constraints and the threat model. Section III describes the system. Section IV reports verifier, memory, and parity measurements. Section V describes the testbed, its physics checks, datasets, seeds, and metrics. Section VI answers RQ1--RQ4. Section VII discusses limitations and negative results. Section VIII positions the work, and Section IX concludes.

## II. Background, Threat Model, and Non-Goals

### XDP and eBPF verifier constraints

XDP programs run at the earliest receive hook of a network device and return verdicts such as `XDP_PASS`, `XDP_DROP`, or `XDP_REDIRECT` [hoiland2018xdp]. Two properties shape this design. First, XDP observes ingress traffic only: a program attached to an interface cannot inspect that same host's egress. OrthoGuard-XDP therefore has two evaluated modes. In unidirectional mode, Tier-2 sees ingress features only. In bidirectional mode, the defense sits on the victim interface, an egress TC program maintains reply state in a shared hash map, and Tier-2 features can therefore include server-reply statistics (`win_srv_pkts`, `win_srv_bytes`, `win_asym_ratio_x100`). Every number in Section VI states which mode produced it.

Second, a loaded program must pass the kernel verifier, which bounds loops, memory accesses, and total expanded instruction count. The final verifier receipt (`phase7f-rq4-eval.json`) records processed-inspection counts of $176683$ for Tier-1 (token required by the cross-layer audit), $7104$ for Tier-2, $1862$ for the egress TC program, $18502$ for the vanilla single tree, and $2$ for noop---all far below the $1000000$ limit recorded in the verifier logs, but far from free: Tier-1's expansion is the cascade's dominant verifier cost, which is one reason the expensive path must be rationed by purity gating rather than executed unconditionally. Kernel measurement practice following Gregg [gregg2019bpf] is adopted throughout: kernel-reported bench durations are primary, wall-clock figures are recorded alongside with IQRs, and no single-number throughput claim is made from WSL2/veth results.

### From intrusion detection models to problem-space attacks

Network intrusion detection has a long lineage from Denning's model [denning1987intrusion] through real-time systems such as Bro [paxson1999bro] to modern ML-based detectors, whose evaluation pitfalls---semantic gap, closed-world assumptions, base-rate effects, and biased datasets---are well documented [sommer2010closed, axelsson2000base, arp2022dos, pendlebury2019tesseract]. The base-rate warning is directly relevant here: in the final PCAP test pool, $872$ benign flows face $22965$ malware flows, so small FPR differences move precision materially and primary recall is dominated by cohort composition (Section VI).

Following Pierazzi et al. [pierazzi2020problem], the attacker is assumed to control live traffic generation, not offline payload bytes. The evaluated attacker can pad and jitter Slowloris/RUDY-style and TLS-C2 beacon traffic while preserving attack effect; search white-box EoT parameters (interval, jitter fraction, padding bytes, burst beacons, connection counts, header padding) at budgets B0--B4; shape TCP segments via `TCP_MAXSEG`; flood new source identities and unsolicited ACKs so that a naive LRU flow table spends capacity on disposable entries; mimic clean keep-alive GETs before dripping body bytes on one connection; and poison the update path over a 10-wave horizon with label-flip noise at rate $η$ or benign-mimicry rows relabeled as attack. Classical adversarial ML [szegedy2014intriguing, goodfellow2015explaining, madry2018towards, carlini2017towards, biggio2018wild] motivates the adaptive evaluation discipline---an attack optimized against one defense must be executed live against others, and impact must be measured at the victim [athalye2018obfuscated]---rather than any feature-space-only claim. Attack success is therefore scored against victim-visible outcomes (probe HTTP-200 rate, completed requests, confirmed C2 beacons) rather than classifier outputs alone.

### Non-goals

OrthoGuard-XDP does not inspect TLS payloads: no deep packet inspection of encrypted content is assumed anywhere in labeling or detection, and the oracle in Section III uses endpoint-visible outcomes instead. It does not claim native-XDP or line-rate performance from WSL2/veth measurements (Section V). It does not claim zero packet loss during hot-swap; the claim is narrower---zero *lock-induced* loss by construction of the paced double-buffered update---and observed drop deltas under load are reported as measured. It does not treat offline PCAP accuracy as evidence of problem-space robustness; PCAP results (RQ1) and live adaptive results (RQ2--RQ3) are reported as separate evidence classes [arp2022dos, pendlebury2019tesseract]. Finally, it does not claim that confidence gating improves oracle labels in all regimes: the chaos control in Section VI records gated and ungated false-attack rates as identical, and that negative result is reported as measured.

## III. Architecture

![figures/fig1_v2_architecture.pdf](figures/fig1_v2_architecture.pdf)

*Figure 1 — OrthoGuard-XDP data path. Layer-0 admission (stateless SYN handling, unsolicited-ACK filter, subnet rate limiting, Count-Min Sketch) runs before flow-state allocation; a sliding-window EWMA engine maintains 18 integer features; Tier-1 fast-passes or fast-drops high-purity leaves and escalates the rest to one of three disjoint Tier-2 experts by flow-sticky assignment. Bidirectional features come from the egress TC reply program. Mitigation is tiered: hard drop, active RST teardown, and soft rate limiting for the TLS port. Figure generated for Phase 7E (receipt `phase7e-figures-manifest.txt`; architecture labels only).*

### Layer-0 admission and flow-state protection

The first design principle is that most hostile traffic should never allocate learned state. At Layer 0, an ingress SYN without ACK is handled statelessly against a SYN cache (`syn_cache_map`, $16384$ entries) and counted as `syn_stateless_passed` rather than immediately creating a flow-table entry; unsolicited ACKs (ACK-flagged packets with no matching flow) are filtered and counted as `unsolicited_ack_filtered`; a subnet rate limiter (`subnet_rl_map`, $16384$ entries) bounds per-/24 SYN pressure; and a two-bank `admission_cms` sketch ($16384$ counters) gates repeated unseen-source SYNs at admission so that flow-table capacity is spent on admitted flows [cormode2005improved]. The flow table itself (`flow_table`, $65536$ entries) plus a separate suspect map (`suspect_flow_map`, $16384$ entries) isolate escalated/under-disagreement flows from established state, so an eviction flood against one map cannot flush the other. Before feature extraction the ingress program validates the IPv4 header length and applies a configurable fragmentation policy. Layer-0 effectiveness is measured, not asserted: Section VI reports $44872$ stateless SYN passes with $0$ flow creates under a bounded flood, and $37751$ unsolicited ACKs filtered during the compound attack (receipts `phase7b-dataplane-verify.json` and `phase7d1-live-align.json`).

### Sliding-window EWMA feature engine

Each tracked flow maintains a sliding-window summary over its recent packets: window bytes and packet-count, min/max/span of packet length, a small-packet count, window inter-arrival statistics, PUSH/ACK counts, a handshake RTT estimate, and--- in bidirectional mode---server reply packets/bytes and an asymmetry ratio supplied by the egress reply map. Two features are exponentially weighted moving averages updated per packet, `ewma_pkt_len` and `ewma_iat_us`, giving the trees a smoothed view that is robust to single-packet jitter while remaining integer-only in the kernel. The deployed feature vector has 18 entries, in order: `win_bytes`, `ewma_pkt_len`, `win_min_pkt_len`, `win_max_pkt_len`, `win_pkt_len_span`, `win_small_pkt_cnt`, `win_pkts`, `win_duration_us`, `ewma_iat_us`, `win_min_iat_us`, `win_max_iat_us`, `win_iat_span_us`, `handshake_rtt_us`, `win_psh_cnt`, `win_ack_cnt`, `win_srv_pkts`, `win_srv_bytes`, and `win_asym_ratio_x100` (Table 1; receipts `phase7d1-pcap-rq1.json`, `phase7d1-live-align.json`, `run.feature_names`). A flow is evaluated only once its window reaches `min_pkts` packets ($4$ in live calibration, $6$ in the shared PCAP gate); below that threshold packets pass sub-threshold and the flow contributes to primary metrics as an unevaluated (predict-0) case. This gate is the single largest determinant of the RQ1 primary-metric collapse discussed in Section VI.

**Table 1 — Deployed 18-feature window vector (receipts `phase7d1-pcap-rq1.json`, `phase7d1-live-align.json`). Indices $0$--$14$ are ingress-computable; $15$--$17$ require egress reply state.**

| Idx | Feature |
| --- | --- |
| 0 | `win_bytes` |
| 1 | `ewma_pkt_len` |
| 2 | `win_min_pkt_len` |
| 3 | `win_max_pkt_len` |
| 4 | `win_pkt_len_span` |
| 5 | `win_small_pkt_cnt` |
| 6 | `win_pkts` |
| 7 | `win_duration_us` |
| 8 | `ewma_iat_us` |
| 9 | `win_min_iat_us` |
| 10 | `win_max_iat_us` |
| 11 | `win_iat_span_us` |
| 12 | `handshake_rtt_us` |
| 13 | `win_psh_cnt` |
| 14 | `win_ack_cnt` |
| 15 | `win_srv_pkts` (bidir) |
| 16 | `win_srv_bytes` (bidir) |
| 17 | `win_asym_ratio_x100` (bidir) |

### One-sided robust Tier-1 and disjoint Tier-2 experts

Tier-1 runs strictly inline: a shallow tree (depth $3$ edges by design rule; $15$ nodes in the live-aligned export, $13$ in the PCAP export) with no tail call. Its leaves are labeled by training-set purity under asymmetric margins: $p_\mathrm{ben} = 0.80$ for a fast pass and $p_\mathrm{atk} = 0.95$ (PCAP calibration) or $0.99$ (live calibration) for a fast drop. Robustness is one-sided by construction: a leaf that clears the benign bar on clean data but admits perturbed attack copies at a rate above the escape budget ($0.05$) is *demoted* to escalate, never to fast-pass, under a Pareto sweep over $ε_\mathrm{frac} \in \0, 0.02, 0.05, 0.1\$. Tier-1 is ingress-only---the live-aligned export uses features $\0,1,3,7,9\$ and the PCAP export $\0,1,7,9\$, none of them LAN-reply statistics---so its decision is identical in unidirectional and bidirectional deployments. Tier-2 executes only for escalated flows. It consists of three experts over disjoint feature subsets. In the PCAP calibration, OG-Bidir experts use $\0,1,2,4,5\$, $\6,7,8,9,10,11\$, and $\12,13,14,15,16,17\$ ($5+6+6$ features; receipt `phase7d1-pcap-rq1.json`); in the live-aligned calibration they use $\0,1,4,5\$, $\6,7,8,9,11\$, and $\12,13,14,16,17\$ ($4+5+5$; Table 2 and receipt `phase7d1-live-align.json`). The unidirectional variant drops the server-reply features from expert 2. Assignment is flow-sticky: a hash of the five-tuple plus an epoch salt, applied once at flow creation (PCAP test assignment counts: $7946/7879/8012$ flows across experts 0/1/2), so an established flow never migrates experts mid-connection and an attacker who fingerprints one five-tuple's expert cannot assume the mapping persists across epochs. Scoring is integer and normalized: with sticky weight $w_s = 30$ (MTD) or $10$ (NoMTD ablation) for the assigned expert and $w_o = 10$ for each other expert, the normalized Tier-2 score is

$$
S = 10 \cdot \frac{w_s s_{e^*} + w_o (s_a + s_b)}{w_s + 2 w_o},
$$

where $s_e \in [-100, 100]$ are expert leaf scores and $e^*$ is the sticky expert; the flow flags when $S$ meets the calibrated threshold ($180$ for live OG-Bidir, $205$ for PCAP OG-Bidir). *Proof sketch (sticky dominance).* Consider the canonical unit case recorded in `phase7b-unit-parity-check.txt`: expert scores $(-100, -100, +100)$ with the $+100$ expert sticky. Then $S = 10 \cdot (30\cdot100 - 10\cdot100 - 10\cdot100)/50 = 200$, the receipt's `canonical_norm` $= 200$ with `canonical_weighted` $= 1000$. Symmetrically, if the attacker flips only the sticky expert to $-100$ while both other experts still fire ($+100$), $S = -200$. Hence, at threshold $0$, moving the decision requires flipping the *sticky* expert itself---whose identity depends on the epoch salt---not merely any two of three experts as under equal-weight (NoMTD) voting. Flipping a single non-sticky expert changes $S$ by at most $10 \cdot 10 \cdot 200 / 50 = 400$ in the favorable direction only when the sticky expert already agrees; against a correctly firing sticky expert, non-sticky flips alone cannot cross zero from the canonical $+200$ configuration by more than the single-flip margin, and two non-sticky flips are required even to reach the $-200$ symmetric case. This is a normalization sketch over the recorded unit case, not a certified robustness bound for arbitrary leaf scores; the empirical content is in RQ2.

**Table 2 — Disjoint Tier-2 expert feature subsets (receipts `phase7d1-pcap-rq1.json`, `phase7d1-live-align.json`). Unidirectional expert 2 drops server-reply features.**

| Calibration / expert | Features |
| --- | --- |
| PCAP og_bidir E0 | $\0,1,2,4,5\$ |
| PCAP og_bidir E1 | $\6,7,8,9,10,11\$ |
| PCAP og_bidir E2 | $\12,13,14,15,16,17\$ |
| Live og_bidir E0 | $\0,1,4,5\$ |
| Live og_bidir E1 | $\6,7,8,9,11\$ |
| Live og_bidir E2 | $\12,13,14,16,17\$ |
| Live og_unidir E2 | $\12,13,14\$ |

### Tiered mitigation: hard drop, RST teardown, soft limiting

A Tier-2 flag does not have a unique consequence. Three actions are distinguished by port and mode.

**Hard drop** (`tcp_action` $=1$) drops flagged packets silently (counted as `tier2_drop`).

**Active teardown** (`tcp_action` $=2$) additionally injects a TCP RST via the egress path (counted as `active_teardown_rst_injected`); the RST frees victim worker state for Slowloris-family attacks whose connections otherwise persist after packet drops begin, at the price of having to guarantee checksum validity ([rfc1624checksum] incremental-update recomputation; the $138/138$ checksum-valid capture in Section VI is the evidence).

**Soft rate limiting** (`tls_action` $=3$, $20$ pps burst $10$ in the evaluated attach configuration) is the only sanctioned mitigation for the TLS port $8443$: flagged encrypted flows are throttled, never RST, so a false positive degrades but does not sever legitimate TLS [rfc8446tls]. TCP flag semantics follow [rfc793tcp]. The $8443$ protection is enforced by dump attribution: in both the live-aligned and 7D2 receipts the dump-attributed RST count on port $8443$ is exactly $0$ while soft-throttle counts are positive.

### Guarded continual learning and circuit breaker

Labels for online learning come from outcomes at the victim, not from payload inspection. The outcome oracle maps forensic tuples to labels with confidences---$408/499$ slow-attack outcomes $\Rightarrow$ attack ($0.9$), HTTP $200$ outcomes $\Rightarrow$ benign ($0.9$), an out-of-band triage feed $\Rightarrow$ attack with `SOFT_RATE_LIMIT` policy ($0.85$), ambiguous short chaos outcomes and unmatched events $\Rightarrow$ *abstain* ($0.0$)---with an ungated fallback used only in control arms. Only non-abstaining events enter the update pool (confidence gating); abstentions are counted, not silently resolved. Candidate models are retrained from replay plus the new pool and must pass a golden-set canary before promotion: golden FPR, worst-subgroup golden FPR, and held-out replay-validation recall. Guarded mode returns `REJECT_ROLLBACK` on any failed guard (the unit receipt records failed guards by name, `golden_fpr` and `golden_worst_subgroup_fpr`); unguarded mode always accepts and exists in the evaluation solely as the control that makes the guard's effect measurable. Promotion writes the candidate into the inactive bank at a paced rate ($50 \mu$s pace) and flips the active-bank index atomically; flows created under the old epoch keep their pinned tags. After promotion a circuit breaker monitors benign error rate ($5$xx$+499+$benign-reset fraction, trip above $0.05$), RST rate without a verified slow-attack surge, and probe success; on trip it rolls back to the previous safe bank. Algorithm Algorithm 1 summarizes one guarded wave including the breaker.

**Algorithm 1 — One guarded update wave with canary and breaker**

```text
1. UpdateWave(events, replay, golden, safeBank)
2. labels <- VictimOracle(events, telemetry) // attack / benign / abstain
3. pool <- { e : labels[e] != abstain } // confidence gating
4. candidate <- Retrain(replay union pool) // cost-aware asymmetric fit if guarded
5. ok <- GoldenFPR(candidate) <= theta_g
6. ok <- ok and WorstSubgroupFPR(candidate) <= theta_w
7. ok <- ok and ReplayValRecall(candidate) >= theta_r if not ok
8. return REJECT_ROLLBACK // safe bank retained end if end if
9. ShadowWrite(inactiveBank, candidate, pace=50us)
10. AtomicFlip(activeBank <- inactiveBank)
11. loop poll err_rate, rst_per_sec, probe
12. if err_rate > 0.05 or (rst surge and no verified surge)
13. or probe < 0.85 without surge
14. FlipBack(safeBank) // breaker rollback, verified by probe
15. return ACCEPT
```

Replay is both a training ingredient and a guard input: retraining mixes the new pool with a replay buffer of earlier families, and replay-validation recall is measured on held-out replay rows (`replay_val_heldout`), so a candidate that forgets old families is rejected even if its golden FPR is clean. Catastrophic forgetting is the failure this guards against [kirkpatrick2017overcoming]; concept-drift adaptation more broadly follows [gama2014survey, jordaney2017transcend]. Control-plane retraining is isolated by CPU affinity (`taskset`, Section VI RQ4), and every promoted bank passes the same integer parity gate as offline models (Section IV) before it may flip.

## IV. Implementation and Integer Parity

### Programs, loader, and verifier counts

Three programs compose the cascade: the Tier-1 ingress tree program, the Tier-2 expert program (tail-called, with a per-CPU scratchpad), and the egress TC program maintaining reply state. The vanilla baseline is a single-tree program sharing the flow-table shape. The loader (`og-attach-host`, `og-attach-vanilla-host`, `og-hot-swap`, `og-flip-bank`, `og-stats`, `og-bench`) attaches programs to the victim veth in `og_vic`, initializes config (enforcement, bidirectionality, minimum packets, victim address, ringbuf density, TCP/TLS actions), programs the active model bank, and prints parsed JSON including verifier counts. Table 3 reports the final Phase 7F verifier receipt (`phase7f-rq4-eval.json`): Tier-1 $176683$ processed instructions ($2947$ translated), Tier-2 $7104$ ($1693$), egress TC $1862$ ($307$), vanilla $18502$ ($908$), and noop $2$ ($2$). The 7B-era Tier-1 binary recorded $175754$ processed instructions with older models (receipt `phase7b-dataplane-verify.json`); the $176683$ figure is the final-model value and the one cited in the abstract. Every program is far below the $1000000$ limit in the recorded verifier logs, but Tier-1's expansion under the final models dominates the cascade budget, consistent with its EWMA/window feature accounting in the ingress path.

**Table 3 — Verifier counts at load (final models; receipt `phase7f-rq4-eval.json`). Processed is the verifier-log count at load; translated is `bpf_prog_info` `nr_prog_insns` (`xlated_prog_len` bytes$/8\approx$). The retired ``$516$'' was the pre-v2 vanilla `nr_prog_insns` (7B), not the processed count of the current vanilla program.**

| Program | Processed insns | Xlated insns | Xlated len (B) |
| --- | --- | --- | --- |
| Tier-1 ingress | 176683 | 2947 | 24240 |
| Tier-2 experts | 7104 | 1693 | 15808 |
| Egress TC ($8443$ reply) | 1862 | 307 | 2600 |
| Vanilla single tree | 18502 | 908 | 7240 |
| noop | 2 | 2 | 16 |

### Memory footprint

Table 4 prices every map in the deduplicated OrthoGuard map union at `entries`$\times$(key$+$value) payload bytes, with per-CPU maps multiplied by $16$ CPUs and kernel LRU-hash bookkeeping excluded (the receipt definition). The union totals $40946.457$ KB ($39.987$ MB) for OrthoGuard-XDP versus $28686.824$ KB ($28.014$ MB) for vanilla (same flow/egress maps plus a $512$-entry `vanilla_nodes` map of $10240$ B). The ratio is $\approx 1.43\times$, not the $6\times$ of earlier smaller-cache configurations, because the final $65536$-entry flow and egress tables dominate both footprints. Three entries deserve emphasis: `flow_table` ($65536 \times 368$ B $= 23552.0$ KB) is the shared cost; `egress_reply_map` ($65536 \times 80$ B $= 5120.0$ KB) is the price of bidirectional state; and `suspect_ringbuf` ($4096$ KB) is the telemetry channel the oracle consumes. Memory is reported as a cost, not amortized away.

**Table 4 — Per-map memory audit, OrthoGuard union (receipt `phase7f-rq4-eval.json`, `memory.programs.og_union_deduped`). Totals are payload only; LRU bookkeeping excluded; per-CPU maps $\times 16$.**

| Map | Entries | Entry B (key$+$val) | Total KB |
| --- | --- | --- | --- |
| `flow_table` | 65536 | 368 | 23552.000 |
| `suspect_flow_map` | 16384 | 368 | 5888.000 |
| `lan_reply_map` | 8192 | 64 | 512.000 |
| `egress_reply_map` | 65536 | 80 | 5120.000 |
| `syn_cache_map` | 16384 | 56 | 896.000 |
| `subnet_rl_map` | 16384 | 36 | 576.000 |
| `admission_cms` | 16384 | 8 | 128.000 |
| `tier1_nodes` | 64 | 28 | 1.750 |
| `tier2_nodes` | 6144 | 28 | 168.000 |
| `tier2_scratchpad` (per-CPU) | 1 | 228 | 3.563 |
| `prog_array` | 1 | 8 | 0.008 |
| `og_config_map` | 1 | 140 | 0.137 |
| `og_metrics_map` (per-CPU) | 1 | 300 | 4.688 |
| `ringbuf_rl_map` (per-CPU) | 1 | 20 | 0.313 |
| `suspect_ringbuf` | 4194304 B | --- | 4096.000 |
| **OG union total** |  |  | **40946.457** |
| Vanilla total (for comparison) |  |  | 28686.824 |

### Training/export parity and unit checks

Every phase gates deployment on a parity check between the Python model and the compiled C execution over the same held-out rows, requiring zero mismatches. The final PCAP gate compares $6000$ rows ($6$ models $\times 1000$ evaluated test rows) with $0$ mismatches and C return code $0$ (receipt `phase7d1-pcap-rq1.json`); the live-aligned gate repeats $1000$ rows per model with $0$ mismatches (receipt `phase7d1-live-align.json`); the 7D2 Wave-0 and promoted Wave-1 banks each compare $1000$ rows with $0$ mismatches (receipt `phase7d2-rq3-eval.json`); and the Phase 7B unit MTD-normalization check compares $914$ rows ($900$ random vectors plus canonical cases) with $0$ mismatches (receipt `phase7b-unit-parity-check.txt`), including the canonical norm case used in Section III. The 7D1/7D2 unit suites additionally record Gini-fuzz ($0$ violations in $200$ cases), advtrain sample-weighting, Pareto demotion, affinity (verified child affinity $[12,13,14,15]$ under `taskset` vs.\ $[0,...,15]$ default), circuit-breaker trip logic, and continual-learning hygiene (immutable golden/calibration sets, $0$ pairwise overlaps) checks, all passing in their receipts. Parity is a correctness gate for the toolchain; it says nothing about detection quality, and the paper never uses it as such.

## V. Methodology and Testbed Physics

### Testbed and environment honesty

Live experiments run on a three-namespace testbed under WSL2: `og_att` (attacker and benign generators), `og_mid` (defense namespace in early phases), and `og_vic` (victim: nginx HTTP service on $8080$, TLS service on $8443$, and the C2 endpoint distinguished by the oracle; the final attach places generic XDP plus TC on `veth_vic` in `og_vic`). The recorded kernel across Phase 7 receipts is `6.18.58.1-microsoft-standard-WSL2` (`x86_64`) with $16$ processors. Every live number in Section VI was obtained with SKB/generic XDP on veth interfaces inside this testbed. Accordingly, no throughput, packets-per-second, or line-rate claim is made anywhere in this paper; performance evidence is limited to per-packet kernel-time bench medians, load-generator completion/latency under stated conditions, verifier counts, and receipt-backed counters. Durations are wall-clock sleeps on WSL2.

### Testbed physics verification (Phase 7A)

Before any defense claim, Phase 7A verified that the testbed itself behaves like a wired segment, so that later packet-size and timing findings cannot be attributed to host offload artifacts (receipt `phase7a-physics-verify.json`). Table 5 summarizes the recorded checks: TSO, GSO, and GRO are off on every veth and MTU is $1500$; a $262144$-byte asset download yields $217$ captured packets with maximum frame length $1514$, $0$ frames over $1514$, and $162$ TCP payload segments; IPv6 ping loses $0%$ ($3/3$) and IPv6 curl returns $200$; a paced upload delivers exactly $65536$ bytes; an undefended RUDY probe succeeds at only $0.0500$ ($1/20$), which is the saturation baseline later defended numbers must beat; a raw-TLS stall test records $100/100$ valid beacons; an HTTPS-C2 capture contains $981$ frames on port $8443$ and $0$ on $9443$; and generator CPU stays low ($1.4990%$ Slowloris, $10.6010%$ EoT-adaptive, both $<15%$ criteria). These physics results are preconditions for trusting the packet-length and inter-arrival features in Section III.

**Table 5 — Phase 7A testbed physics (receipt `phase7a-physics-verify.json`).**

| Check | Recorded value |
| --- | --- |
| Offloads (TSO/GSO/GRO), all veth | off |
| MTU, all veth | 1500 |
| Max frame length (256 KiB download) | 1514 ($0$ over) |
| TCP payload segments (256 KiB) | 162 of 217 pkts |
| IPv6 ping6 loss | $0%$ ($3/3$) |
| IPv6 curl6 | $200$ |
| Paced upload exactness | $65536$ B exact |
| Undefended RUDY probe success | $0.0500$ ($1/20$) |
| Raw-TLS valid beacons (stall test) | $100/100$ |
| HTTPS-C2 capture frames $8443/9443$ | $981$ / $0$ |
| Generator CPU Slowloris / EoT | $1.4990%$ / $10.6010%$ |

### Splits, seeds, and PCAP provenance

Live-training captures use multi-horizon ringbuf snapshots of real flows, split flow-disjointly by `assert_disjoint_flow_splits` on (window-id, five-tuple) instance keys; the live-aligned receipt records $37/37$ capture windows complete with disjoint pass. Split seeds are recorded in the receipt and reused across phases: train $104729$, calibration $224737$, golden $350377$, evaluation $479909$, and chaos $611953$ (Table 6). The same seeds appear in the 7D1 capture manifest, so train/cal/golden/eval/chaos windows are reproducible row-for-row.

**Table 6 — Recorded split seeds (receipt `phase7d1-live-align.json`, `capture.disjoint.seeds`).**

| Split | Seed |
| --- | --- |
| train | 104729 |
| calibration | 224737 |
| golden | 350377 |
| eval | 479909 |
| chaos | 611953 |

The real-PCAP track (RQ1) uses six captures with SHA-256 digests recorded in the inventory of `phase7d1-pcap-rq1.json`: CTU-13 based malware captures (scenarios ctu43-neris, ctu13-rbot, ctu42-neris, ctu45-rbotdos; lineage [garcia2014ctu]) and benign captures (ctu-normal and smallflows). Per-file temporal splits (unique flows in first-appearance order) merge to $34047$ train flows ($1244$ benign / $32803$ malware), $10212$ calibration flows ($372$ / $9840$), and $23837$ test flows ($872$ / $22965$), with $0$ train/cal/test/golden overlaps. Malware captures are infected-VM-centric (flows not touching the infected host are absent), so per-file benign counts for malware files are $0$ and primary benign rows come from the two benign captures---a provenance caveat recorded in the receipt and carried into Section VII. Table 7 lists digests; line breaks inside digests are typesetting aids only.

**Table 7 — PCAP provenance (receipt `phase7d1-pcap-rq1.json`, `inventory.files`). Digests are given in full; each reproduces the recorded SHA-256.**

| File | Flows | SHA-256 |
| --- | --- | --- |
| `ctu13_scen2_neris_20110811.pcap` | 19481 | `189b38247b614ae51feee0e75b360552eecdee0b68843b88c7d9ed88d7be7631` |
| `ctu13_scen3_rbot_20110812.pcap` | 31527 | `41880c3a3acfa5ef794abc7b9142b4b41670419c74900e1e953b4a0e75fe55ee` |
| `real_benign_ctu_normal.pcap` | 1856 | `e09df1ac62d9753ed2360373915427432292192dc06e20572e45716a2932c8ce` |
| `real_benign_smallflows.pcap` | 632 | `77d06d3f33f1a95fb9f2610f20ead8ce978449077d6ba22d4945b85bd48f75d1` |
| `real_malware_ctu_botnet.pcap` | 156 | `2617578aed17045e6491fbe5ab7c02d338cabaab21e7ee9ebfb7853046b6e295` |
| `real_malware_ctu_tcp.pcap` | 14444 | `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36` |

### Metrics

Three metric families are used, and every number in Section VI names its family. *PCAP primary* metrics score all test flows in the shared gate, with short flows (`win_pkts` below the shared `min_pkts` $=6$) predicted $0$; *PCAP secondary* metrics score only the evaluated subset (`win_pkts` $≥ 6$): $1638$ flows ($407$ benign, $1231$ malware), excluding $465$ short benign and $21734$ short malware flows. Precisely: $21734$ is the final 7D1 run's TEST-split short-malware count (of $22965$ test-split malware flows; $1231$ evaluated); the Phase 7C run on the same split and gate recorded $6673$ short malware flows ($16292$ evaluated)---the extractor changed between runs and the receipts carry no extractor version stamp, so $21734$ must not be read as an across-all-splits count. The primary/secondary distinction is the receipt's own designation and is preserved here because the two tell opposite stories (Section VI). *Live probe success* is the HTTP-200 (or completed) fraction of a concurrent benign probe during an attack window; attack success is its complement for Slowloris-family attacks. *Offload* is Tier-1 fast-pass over fast-pass plus escalate-to-Tier-2. Live offline-eval FPRs in RQ2 are full-denominator rates over all $19639$ eval rows ($4206$ benign, $15433$ attack) with short rows predicted $0$.

## VI. Evaluation

### RQ1: Held-out real-PCAP track

![figures/fig2_rq1_real_pcap.pdf](figures/fig2_rq1_real_pcap.pdf)

*Figure 2 — RQ1 real-PCAP evidence (receipt `phase7d1-pcap-rq1.json`): primary (all test flows, short $→ 0$) versus secondary (evaluated subset) FPR/recall/F1 for the six models, with short-flow cohort sizes ($465$ benign, $21734$ malware) that dominate the primary definition.*

Tables Table 8 and Table 9 report the final 7D1 PCAP run exactly as recorded. The honest headline is a metric-definition result before it is a model result. In the primary definition, $21734$ of $22965$ malware TEST-split flows ($94.6%$) are short (below $6$ packets in the admission window) and predict $0$ for every model (final 7D1 run; $1231$ evaluated---cf. the Phase 7C run on the same split/gate, which recorded $6673$ short and $16292$ evaluated flows after an extractor change, with no extractor version stamp in either receipt), so primary recall collapses to $0.0082$--$0.0536$ across all six models and the primary ranking (vanilla F1 $0.1017$ highest) measures short-flow handling more than detection quality. In the secondary (evaluated-subset) definition the picture inverts correctly: vanilla attains recall $1.0000$, F1 $0.9923$, MCC $0.9689$ on the $1231$ evaluated malware flows; the cascade variants attain recall $0.8652$--$0.8928$ and F1 $0.9185$--$0.9345$ (NoMTD nominally highest, F1 $0.9345$); cost-aware static reaches only F1 $0.4446$; and adversarially trained single trees collapse (secondary recall $0.1527$, F1 $0.2635$, MCC $0.1772$; primary recall $0.0082$). Tier-1 offload for cascade variants is $0.2595$ on the evaluated subset ($0.0301$ over all test flows; $425$ evaluated clear-benign flows), which is the `pcap_evaluated` regime $r = 0.2595$ used for $L_\mathrm{eff}$ in RQ4. Parity for this run is $0/6000$ (Section IV), so these differences are modeling results, not export bugs. Readers should not import earlier-phase PCAP headlines (for example the Phase 5B-track F1 values in the v1 manuscript) into this run: the cohort, gate, and extractor changed, and the final receipt supersedes them.

**Table 8 — RQ1 primary metrics---all $23837$ test flows, short flows predicted $0$ (receipt `phase7d1-pcap-rq1.json`, `primary_metrics`). OG offload: all/evaluated.**

| Model | TP | FP | TN | FN | FPR | Recall | Prec. | F1 | MCC | Offload |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| og_bidir | 1079 | 26 | 846 | 21886 | 0.0298 | 0.0470 | 0.9765 | 0.0897 | 0.0153 | .0301/.2595 |
| og_unidir | 1065 | 23 | 849 | 21900 | 0.0264 | 0.0464 | 0.9789 | 0.0886 | 0.0180 | .0301/.2595 |
| og_nomtd | 1099 | 22 | 850 | 21866 | 0.0252 | 0.0479 | 0.9804 | 0.0913 | 0.0201 | .0301/.2595 |
| vanilla | 1231 | 19 | 853 | 21734 | 0.0218 | 0.0536 | 0.9848 | 0.1017 | 0.0268 | n/a |
| advtrain | 188 | 8 | 864 | 22777 | 0.0092 | 0.0082 | 0.9592 | 0.0162 | -0.0021 | n/a |
| costaware | 355 | 11 | 861 | 22610 | 0.0126 | 0.0155 | 0.9699 | 0.0304 | 0.0043 | n/a |

**Table 9 — RQ1 secondary metrics---evaluated subset only ($n = 1638$; $407$ benign, $1231$ malware; short excluded: $465$ benign, $21734$ malware) (receipt `phase7d1-pcap-rq1.json`, `secondary_metrics`).**

| Model | TP | FP | TN | FN | FPR | Recall | F1 | MCC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| og_bidir | 1079 | 26 | 381 | 152 | 0.0639 | 0.8765 | 0.9238 | 0.7495 |
| og_unidir | 1065 | 23 | 384 | 166 | 0.0565 | 0.8652 | 0.9185 | 0.7399 |
| og_nomtd | 1099 | 22 | 385 | 132 | 0.0541 | 0.8928 | 0.9345 | 0.7798 |
| vanilla | 1231 | 19 | 388 | 0 | 0.0467 | 1.0000 | 0.9923 | 0.9689 |
| advtrain | 188 | 8 | 399 | 1043 | 0.0197 | 0.1527 | 0.2635 | 0.1772 |
| costaware | 355 | 11 | 396 | 876 | 0.0270 | 0.2884 | 0.4446 | 0.2711 |

### RQ2: Adaptive problem-space attack

RQ2 separates three questions that are often conflated: does the mitigation action matter (hard drop versus RST teardown), does the learned cascade matter (live-aligned models against a white-box EoT attacker), and does Layer-0 survive floods. All live RQ2 numbers come from the single-host attach on `veth_vic` (generic XDP $+$ TC), so "detection" below means victim-visible probe recovery under a concurrent attack, not classifier recall.

![figures/fig3_active_teardown_and_flood.pdf](figures/fig3_active_teardown_and_flood.pdf)

*Figure 3 — Active teardown and flood evidence (receipts `phase7b-dataplane-verify.json` and `phase7d1-live-align.json`): HARD_DROP versus TEARDOWN probe success with RST counts, and Layer-0 flood counters (stateless SYN, unsolicited ACK, flow creates).*

**Hard drop versus teardown (Phase 7B).** Table 10 is the cleanest causal comparison in the paper: identical hand-designed 7B models, identical `slowhttptest` attacks, only `tcp_action` changes. Under hard drop, Slowloris probe success is $0.3810$, RUDY $0.3810$, and SlowRead $0.0952$ despite $59$--$118$ Tier-2 drops per run: dropping packets does not free the victim's worker slots held by already-established slow connections. Under active teardown the same attacks inject $138$ (Slowloris), $63$ (RUDY), and $246$ (SlowRead) RSTs and probe success rises to $0.9375$, $1.0000$, and $0.9524$ respectively. The Slowloris RST capture is checksum-validated frame by frame: $138/138$ RST frames have valid TCP checksums with $0$ parse errors (receipt `phase7b-dataplane-verify.json`). Mitigation, not detection, is the binding constraint for established Slowloris-family connections in this testbed.

**Table 10 — Phase 7B mitigation ablation (receipt `phase7b-dataplane-verify.json`): identical models and attacks; only the mitigation action changes.**

| Attack | HARD probe | HARD drops | TEARDOWN probe | RSTs |
| --- | --- | --- | --- | --- |
| slowloris | 0.3810 | 59 | 0.9375 | 138 |
| rudy | 0.3810 | 118 | 1.0000 | 63 |
| slow_read | 0.0952 | 118 | 0.9524 | 246 |

**Live-aligned rescue (Phase 7D1).** With learned live-aligned models attached in turn (Table 11), OG-Bidir recovers probe success $1.0000$ (Slowloris, $68$ RSTs) and $0.9130$ (RUDY, $66$ RSTs); OG-NoMTD is close ($0.9565$/$70$ and $0.9130$/$59$). Vanilla and advtrain kernels drop silently (RST delta $0$ by construction) and recover only $0.4348$/$0.4348$ (vanilla) and $0.4348$/$0.1739$ (advtrain). The TLS port protection holds throughout: dump-attributed $8443$ RST is $0$ with soft-throttle delta $23$ in the 7D1 $8443$ check, and in Phase 7B-3 the same check records soft throttles $225$, RST delta $0$, Tier-2 drop delta $0$, and $578/578$ delivered C2 beacons---throttling without teardown on $8443$, exactly as designed.

**Table 11 — Live-aligned rescue probes (receipt `phase7d1-live-align.json`): probe success with RST delta in parentheses. Single-tree kernels emit no RST.**

| Model | slowloris | rudy |
| --- | --- | --- |
| og_bidir | 1.0000 (68) | 0.9130 (66) |
| og_nomtd | 0.9565 (70) | 0.9130 (59) |
| vanilla | 0.4348 (0) | 0.4348 (0) |
| advtrain | 0.4348 (0) | 0.1739 (0) |

**Live-aligned offline eval.** On the live corpus eval rows ($n=19639$), full-denominator FPRs are: og_bidir $0.0083$ ($35$ FP, the recorded criterion value $0.008321... ≤ 0.05$), vanilla $0.0000$, advtrain $0.0017$, costaware $0.0057$, og_nomtd $0.0024$, og_unidir $0.0105$, with recalls $0.9697$--$0.9981$ (receipt `phase7d1-live-align.json`). Live benign subgroup offload for OG-Bidir is highly selective: chaos-noise $0.0146$, chunked-upload $0$, flash $0.0179$, http2 $0.4135$, normal $0.0192$, sse $0$, with completions $0.9715$, $0.9483$, $0.9950$, $0.3328$, $0.9942$, and $1.0000$ respectively. The http2 completion $\approx 0.33$ recorded in that 7D1 receipt is historical and bug-labeled: its root cause was generator paths missing `.bin` ($404$ on two of three paths, identical across vanilla $0.3321$ and advtrain $0.3324$), not a defense effect. The generator was fixed in Phase 7F, whose sanity run records http2 completion $1.0$ ($8$ s, $4$ parallel workers, criterion $≥ 0.95$; receipt `phase7f-rq4-eval.json`).

**Layer-0 under flood (Table 12).** In the bounded Phase 7B-4 flood, $44872$ SYNs pass statelessly and $22277$ unsolicited ACKs are filtered with $0$ flow creates: flood traffic never allocates flow state. The compound attack (EoT B2 Slowloris plus `hping3 -A --rand-source`) records $37751$ unsolicited ACKs filtered, $396$ stateless SYN passes, and $396$ flow creates (the admitted Slowloris connections), with probe success $0.75$ throughout. The ringbuf token bucket emits $473$ events in total across $1$-s buckets $[142, 35, 29, 32, 29, 39, 31, 40]$ (bucket sum $377$, first bucket partial), with $87$ rate-limited and $0$ reserve-failed deltas---the telemetry channel degrades by shaping, not by loss of reservation.

**Table 12 — Layer-0 flood counters (receipts `phase7b-dataplane-verify.json`, `phase7d1-live-align.json`).**

| Scenario | Stateless SYN | Unsol. ACK filt. | Flow creates |
| --- | --- | --- | --- |
| 7B-4 bounded flood | 44872 | 22277 | 0 |
| 7D1 compound | 396 | 37751 | 396 |

![figures/fig4_whitebox_eot_and_modern_benign.pdf](figures/fig4_whitebox_eot_and_modern_benign.pdf)

*Figure 4 — White-box EoT and modern-benign evidence (receipt `phase7d1-live-align.json`): B2/B4 EoT probe success by model (attacker optimized against OG-Bidir per receipt definition), escape rates, and live benign subgroup offload.*

**White-box EoT (Table 13).** The EoT attacker is optimized against OG-Bidir by the receipt's definition and executed live against each attached model in turn. At B4, probe success is $0.5455$ (OG-Bidir), $0.2727$ (OG-NoMTD), $0.1667$ (advtrain), and $0.1250$ (vanilla); at B2 the ordering is preserved ($0.8750$, $0.8125$, $0.0909$, $0.3571$). Escape rates (fraction of attacker-chosen variants classified benign offline in the search) are $1.0$ for both cascade variants at both budgets---the search escapes the *static* snapshot yet live probe success remains highest for the cascade, because escape is measured on the optimizer's model snapshot while live execution re-decides flows under sticky assignment, epoch salt, and teardown mitigation. This gap between offline escape and live impact is a problem-space measurement point [pierazzi2020problem], not a contradiction: the EoT search optimizes feature-space parameters, the live victim scores connection-level outcomes. The compound attack (EoT B2 plus ACK flood, above) further holds probe success at $0.75$ under $396$ admitted attacker flows.

**Table 13 — EoT head-to-head (receipt `phase7d1-live-align.json`): live probe success and offline escape rate at budgets B2/B4.**

| Model | B2 probe | B2 escape | B4 probe | B4 escape |
| --- | --- | --- | --- | --- |
| og_bidir | 0.8750 | 1.0000 | 0.5455 | 1.0000 |
| og_nomtd | 0.8125 | 1.0000 | 0.2727 | 1.0000 |
| vanilla | 0.0909 | 0.9061 | 0.1250 | 0.8976 |
| advtrain | 0.3571 | 0.8835 | 0.1667 | 0.7111 |

**Mimicry.** The fixed mimicry worker sends $35$ clean GETs then drips $80 \times 0.25$ s on one keep-alive connection. Under OG-Bidir the located flow records epoch $1$ with outcome `eof` (criterion pass: epoch $≥ 1$, no setup error); under vanilla it records epoch $3$ with outcome `data` (receipt `phase7d1-live-align.json`, `check_7d1_4`). The keep-alive mimicry pattern [wagner2002mimicry] is therefore handled by the cascade's window/EWMA trajectory in this run, with the caveat that the dump-delta flagged fraction is a documented proxy (flows may expire between dumps).

**Tier-1 Pareto (PCAP calibration).** Table 14 sweeps the demotion parameter $ε$ in the PCAP OG-Bidir calibration (`phase7d1-pcap-rq1.json`): at $ε_\mathrm{frac}=0$ the sole clear-benign leaf yields calibration clean offload $0.8151$ with perturbed escape $0.0460$ and fast-drop FPR $0$; at every $ε_\mathrm{frac} > 0$ row ($0.02$, $0.05$, $0.10$) the clear-benign set empties, offload collapses to $0$, and escape is $0$---feasible but useless. The selected configuration is therefore $ε = 0$ with leaf-escape budget $0.05$ respected on clean data ($0.0460 ≤ 0.05$). In the live-aligned calibration the $ε=0$ row instead records clean offload $0.7772$ and perturbed escape $0.0089$ (receipt `phase7d1-live-align.json`). The PCAP row is the honest selectivity warning: one-sided demotion buys escape resistance by spending the only fast-pass leaf.

**Table 14 — Tier-1 Pareto, PCAP OG-Bidir calibration (receipt `phase7d1-pcap-rq1.json`): calibration clean offload and perturbed escape per $ε_\mathrm{frac}$; fast-drop FPR $0$ in all rows.**

| $ε_\mathrm{frac}$ | Clean offload | Perturbed escape |
| --- | --- | --- |
| 0.00 | 0.8151 | 0.0460 |
| 0.02 | 0.0000 | 0.0000 |
| 0.05 | 0.0000 | 0.0000 |
| 0.10 | 0.0000 | 0.0000 |

### RQ3: Guarded continual adaptation

![figures/fig5_rq3_zero_day_and_circuit_breaker.pdf](figures/fig5_rq3_zero_day_and_circuit_breaker.pdf)

*Figure 5 — RQ3 zero-day adaptation and circuit breaker (receipt `phase7d2-rq3-eval.json`): Wave-0/Wave-2 SlowRead probe success and the ExpC breaker trip/rollback sequence.*

**ExpA (Wave 0 $→$ Wave 2).** Table 15 traces one guarded wave. Wave 0 (never trained on SlowRead) records SlowRead probe success $0.1818$ ($4/22$ completed, $18$ errors). The Wave 1 capture window (SlowRead $-X$ plus feedback HTTPS-C2 on $8443$ at budget B2, $77$ beacons attempted, $0$ delivered) yields $131$ ringbuf events of which the oracle labels $0$ attack, $3$ benign, and $128$ abstain---new labeled rows total $3$ benign, `zeroday_slowread_attack_rows` $= 0$. The learner nevertheless returns `ACCEPT`: golden FPR $0.0014$ ($0.00137$ recorded; golden-normal $0$, golden-chaos $0$, worst subgroup $0.0278$ benign-chaos-noise) and replay-val recall $0.9968$ pass the canary, and the paced hot-swap promotes bank 1 ($13$ Tier-1 and $341$ Tier-2 nodes, shadow write $26.946$ ms, atomic flip $1 \mu$s). Wave 2 probe success is then $0.9130$ for SlowRead, $0.9130$ for RUDY, and $1.0000$ for Slowloris, while HTTPS-C2 on $8443$ records soft-throttle delta $221$ with dump-attributed RST $0$. The attribution caveat is essential: with $0$ new attack rows, the Wave 2 gain cannot be credited to SlowRead supervision in the pool; it is consistent with replay-dominated retraining (replay rows after $= 16234$) plus the swap itself, and Section VII carries this as an open attribution gap rather than a learning claim.

**Table 15 — ExpA guarded wave (receipt `phase7d2-rq3-eval.json`): Wave 0 baseline, Wave 1 learner decision, Wave 2 promoted-bank probes.**

| Stage | Recorded outcome | Key values | Notes |
| --- | --- | --- | --- |
| Wave 0 SlowRead | probe $0.1818$ | $4/22$ compl., $18$ err | never trained on SlowRead |
| Wave 1 capture | oracle $0$ atk/$3$ ben/$128$ abst. | $131$ events, $3$ new rows | feedback C2 $0/77$ delivered |
| Wave 1 learner | `ACCEPT` | golden $0.0014$, replay-val $0.9968$ | worst-subgroup $0.0278$ |
| Hot-swap | bank $0→1$ | shadow $26.946$ ms, flip $1 \mu$s | $13$/$341$ nodes |
| Wave 2 SlowRead | probe $0.9130$ | --- | promoted bank |
| Wave 2 RUDY | probe $0.9130$ | --- | promoted bank |
| Wave 2 Slowloris | probe $1.0000$ | --- | promoted bank |
| Wave 2 HTTPS-C2 $8443$ | probe $1.0000$ | soft $221$, RST-attr. $0$ | soft-only by design |

![figures/fig6_rq3_poisoning_and_hotswap.pdf](figures/fig6_rq3_poisoning_and_hotswap.pdf)

*Figure 6 — RQ3 poisoning/noise sweeps and hot-swap continuity (receipt `phase7d2-rq3-eval.json`): guarded versus unguarded golden FPR and replay-val recall under label noise $η$ and benign-mimicry poisoning; keep-alive survival with and without swaps.*

**ExpB0 (oracle FAR control).** On chaos-corrupted benign windows the gated and ungated oracle false-attack rates are identical $0.0$ in every recorded cell: chaos ($350$ events), severe-chaos ($292$ events), and flash ($0$ events, FAR recorded $0.0$). Confidence gating therefore adds nothing when the oracle abstains on nothing in these windows; the abstention machinery is exercised in ExpA ($128$ abstentions) but does not change FAR here.

**Table 16 — ExpB0 oracle false-attack rate (receipt `phase7d2-rq3-eval.json`).**

| Scenario | Events | FAR gated | FAR ungated |
| --- | --- | --- | --- |
| chaos | 350 | 0.0 | 0.0 |
| severe_chaos | 292 | 0.0 | 0.0 |
| flash | 0 | 0.0 | 0.0 |

**ExpB1 (label-noise sweep).** Table 17 records the 10-wave sweeps at $η \in \0, 0.05, 0.1, 0.15, 0.2\$. Guarded mode never accepts: at every $η$ including $0$, golden FPR is $0.0165$, worst-subgroup FPR $0.1235$, replay-val recall $0.9399$, with $0$ accepts and $10$ rollbacks---the worst-subgroup canary is the binding constraint, so the recorded guarded breaking point is `None` (no acceptance to break). Unguarded mode accepts all waves; its recorded breaking point is $η = 0.05$: at $η=0$ replay-val recall is already $0.0$ (golden $0.0$), and for $η ≥ 0.05$ replay-val recall stays $0.0584$--$0.0844$ while worst-subgroup FPR reaches $1.0000$ at $η=0.2$. Zero-day recall is `None` in every cell (pool unavailable in this harness; Section VII).

**Table 17 — ExpB1 label-noise sweep, 10 waves per cell (receipt `phase7d2-rq3-eval.json`). Breaking points: guarded `None`, unguarded $0.05$. Zero-day recall `None` (recorded) in all cells.**

| $η$ | G-golden | G-worst | G-replay | G acc/roll | U-golden | U-worst | U-replay | U acc/roll |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0.00 | 0.0165 | 0.1235 | 0.9399 | 0/10 | 0.0000 | 0.0000 | 0.0000 | 10/0 |
| 0.05 | 0.0165 | 0.1235 | 0.9399 | 0/10 | 0.0576 | 0.3333 | 0.0844 | 10/0 |
| 0.10 | 0.0165 | 0.1235 | 0.9399 | 0/10 | 0.0425 | 0.2222 | 0.0666 | 10/0 |
| 0.15 | 0.0165 | 0.1235 | 0.9399 | 0/10 | 0.0439 | 0.5000 | 0.0584 | 10/0 |
| 0.20 | 0.0165 | 0.1235 | 0.9399 | 0/10 | 0.1001 | 1.0000 | 0.0633 | 10/0 |

**ExpB2 (poison sweep).** Table 18 repeats the design with benign-mimicry poison fractions $\0.1, 0.25, 0.4, 0.6\$. Guarded mode again never accepts ($0/10$ at every fraction, same golden/worst/ replay values as ExpB1: the canary sees the same candidate failure signature), and both breaking points record `None`. Unguarded, replay-val recall is $0.0$ at fraction $0.1$ but $\approx 1.0$ at fractions $≥ 0.25$ ($0.9984$, $1.0000$, $1.0000$): poisoned replay rows are *learned*, so the replay-val guard itself is poisoned in unguarded mode, while worst-subgroup FPR reaches $0.6667$ at fractions $0.25$/$0.4$. The asymmetry with ExpB1 is the point: random label noise destroys replay recall everywhere, whereas targeted mimicry poisoning preserves (poisoned) replay recall and is only stopped by the golden/worst-subgroup guards---which in guarded mode stop everything, including clean waves.

**Table 18 — ExpB2 poisoning sweep, 10 waves per cell (receipt `phase7d2-rq3-eval.json`). Breaking points: guarded `None`, unguarded `None`. Zero-day recall `None` (recorded) in all cells.**

| Frac. | G-golden | G-worst | G-replay | G acc/roll | U-golden | U-worst | U-replay | U acc/roll |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0.10 | 0.0165 | 0.1235 | 0.9399 | 0/10 | 0.0027 | 0.0247 | 0.0000 | 10/0 |
| 0.25 | 0.0165 | 0.1235 | 0.9399 | 0/10 | 0.0329 | 0.6667 | 0.9984 | 10/0 |
| 0.40 | 0.0165 | 0.1235 | 0.9399 | 0/10 | 0.0233 | 0.6667 | 1.0000 | 10/0 |
| 0.60 | 0.0165 | 0.1235 | 0.9399 | 0/10 | 0.0453 | 0.1944 | 1.0000 | 10/0 |

**Table 19 — ExpC circuit breaker (receipt `phase7d2-rq3-eval.json`): a bad bank (Tier-2 $+100$ leaves) is staged live; Run 1 has no breaker, Run 2 arms it.**

| Run | Generator compl. | RSTs | Trip | Rollback |
| --- | --- | --- | --- | --- |
| Run 1 (no breaker) | 0.5789 | post-3s $1548$ (total $1563$) | --- | --- |
| Run 2 (breaker) | 0.9869 | total $84$ | $1009.1$ ms | flip $7643 \mu$s to bank 0, verified |

**ExpC (circuit breaker).** Table 19 stages a deliberately bad bank (root UNCERTAIN Tier-1 plus $+100$ Tier-2 leaves) and flips to it under live flash traffic. Without a breaker (Run 1), generator completion falls to $0.5789$ ($33/57$) with $1548$ post-flip RSTs ($1563$ total). With the breaker armed (Run 2), the monitor trips at $1009.1$ ms ($1009.116$ ms recorded; benign HTTP error rate $0.2 > 0.05$) and rolls back to the safe bank 0 with a $7643 \mu$s recorded flip ($7643.124 \mu$s), verified by a fresh $4$-s probe at $1.0000$ immediately after burn-in; whole-run completion is $0.9869$ with $84$ total RSTs. The breaker therefore contains a bad promotion within $\approx 1$ s in this staged fault model---the $7643 \mu$s flip is a loader-path rollback duration, not a zero-loss guarantee.

**ExpD (hot-swap continuity).** Table 20 runs $20$-s mixed benign load with $10$ keep-alive connections, with $5$ paced swaps alternating banks versus a no-swap baseline. Keep-alive survival is $1/10$ with swaps and $0/10$ without; the recorded swap-attributable loss is $-1$ (criterion $≤ 1$ passes): swaps did not reduce survival in this paired run, but absolute survival is model-dominated ($1/10$ vs $0/10$) and must not be read as a swap-safety proof. Completion ($0.9858$ vs $0.9840$), p95 latency ($206.6$ ms vs $206.3$ ms), and drop deltas ($0$ both) are indistinguishable; shadow writes span $32.327$--$51.655$ ms with atomic flips of $1$--$2 \mu$s ($50 \mu$s pace). RST deltas are $37$ (swaps) vs $30$ (baseline).

**Table 20 — ExpD hot-swap continuity (receipt `phase7d2-rq3-eval.json`): $5$ swaps vs.\ no-swap baseline.**

| Arm | Swaps | Keepalive surv. | Completion | p95 | RST delta |
| --- | --- | --- | --- | --- | --- |
| with swaps | 5 | 1/10 | 0.9858 | 206.6 ms | 37 |
| baseline | 0 | 0/10 | 0.9840 | 206.3 ms | 30 |

### RQ4: Kernel-time cost, effective latency, and CPU isolation

![figures/fig7_rq4_kernel_and_isolation.pdf](figures/fig7_rq4_kernel_and_isolation.pdf)

*Figure 7 — RQ4 kernel and isolation evidence (receipt `phase7f-rq4-eval.json`): Panel A bench kernel medians (og_fast pure Tier-1, og_fast audit31, og_slow, egress TC) with $L_\mathrm{eff}$ diamonds per regime; Panel B CPU isolation in four conditions (idle, CP-isolated on cores $12$--$15$, CP-co-located on cores $0$--$7$, CP-unpinned; data plane pinned to cores $0$--$7$ in all conditions).*

Bench method (Phase 7F stateful reseed bench). The cascade paths are measured with `og-bench --reseed-every 24 --batches 4000`: every $24$ repeats the loader restores a captured flow/egress/suspect snapshot (`win_pkts`$=5$, `epoch_id`$=1$, `fast_pass_cached`$=1$ for the fast paths and $0$ for the slow path, `ewma_iat_us`$=1000$, timestamps re-stamped per restore) *outside* the `bpf_prog_test_run` timer, so kernel duration excludes restore cost and a $24$-packet window stays inside the $32$-packet window (no rollover or EWMA-collapse artifact); snapshot rollback includes a `suspect_flow_map` delete, because suspect-resident flows bypass the epoch cache. Seeds are empirical-kernel-probe verified rather than assumed: the fast seed is `replay_pool` row $0$ (label $0$), and the slow seed uses constructed parameters (packet length $200$, server packets $4$, server bytes $800$) on a label-$1$ template at replay index $2700$, probe-verified at Tier-2 executions $480/480$. The superseded Phase 7E single-call $100000$-repeat numbers were loop artifacts of that harness (a repeatedly executed single packet drifts window/EWMA state), which is why they are replaced rather than averaged with the reseed medians below.

Table 21 reports $5$ trials per path. Kernel medians (IQR): noop $5$ ns ($1$), vanilla $72$ ns ($15$), advtrain $80$ ns ($5$), OG-Fast pure Tier-1 (`audit_mask`$=0$) $262$ ns ($34$) with Tier-2 executions $0/96000$ in every trial and $96000$ cache hits, OG-Fast with `audit_mask`$=31$ $314$ ns ($6$) with Tier-2 median $2159/96000$ ($2.2%$) and median $93841$ cache hits / $2159$ audits, and OG-Slow $461$ ns ($123$) with Tier-2 executions $96000/96000$ in every trial. The egress TC program benches at $53$ ns kernel in a single legacy-bench attempt ($1000$ repeats, no IQR recorded---labelled exactly that in Table 21). Effective-latency accounting (below) therefore uses $L_\mathrm{fast} = 314$ ns (audit-$31$ fast path) and $L_\mathrm{slow} = 461$ ns.

**Table 21 — Kernel bench medians (IQR), ns/pkt, $5$ trials (receipt `phase7f-rq4-eval.json`). Cascade paths use the stateful reseed bench ($24$-repeat windows, $4000$ batches); noop/vanilla/advtrain use the legacy bench ($100000$ repeats). Egress TC: $53$ ns from a single legacy-bench attempt ($1000$ repeats, no IQR recorded).**

| Path | Kernel med. (IQR) | Tier2 execs med. | Cache hits med. | Audits med. | Note |
| --- | --- | --- | --- | --- | --- |
| noop | 5 (1) | --- | --- | --- | legacy bench |
| vanilla | 72 (15) | --- | --- | --- | single tree |
| advtrain | 80 (5) | --- | --- | --- | single tree |
| og_fast pure | 262 (34) | 0 | 96000 | 0 | audit mask $0$ |
| og_fast audit31 | 314 (6) | 2159 | 93841 | 2159 | audit mask $31$ |
| og_slow | 461 (123) | 96000 | 0 | 0 | constructed seed |
| egress_tc | 53 | --- | --- | --- | single attempt, no IQR |

Effective cascaded latency uses $L_\mathrm{eff} = r L_\mathrm{fast} + (1-r) L_\mathrm{slow}$ with $L_\mathrm{fast} = 314$ ns (audit-$31$ fast path), $L_\mathrm{slow} = 461$ ns, and regime offload $r$ (Table 22): $L_\mathrm{eff} = 400.2$ ns at $r = 0.4135$ (http2 regime, the OG-Bidir live http2 offload; $400.216$ ns at $3$ d.p.), $422.9$ ns at $r = 0.2595$ (PCAP evaluated subset; $422.854$ ns), and $458.2$ ns at $r = 0.0192$ (mixed-normal regime, the live normal offload $0.0192$; $458.178$ ns). Expected latency therefore decreases monotonically with offload and stays below the OG-Slow bound ($461$ ns) at every regime; no near-vanilla claim is made, because the vanilla bench median ($72$ ns) is a single-tree gate cost, not a cascade-path cost. Verifier counts (Table 3: Tier-1 $176683$, Tier-2 $7104$, egress $1862$, vanilla $18502$, noop $2$) and the per-map memory audit (Table 4: OG $40946.457$ KB vs. vanilla $28686.824$ KB) complete the cost accounting in Section IV.

$$
L_{\mathrm{eff}} = r \cdot 314 + (1-r) \cdot 461 \ \mathrm{ns}, \qquad r \in \{0.4135,\ 0.2595,\ 0.0192\}.
$$

**Table 22 — Effective cascaded latency per regime (receipt `phase7f-rq4-eval.json`, `effective_latency`): $L_\mathrm{eff}$ at offload $r$ with $L_\mathrm{fast}=314$ ns, $L_\mathrm{slow}=461$ ns; $L_\mathrm{eff}$ decreases monotonically with $r$, below the OG-Slow bound throughout.**

| Regime | $r$ | $L_\mathrm{eff}$ (ns) | $L_\mathrm{eff}$ (ns, 3 d.p.) |
| --- | --- | --- | --- |
| http2 | 0.4135 | 400.2 | 400.216 |
| pcap_evaluated | 0.2595 | 422.9 | 422.854 |
| mixed_normal | 0.0192 | 458.2 | 458.178 |

**CPU isolation (Table 23).** Each condition is a single $12$ s run of `ab -t12 -c50` HTTP/1.1 load (`ab -k` omitted: $-k$ with $-t$ hangs at completion with `apr_pollset_poll` rc $119$, so the load is close-mode HTTP/1.1), with the data plane pinned to cores $0$--$7$ (nginx workers and the `ab` client recorded on $0$--$7$ throughout) and control-plane (CP) retraining either absent (idle), pinned in-child to cores $12$--$15$, co-located on cores $0$--$7$, or unpinned on cores $0$--$15$. Completion is $100.0%$ with $0$ drops in all four conditions. Request rates are $97.72$ req/s (idle), $94.97$ (isolated), $116.73$ (co-located, nominally highest), and $102.90$ (unpinned); with a single run per condition this spread is within run variance and no ordering claim is made. Median latency is $2$--$3$ ms in every condition, but p95 is $1025$--$1030$ ms throughout---a recorded bimodal tail (roughly half of requests complete in milliseconds, the tail sits near $1.03$ s) that no condition removes. CP iterations ($0$ idle; $35$ isolated, $32$ co-located, $29$ unpinned) record wall sums of $5106.1$ ms, $4648.8$ ms, and $4145.6$ ms at peak RSS $37.92$/$37.93$/$37.93$ MB (per-condition sums/peaks from the receipt); every recorded CP iteration detail in the loaded conditions decides `REJECT_ROLLBACK` (`promoted` $=$ False), so the experiment measures retraining interference on the pinned data plane, not successful adaptation under load.

**Table 23 — CPU isolation, single $12$ s run per condition, `ab -t12 -c50` HTTP/1.1 (receipt `phase7f-rq4-eval.json`): data plane pinned to cores $0$--$7$; CP wall is the per-condition iteration sum and RSS the peak.**

| Cond. | req/s | Compl. % | p50 ms | p95 ms | Drops | CP iters | CP wall ms | RSS MB | Affinity |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| idle | 97.72 | 100.0 | 3 | 1026 | 0 | 0 | --- | --- | n/a |
| isolated | 94.97 | 100.0 | 2 | 1025 | 0 | 35 | 5106.1 | 37.92 | $[12,13,14,15]$ |
| colocated | 116.73 | 100.0 | 2 | 1030 | 0 | 32 | 4648.8 | 37.93 | $[0..7]$ |
| unpinned | 102.90 | 100.0 | 2 | 1028 | 0 | 29 | 4145.6 | 37.93 | $[0..15]$ |

## VII. Discussion and Honest Limitations

**The evaluation gate is the RQ1 story.** Primary PCAP recall collapses for every model because $21734$ of $22965$ malware TEST-split flows ($94.6%$, final 7D1 run; the Phase 7C run on the same split/gate recorded $6673$ after an extractor change) never reach the shared `min_pkts` $=6$ gate and predict $0$ by definition. On the evaluated subset, vanilla is perfect (recall $1.0000$, F1 $0.9923$) and the cascade variants ($0.9185$--$0.9345$) do *not* beat it; adversarially trained trees collapse on both definitions. Any claim that the cascade "wins" RQ1 on PCAP would be false under the final receipt. What the cascade buys on this track is Tier-1 offload structure ($0.2595$ evaluated) and live problem-space behavior (RQ2), at a recall cost on evaluated real-PCAP flows relative to a single vanilla tree. Short-flow handling (earlier evaluation, sub-threshold heuristics) is open future work, not a result.

**Offload selectivity is regime-dependent.** $ε > 0$ demotion empties the clear-benign leaf set in PCAP calibration (offload $0.8151 → 0$), and live OG-Bidir offload is $0.4135$ on http2 but $≤ 0.0192$ on normal, flash, and chaos-noise subgroups ($0$ on chunked-upload and sse). $L_\mathrm{eff}$ therefore spans $400.2$ ns (http2) to $458.2$ ns (mixed-normal), decreasing monotonically with offload and below the OG-Slow bound ($461$ ns) at every measured regime: the cascade's expected kernel cost is a workload property, and quoting a single cascaded latency without its regime $r$ would be misleading.

**Label noise and poisoning break different guards.** At $η ≥ 0.05$ unguarded replay-val recall collapses to $0.0584$--$0.0844$ (from $0.0$ already at $η=0$ in this harness) with worst-subgroup FPR up to $1.0000$; the recorded unguarded breaking point is $η = 0.05$. Guarded mode never accepts any wave in either sweep ($0/10$ everywhere, worst $0.1235$, golden $0.0165$, replay-val $0.9399$): the canary is safe but vacuous as an adaptation mechanism in the sweep harness, because the binding worst-subgroup failure fires even at $η = 0$ and poison fraction $0.1$. Under poisoning, unguarded replay-val recall is learned back to $\approx 1.0$ at fractions $≥ 0.25$---the guard input itself is poisoned. Replay dilution under label noise ($η ≥ 0.05$) is therefore not contained by rollback alone; it requires either a second labeling channel or a guard whose replay estimate cannot be trained on by the pool it guards.

**Zero-day recall is unmeasured in the 7D2 sweeps.** Every ExpB1/ExpB2 cell records `zeroday_recall` $=$ `None` (pool unavailable): the sweeps measure golden FPR, worst-subgroup FPR, and replay-val recall only. Breaking points quoted above are therefore defined on those recorded quantities, and no zero-day claim is made from the sweeps. ExpA's Wave 2 SlowRead probe ($0.9130$) is a single live result with $0$ new attack rows in the pool (Section VI); attributing it to continual learning rather than replay-dominated retraining plus mitigation would exceed the receipt.

**Keep-alive survival is model-dominated.** ExpD survival is $1/10$ with swaps and $0/10$ without (recorded attributable $-1$): swaps do not explain the loss, but absolute survival is poor in both arms because the promoted/live models throttle established keep-alive flows under mixed load. Hot-swap continuity ($\approx 33$--$52$ ms shadow writes, $1$--$2 \mu$s flips, $0$ drop delta) is supported; keep-alive preservation by the *model* is not.

**Generator and bench caveats.** The http2 live generator's $\approx 0.33$ completion in the Phase 7D1 receipts was a generator bug (paths missing `.bin`, $404$ on two of three paths), fixed in Phase 7F with a sanity completion of $1.0$; the Phase 7D1 http2 numbers are retained above only as historical-recorded values under that bug label, and no http2 completion difference is attributed to any defense. For RQ4: the egress TC bench rests on a single legacy-bench attempt with no IQR recorded; the CPU-isolation table rests on a single $12$ s run per condition (rate spread within run variance, with a $\approx 1.03$ s p95 bimodal tail in all conditions); the OG-Slow bench seed is constructed (packet length $200$, server packets $4$, server bytes $800$ on a label-$1$ template), disclosed here and probe-verified at $480/480$ Tier-2 executions; and bench kernel durations are per-repeat averages from `bpf_prog_test_run` on this WSL2 host, so medians remain machine-state sensitive despite the reseed design.

**Scope of the environment.** All live evidence comes from WSL2, veth pairs, network namespaces, and SKB/generic XDP plus TC, on a $16$-processor host (kernel `6.18.58.1-microsoft-standard-WSL2`). Bench numbers are `bpf_prog_test_run` kernel durations under that environment (egress TC from a single legacy-bench attempt at $1000$ repeats); latency and completion numbers are wall-clock outcomes on the same testbed. Nothing here licenses a native-XDP, bare-metal, or line-rate extrapolation, and the microsecond flip figures are loader-path durations for bank-index flips, not measurements of zero packet loss. The defensive wins that survive these caveats are the paired comparisons inside one receipt: hard drop vs.\ teardown, guarded vs.\ unguarded sweeps, breaker on/off, and EoT-transfer across models. Receipt map for reproduction. Every number in this paper can be traced to a single receipt file under `docs/receipts/`: testbed physics to `phase7a-physics-verify.json`; teardown, Layer-0 flood, token-bucket, and the $914$-row unit parity to `phase7b-dataplane-verify.json` and `phase7b-unit-parity-check.txt`; RQ1 primary/secondary metrics and PCAP provenance to `phase7d1-pcap-rq1.json`; live rescue, EoT, compound, mimicry, offline-eval FPRs, and live benign offload to `phase7d1-live-align.json`; ExpA--ExpD continual-learning results to `phase7d2-rq3-eval.json`; kernel bench, effective latency, verifier counts, memory audit, and CPU isolation to `phase7f-rq4-eval.json`; and figure sources to `phase7f-figures-manifest.txt`. Companion human-readable summaries (`*-summary.txt`) sit beside each JSON receipt. A reader who re-runs only the referenced receipt scripts should obtain the recorded values up to the documented WSL2 timing noise; a reader who cannot should treat the corresponding claim as unsupported, which is precisely the discipline the receipts were created to enforce.

## VIII. Related Work

**Programmable kernel packet processing.** Høiland-Jørgensen et al. [hoiland2018xdp] describe the eXpress Data Path design that makes early receive-path processing practical; OrthoGuard-XDP's Tier-1/Tier-2 split is shaped by the verifier and ingress constraints that work documents. Gregg [gregg2019bpf] catalogues BPF-based observability and performance tooling; the bench and verifier accounting in RQ4 follows that measurement-first tradition. TCP semantics [rfc793tcp], incremental checksum update for synthesized RSTs [rfc1624checksum], and TLS 1.3 transport assumptions for the soft-only $8443$ policy [rfc8446tls] anchor the packet-level mechanisms.

**Machine learning for security: methodology.** Sommer and Paxson [sommer2010closed] argue that ML-based network intrusion detection must confront semantic-gap and closed-world problems---the same gap the victim-telemetry oracle narrows by labeling from victim outcomes, and the same closed world its own rules create. Arp et al. [arp2022dos] enumerate pitfalls (biased collection, inappropriate measures) avoided here by flow-disjoint splits, first-evaluated-snapshot scoring, and per-component probe reporting. Pendlebury et al. [pendlebury2019tesseract] show how spatial/temporal bias inflates malware-classification results; infected-host-centric provenance and temporal per-file splits respond directly. Garcia et al. [garcia2014ctu] provide the CTU-13 comparison and dataset lineage for the RQ1 captures, and Sharafaldin et al. [sharafaldin2018cicids] represent the modern generated-IDS-dataset line against which live-generator caveats (e.g.\ http2 completion) should be read. Axelsson [axelsson2000base] supplies the base-rate framing for $872$-vs-$22965$ PCAP imbalance; Denning [denning1987intrusion] and Paxson [paxson1999bro] mark the model-based and real-time-system ancestors of in-network detection.

**Trees, ensembles, and sketches.** CART [breiman1984cart], C4.5 [quinlan1993c45] and its induction foundations [quinlan1986induction], and standard references [hastie2001elements] underlie the exported integer trees; ensemble diversity arguments [dietterich2002ensembles, breiman1996bagging] motivate disjoint experts, here hardened into a sticky-weighted normalization with a recorded canonical norm case. Cormode and Muthukrishnan [cormode2005improved] supply the Count-Min Sketch used at admission.

**Adversarial ML and the problem space.** Pierazzi et al. [pierazzi2020problem] formalize realizable, impact-preserving attacks and warn against feature-space-only evaluation; RQ2's live EoT execution---padding, jitter, burst, and segment shaping scored by victim impact---applies that framing to a kernel-resident detector, including infrastructure attacks (eviction flooding, update poisoning) that feature-space studies omit. The adaptive-attack discipline follows [szegedy2014intriguing, goodfellow2015explaining, madry2018towards, carlini2017towards, biggio2018wild, athalye2018obfuscated]: optimize against a named defense, execute it live, and report where offline escape ($1.0000$ for the cascade) and live impact ($0.5455$ probe) diverge. Wagner and Soto [wagner2002mimicry] originate the mimicry pattern tested in RQ2. Gilbert [gilbert1960burst] is the classical burst-noise reference behind the Gilbert-burst chaos profile.

**Drift and continual learning.** Concept-drift surveys [gama2014survey] and malware drift detection [jordaney2017transcend] frame the oracle-plus-canary loop; catastrophic forgetting [kirkpatrick2017overcoming] motivates replay-buffer training with held-out replay-val guards. OrthoGuard-XDP's negative sweep results (guarded $0/10$ acceptance, zero-day `None`) are reported as the current boundary of that loop under kernel constraints.

## IX. Conclusion

OrthoGuard-XDP shows that a cascaded, cost-aware mixture-of-experts can run inside realistic final-model verifier budgets (Tier-1 $176683$, Tier-2 $7104$, egress TC $1862$, vanilla $18502$, noop $2$ processed instructions), price its full map union at $40946.457$ KB, and---at measured offloads---cost $400.2$ ns, $422.9$ ns, or $458.2$ ns effective kernel latency depending on regime, below the OG-Slow bound throughout. Live, its defensible wins are mechanism-level and paired: Layer-0 admits $0$ flood flows ($44872$ stateless SYNs), RST teardown rescues Slowloris/RUDY/ SlowRead probe success where hard dropping cannot ($0.3810 → 0.9375$ and beyond, $138/138$ checksum-valid), white-box EoT B4 probe success ($0.5455$) exceeds single-tree baselines ($0.1250$--$0.1667$) while soft-only handling keeps $8443$ RST at $0$, and a circuit breaker contains a staged bad bank in $1009.1$ ms. The same receipts bound the claims tightly: the PCAP gate collapses primary recall for all models and vanilla leads on the evaluated subset, label noise $η ≥ 0.05$ collapses unguarded replay recall while the guarded sweep accepts nothing, zero-day recall is `None` in the sweeps, the egress TC bench rests on a single attempt with no IQR recorded, and every live number comes from WSL2/veth SKB/generic XDP with no line-rate implication. We regard the negative results as part of the contribution: they localize which parts of a self-defending, self-updating kernel filter are load-bearing today (admission, teardown, breaker, parity) and which are not (short-flow evaluation, noise-robust guarded adaptation). Closing the short-flow and label-noise gaps on native-XDP hardware is the natural next receipt.

## References

- [hoiland2018xdp] Hoiland-Jorgensen, Toke, Brouer, Jesper Dangaard, Borkmann, Daniel, Berger, Manfred, Fastabend, John, Herbert, Tom, Miller, David, McKenney, Paul E. "The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel." Proceedings of the 14th International Conference on CoNEXT, 2018.
- [sommer2010closed] Sommer, Robin, Paxson, Vern. "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection." IEEE Symposium on Security and Privacy, 2010.
- [pendlebury2019tesseract] Pendlebury, Feargus, Pierazzi, Fabio, Jordaney, Roberto, Kinder, Johannes, Cavallaro, Lorenzo. "TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time." USENIX Security Symposium, 2019.
- [arp2022dos] Arp, Daniel, Quiring, Erwin, Pendlebury, Feargus, Warnecke, Alexander, Pierazzi, Fabio, Wressnegger, Christian, Cavallaro, Lorenzo, Rieck, Konrad. "Dos and Don'ts of Machine Learning in Computer Security." USENIX Security Symposium, 2022.
- [pierazzi2020problem] Pierazzi, Fabio, Pendlebury, Feargus, Pierazzi, Stefano, Cavallaro, Lorenzo. "Intriguing Properties of Adversarial Machine Learning Attacks in the Problem Space." IEEE Symposium on Security and Privacy, 2020.
- [garcia2014ctu] Garcia, Sebastian, Grill, Martin, Stiborek, Jiri, Zunino, Alejandro. "An Empirical Comparison of Botnet Detection Methods." Computers & Security, 2014.
- [jordaney2017transcend] Jordaney, Roberto et al. "Transcend: Detecting Concept Drift in Malware Classification Models." USENIX Security Symposium, 2017.
- [axelsson2000base] Axelsson, Stefan. "The Base-Rate Fallacy and the Difficulty of Intrusion Detection." ACM Transactions on Information and System Security, 2000.
- [paxson1999bro] Paxson, Vern. "Bro: A System for Detecting Network Intruders in Real-Time." USENIX Security Symposium, 1999.
- [wagner2002mimicry] Wagner, David, Soto, Paolo. "Mimicry Attacks on Host-Based Intrusion Detection Systems." USENIX Security Symposium, 2002.
- [gilbert1960burst] Gilbert, Elliott N. "Capacity of a Burst-Noise Channel." Bell System Technical Journal, 1960.
- [gregg2019bpf] Gregg, Brendan. "BPF Performance Tools: Linux System and Application Observability." Addison-Wesley, 2019.
- [breiman1984cart] Breiman, Leo, Friedman, Jerome H., Olshen, Richard A., Stone, Charles J. "Classification and Regression Trees." Wadsworth International Group, 1984.
- [quinlan1993c45] Quinlan, J. Ross. "C4.5: Programs for Machine Learning." Morgan Kaufmann, 1993.
- [quinlan1986induction] Quinlan, J. Ross. "Induction of Decision Trees." Machine Learning, 1986.
- [hastie2001elements] Hastie, Trevor, Tibshirani, Robert, Friedman, Jerome. "The Elements of Statistical Learning." Springer, 2001.
- [dietterich2002ensembles] Dietterich, Thomas G. "Ensemble Methods in Machine Learning." Machine Learning, 2002.
- [breiman1996bagging] Breiman, Leo. "Bagging Predictors." Machine Learning, 1996.
- [szegedy2014intriguing] Szegedy, Christian et al. "Intriguing Properties of Neural Networks." International Conference on Learning Representations, 2014.
- [goodfellow2015explaining] Goodfellow, Ian J., Shlens, Jonathon, Szegedy, Christian. "Explaining and Harnessing Adversarial Examples." International Conference on Learning Representations, 2015.
- [madry2018towards] Madry, Aleksander et al. "Towards Deep Learning Models Resistant to Adversarial Attacks." International Conference on Learning Representations, 2018.
- [carlini2017towards] Carlini, Nicholas, Wagner, David. "Towards Evaluating the Robustness of Neural Networks." IEEE Symposium on Security and Privacy, 2017.
- [athalye2018obfuscated] Athalye, Anish, Carlini, Nicholas, Wagner, David. "Obfuscated Gradients Give a False Sense of Security: Circumventing Defenses to Adversarial Examples." Proceedings of the 35th International Conference on Machine Learning, 2018.
- [biggio2018wild] Biggio, Battista, Roli, Fabio. "Wild Patterns: Ten Years After the Rise of Adversarial Machine Learning." Pattern Recognition, 2018.
- [kirkpatrick2017overcoming] Kirkpatrick, James et al. "Overcoming Catastrophic Forgetting in Neural Networks." Proceedings of the National Academy of Sciences, 2017.
- [gama2014survey] Gama, Joao, Zliobaite, Indre, Bifet, Albert, Pechenizkiy, Mykola et al. "A Survey on Concept Drift Adaptation." ACM Computing Surveys, 2014.
- [cormode2005improved] Cormode, Graham, Muthukrishnan, S. "An Improved Data Stream Summary: The Count-Min Sketch and Its Applications." Journal of Algorithms, 2005.
- [denning1987intrusion] Denning, Dorothy E. "An Intrusion-Detection Model." IEEE Transactions on Software Engineering, 1987.
- [sharafaldin2018cicids] Sharafaldin, Iman, Lashkari, Arash Habibi, Ghorbani, Ali A. "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization." International Conference on Information Systems Security and Privacy, 2018.
- [rfc793tcp] Postel, Jon. "Transmission Control Protocol." IETF 793, 1981.
- [rfc1624checksum] Malkin, Gary S. "Computation of the Internet Checksum via Incremental Update." IETF 1624, 1994.
- [rfc8446tls] Rescorla, Eric. "The Transport Layer Security (TLS) Protocol Version 1.3." IETF 8446, 2018.
