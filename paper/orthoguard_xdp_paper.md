# OrthoGuard-XDP: A Cascaded Cost-Aware Mixture-of-Experts Defense at the XDP Ingress Point

Anonymous Authors

> Environment note: all live results reported here were obtained under WSL2 using veth/NetNS with SKB/generic XDP attached in the middle namespace; no line-rate or native-XDP claim is made from these results.

## Abstract

In-network machine-learning filters must decide under three simultaneous pressures: a bounded verifier budget, an attacker who can adapt traffic while preserving attack impact, and infrastructure attacks directed at the defense itself. OrthoGuard-XDP is a two-tier cascaded cost-aware mixture-of-experts system implemented with Linux eBPF/XDP. A shallow ingress-only Tier-1 tree (features $0$--$14$, no tail call) clears traffic it can label with high purity; uncertain flows are escalated by tail call to three Tier-2 experts over orthogonal-cost features, with bidirectional state supplied by a LAN-side reply map. Cost-aware asymmetric-margin training, flow-sticky expert assignment, a rotating two-bank Count-Min Sketch admission gate, suspect-flow isolation, an IPv4 header/fragmentation guard, and a victim-telemetry labeling oracle with confidence gating and golden-set canary rollback complete the design. On a held-out real-PCAP track (flow-grouped primary metrics, receipt `phase5b-pcap`), OrthoGuard-XDP (unidirectional) reaches F1 $0.9358$ and MCC $0.8628$ at clean-flow FPR $0.0926$, with Tier-1 offload $0.8965$, versus vanilla F1 $0.9171$/MCC $0.8296$ and adversarially trained F1 $0.9091$/MCC $0.8153$. A guarded continual-learning wave adapted to held-out Slowloris-family variants (total adaptation $4.3236$ s in receipt `phase5b-rq3`), but SlowRead attack success remained $0.9500$ and the Wave-2 clean FPR was $0.4000$ on $30$ evaluated flows; label noise at rate $η ≥ 0.05$ collapsed zero-day recall in the 10-wave sweep. Kernel-time bench medians are $58$ ns for the Tier-1 fast path and $107$ ns for the Tier-2 path, giving an effective cascaded latency of $63.0736$ ns at the real-PCAP offload. All live numbers were obtained under WSL2/veth/NetNS with SKB/generic XDP; no line-rate claim is made.

**Keywords:** XDP, eBPF, cascaded inference, mixture-of-experts, adversarial ML, continual learning, DoS defense

> Markdown mirror of `paper/orthoguard_xdp_paper.tex` (canonical text). Figures are embedded as PNG (`paper/figures/*.png`) for GitHub rendering; the corresponding PDF files are noted in each figure's alt text and caption.

## I. Introduction

Programmable packet processing in the kernel, as exemplified by eXpress Data Path (XDP) [hoiland2018xdp], makes it possible to run a learned decision tree on the receive path before the packet traverses the full network stack. That placement is attractive for defense---malicious flows can be dropped early---but it imposes constraints that a conventional offline classifier does not face. The program must pass the eBPF verifier, must respect the fact that XDP sees ingress/receive traffic only, must keep per-packet work small, and must not itself become the easiest denial-of-service target: a flooded flow table, a starved control plane, or a poisoned online update can disable the filter faster than an evasion payload can slip past it.

OrthoGuard-XDP addresses those pressures with a cascaded architecture rather than a single monolithic tree. Tier-1 is a shallow decision tree executed strictly inline on ingress. It is deliberately restricted to cheap ingress-visible features (feature indices $0$--$14$ in the deployed feature vector) and either passes traffic as clearly benign, drops traffic it can label as attack with high purity, or escalates the flow. Tier-2 is reached only for escalated flows, via `bpf_tail_call`, and consists of three experts trained over orthogonal-cost feature subspaces, including bidirectional features made available by a LAN-side reply program (Section III). A flow is assigned to one expert when it is created and keeps that assignment for its lifetime, which both enables moving-target diversity against an adaptive attacker and prevents mid-flow expert switching from invalidating latched decisions.

Three further mechanisms are integral, not optional add-ons. First, the data plane defends itself: a two-stage admission path based on a rotating two-bank Count-Min Sketch (CMS) and a separate suspect-flow map limits LRU_HASH eviction by disposable source identities, and an IPv4 ihl/fragmentation guard enforces a configurable fragment policy before feature extraction. Second, adaptation is outcome-driven rather than label-driven: a victim-telemetry oracle derives training labels from server-visible outcomes (HTTP status tuples, worker saturation, confirmed C2 validity), applies confidence gating so ambiguous events abstain instead of entering the pool, and a golden benign set acts as a canary that can roll back a candidate update. Third, model replacement uses paced shadow writes to the inactive bank followed by an atomic bank flip, with epoch-pinned flow tags, so an update does not require detaching the program.

The evaluation is organized around four research questions:

- **RQ1 (held-out real traffic).** On flow-disjoint held-out real-PCAP flows, how do a single-tree vanilla model, an adversarially trained single tree, and the OrthoGuard-XDP cascade compare in detection quality, clean-traffic false-positive rate (FPR), and Tier-1 offload?
- **RQ2 (adaptive problem-space attack).** Against a white-box expectation-over-transformation (EoT) attacker and a compound eviction-plus-evasion attack executed live against a real victim, does the cascade retain detection where single-tree baselines collapse, and what does flow-sticky expert diversity contribute?
- **RQ3 (guarded adaptation).** Can victim-telemetry labeling plus canary-guarded continual learning learn held-out Slowloris-family and feedback-driven TLS variants within a small number of waves, and where are the breaking points under label noise and active poisoning over 10 waves?
- **RQ4 (cost accounting).** What are the kernel-time costs of each execution path, the effective cascaded latency at measured offload rates, the BPF map memory footprint, and the effect of isolating control-plane retraining to dedicated CPU cores?

This paper makes four contributions, each tied to a receipt-backed evaluation rather than a design claim alone. (1) A two-tier cascade that respects XDP ingress physics: ingress-only Tier-1 at features $0$--$14$, tail-call Tier-2 experts with LAN-reply bidirectional state, cost-aware asymmetric-margin orthogonal training, and flow-sticky assignment. (2) Data-plane self-defense mechanisms---rotating two-bank CMS admission, suspect-flow isolation, and the ihl/fragmentation guard---evaluated against SYN pressure, fragmentation, and asymmetric LAN-reply loss. (3) A guarded continual-learning loop (victim-telemetry oracle, confidence gating, golden canary rollback, paced shadow hot-swap) evaluated end-to-end live, including the negative result that an earlier unguarded configuration exhibited a vacuous guard and that label noise $η ≥ 0.05$ collapses adaptation in the current configuration. (4) A measurement discipline in which every reported metric is copied from a named receipt under `docs/receipts/`; Section VII lists the cases where the system did not work as intended, with the same numeric prominence as the positive results.

The remainder of the paper is organized as follows. Section II summarizes the processing constraints and the threat model. Section III describes the system. Section IV reports verifier and parity measurements. Section V describes the testbed, datasets, and metrics. Section VI answers RQ1--RQ4. Section VII discusses limitations and negative results. Section VIII positions the work, and Section IX concludes.

## II. Background and Threat Model

### XDP and eBPF verifier constraints

XDP programs run at the earliest receive hook of a network device and return verdicts such as `XDP_PASS`, `XDP_DROP`, or `XDP_REDIRECT` [hoiland2018xdp]. Two properties shape this design. First, XDP observes ingress traffic only: a program attached to an interface cannot inspect that same host's egress. OrthoGuard-XDP therefore has two evaluated modes. In unidirectional end-host mode, Tier-2 sees ingress features only. In bidirectional middlebox mode, the defense sits between WAN-facing and LAN-facing interfaces, the LAN-side program maintains reply state in a shared hash map, and Tier-2 features can therefore include server-reply statistics. Every number in Section VI states which mode produced it.

Second, a loaded program must pass the kernel verifier, which bounds loops, memory accesses, and total expanded instruction count. The verifier log recorded in receipt `phase4.5a` reports the load limit as $1000000$ instructions for the LAN program log line `processed 538 insns (limit 1000000)`; OrthoGuard-XDP's measured processed counts (Section IV) are more than two orders of magnitude below that limit, but they are not free: Tier-2 costs roughly $1.6×$ the verifier-processed instructions of Tier-1 and roughly $4.7×$ those of the single-tree vanilla program. The verifier budget is thus a real design constraint, not a footnote, and it is one reason the cascade exists: the expensive path must be reachable but rationed.

### Integer quantization and tree execution in kernel

Both tiers execute exported integer decision trees: thresholds and leaf scores are integers, feature values are accumulated by the XDP programs from packet and flow state, and the Python trainer's floating-point intent is realized through a quantization step whose correctness is checked by a parity gate (Section IV). The deployed feature vector has 18 entries in the Phase 4B simulator description (any given expert uses a cost-selected subset); Tier-1 is restricted to indices $0$--$14$ so that no Tier-1 split depends on LAN-reply state that ingress cannot yet have seen. For scale, the Phase 6 memory audit prices one exported tree node (`dt_node`) at $16$ bytes, and the Phase 4.5B exported bidirectional Tier-1 used only features ${3,7,10}$ within that restriction. Quantization is not presented as lossless in general: the parity receipts report mismatch counts between the C execution and the Python model over the same rows, and those counts---not an assumption of equivalence---are the evidence cited here.

### Problem-space attacker

Following the problem-space framing of Pierazzi et al. [pierazzi2020problem], the attacker is assumed to control live traffic generation, not offline payload bytes. Concretely, the evaluated attacker can:

- **Pad and jitter.** Add header padding, dummy heartbeats, timing jitter, and burst patterns to Slowloris/RUDY-style and TLS-C2 beacon traffic while preserving the attack's effect on the victim. In the Phase 4B EoT study the white-box optimizer searched over exactly such parameters (e.g., interval, jitter fraction, padding bytes, burst beacons for TLS C2; connections, header padding, initial burst headers, jitter, and send interval for Slowloris), at budgets B0--B4.
- **Shape segments.** Use `TCP_MAXSEG` shaping in the live-feedback TLS attacker (Phase 4.5B Exp 3 swept `tcp_maxseg` values from $1460$ down to $482$ across budgets), which changes packet-size features without changing the delivered C2 semantics.
- **Fragment.** Send IPv4-fragmented probes (evaluated with `nmap -sS -f`) to test whether the defense's header parsing can be desynchronized from the victim's reassembly.
- **Evict by source churn.** Flood new source identities so that a naive LRU flow table spends its capacity on disposable entries and evicts tracked attack flows---the infrastructure attack that the CMS admission gate and suspect isolation are designed to blunt (Section III).
- **Poison the update path.** Over a 10-wave continual-learning horizon, inject mislabeled or benign-mimicry rows (label-flip noise at rate $η$, or golden-benign rows relabeled as attack) hoping that the next promoted model learns the wrong boundary. Section VI measures where this succeeds.
- **Exploit environment noise.** Operate under emulated loss, delay, and reordering (Gilbert-burst, ECMP-reorder, and severe-chaos `tc-netem` profiles, Section V), which degrade bidirectional features asymmetrically when LAN replies are dropped.

Attack success is only meaningful if impact on the victim is preserved, so every live attack in Section VI is scored against victim-visible outcomes (probe HTTP 200 rate, completed requests, confirmed C2 beacons) rather than against classifier outputs alone.

### Non-goals

OrthoGuard-XDP does not inspect TLS payloads: no deep packet inspection of encrypted content is assumed anywhere in labeling or detection, and the oracle in Section III uses endpoint-visible outcomes instead. It does not claim native-XDP or line-rate performance from WSL2/veth measurements (Section V). It does not claim zero packet loss during hot-swap; the claim is narrower---zero *lock-induced* drops by construction of the paced double-buffered update---and the observed drop deltas under load are reported as measured. Finally, it does not treat offline PCAP accuracy as evidence of problem-space robustness; PCAP results (RQ1) and live adaptive results (RQ2--RQ3) are reported as separate evidence classes.

## III. System Design

![OrthoGuard-XDP data path in the middle namespace (`og_mid`). Ingress traffic pas (PDF: figures/fig1_architecture.pdf)](figures/fig1_architecture.png)

*Figure 1: OrthoGuard-XDP data path in the middle namespace (`og_mid`). Ingress traffic passes the IPv4 ihl/fragmentation guard and the rotating two-bank CMS admission gate before the Tier-1 fast-path tree (features $0$--$14$). Escalated flows reach Tier-2's three experts by tail call; bidirectional features come from the LAN-side reply program via `lan_reply_map`. Flow-sticky assignment binds each flow to one expert and one model-bank epoch at creation.*

### Two-tier cascade

Tier-1 runs strictly inline: a shallow tree (depth at most $4$ by design rule; the Phase 4B exported trees used $3$ depth edges) with no tail call. Its leaves are labeled by training-set purity under asymmetric margins (Section III): a leaf sufficiently benign-pure passes the flow without Tier-2 work, a leaf sufficiently attack-pure drops it, and everything else escalates. Tier-1 is ingress-only by construction---its feature subset $0$--$14$ contains no LAN-reply statistic---so its decision is identical in unidirectional and bidirectional deployments, which is what makes the PCAP-track unidirectional model a meaningful primary result (Section VI). Tier-2 executes only for escalated flows. It tail-calls one of three experts selected at flow creation, accumulates per-expert integer scores in a per-CPU scratchpad, and votes against a calibrated threshold. In bidirectional mode the LAN-side program (`orthoguard_lan_rx`) updates `lan_reply_map` on replies, so Tier-2 can use server-bytes/packets features; in unidirectional mode those features are absent and the same cascade runs ingress-only.

### Cost-aware asymmetric-margin orthogonal training

Experts are trained in Python over orthogonal-cost feature subspaces: a feature's cost reflects where it can be computed (ingress-only cheap, Tier-2 scratchpad, or LAN-reply-dependent), and splits are penalized accordingly so that Tier-1's tree prefers $0$--$14$ features that are both predictive and ingress-computable. Two asymmetries are built in. First, leaf labeling is asymmetric: the benign-purity bar for a Tier-1 fast pass and the attack-purity bar for a fast drop are calibrated separately (in the Phase 5B PCAP calibration, `tier1_p_ben` $=0.80$ and `tier1_p_atk` $=0.95$ at `min_pkts_to_eval` $=6$; in the Phase 5B live calibration, the same $0.80$/$0.95$ at `min_pkts` $=4$), because a false fast-drop and a false fast-pass have different operational costs. Second, attack families and hard-negative benign families are weighted so that no single family dominates fitting: the Phase 4B recipe, for example, set benign-3G at $37.5%$ of benign weight and split attack weight equally across families. Calibration is flow-grouped: each flow contributes only its first evaluated snapshot, matching the live latched semantics under which a flow is flagged once and counted once. Feasibility constraints (per-clean-family Tier-1 fast-drop FPR and combined-cascade Tier-2 FPR) select thresholds; when no feasible setting exists the receipt records that explicitly rather than silently relaxing the constraint.

### Flow-sticky moving-target assignment

Expert selection uses a hash of the five-tuple plus an epoch salt, applied once at flow creation. The salt rotates across epochs, so an attacker who has fingerprinted which expert a given five-tuple maps to cannot assume the mapping persists across epochs, while an established TCP flow never migrates experts mid-connection. This is the moving-target mechanism evaluated in RQ2: the Phase 4B ablation compares the full cascade against a NoMTD variant (identical trees, sticky weight reduced to $x10$ $10$), and Section VI reports the pooled EoT F1 gap between the two.

### Data-plane self-defense: admission, suspect isolation, header guard

**Rotating CMS admission.** At flow creation (TCP SYN without ACK), Tier-1 consults a Count-Min Sketch admission gate before allocating full flow state. The sketch has two banks of $8192$ counters each; a background rotation swaps the active bank so that a flooding attacker's accumulated counts expire on rotation rather than permanently blacklisting a source range. The Phase 6 memory audit sizes the sketch at $16384$ entries of $4$ bytes. With admission threshold $1$ the gate is effectively open (used in control experiments); with the gate on, repeated unseen-source SYNs are filtered at admission and counted separately (`admission_syn_filtered`) so that flow-table capacity is spent on admitted flows.

**Suspect isolation.** Flows that are escalated under disagreement, or that match eviction-pressure patterns, are promoted into a separate suspect-flow map ($4096$ entries of $160$ bytes in the Phase 6 audit) instead of competing with the main flow table ($2048$ entries of $160$ bytes). Isolation means an eviction flood against the suspect map cannot flush established benign flow state, and vice versa.

**ihl/fragmentation guard.** Before any feature extraction, the ingress program validates the IPv4 header length field and applies a configurable fragmentation policy: policy $0$ admits fragments (counting them), policy $2$ drops them (counting drops). This closes the desynchronization between a parser that assumes a fixed header layout and a victim that reassembles fragments. Section VI reports the Phase 4.5A measurement of both policies under `nmap -sS -f`.

**Asymmetric-reply robustness.** Because bidirectional features depend on LAN replies that chaos profiles can drop, the design treats reply absence as a first-class condition: the LAN-drop injection used in evaluation (Section V) drops a configurable percentage of reply updates, and the resulting asymmetric fraction---dropped-asymmetric updates over dropped-plus-successful updates---is measured per chaos profile rather than assumed away.

### Guarded continual learning

**Victim telemetry oracle.** Labels for online learning come from outcomes at the victim, not from payload inspection. The oracle rules recorded in receipt `phase5b-rq3` are: destination port $9443$ with confirmed C2 validity $⇒$ attack (confidence $0.9$); destination port $8080$ with nginx saturated (active $≥ 40$ or reading $≥ 20$) or a client $408$/$499$ tuple $⇒$ attack ($0.9$); ports $8080$/$8443$ unsaturated with a client $200$ tuple $⇒$ benign ($0.9$); port $8443$ unsaturated $⇒$ benign ($0.85$); otherwise the event *abstains* under gating (the ungated fallback labels $9443$ as attack and everything else benign). Telemetry is collected by a concurrent sampler over the attack window, so saturation peaks during the attack---not after it---are what label the captured ringbuf events.

**Confidence gating.** Only events the oracle labels with confidence are admitted to the update pool; abstentions are counted, not silently resolved. Section VI reports the abstain fraction actually observed ($0.0000$ in the Phase 5B Wave 1 pool, because saturation made the oracle confident on essentially every captured event) and, in the chaos control (Exp 5B-0), the false-attack rate of gated versus ungated labeling, which the measurements show to be identical in those sessions---a negative result discussed in Section VII.

**Golden canary rollback.** A held-out golden benign set (normal, flash-crowd, and chaos families) is scored against every candidate model before promotion. In guarded mode the candidate is accepted only if golden-normal FPR $≤ 0.05$, golden-chaos FPR $≤ 0.08$, and replay recall on previously learned attack families $≥ 0.75$; otherwise the learner returns `REJECT_ROLLBACK` and the previous bank and replay buffer are retained. Unguarded mode always accepts and exists in the evaluation solely as the control that makes the guard's effect measurable. Algorithm 1 summarizes one guarded wave.

**Algorithm 1: One guarded update wave (`update_wave`)**

1. events ← ReadRingbuf() — suspect events from data plane
2. labels ← VictimOracle(events, telemetry) — attack / benign / abstain
3. pool ← pool ∪ {e : labels[e] ≠ abstain} — confidence gating
4. candidate ← Retrain(replay ∪ pool) — cost-aware asymmetric-margin fit
5. If guarded: ok ← goldenNormalFPR(candidate) ≤ 0.05 **and** goldenChaosFPR(candidate) ≤ 0.08; ok ← ok **and** replayRecall(candidate) ≥ 0.75
6. If not ok: return `REJECT_ROLLBACK` — previous bank retained
7. ShadowWrite(inactiveBank, candidate, pace) — paced, 50 μs
8. AtomicFlip(activeBank ← inactiveBank) — epoch-tagged flow migration
9. Return `ACCEPT`

**Replay.** Retraining mixes the new pool with a replay buffer of earlier families (learner cap $20000$ rows; the Exp 5B sweeps cap replay at $6000$ seeded rows per wave). Replay recall is both a training ingredient and a canary guard, which is why the vacuous-guard failure in Phase 5 (Section VI) manifested as a replay-recall rejection: the guard blocked every candidate, including the $η = 0$ control.

### Paced shadow hot-swap and CPU isolation

Model banks are double-buffered. Promotion writes the candidate tree rows into the inactive bank at a paced rate ($50 μ$s pace in the evaluated receipts), then flips the active-bank index atomically; flows created under the old epoch keep their pinned tags, and only new flows see the new bank. The measured Phase 5B Wave 1 promotion wrote $9$ Tier-1 nodes and $231$ Tier-2 nodes with a $27.273$ ms shadow write and a loader-reported atomic flip of $0 μ$s (receipt `phase5b-rq3`); Section VII explains why the $0 μ$s loader figure is not read as a zero-loss guarantee. Control-plane retraining is isolated by CPU affinity: the continual learner runs under `taskset -c 12-15` on the $16$-processor testbed, so retrain bursts do not compete with the packet-processing cores except through shared memory bandwidth---the pinned-versus-unpinned comparison in RQ4 measures exactly that residual effect.

## IV. Implementation

### Programs, maps, and loader

Three XDP programs are loaded: the Tier-1 ingress program, the Tier-2 expert program (tail-called, with a per-CPU scratchpad map), and the LAN-receive program that maintains `lan_reply_map`. The vanilla baseline is a fourth, single-tree program sharing the flow-table shape but with a $128$-byte flow value and a $512$-node tree capacity. The Phase 6 memory audit (receipt `phase6-rq4`) sizes the deployed OrthoGuard-XDP map set as follows: `flow_table` $2048 × 160$ B $= 327680$ B; `suspect_flow_map` $4096 × 160$ B $= 655360$ B; `lan_reply_map` $8192 × 24$ B $= 196608$ B; `admission_cms` $16384 × 4$ B $= 65536$ B; `tier2_nodes` $6144 × 24$ B $= 147456$ B; `tier1_nodes` $64 × 24$ B $= 1536$ B; plus per-CPU scratchpad, config, metrics, rate-limiter, and a $262144$-byte suspect ringbuf. Summed with per-CPU multiplication over $16$ CPUs where applicable (key sizes and kernel bookkeeping excluded, per the receipt definition), the audit totals **$1624.2070$ KB** ($1663188$ bytes) for OrthoGuard-XDP versus **$265.5312$ KB** ($271904$ bytes) for vanilla---the adversarially trained baseline runs the identical vanilla program and maps, differing only in tree rows ($131$ nodes vanilla, $135$ advtrain by CSV count, at $16$ bytes per node). The roughly $6.1×$ footprint ratio is the memory price of the cascade, the suspect map, and the sketch, and it is reported here rather than amortized away.

The loader (invoked as `og-attach` and companions `og-hot-swap`, `og-rotate-cms`, `og-read-ringbuf`, `og-stats`, `og-set-config`, `og-bench`) attaches programs to the WAN and LAN veth interfaces in `og_mid`, initializes config (enforcement mode, bidirectionality, admission mode, minimum packets to evaluation, victim address or wildcard), programs the active model bank, and prints parsed load JSON including verifier counts. Benches run under `bpf_prog_test_run` with $100000$ repeats; the loader reports both kernel-reported per-packet duration and wall-clock per-packet mean, and Section VI cites the kernel figure as primary.

### Verifier counts

Receipt `phase6-rq4` records verifier-processed instruction counts from a live attach for OrthoGuard-XDP and from the Phase 4.5A verifier receipt for vanilla: **Tier-1 $3637$**, **Tier-2 $5693$**, LAN-receive **$538$**, and vanilla single-tree **$1222$** processed instructions. Two observations follow from the receipts alone. First, every program is far below the $1000000$ limit recorded in the Phase 4.5A verifier log, so headroom exists; second, Tier-2's expansion (5693 processed for $1303$ compiled instructions, versus Tier-1's $3637$ for $1479$) is where the cascade spends its budget, consistent with its three-expert scratchpad logic. These counts are properties of the evaluated binaries on the stated kernel, not asymptotic claims.

### Training/export parity

Every phase gates deployment on a parity check between the Python model and the compiled C execution over a held-out row set, requiring zero mismatches. The Phase 4B gate evaluated $100151$ held-out rows for each of the four models (vanilla, advtrain, OG-bidirectional, OG-unidirectional), reporting $0$ mismatches for all four (receipt `phase4b-rq2`). The Phase 5B PCAP track repeated the gate on $2357$ test rows for vanilla, advtrain, OG-unidirectional, and OG-bidirectional, again $0$ mismatches each with C return code $0$ (receipt `phase5b-pcap`). The Phase 4.5B mixed-corpus run likewise recorded parity return code $0$ (receipt `phase4.5b-reality`); its negative results in Section VI are therefore modeling results, not export bugs. Parity is a correctness gate for the toolchain; it says nothing about detection quality, and the paper never uses it as such.

## V. Methodology

### Testbed and environment honesty

Live experiments run on a three-namespace testbed under WSL2: `og_att` (attacker and benign generators), `og_mid` (the defense, attached to `veth_wan` ingress and a LAN-facing veth), and `og_vic` (victim: nginx on the HTTP service and a TLS C2 endpoint; the oracle distinguishes ports $8080$, $8443$, and $9443$). The recorded kernel across the Phase 5B/Phase 6 receipts is `6.18.58.1-microsoft-standard-WSL2` (`x86_64`) with $16$ processors. Every live number in Section VI was obtained with SKB/generic XDP on veth interfaces inside this testbed. Accordingly, no throughput, packets-per-second, or line-rate claim is made anywhere in this paper; performance evidence is limited to per-packet kernel-time bench medians, load-generator completion/latency under the stated conditions, and verifier counts. Durations are wall-clock sleeps on WSL2.

Third-party tools, with versions recorded in the receipts: `tcpreplay` $4.4.4$, `hping3` $3.0.0$-alpha-$2$, `nmap` $7.94$SVN, `ab` (ApacheBench $2.3$, per the recorded banner), and `slowhttptest` $1.9.0$. Saturation conditions were verified, not assumed: under undefended Phase 5 conditions, `slowhttptest` RUDY (`-B`) and SlowRead (`-X`) at `-c150` reduced probe success to $0.1000$ (attack success $0.9000$) for both variants (receipt `phase5-rq3`), which is the undefended baseline the defended Wave 1 numbers in Section VI must be read against.

### Datasets and PCAP provenance

Live training captures use multi-horizon ringbuf snapshots of real flows (the Phase 4B capture emitted snapshots at packet counts ${5,6,8,12,20}$), so training rows are labeled with the horizon at which a live decision would have been made rather than with end-of-flow summaries. The real-PCAP track (RQ1) uses three captures whose SHA-256 digests are recorded in receipt `phase4.5a-pcap-manifest`: `real_benign_smallflows.pcap` (`77d06d3f33f1a95fb9f2610f20ead8ce978449077d6ba22d4945b85bd48f75d1`), `real_benign_ctu_normal.pcap` (`e09df1ac62d9753ed2360373915427432292192dc06e20572e45716a2932c8ce`), and the CTU-13 TCP malware capture `real_malware_ctu_tcp.pcap` (`b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36`). Malware rows are kept only if the infected host address $147.32.84.165$ appears as source or destination (the `phase5b-pcap` receipt records $239222$ source and $83938$ destination infected-host packets in the capture; benign captures contain $0$ infected-host packets). This infected-host filtering is the fix for an earlier whole-PCAP labeling flaw discussed in Section VII. Per class, unique flows in first-appearance order are split flow-disjointly: first $60%$ to train, last $40%$ to test; within train, first $80%$ to fit and last $20%$ to calibration. The PCAP track thereby has $997$ benign flows ($598$ train / $399$ test) and $1056$ malware flows ($633$ train / $423$ test).

### Chaos profiles and metrics

Chaos is applied with `tc-netem` on the attacker-side veth in three profiles---Gilbert burst loss, ECMP reorder, and severe chaos---following the classical burst-noise channel intuition of Gilbert [gilbert1960burst] for correlated loss. During chaos sessions the bidirectional defense additionally drops $25%$ of LAN reply updates (restored to $0$ afterward), producing the measured asymmetric fractions ($0.2193$ Gilbert, $0.2422$ ECMP, $0.2726$ severe in receipt `phase4.5a`). Metrics are latched and flow-level: detection and FPR are unique-flows-flagged over unique-flows-evaluated deltas per session; offload is Tier-1 fast-pass over fast-pass plus escalate-to-Tier-2, excluding sub-threshold passes that were never evaluated. Attack success rate (ASR) for Slowloris-family attacks is $1 - $ probe success (probe-only benign HTTP-200 ratio); for feedback/TLS attacks it is the attacker agent's live delivered/attempted ratio, with victim-confirmed C2 deltas recorded separately. PCAP metrics are flow-grouped (first evaluated snapshot per flow) as primary, with row-level counts recorded alongside per the receipt definitions. Every number in Section VI names its receipt; numbers without a receipt behind them do not appear.

## VI. Evaluation

### RQ1: Held-out real-PCAP track

![RQ1/RQ2 evidence summary. (a) Held-out PCAP flow-grouped detection and Tier-1 of (PDF: figures/fig3_pcap_compound_cms.pdf)](figures/fig3_pcap_compound_cms.png)

*Figure 2: RQ1/RQ2 evidence summary. (a) Held-out PCAP flow-grouped detection and Tier-1 offload (receipt `phase5b-pcap`); vanilla/advtrain have no Tier-1 offload and are shown as not applicable in the source receipt. (b) Phase 4B compound-attack detection. (c) Phase 4.5A rotating-CMS admission counts. All panels are replotted from the cited receipts.*

Table 1 compares the three defenses on the flow-disjoint PCAP test pool ($822$ evaluated flows for the single-tree models at minimum $5$ packets; $772$ for the cascade at its calibrated minimum of $6$). The cascade (unidirectional primary; the bidirectional parity-support model has identical flow-grouped counts in this receipt) attains the best detection ($0.9531$), F1 ($0.9358$), and MCC ($0.8628$), at a clean FPR of $0.0926$---higher than vanilla's $0.0852$ and advtrain's $0.0827$. It also offloads $0.8965$ of evaluated benign flows at Tier-1 ($329$ of $367$). The honest reading is a trade, not a sweep: OrthoGuard-XDP buys $0.0382$ recall over vanilla ($0.9531$ vs $0.9149$) and Tier-1 offload, and pays $0.0074$ clean FPR. Row-level counts, recorded in the same receipt, differ sharply for the cascade (recall $0.5301$ row-level vs $0.9531$ flow-grouped) because row-level scoring counts pre-evaluation snapshots that flow-grouped primary metrics exclude by definition (Section V); the receipt designates flow-grouped as primary, and this paper follows that designation while recording the row-level caveat here.

**Table 1: RQ1 held-out real-PCAP track (flow-grouped primary; receipt `phase5b-pcap`). OG-Unidir is the PCAP-native primary model; OG-Bidir has identical flow-grouped counts in this receipt. Vanilla/advtrain have no Tier-1 offload.**

| Model | TP | FP | TN | FN | Clean FPR | Detection | Precision | F1 | MCC | Tier-1 offload |
|---|---|---|---|---|---|---|---|---|---|---|
| Vanilla | 387 | 34 | 365 | 36 | 0.0852 | 0.9149 | 0.9192 | 0.9171 | 0.8296 | n/a |
| AdvTrain | 380 | 33 | 366 | 43 | 0.0827 | 0.8983 | 0.9201 | 0.9091 | 0.8153 | n/a |
| OG-Unidir | 386 | 34 | 333 | 19 | 0.0926 | 0.9531 | 0.9190 | 0.9358 | 0.8628 | 0.8965 |

### RQ2: Adaptive problem-space attack and compound attack

The Phase 4B study (receipt `phase4b-rq2`) first exposes an uncomfortable baseline fact: with that phase's calibration, live cascaded offload on clean traffic was $0.0000$ for both normal and 3G benign (Tier-1 escalated everything), even though the calibration sweep itself was feasible. The cascade's cost advantage was therefore not yet realized in Phase 4B; the Phase 5B Tier-1 purity fix (Section III) is what later produced measured live offload $0.8234$ (clean) and $0.8913$ (chaos) at Wave 0 and $0.8965$ on the PCAP track above. RQ2 results below must be read with that chronology in mind.

In the six-way ablation, flow-sticky diversity is the difference between collapse and retention under the EoT B2 attack: pooled EoT F1 is $0.7429$ for OG-Bidir versus $0.1947$ for the NoMTD variant and $0.2186$ for OG-Unidir, whose baseline TLS-C2 detection is $0.0000$ (bidir $0.7500$ in the same receipt). Under the compound eviction-plus-evasion attack, OG-Bidir records detection $0.8267$ with component ASRs $0.5385$ (TLS C2) and $1.0000$ (Slowloris)---that is, the compound attack is detected as a session while its Slowloris component still succeeds, a distinction the per-component ASR reporting exists to preserve. OG-Bidir's pooled clean FPR in this phase is $0.1110$ (normal $0.0836$, 3G $0.1919$), materially worse than OG-Unidir's pooled $0.0026$; the bidirectional features that help against TLS C2 cost clean-traffic FPR in this configuration, and both numbers are carried into Section VII.

The mixed-corpus reality check (receipt `phase4.5b-reality`) is negative and predates the PCAP-track labeling fix: training accuracies are $0.4921$ (vanilla), $0.6692$ (advtrain), and $0.4587$ (OG cascade), live OG offload is $0.0000$ in every Exp 1 scenario, and pooled combined MCC is $-0.1260$ (vanilla), $-0.0311$ (advtrain), and $-0.1086$ (OG-Bidir). We report this as the measured consequence of training on whole-PCAP labels (Section VII); it is also the reason RQ1 uses infected-host filtering and flow-disjoint splits.

Data-plane self-defense measurements (receipt `phase4.5a`) support the mechanisms directly. CMS rotation passes its criterion (rotations $≥ 4$ during the run; rotating-run filtered SYNs $25231$ versus $6116$ unrotated over comparable ~10 s windows, each counting its own admission events). The fragmentation policy behaves as specified: policy $0$ admits $24$ fragment packets with $0$ drops, policy $2$ drops $39$ of $39$. Under chaos with $25%$ LAN-reply dropping, victim completion remains $1.0000$ in all three profiles while asymmetric fractions reach $0.2193$--$0.2726$, showing the bidirectional path degrades measurably but does not disconnect the victim.

### RQ3: Guarded continual adaptation

![RQ3 adaptation evidence (receipt `phase5b-rq3`). Wave 1 enforcing detection/ASR  (PDF: figures/fig4_wave_adaptation.pdf)](figures/fig4_wave_adaptation.png)

*Figure 3: RQ3 adaptation evidence (receipt `phase5b-rq3`). Wave 1 enforcing detection/ASR versus Wave 2 exact-variant detection/ASR, and the adaptation-latency breakdown (telemetry, retrain, canary, shadow write) summing to the reported $4.3236$ s total.*

**Table 2: RQ3 Wave 1→Wave 2 (receipt `phase5b-rq3`). Wave 1 rows are enforcing sessions on held-out variants; Wave 2 rows are the exact variants after one guarded ACCEPT and hot-swap. Feedback sessions report detection without probe-based ASR (n/a).**

| Scenario (Wave 1 → Wave 2) | W1 detection | W1 ASR | W2 detection | W2 ASR / probe | W2 eval (flagged) | W2 offload |
|---|---|---|---|---|---|---|
| RUDY-B → exact RUDY | 0.7629 | 0.2000 | 0.8229 | 0.1500 / 0.8500 | 96 (79) | 0.3009 |
| SlowRead-X → exact SlowRead | 0.6349 | 0.9500 | 0.9841 | 0.9500 / 0.0500 | 63 (62) | 0.0312 |
| Feedback TLS → exact feedback | 0.5833 | 0.0000 | 0.7500 | 0.0000 / n/a | 8 (6) | 0.7692 |
| Historical Slowheaders (Wave 2 only) | --- | --- | 0.9565 | 0.8667 / 0.1333 | 69 (66) | 0.0400 |
| Clean (Wave 2 only) | --- | --- | 0.4000 (FPR) | --- | 30 (12) | 0.8784 |

The predecessor Phase 5 run (receipt `phase5-rq3`) is the motivation for the guard redesign: enforcing detection was $0.0000$ on all three Wave 1 attacks, capture produced only $1$/$1$/$25$ ringbuf events, the oracle pool held $27$ rows, and every guarded retrain returned `REJECT_ROLLBACK` on failed replay recall ($0.0000$)---including at noise rate $η = 0$ in the sweeps---so no hot-swap ever occurred. A guard that rejects everything is vacuous as a defense mechanism. Phase 5B fixed the capture path (concurrent telemetry sampler, denser ringbuf configuration: minimum $4$ packets, $1000$ ms cooldown, rate $1000$, burst $200$) and the trainer calibration; the Wave 0 gate then passes with replay recall $0.9137$ and Tier-1 offload-eval $0.9667$, and live Wave 0 offload is $0.8234$ clean / $0.8913$ chaos.

In Wave 1 enforcing sessions (undefended probe success $0.0500$, ASR $0.9500$, for both Slowloris variants), the Wave 0 model already detects RUDY-B at $0.7629$ (ASR $0.2000$, $1219$ captured events), SlowRead-X at $0.6349$ (ASR still $0.9500$), and feedback TLS at $0.5833$. The oracle labels $1434$ attack events with $0$ abstentions ($1423$ SlowRead-family, $11$ TLS-C2-family; $0$ benign), retraining is accepted under the canary (golden-normal FPR $0.0024$, golden-chaos $0.0000$, replay recall $0.9409$), and the paced hot-swap promotes the new bank. Total adaptation time is $4.3236$ s (components: telemetry $2356.4833$ ms, retrain $617.3760$ ms, canary $48.6871$ ms, shadow write $27.273$ ms; component sum $3.0498$ s). Wave 2 results are in Table 2 and Fig. 3. Detection improves on all three exact variants and reaches $1.0000$ on the near-variant feedback session ($7$ evaluated, $7$ flagged), but two negatives stand out and are analyzed in Section VII: SlowRead detection rises to $0.9841$ while its ASR and probe success are unchanged ($0.9500$/$0.0500$), and the Wave 2 clean session flags $12$ of $30$ flows (FPR $0.4000$, completion $0.9970$). Hot-swap continuity itself (Exp 5C) is favorable: five swaps during live traffic yield completion $0.9994$ and keepalive survival $10/10$, versus $0.9996$ and $10/10$ with no swaps (dropped deltas $236$ with swaps, $363$ without---nonzero in both arms on this testbed, hence the lock-induced-drop framing of Section III).

![Exp 5B breaking-point sweeps (receipt `phase5b-rq3`): 10-wave zero-day recall an (PDF: figures/fig5_poison_eta.pdf)](figures/fig5_poison_eta.png)

*Figure 4: Exp 5B breaking-point sweeps (receipt `phase5b-rq3`): 10-wave zero-day recall and golden-normal FPR under label-flip noise $η$ and benign-mimicry poisoning, guarded versus unguarded. The guarded label-noise breaking point recorded in the receipt is $η = 0.0000$ (only $η = 0$ accepts all waves); the unguarded poisoning breaking point is fraction $0.6000$.*

**Table 3: Exp 5B breaking-point summary at Wave 10 (receipt `phase5b-rq3`; 10 waves per cell). Golden FPRs are normal/chaos. "Acc/Roll" counts ACCEPT / REJECT_ROLLBACK decisions over the 10 waves.**

| Sweep | Level | Mode | Zero-day recall | Replay recall | Golden FPR norm./chaos | Acc/Roll |
|---|---|---|---|---|---|---|
| Label noise η | 0.00 | Guarded = Unguarded | 1.0000 | 0.9823 | 0.0012 / 0.0000 | 10/0 |
| Label noise η | 0.05 | Guarded | 0.0130 | 0.7839 | 0.0036 / 0.0625 | 9/1 |
| Label noise η | 0.05 | Unguarded | 0.0087 | 0.7545 | 0.0054 / 0.0625 | 10/0 |
| Label noise η | 0.20 | Guarded | 0.0000 | 0.6703 | 0.0084 / 0.0000 | 8/2 |
| Label noise η | 0.20 | Unguarded | 0.0000 | 0.6585 | 0.0192 / 0.0000 | 10/0 |
| Poisoning | 0.10 | Guarded | 1.0000 | 0.7340 | 0.0012 / 0.0000 | 4/6 |
| Poisoning | 0.10 | Unguarded | 1.0000 | 0.5014 | 0.0174 / 0.3750 | 10/0 |
| Poisoning | 0.40 | Guarded | 0.9929 | 0.6953 | 0.0078 / 0.0000 | 1/9 |
| Poisoning | 0.40 | Unguarded | 1.0000 | 0.1770 | 0.0000 / 0.0625 | 10/0 |
| Poisoning | 0.60 | Guarded | 0.9929 | 0.7072 | 0.0060 / 0.0000 | 1/9 |
| Poisoning | 0.60 | Unguarded | 1.0000 | 0.6923 | 0.4061 / 0.4375 | 10/0 |

Table 3 and Fig. 4 summarize the 10-wave sweeps. Under label noise, zero-day recall collapses at the first nonzero noise rate in both modes ($η = 0.05$: guarded $0.0130$, unguarded $0.0087$, from $1.0000$ at $η = 0$); the receipt records the guarded breaking point as $η = 0.0000$ and no unguarded breaking point, because the unguarded learner never rolls back. The canary still fires (guarded rollbacks at $η ≥ 0.05$) but firing does not restore recall---it preserves the previous bank, whose zero-day recall has already been trained away in the replay mixture. Under benign-mimicry poisoning the picture inverts: guarded zero-day recall stays at $0.9929$--$1.0000$ through fraction $0.6$ because rollback keeps the pre-poison bank, at the cost of accepting only $1$ of $10$ waves at fractions $0.4$/$0.6$ and replay recall $0.6953$/$0.7072$; unguarded, zero-day recall also stays $1.0000$ but golden FPRs explode at fraction $0.6$ (normal $0.4061$, chaos $0.4375$; recorded unguarded breaking point $0.6000$), while at fraction $0.4$ replay recall has already fallen to $0.1770$. The chaos control (Exp 5B-0) further shows gated and ungated oracle false-attack rates identical session-wise ($0.2424$ Gilbert-burst on $66$ events; $0.2537$ severe chaos on $67$): when the oracle is confident, gating does not change its labels.

### RQ4: Kernel-time cost, effective latency, and CPU isolation

![RQ4 bench evidence (receipt `phase6-rq4`; $100000$ repeats, $5$ trials). Kernel- (PDF: figures/fig2_bench_offload.pdf)](figures/fig2_bench_offload.png)

*Figure 5: RQ4 bench evidence (receipt `phase6-rq4`; $100000$ repeats, $5$ trials). Kernel-time medians per path and effective cascaded latency $L_{eff} = offload· L_{fast} + (1-offload)· L_{slow}$ at the measured offloads.*

**Table 4: RQ4 cost accounting (receipt `phase6-rq4`). Bench: kernel-duration medians (IQR) over 5 trials at 100000 repeats. Effective latency uses $L_{fast} = 58$ ns, $L_{slow} = 107$ ns. Isolation: 12 s conditions, 20000 completed `ab` requests each.**

| Item | Kernel median (IQR), ns | Wall median (IQR), ns | Recorded check / value |
|---|---|---|---|
| *Bench paths (repeats = 100000, trials = 5)* | | | |
| noop | 5 (1) | 311 (91) | --- |
| vanilla | 48 (0) | 379 (31) | --- |
| advtrain | 43 (1) | 376 (83) | same program/maps as vanilla |
| og_fast (Tier-1 pass) | 58 (4) | 284 (49) | Tier-2 execs median 0 |
| og_slow (Tier-2 path) | 107 (13) | 327 (10) | Tier-2 execs median 100000 |
| *Effective cascaded latency $L_{eff} = o·58 + (1-o)·107$ ns* | | | |
| Live clean ($o = 0.8234$) | $L_{eff} = 66.6528$ | --- | receipt `phase5b-rq3` Wave 0 |
| Live chaos ($o = 0.8913$) | $L_{eff} = 63.3274$ | --- | receipt `phase5b-rq3` Wave 0 |
| Real PCAP ($o = 0.8965$) | $L_{eff} = 63.0736$ | --- | receipt `phase5b-pcap` |
| *CPU isolation (12 s per condition; CP = continual-retrain loop)* | | | |
| Idle: ab 29023.74 req/s, live compl. 0.9987, p95 0.6612 ms | --- | --- | dropped delta 185 |
| Pinned (`taskset -c 12-15`): ab 27187.77 req/s, compl. 0.9983, p95 0.7357 ms | CP wall 20088.7493 ms, 7 iters | peak RSS 98.0586 MB | dropped 186; hot-swap rc 0 |
| Unpinned: ab 11569.78 req/s, compl. 1.0000, p95 3.4697 ms | CP wall 19815.8374 ms, 4 iters | peak RSS 96.0391 MB | dropped 15; hot-swap rc 0 |

Table 4 and Fig. 5 report the Phase 6 bench suite. The noop program costs $5$ ns kernel median; vanilla and advtrain single trees cost $48$ ns and $43$ ns; the cascade's fast path costs $58$ ns ($+10$ ns over vanilla) and its Tier-2 path $107$ ns, with the recorded execution checks confirming the fast seed never reaches Tier-2 (median $0$ executions) and the slow seed always does (median $100000$). At measured offloads the effective latency $L_{eff} = o· L_{fast} + (1-o)· L_{slow}$ is $66.6528$ ns (live clean), $63.3274$ ns (live chaos), and $63.0736$ ns (real PCAP)---i.e., the cascade's expected kernel time at realistic offload is $15.1$--$18.7$ ns above vanilla ($48$ ns) and $20.1$--$23.7$ ns above advtrain ($43$ ns), buying the RQ1/RQ2 detection differences. Wall-clock medians ($284$--$379$ ns) are recorded in the receipt and in Table 4 for completeness; per the receipt definition the kernel figure is primary, and neither figure supports a line-rate claim on this testbed. The memory audit (Section IV) belongs to the same accounting: $1624.2070$ KB OG-XDP versus $265.5312$ KB vanilla.

CPU isolation (Fig. 6; receipt `phase6-rq4`) does not show the clean separation one might hope for on this $16$-processor WSL2 host: the pinned condition records $27187.77$ req/s with live p95 $0.7357$ ms and the longest control-plane wall time ($20088.7493$ ms over $7$ iterations), versus unpinned $11569.78$ req/s, $19815.8374$ ms over $4$ iterations, p95 $3.4697$ ms, and idle (no CP loop, no hot-swap) $29023.74$ req/s with p95 $0.6612$ ms. All conditions complete $20000$ `ab` requests with $0$ failures. The defensible claim is narrow: pinning retraining to cores $12$--$15$ kept throughput and p95 close to idle while unpinned retraining degraded both in these runs, and hot-swaps inside both CP conditions returned $0$; the iteration-count and wall-time differences caution against reading this as an isolation speedup.

![Hot-swap continuity (Exp 5C, receipt `phase5b-rq3`) and RQ4 CPU-isolation condit (PDF: figures/fig6_hotswap_cpu.pdf)](figures/fig6_hotswap_cpu.png)

*Figure 6: Hot-swap continuity (Exp 5C, receipt `phase5b-rq3`) and RQ4 CPU-isolation conditions (receipt `phase6-rq4`): completion, p95 latency, and dropped deltas with and without swaps / pinning.*

## VII. Discussion

**Whole-PCAP label pollution, fixed by filtering.** The Phase 4.5B mixed-corpus results (Section VI)---cascade train accuracy $0.4587$, live offload $0.0000$, combined MCC $-0.1086$---were produced when every packet in a malware capture inherited the malware label, including background traffic unrelated to the infected host. The Phase 5B PCAP track's infected-host filtering ($147.32.84.165$; Section V) is the corrective change, and the same cascade architecture then measures MCC $0.8628$ with offload $0.8965$ on the filtered track. The lesson generalizes beyond this system: in packet-capture benchmarks, capture-level labels are a measurement instrument, and an unfiltered instrument can make a working detector look broken (or vice versa). Flow-disjoint splitting and first-evaluated-snapshot scoring are part of the same instrument hygiene, following the pitfalls catalogued by Arp et al. [arp2022dos] and the space/time bias analysis of Pendlebury et al. [pendlebury2019tesseract].

**Detection without recovery (SlowRead).** Wave 2 SlowRead detection is $0.9841$ while ASR remains $0.9500$ and probe success $0.0500$---unchanged from the undefended $0.9500$/$0.0500$ baseline in the same receipt. Latched detection records that flows were eventually flagged; it does not record that the victim recovered capacity in time. Any deployment reading of RQ3 should therefore weight RUDY (ASR $0.2000 → 0.1500$) and feedback TLS (ASR $0.0000$) as adaptation successes and SlowRead as a detection-only gain. Designs that couple the flag to a faster mitigation (e.g., connection draining on latch) would need their own receipts; none is claimed here.

**Wave 2 clean FPR $0.4000$ on small $n$.** The $0.4000$ figure is $12$ flagged of $30$ evaluated clean flows in one Wave 2 session. It is simultaneously too large to ignore and too small to generalize: the same receipt's Wave 0 clean session records detection/FPR $0.0000$ on $84$ evaluated flows at offload $0.8234$, and the PCAP track's clean FPR is $0.0926$ on $367$ evaluated benign flows (from the $399$-flow test pool). We report the $0.4000$ prominently because it was observed after adaptation---the promoted bank trades clean-traffic precision for attack recall in this instance---and because small-$n$ post-adaptation sessions are exactly where a canary that only gates promotion (not continued operation) cannot protect the operator.

**Label-noise collapse at $η ≥ 0.05$.** The sweep's central negative result is that both guarded and unguarded learners lose zero-day recall essentially completely at the first nonzero label-flip rate ($0.0130$/$0.0087$ at $η = 0.05$), while golden FPRs remain small enough that the guard mostly accepts. Rollback preserves the previous bank but cannot unlearn a poisoned replay mixture. By contrast, benign-mimicry poisoning is contained by rollback at the price of throughput (accepting $1/10$ waves at fraction $≥ 0.4$). The asymmetry---noise in oracle labels is more damaging than adversarial pool injection---follows from the oracle being the sole label source: there is no second, independent labeling channel to arbitrate. Sommer and Paxson's closed-world warning [sommer2010closed] applies with force here: the oracle's rules define a closed world (ports, status tuples, saturation thresholds), and its errors are systematic within that world, not random across it.

**Scope of the environment.** All live evidence comes from WSL2, veth pairs, network namespaces, and SKB/generic XDP, on a $16$-processor host whose kernel is `6.18.58.1-microsoft-standard-WSL2`. Bench numbers are `bpf_prog_test_run` kernel durations under that environment; latency and completion numbers are wall-clock outcomes on the same testbed. Nothing here licenses a native-XDP, bare-metal, or line-rate extrapolation, and the $0 μ$s atomic-flip figure is a loader-reported duration for the bank-index flip, not a measurement of zero packet loss---the Exp 5C dropped deltas ($236$ with swaps, $363$ without) are the honest loss evidence, and on this testbed swaps did not increase drops.

**Remaining gaps.** The chaos-control result (gated $=$ ungated false-attack rates $0.2424$/$0.2537$) shows confidence gating adds nothing when the oracle saturates confidently on chaos-corrupted telemetry; a gating rule keyed on cross-checks between independent outcome signals is future work, not a result. The Phase 4B-era $0.0000$ live offload and Phase 4.5B negative pooled MCCs are reported as historical configurations of this same codebase, not as properties of the current calibration. Finally, RQ2's EoT study optimizes the attacker against OG-Bidir by design for every defense (receipt definition); the pooled-F1 comparisons therefore measure transfer of a fixed white-box attack across defenses, which is the problem-space question RQ2 asks, and not each defense's resistance to its own bespoke optimizer.

## VIII. Related Work

**Programmable kernel packet processing.** Høiland-Jørgensen et al. [hoiland2018xdp] describe the eXpress Data Path design and ecosystem that make early receive-path processing practical; OrthoGuard-XDP's Tier-1/Tier-2 split is shaped by the verifier and ingress constraints that work documents. Gregg [gregg2019bpf] catalogues BPF-based observability and performance tooling; the bench and verifier accounting in RQ4 follows that measurement-first tradition, preferring kernel-reported durations and explicit IQRs over single wall-clock numbers.

**Machine learning for security: methodology.** Sommer and Paxson [sommer2010closed] argue that ML-based network intrusion detection must be evaluated against semantic-gap and closed-world problems---the same gap the victim-telemetry oracle is designed to narrow by labeling from victim outcomes, and the same closed-world risk Section VII identifies in the oracle's own rules. Arp et al. [arp2022dos] enumerate pitfalls (including biased data collection and inappropriate performance measures) whose avoidance---flow-disjoint splits, first-evaluated-snapshot scoring, per-component ASR---structures Section V. Pendlebury et al. [pendlebury2019tesseract] show how spatial and temporal bias inflate malware-classification results; the PCAP track's infected-host filtering and flow-grouped primary metrics are direct responses to that analysis. Garcia et al. [garcia2014ctu] provide the CTU-13 empirical comparison and dataset lineage from which the RQ1 malware capture derives.

**Adversarial ML in the problem space.** Pierazzi et al. [pierazzi2020problem] formalize attacks that must remain realizable and impact-preserving in the problem space and show how feature-space-only evaluations mislead. RQ2's live EoT execution---padding, jitter, burst, and segment shaping applied by a running attacker against a running victim, scored by victim-visible impact---is an application of that framing to a kernel-resident detector, including the infrastructure attacks (eviction, update-path poisoning) that feature-space studies typically omit. Gilbert [gilbert1960burst] is the classical burst-noise channel reference behind the Gilbert-burst chaos profile used to stress exactly the bidirectional features such attacks target.

## IX. Conclusion

OrthoGuard-XDP shows that a cascaded, cost-aware mixture-of-experts can run inside realistic XDP verifier budgets (Tier-1 $3637$, Tier-2 $5693$, LAN $538$ processed instructions), clear $0.8965$ of benign PCAP flows at Tier-1, and---at measured offload---cost an effective $63.0736$ ns kernel median on the real-PCAP regime, while its guarded continual-learning loop adapts to held-out attack variants in $4.3236$ s of total adaptation time. The same receipts bound those claims tightly: SlowRead impact is not recovered by adaptation, the post-adaptation clean FPR reached $0.4000$ on a $30$-flow session, label noise $η ≥ 0.05$ collapses zero-day recall, and every live number comes from WSL2/veth SKB/generic XDP with no line-rate implication. We regard the negative results as part of the contribution: they localize precisely which parts of a self-defending, self-updating kernel filter are currently load-bearing (rollback under poisoning, paced hot-swap continuity, infected-host-filtered evaluation) and which are not (oracle gating under chaos, noise-robust adaptation). Closing the SlowRead recovery gap and the label-noise gap, on native-XDP hardware, is the natural next receipt.

## References

1. T. Hoiland-Jorgensen, J. D. Brouer, et al., "The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel," *CoNEXT*, 2018. [hoiland2018xdp]
2. D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro, and K. Rieck, "Dos and Don'ts of Machine Learning in Computer Security," *USENIX Security Symposium*, 2022. [arp2022dos]
3. S. Garcia et al., "An Empirical Comparison of Botnet Detection Methods," *Computers & Security*, 2014. [garcia2014ctu]
4. R. Sommer and V. Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection," *IEEE Symposium on Security and Privacy*, 2010. [sommer2010closed]
5. F. Pendlebury, F. Pierazzi, R. Jordaney, J. Kinder, and L. Cavallaro, "TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time," *USENIX Security Symposium*, 2019. [pendlebury2019tesseract]
6. F. Pierazzi, F. Pendlebury, S. Pierazzi, and L. Cavallaro, "Intriguing Properties of Adversarial Machine Learning Attacks in the Problem Space," *IEEE Symposium on Security and Privacy*, 2020. [pierazzi2020problem]
7. E. N. Gilbert, "Capacity of a Burst-Noise Channel," *Bell System Technical Journal*, 1960. [gilbert1960burst]
8. B. Gregg, *BPF Performance Tools: Linux System and Application Observability*, Addison-Wesley, 2019. [gregg2019bpf]
