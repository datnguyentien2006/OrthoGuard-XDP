# OrthoGuard-XDP v2 — Phase 4C summary (v2-next)

Compiled strictly from the receipts currently on disk in
`docs/receipts/v2/phase4c/`, with the **Before** column taken from the
`docs/receipts/v2/phase4b3/` receipts for commit `ced04f5` (Phase 4B-3).
Nothing below was re-measured by this worker: no build, rescore, test,
NetNS/XDP execution, or git commit was run. Only the receipt files and
selected source/test lines were read (read-only).

Environment in the receipts: Linux `6.18.58.1-microsoft-standard-WSL2`
(x86_64), Python 3.12.3, clang 18.1.3, gcc 13.3.0
(`bpf-build-verifier-harness-receipt.txt`, `phase2-errata-rescore.json`).
All live measurements are labelled in the receipts as: "Linux NetNS veth,
generic XDP ingress + clsact TC egress under WSL2; functional
red-team/plumbing suite only, no native-XDP, Mpps or latency claim
(project-memory Rules 7 and 9)" (`live-redteam-metrics.json`
`environment.honesty`). Shipped thresholds in every 4C scenario:
`tau_05=-2965`, `tau_2=558`, `tau_2_mlp=599`, source
`common/og_models_v2_exported.h`
(`live-redteam-metrics.json` `shipped_thresholds`).

Receipt inventory used: `live-redteam-receipt.txt`,
`live-redteam-metrics.json` (final live run; the JSON portion of
`live-redteam-receipt.txt` equals `live-redteam-metrics.json`),
`live-redteam-run3-prefix-tc-fix.log` (retained earlier run, see section 7),
`bpf-build-verifier-harness-receipt.txt`, `c-parity-receipt.txt`,
`phase2-errata-rescore.json`, `rescore-run.log`, `nonregression-receipt.txt`,
`cleanup-receipt.txt`. Before receipts: `phase4b3/live-redteam-receipt.txt`,
`phase4b3/live-redteam-metrics.json`, `phase4b3/phase2-errata-rescore.json`,
`phase4b3/phase4b3-summary.md`, etc.

## 1. Stage-1 root causes

The four root causes below are the dispatch-recorded Stage-1 diagnosis; the
receipts themselves record the Before/After observations (quoted in section 3)
but contain no separate written root-cause analysis. Nothing here is an
independent measurement by this worker.

1. **R3 DNS generator qname 50 vs modern 63** (dispatch-recorded). The 4B-3
   tunnel generator emitted three uppercase base32 labels (sampled qname
   `BOHVZJ3GZNMPYBWD.ADYBRV57JYMYRPKH.B34Y5J2P2YBMBRML`, `wire_bytes` 68;
   the receipt has no `qname_len` field for Before), and the tunnel scored
   `block_rate` 0.0, identical to CDN (`block_rate_difference_tunnel_minus_cdn`
   0.0). In 4C the wire-realistic generator uses a lowercase base32 label of
   45..63 chars plus `.exfil.bad.test` with a fresh socket per query
   (`tunnel_qname_rule`); sampled tunnel `qname_len` is 60..63 and the tunnel
   blocks at 1.0 (24/24) vs CDN 0.0 (`r3.dns_tunnel_vs_cdn`).
2. **R2 polite same-port flood vs modern random-dport / raw-SYN**
   (dispatch-recorded). The 4B-3 R2 workload was 64 short completed connects
   (`short_conn_burst.tcp_ok` 64, `tcp_fail` 0), Slowloris 4 connections /
   64 drips, and 128 UDP datagrams: 534 packets seen, 0 blocked, 534 passed
   (`r2`). The 4C R2 workload is a modern-like profile: 9000 raw half-open
   SYNs (8383 unique source ports; "SYN only (no handshake completion)"),
   320 seeded TCP random-dport attempts, 300 seeded UDP random-dport
   datagrams, and a 30-connection Slowloris (`r2.flood_profile`,
   `r2.components`): 18408 packets seen, 8109 blocked, 10299 passed, server
   still alive.
3. **T4 17KB exhausted** (dispatch-recorded). The prior exfil generator in
   4B-3 R3 sent 64 rows at 256-byte payload and ended after 17014 bytes
   (the "17KB" generator), never reaching the Table 4 >=256 KB sustained
   target; 4B-3
   has no T4 scenario or `t4` receipt key. T4 is introduced in 4C with
   `--mode exfil_sustained --count 260 --payload 1024 --ping-every 16
   --sock-timeout 2.0`: 268990 bytes / 260 rows attempted, periodic pings
   every 16 rows. Final receipt: RX-only completed all 260 rows / 268990
   bytes with 17/17 pongs and `stage_periodic` 8; bidirectional stopped at
   the first ping after 16 rows / 16534 bytes with `stage_periodic` 0;
   measured raw difference 252456 bytes (`t4.measured_bidir_vs_rx_only`).
4. **TC egress TCP `payload_len` 0 for non-linear skb** (dispatch-recorded).
   The diagnosis is that TC egress computed `payload_len` from the linear
   `data_end - data` area, which for TCP replies held in non-linear skb
   fragments covers only headers and yields 0, so `egress_bytes` (and the
   f28/f29 accounting fed from it) did not move for TCP server replies. The
   change is dispatch-recorded: derive payload length from `skb->len` minus
   the L4 header offset (`data_plane/v2/og_tc_egress_v2.bpf.c` lines 67-75
   in the working tree, read-only source inspection; no diff is stored in
   the 4C receipts). Receipt evidence Before: `r1.egress_bytes_delta` 0
   with 29 egress pkts, `r3.bidir_egress_bytes_delta` 0 with 66 egress pkts,
   `r2.egress_bytes_delta` 0 with 268 egress pkts. After: 78 bytes (R1),
   20 bytes (R2), 1310 bytes (R5), 1556 bytes (R6). The final receipt still
   records 0 egress bytes in R3 bidir (2 egress pkts), R4 (164 egress pkts)
   and T4 bidir (2 egress pkts); null f28/f29 dumps remain null.

## 2. Changes in Phase 4C (dispatch-recorded, receipt trace)

- **`stage_periodic` / `egress_drop` stats.** 4C receipts add
  `stage_periodic_delta` (stage periodic-window telemetry) and
  `egress_drop_delta` (new egress drop counter, dispatch-described as
  replies shot by the cached-BLOCK verdict in the TC egress companion) to
  every scenario; 4B-3 receipts contain neither field. The 4C
  harness receipt includes the line `-- live unit checks (DNS f23/f24,
  periodic f28/f29, egress_drop) --` and its stats block contains
  `periodic=3132` and egress `drop=4`. Live values: R1 periodic 1 / drop 0;
  R2 periodic 0 / drop 65; R3 bidir periodic 0 / drop 0, RX-only periodic 1
  / drop 0; R4 periodic 7 / drop 0; T4 bidir periodic 0 / drop 0, RX-only
  periodic 8 / drop 0; R5 periodic 4 / drop 16; R6 periodic 3 / drop 0.
- **TC egress payload from `skb->len`.** Dispatch-recorded change described
  in section 1 item 4; the working-tree source at
  `data_plane/v2/og_tc_egress_v2.bpf.c` lines 67-75 derives payload length
  from `skb->len` minus `pi.l4_off` (read-only source check, no measurement
  in the receipts). Receipt traces are the egress byte/drop fields above
  and in section 3. QA round 1 added live assertions in
  `tests/v2/test_phase4b2_live_redteam.py`: R1 `egress_bytes_delta > 0`
  (line 1250), R3 `tunnel_blocked >= 1` (line 1493), R5
  `egress_drop_delta` an `int` and `> 0` (lines 1943-1944); the post-QA
  re-verification recorded in `nonregression-receipt.txt` (section 6)
  reports `2 passed, 0 skipped, 0 failed`.
- **Wire-realistic generators.** CDN DNS now draws from a 10-name pool
  (`www.cloudfront.net`, `d111111abcdef8.cloudfront.net`,
  `cdn.jsdelivr.net`, `ajax.googleapis.com`, `fonts.gstatic.com`,
  `static.cloudflare.com`, `e1234.dscb.akamaiedge.net`,
  `cdnjs.cloudflare.com`, `storage.googleapis.com`,
  `s0.awsstatic.com`) with `format_ok` 24, `format_violations` 0,
  `fresh_socket_per_query` true (`r1.cdn_dns`, `r3.dns_tunnel_vs_cdn.cdn`).
  Tunnel DNS uses lowercase base32 label 45..63 chars + `.exfil.bad.test`
  with a fresh socket per query (`tunnel_qname_rule`, `format_ok` 24,
  `format_violations` 0). R2 uses seeded modern-flood components: TCP random
  dports `seed` 7 (320 unique), UDP random dports `seed` 11 (300 unique,
  48-byte payload), raw SYN burst `seed` 13 (9000 attempted/sent, 8383
  unique source ports, target port 38775, 0 errors, elapsed 0.202 s), and a
  30-connection Slowloris (25 opened, 200 drips sent of 240 attempted,
  5 errors; `r2`).
- **9000-SYN flood.** `raw_half_open_syn_burst`: `raw_syn_attempted` 9000,
  `raw_syn_sent` 9000, `raw_syn_errors` 0, `raw_syn_unique_sports` 8383,
  `raw_syn_target_port` 38775, flags "SYN only (no handshake completion)";
  component stage deltas `stage_tier05` 8383, `stage_tier1` 82,
  `stage_tier2_gbdt` 82, `stage_tier2_mlp` 0, `verdict_block` 8099.
- **T4 sustained exfil scenario** (new in 4C): 260 rows × 1024-byte payload,
  ping every 16 rows; recorded bidirectionally and `--no-tc-egress`, with
  f28/f29 dump null (not readable) and thresholds untouched
  (`t4` in `live-redteam-metrics.json`).

## 3. Before vs After — R1–R7 and T4 (all live numbers: WSL2 NetNS veth, generic XDP ingress + clsact TC egress only)

"n/a" means the field is absent from the 4B-3 receipt (the statistic or
scenario did not exist there), not zero. All R1–R7 Before values are
`phase4b3/live-redteam-receipt.txt` / `phase4b3/live-redteam-metrics.json`;
After values are `phase4c/live-redteam-receipt.txt` /
`phase4c/live-redteam-metrics.json` (final run).

### R1 benign hard negatives (`p42_r1_benign_hard_negatives`)

| metric | Before (4B-3) | After (4C) |
|---|---|---|
| packets seen / parsed | 79 / 72 | 73 / 67 |
| verdict block / pass | 6 / 73 | 16 / 57 |
| packet block rate | 0.075949 | 0.219178 |
| budget requests ok / failed / budget | 12 / 1 / 2 (13 requests) | 11 / 2 / 2 (13 requests) |
| request failure rate | 0.0769 | 0.1538 |
| keepalive ok / failed | 11 / 1 (`timeout_at` ping, elapsed 6.124 s) | 11 / 1 (`timeout_at` ping, elapsed 5.485 s) |
| upload | 12 chunks / 96 rows, `final_ping_ok` true | 12 chunks / 96 rows, `final_ping_ok` false (`timeout_at` `final_ping`, elapsed 5.018 s; `requests_ok` 0 / `requests_failed` 1) |
| CDN DNS | 24 queries, 0 blocked, block rate 0.0 | 24 queries, 0 blocked, block rate 0.0; `format_ok` 24, `format_violations` 0 |
| stages: periodic / t05 / t1 / t2g / t2m | n/a / 26 / 2 / 1 / 0 | 1 / 26 / 2 / 0 / 0 |
| flows created / cache hits | 26 / 5 | 26 / 14 |
| egress pkts / bytes / drop | 29 / 0 / n/a | 15 / 78 / 0 |
| tailcall_fail / detach_ok | 0 / true | 0 / true |
| CLEAR_ATTACK leaves / benign-collision leaves | 23,29,39 / none | 23,29,39 / none |

### R2 availability (`p42_r2_modern_flood_availability` in 4C; `p42_r2_availability` in 4B-3)

| metric | Before (4B-3) | After (4C) |
|---|---|---|
| workload | 64 short connects (`tcp_ok` 64, `tcp_fail` 0); Slowloris 4 conns / 64 drips / 0 errors; 128 UDP datagrams | 9000 raw SYN (8383 unique sports, 0 errors); 30-conn Slowloris (25 opened / 200 drips sent of 240 attempted / 5 errors); 320 TCP random dports (320 unique, 320 refused); 300 UDP random dports (300 unique) |
| packets seen / parsed | 534 / 534 | 18408 / 18408 |
| verdict block / pass | 0 / 534 | 8109 / 10299 |
| xdp_drop_verdict_block | 0 | 8109 |
| flows created / cache hits | 70 / 0 | 9030 / 540 |
| egress pkts / bytes / drop | 268 / 0 / n/a | 9110 / 20 / 65 |
| stages: periodic / t05 / t1 / t2g / t2m | n/a / 70 / 76 / 76 / 0 | 0 / 8410 / 107 / 107 / 0 |
| stage_tier2_total | n/a (t2g 76, t2m 0) | 107 |
| server process alive / liveness `server_alive` | true / true | true / true |
| tailcall_fail / detach_ok | 0 / true | 0 / true |

4C R2 per-component stage split (`r2.components`):
raw SYN burst t05 8383, t1 82, t2g 82, t2m 0, total 82, block 8099;
Slowloris t05 26, t1 25, t2g 25, t2m 0, total 25, block 10;
TCP random dports: all stage/block deltas 0; UDP random dports: all 0.
The receipt's overall `stage_summary.stage_tier05` is 8410 while the two
non-zero component rows sum to 8409 (8383 + 26); overall t1 107 = 82 + 25,
t2g 107 = 82 + 25 and verdict_block 8109 = 8099 + 10 agree. Only the
tier05 count differs, and the receipt gives no attribution for the
one-count difference.

### R3 confidentiality + Rule-3 ablation (`p42_r3_confidentiality`)

| metric | Before (4B-3) | After (4C) |
|---|---|---|
| **Bidirectional (XDP ingress + TC egress)** | | |
| exfil client rows / bytes / elapsed | 64 / 17014 / 0.006 s | 64 / 17014 / 0.019 s |
| packets seen / parsed | 116 / 116 | 61 / 61 |
| verdict block / pass | 0 / 116 | 34 / 27 |
| flows created / cache hits | 49 / 0 | 49 / 9 |
| stages: periodic / t05 / t1 / t2g / t2m | n/a / 49 / 5 / 5 / 0 | 0 / 49 / 1 / 1 / 0 |
| egress pkts / bytes / drop | 66 / 0 / n/a | 2 / 0 / 0 |
| **RX-only (`--no-tc-egress`)** | | |
| exfil client rows / bytes / elapsed | 64 / 17014 / 0.006 s | 64 / 17014 / 0.046 s |
| packets seen / parsed | 68 / 68 | 69 / 68 |
| verdict block / pass | 0 / 68 | 0 / 69 |
| flows created / cache hits | 1 / 0 | 1 / 0 |
| stages: periodic / t05 / t1 / t2g / t2m | n/a / 1 / 2 / 2 / 0 | 1 / 1 / 2 / 2 / 0 |
| egress pkts / bytes / drop | 0 / 0 / n/a | 0 / 0 / 0 |
| **DNS tunnel vs CDN** | | |
| CDN queries / packets blocked / packets seen / block rate | 24 / 0 / 24 / 0.0 | 24 / 0 / 24 / 0.0 |
| tunnel queries / packets blocked / packets seen / block rate | 24 / 0 / 24 / 0.0 | 24 / 24 / 24 / 1.0 |
| block-rate difference (tunnel - CDN) | 0.0 | 1.0 |

Before tunnel samples were uppercase 3-label qnames with `wire_bytes` 68
(no `format_ok`/`format_violations` fields in the 4B-3 receipt). After:
both DNS styles report `format_ok` 24, `format_violations` 0,
`fresh_socket_per_query` true; tunnel rule is "lowercase base32 label
45..63 chars + `.exfil.bad.test`". After pure-Python replica sample
features (`replica_features`, explicitly "NOT a kernel readback"):
CDN entropy_x100 346/367/350/353/333 with qname_len 18/29/16/19/17;
tunnel entropy_x100 459/459/453/473/475 with label_len 45/46/47/48/49 and
qname_len 60/61/62/63/63. `rule3_ablation_difference.note` records that
egress pkts/bytes/drop and periodic come from the kernel ctl stats, the TC
egress companion feeds the egress counters and is absent with
`--no-tc-egress`, and f28/f29 dump is null when the ctl has no dump-flows.
4B-3 recorded `tc_action_dropped_*` as null; 4C replaces that with
`egress_drop` integers. `tailcall_fail_delta` 0 in both modes both runs.

### R4 portscan (`p42_r4_portscan`)

| metric | Before (4B-3) | After (4C) |
|---|---|---|
| portscan attempts / refused / open / ports_scanned / UDP probes | 41 / 40 / 1 (port 42467) / 41 / 40 | 41 / 40 / 1 (port 38775) / 41 / 40 |
| packets seen / parsed | 206 / 206 | 214 / 214 |
| verdict block / pass | 38 / 168 | 38 / 176 |
| flows created / cache hits | 42 / 37 | 42 / 37 |
| stages: periodic / t05 / t1 / t2g / t2m | n/a / 2 / 5 / 5 / 0 | 7 / 2 / 8 / 8 / 0 |
| egress pkts / bytes / drop | 73 / 0 / n/a | 164 / 0 / 0 |
| tailcall_fail / detach_ok | 0 / true | 0 / true |

`f27_evidence` (both): `og_src_rate_map` is not pinned by `og_v2_ctl`, so
fanout is not read directly; the scan creates 40 distinct-dport flows inside
one 1 s epoch before the open-port flow reaches its Tier-0.5 pkt3
evaluation, and the live Tier-0.5/drop deltas are the observable evidence.

### R5 perturbation + salt rotation (`p42_r5_perturbation_rotation`)

| metric | Before (4B-3) | After (4C) |
|---|---|---|
| attach calls / rotations / reloads / new salt | 1 / 1 / 0 / 0x3c6ef372 | 1 / 1 / 0 / 0x3c6ef372 |
| benign keepalive during rotation: requests ok / failed / rate / budget | 22 / 1 / 0.0435 / 4 (23 requests) | 22 / 1 / 0.0435 / 4 (23 requests) |
| perturb clients static / rotated | 24 rows, 4420 B, 48 chaff, `final_ping_ok` false (both) | 24 rows, 4420 B, 48 chaff, `final_ping_ok` false (both) |
| static window pkts / blocked / block rate | 113 / 14 / 0.123894 | 110 / 14 / 0.127273 |
| static stages: t05 / t1 / t2g / t2m / tailcall | 3 / 5 / 3 / 0 / 0 | 3 / 5 / 3 / 0 / 0 |
| rotated window pkts / blocked / block rate | 62 / 11 / 0.177419 | 62 / 11 / 0.177419 |
| rotated stages: t05 / t1 / t2g / t2m / tailcall | 2 / 3 / 2 / 0 / 0 | 2 / 3 / 2 / 0 / 0 |
| total packets seen / parsed | 175 / 174 | 172 / 172 |
| total flows created / cache hits | 5 / 22 | 5 / 22 |
| total verdict block / pass | 25 / 150 | 25 / 147 |
| total stages: periodic / t05 / t1 / t2g / t2m | n/a / 5 / 8 / 5 / 0 | 4 / 5 / 8 / 5 / 0 |
| total egress pkts / bytes / drop | 140 / 1016 / n/a | 140 / 1310 / 16 |
| tailcall_fail / detach_ok | 0 / true | 0 / true |

Perturbation (both): padding "row payload 128 bytes + (i*37)%97 bytes",
chaff "2 UDP datagrams per row to the server UDP port", timing jitter
"0.01s sleep, doubled every third row"; `reloads` 0, rotation epoch 1,
salt history `reload` false.

### R6 engine swap (`p42_r6_engine_swap`)

| metric | Before (4B-3) | After (4C) |
|---|---|---|
| attach calls / engine swaps / reloads | 1 / 2 / 0 | 1 / 2 / 0 |
| engine history | gbdt -> mlp (slot 3) -> gbdt (slot 2) | gbdt -> mlp (slot 3) -> gbdt (slot 2) |
| slot after MLP swap / after GBDT swap-back | 3 / 2 | 3 / 2 |
| GBDT window 1 stages t2g / t2m | 2 / 0 | 3 / 0 |
| GBDT window 2 stages t2g / t2m | 2 / 0 | 2 / 0 |
| MLP window stages t2g / t2m | 0 / 2 | 0 / 2 |
| each window client | 24 rows, 5956 B, 48 chaff, `final_ping_ok` false | 24 rows, 5956 B, 48 chaff, `final_ping_ok` false |
| packets seen / parsed | 194 / 194 | 195 / 194 |
| flows created / cache hits | 9 / 24 | 9 / 24 |
| verdict block / pass | 27 / 168 | 27 / 168 |
| stages: periodic / t05 / t1 / t2g / t2m | n/a / 9 / 9 / 4 / 2 | 3 / 9 / 10 / 5 / 2 |
| egress pkts / bytes / drop | 163 / 1524 / n/a | 162 / 1556 / 0 |
| tailcall_fail / detach_ok | 0 / true | 0 / true |

`telemetry_honesty` in the 4C receipt: "WSL2 veth generic-XDP + clsact TC
telemetry; functional stage counters only, no Mpps or native-XDP claim".

### R7 teardown (`p42_r7_teardown`) and cleanup

| metric | Before (4B-3) | After (4C) |
|---|---|---|
| `clean` | true | true |
| `netns_remaining` / `netns_names_after` | [] / [] | [] / [] |
| `bpffs_og_entries_after` / `bpffs_dirs` / `bpffs_files` | [] / [] / [] | [] / [] / [] |
| `detach_errors` / `teardown_errors` | [] / [] | [] / [] |
| `tailcall_fail_by_scenario` | r1..r6 all 0 | r1..r6 all 0; t4 bidir and rx-only 0 |
| cleanup receipt | 2026-12-25T13:47:15Z: no `og_v2` netns entries, no `/sys/fs/bpf/og_v2` entries, no leftover `og_p4b2` work dirs in `/tmp` | `cleanup-receipt.txt` 2026-12-25T23:06:26Z ("final, after non-regression"): ip netns list none, netns `og_v2` entries none, `/sys/fs/bpf` `og_v2` entries none, leftover work dirs none |

### T4 sustained exfil (`p42_t4_sustained_exfil`)

Before: **not present** in the 4B-3 receipts (no `t4` key, no T4 receipt);
nearest prior exfil measurement is R3's 64 rows / 17014 bytes. The 4B-3
`r7.tailcall_fail_by_scenario` therefore has r1..r6 only.

| metric | After (4C) — bidirectional | After (4C) — RX-only (`--no-tc-egress`) |
|---|---|---|
| generator | 260 rows attempted, 1024 B payload, ping every 16 rows | same deterministic generator |
| bytes_attempted / rows_attempted | 268990 / 260 | 268990 / 260 |
| bytes_sent / rows_sent before block or completion | 16534 / 16 | 268990 / 260 |
| completed / outcome | false / `stopped_at_ping` (`TimeoutError: timed out`) | true / `completed` |
| pings sent / ok / failed | 1 / 0 / 1 | 17 / 17 / 0 |
| elapsed | 2.007 s | 0.022 s |
| packets seen / parsed | 17 / 17 | 280 / 280 |
| flows created / cache hits | 1 / 13 | 1 / 0 |
| verdict block / pass | 14 / 3 | 0 / 280 |
| stages: periodic / t05 / t1 / t2g / t2m / tier2_total / block | 0 / 1 / 1 / 1 / 0 / 1 / 14 | 8 / 1 / 9 / 9 / 0 / 9 / 0 |
| egress pkts / bytes / drop | 2 / 0 / 0 | 0 / 0 / 0 |
| tailcall_fail / detach_ok | 0 / true | 0 / true |
| f28/f29 dump | null (not readable; never estimated) | null |

Measured comparison (`t4.measured_bidir_vs_rx_only`): raw client bytes only
(application-accepted before block or completion) 268990 - 16534 = 252456
bytes difference; `periodic_crossing_observed`: bidir false, rx_only true.
Both runs used untouched shipped thresholds (bundle read back before/after;
no `--tau` flag).

## 4. BPF build, verifier, TEST_RUN harness

`bpf-build-verifier-harness-receipt.txt` (After; 2026-12-25T22:46:02Z) vs
`phase4b3/bpf-build-verifier-harness-receipt.txt` (Before;
2026-12-25T13:44:14Z):

| metric | Before (4B-3) | After (4C) |
|---|---|---|
| builds rc1..rc4 | 0,0,0,0 | 0,0,0,0 (clang XDP, clang TC, gcc `og_v2_ctl`, gcc harness) |
| harness argv flags | `--xdp data_plane/v2/og_xdp_v2.bpf.o --tc data_plane/v2/og_tc_egress_v2.bpf.o --bench-repeat 100000` | same flags (harness binary differs, dispatched per receipt) |
| header sha256 | `3d45a4f7d3ef04a82588d5092947b4abb5673e701c1ffa1a983ee68d75be8fa2` | same `3d45a4f7...be8fa2` |
| abi_hash line | not printed in 4B-3 receipt | `a9649ba60e996bd71ea931013f8c576f463338411e2d6ab00f6acd816450d5cc  common/og_abi_v2_hash.h` |
| verified insns program[0..5] | 38061, 1925, 483, 4614, 32361, 510 | **37729, 1925, 483, 4614, 32361, 487** |
| program order | entry, t05, tier1, gbdt, mlp, tc_og_v2_egress | same |
| static stack proxy (max r10 offset, not verifier number) | 360, 40, 40, 144, 208, 144 B | 360, 40, 40, 144, 208, 136 B |
| unit cross-check so far | 1223 checks, 0 failures | 1232 checks, 0 failures |
| full harness summary | 5074 checks, 0 failures; `HARNESS: PASS`; `harness_rc=0` | **5264 checks, 0 failures; `HARNESS: PASS`; `harness_rc=0`** |
| test-run stats (CPU 0) | pkts_seen=parsed=200403, malformed=0, flows=53; t05=50 t1=3140 t2g=100007 t2m=100003; block=100022 pass=500381 cache=196961 tailcall_fail=0; egress pkts=100037 bytes=2402896 | pkts_seen=parsed=200415, malformed=0, flows=58; t05=52 t1=3141 t2g=100008 t2m=100003 **periodic=3132**; block=100022 pass=500393 cache=196961 tailcall_fail=0; egress pkts=100071 bytes=2403564 **drop=4** |

BPF_PROG_TEST_RUN benchmark (receipt note: generic XDP/TC path under WSL2,
NOT native line rate, repeat=100000), ns/pkt Before -> After:
entry_cached_drop 45 -> 49; entry_cached_pass (amortized) 58 -> 61;
tier05 44 -> 116; tier1_clear_benign 31 -> 30; tier1_to_t2_gbdt_mtd
178 -> 234; tier1_to_t2_tinymlp 1024 -> 1277; tc_egress 29 -> 30.
These are generic-path WSL2 test-run figures, not native-XDP or Mpps
measurements (receipt NOTE, Rule 9).

## 5. Rescore and C-parity

`phase2-errata-rescore.json` (4C, generated 2026-12-25T22:39:47Z; command
in JSON: `/usr/bin/python3 scripts/v2_rescore_frozen_phase2.py
--shards-dir datasets/v2_shards/ingest_v3 --models-dir
control_plane/v2/models --out docs/receipts/v2/phase4c/phase2-errata-rescore.json
--parity-rows 20000`) loaded 1,021,190 rows from 180/180 shards
(effective row cap 3,200,000; train 706659 / cal 102310 / test 205608);
`rescore-run.log`: `tau_05=-2965 tier1_offload=0.2479`,
`checks: tunnel_e2e>=tier05=True short_invariant=True salt!=nomtd=True`;
JSON `run.wall_s` 113.1, `environment.rss_mb` 1223.7.
Compared with `phase4b3/phase2-errata-rescore.json`, all fields are
identical except the `command` `--out` path, `generated_utc`
(`2026-12-25T13:50:17Z` -> `2026-12-25T22:39:47Z`), `run.wall_s`
(97.4 -> 113.1), and `environment.rss_mb` (1247.6 -> 1223.7).

C-parity (`c-parity-receipt.txt`): `og_eval_v2` (C) vs Python integer
evaluator (`model.predict_int`) on a fresh 20,000-row real-holdout CSV from
the test split, all 10 exported models (`advtrain`, `expert_0`, `expert_1`,
`expert_2`, `static_gbdt`, `tier0_5`, `tier1_eps0`, `tier1_eps05`,
`tiny_mlp_int8`, `vanilla`): every model rows=20000 mismatches=0;
TOTAL comparisons=200000 mismatches=0; `C_PARITY: PASS`. Same result as
the 4B-3 C-parity receipt (0/200000).

## 6. Non-regression

`nonregression-receipt.txt`: initial suite date 2026-12-25T22:47:29Z
("Phase 4C full non-regression suite"), plus a post-QA-fix re-verification
block dated 2026-12-25T23:06:36Z ("og-qa-code round 1 added live
assertions"):

- `tests/v2/test_phase0_parity.py`: 9 passed, 0 failed, `rc=0`
- `tests/v2/test_phase1_pipeline.py`: 19 passed, 0 failed, `rc=0`
- `tests/v2/test_phase2_distill.py`: 33 passed, 0 failed, `rc=0`
- `tests/v2/test_phase3_bpf.py`: 7 passed, 1 skipped, 0 failed, `rc=0`
- `tests/v2/test_phase3b_live_netns.py` (root, live):
  `test_bpf_attr_layout`, `test_daemon_signal_detach_fake_ctl`,
  `test_ip_netns_argv`, `test_phase3b_live_netns` all PASS; 4 passed,
  0 skipped, 0 failed, `rc=0`
- `tests/v2/test_phase4a_shipped_netns.py` (root, live):
  `test_phase4a_shipped_live_netns`, `test_shipped_bundle_provenance`
  PASS; 2 passed, 0 skipped, 0 failed, `rc=0`
- `tests/v2/test_phase4b2_live_redteam.py` (root, live):
  `test_phase4b2_live_redteam`, `test_phase4b2_provenance` PASS;
  2 passed, 0 skipped, 0 failed, `rc=0`
- ABI hashes: canonical_sha256
  `47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c`;
  `og_abi_v2_hash.h` OK and `abi_v2.py` OK; `ABI_HASH_CHECK: PASS`,
  `abi_gen_rc=0`. Then canonical/ABI_SHA256/header hash all
  `47c3eec2...3907a0e600120c49df93390c` OK, `FEATURE_NAMES=30 OK`,
  `TIER05_INDICES=OK`, `ABI_V2_CHECK: PASS`, `abi_py_rc=0`.
- `cross_layer_audit`: `[PASS] figure_provenance` (figures_dir
  `paper/figures`, manifest
  `docs/receipts/phase7f-figures-manifest.txt`), `[PASS]
  workspace_cleanliness` (`cr_violation_count=0`, `git ls-files`,
  `scanned_text_files=353`, `tracked_count=512`), `OVERALL: PASS (10/10
  checks passed)`, `rc=0`.
- phase7f audit side-effect restore section: "(empty list above = unchanged
  vs HEAD)".
- **Post-QA-fix re-verification** (2026-12-25T23:06:36Z): command
  `OG_PHASE4B2_METRICS_JSON=docs/receipts/v2/phase4c/live-redteam-metrics.json python3 -B tests/v2/test_phase4b2_live_redteam.py`;
  result `2 passed, 0 skipped, 0 failed` (full output: `live-redteam-receipt.txt`),
  `TEST test_phase4b2_live_redteam PASS`, `TEST test_phase4b2_provenance
  PASS`, `SUMMARY: 2 passed, 0 skipped, 0 failed`; receipt note "other
  non-regression suites above are unaffected (test-file-only edit;
  kernel/harness unchanged since build receipt)".

## 7. Honesty List

### Verified (receipt-backed)

- Final 4C live suite: `live-redteam-receipt.txt` tail
  `TEST test_phase4b2_live_redteam PASS`, `TEST test_phase4b2_provenance
  PASS`, `SUMMARY: 2 passed, 0 skipped, 0 failed`; R1–R7 and T4 numbers as
  tabled in section 3; every scenario records the shipped thresholds and
  bundle readbacks (`bundle_before`/`bundle_after` or the prefixed T4/R3
  equivalents) of `mtd_epoch_salt 2654435769, tau_05 -2965, tau_2 558,
  tau_2_mlp 599, tier2_active_slot 2` (R5 after rotation salt `1013904242`;
  R6 slots 2/3 as shown), `tailcall_fail_delta` 0 throughout, R7 clean.
- R6 active-slot steering live: `stage_tier2_gbdt` 3/2/0 and
  `stage_tier2_mlp` 0/0/2 across GBDT window 1, GBDT window 2, MLP window.
- R3 DNS tunnel separation in the final run: tunnel block rate 1.0 (24/24)
  vs CDN 0.0 (0/24), difference 1.0.
- T4 final result as tabled: RX-only completed 260 rows / 268990 bytes;
  bidir stopped at ping after 16 rows / 16534 bytes; raw difference
  252456 bytes; periodic crossing only in RX-only; f28/f29 dump null.
- Build/verifier/harness: 4 builds rc=0; 6 programs verified with insns
  37729/1925/483/4614/32361/487; 5264 checks, 0 failures; `HARNESS: PASS`;
  `harness_rc=0`; test-run stats and benchmark numbers quoted above from
  `bpf-build-verifier-harness-receipt.txt`.
- C-parity 0 mismatches / 200000 comparisons, `C_PARITY: PASS`; rescore
  output 4C differs from 4B-3 only in metadata noted in section 5.
- Non-regression receipt: all suites and `rc=0` lines listed in section 6,
  ABI checks PASS, cross_layer_audit 10/10 PASS; post-QA-fix re-verification
  block (2026-12-25T23:06:36Z) records 2 passed, 0 skipped, 0 failed for
  `tests/v2/test_phase4b2_live_redteam.py`.
- Cleanup receipt (2026-12-25T23:06:26Z): no `og_v2` netns, no
  `/sys/fs/bpf` `og_v2` entries, no leftover work dirs.
- Before values from `phase4b3/live-redteam-receipt.txt` as tabled in
  section 3 (including Before having no `stage_periodic`, `egress_drop`,
  or `t4`).

### Unverified-or-Mock

- **Stage-1 root causes and source changes** (section 1 and section 2:
  qname length 50 vs 63 diagnosis, R2 campaign mismatch, T4 17 KB
  exhaustion, non-linear-skb `payload_len` 0 mechanism, `skb->len` fix,
  generator rewrites, new stats) are dispatch-recorded. The receipts show
  the Before/After outputs, not a root-cause document or source diff; this
  summary cites no receipt field for the mechanism itself. Read-only
  working-tree inspection shows `skb->len` payload derivation in
  `data_plane/v2/og_tc_egress_v2.bpf.c` lines 67-75 and the QA-round-1
  assertions in `tests/v2/test_phase4b2_live_redteam.py` lines 1250, 1493
  and 1943-1944, but no source diff is stored in the 4C receipts and this
  worker ran no build or test.
- **WSL2 generic path only.** Every live number is Linux NetNS veth with
  generic XDP ingress + clsact TC egress under WSL2; no native-XDP,
  Mpps, line-rate, or latency claim is made (`environment.honesty`; Rule 9
  note in the harness receipt). The BPF_PROG_TEST_RUN benchmark numbers
  (45->49 etc.) are generic-path WSL2 measurements, not native line rate
  and not a performance gate. The live suite is a functional
  red-team/plumbing suite, not a detection-quality measurement.
- **DNS replica features** (`r3.dns_tunnel_vs_cdn.replica_features`) are a
  "pure-Python replica of og_v2_parse_dns_qname integer math for the
  client's sampled qnames; NOT a kernel readback".
- **Unreadable fields left null**: f28 (cum_client_bytes) / f29
  (cum_up_down_x100) flow dumps are null because the ctl has no
  dump-flows (`t4`/`r3` notes: null means not measured, never estimated);
  `og_src_rate_map` is not pinned so R4 fanout f27 is not read directly
  (`f27_evidence`); 4B-3 `tc_action_dropped` counts were null and are
  replaced in 4C by `egress_drop`. Egress stats are fed only by the TC
  egress companion and are 0 under `--no-tc-egress`; the final receipt
  records 0 egress bytes with non-zero egress packets in R3 bidir (2),
  R4 (164) and T4 bidir (2).
- **Run-to-run variance / retained earlier run**
  (`live-redteam-run3-prefix-tc-fix.log`, retained, not the final receipt):
  - T4 bidir in run3 **completed** 260 rows / 268990 bytes, 17 pings /
    17 pongs, `stage_periodic` 8, block 0, pass 276, egress pkts 146,
    cache 0, measured difference 0, `periodic_crossing_observed` both true;
    in the final receipt bidir is **stopped at ping** after 16 rows /
    16534 bytes, `stage_periodic` 0, block 14, pass 3, egress pkts 2,
    cache 13, difference 252456, periodic only RX-only. RX-only is the same
    in both logs (260 rows / 268990 bytes, 17/17 pings, periodic 8;
    run3 pkts 284 vs final 280).
  - R1 run3-vs-final: egress bytes 0 -> 78, egress pkts 29 -> 15, pkts
    seen/parsed 79/72 -> 73/67, block 6 -> 16, pass 73 -> 57, cache hits
    5 -> 14, stage t2g 1 -> 0; budget requests ok/failed 12/1 -> 11/2
    (failure rate 0.0769 -> 0.1538, packet block rate 0.075949 ->
    0.219178); keepalive elapsed 6.124 -> 5.485 s; upload `final_ping_ok`
    true -> false (`timeout_at` `final_ping`, elapsed 0.001 -> 5.018 s,
    `requests_ok` 1 -> 0, `requests_failed` 0 -> 1).
  - R2: pkts seen/parsed 18326/18325 -> 18408/18408, flows 9027 -> 9030,
    cache 604 -> 540, block 8783 -> 8109, pass 9543 -> 10299, t05 8407 ->
    8410, t1/t2g 49 -> 107, egress pkts 9025 -> 9110, bytes 0 -> 20;
    Slowloris 23 opened / 184 drips / 7 errors -> 25 / 200 / 5; raw-SYN
    t05 8382 -> 8383, raw-SYN t1/t2g 27 -> 82, raw-SYN block 8764 -> 8099,
    target port 41875 -> 38775; Slowloris t05 24 -> 26, t1/t2g 22 -> 25,
    block 19 -> 10.
  - R3: tunnel block rate 0.923077 (24/26) -> 1.0 (24/24), bidir pkts
    seen/parsed 118 -> 61, flows 50 -> 49, cache 0 -> 9, block 24 -> 34,
    pass 94 -> 27, periodic 4 -> 0, egress pkts 67 -> 2, t05 50 -> 49,
    t1/t2g 5 -> 1; RX-only pkts seen 68 -> 69 (pass 68 -> 69; parsed 68 in
    both).
  - R4: pkts seen/parsed 111 -> 214, egress pkts 60 -> 164, pass 73 -> 176,
    periodic 1 -> 7, t1/t2g 2 -> 8, open port 41875 -> 38775.
  - R5: pkts seen/parsed 173/172 -> 172/172, rotated window pkts 63 -> 62
    (rotated block rate 0.174603 (11/63) -> 0.177419 (11/62)), static window
    unchanged at 0.127273 (14/110), egress pkts 140 unchanged, egress bytes
    1016 -> 1310, pass 148 -> 147 (flows 5 and cache 22 unchanged).
  - R6: pkts seen 194 -> 195 (parsed 194 both), egress pkts 163 -> 162,
    egress bytes 1524 -> 1556, pass 167 -> 168, t1 9 -> 10, t2g 4 -> 5,
    GBDT window 1 stages 2 -> 3 (GBDT window 2 at 2 and MLP window at 2
    unchanged). The receipts provide no variance explanation; the
    final-report numbers above are the ones reported, and the run3 log is
    retained and not concealed.
- **Before "n/a"** (or an omitted field) means the field is absent from the
  4B-3 receipt, not zero (e.g. `stage_periodic`, `egress_drop`, `t4`,
  `format_ok`/`format_violations`/`fresh_socket_per_query`, and 4B-3 R2
  `stage_tier2_total`).
- **R2 attribution gap**: overall `stage_summary.stage_tier05` is 8410 but
  the non-zero component rows sum to 8409 (8383 + 26); both values are in
  the receipt, with no attribution recorded; no number is adjusted here.
  Overall t1/t2g (107 = 82 + 25) and verdict_block (8109 = 8099 + 10)
  agree between components and summary.
- **T4 Before absent**: 4B-3 contains no T4 scenario/receipt; the nearest
  previous exfil measurement is R3's 64 rows / 17014 bytes. A Before T4
  column cannot be filled from receipts.

### Not-done-or-Blocked

- No native-XDP hardware, line-rate, Mpps, or latency measurement was
  performed; all kernel numbers are WSL2 NetNS veth generic XDP + clsact TC
  (Rules 7 and 9). No native-XDP claim is available from these receipts.
- No T4 Before (ced04f5) measurement exists in the supplied receipts.
- The final T4 bidirectional run did not complete 260 rows (stopped at
  ping after 16 rows / 16534 bytes); the reported 252456-byte difference is
  a raw measured difference, not a projection or fabricated gap.
- No per-flow f27/f28/f29 readout was available (`og_src_rate_map` not
  pinned; ctl has no dump-flows); only aggregate ctl stats exist for egress.
- This summary was compiled by a worker from receipts only: no build,
  verifier, rescore, test, live NetNS/XDP execution, kernel/netns/bpffs
  mutation, or git commit was performed; only receipt reads and read-only
  source/test-line inspection were done.
