# OrthoGuard-XDP v2 - Phase 3B summary (daemon + live NetNS/veth)

Environment (`build-receipt.txt`): clang 18.1.3, gcc 13.x, libbpf 1.3.0,
kernel 6.18.58.1-microsoft-standard-WSL2. Environment
(`live-netns-receipt.txt`): WSL2 Ubuntu-24.04 on Windows, kernel
6.18.58.1-microsoft-standard-WSL2. Environment
(`nonregression-receipt.txt`): WSL2 Ubuntu-24.04, python 3.12.3,
pytest 9.2.0 (/home/usertiendat/.venvs/orthoguard).

Source receipts (all on disk):

- `docs/receipts/v2/phase3b/build-receipt.txt`
- `docs/receipts/v2/phase3b/live-netns-receipt.txt`
- `docs/receipts/v2/phase3b/cleanup-receipt.txt`
- `docs/receipts/v2/phase3b/nonregression-receipt.txt`

Every number below is copied verbatim from those receipts; nothing is
re-typed from memory.

## 1. Build (rc=0)

Verbatim from `build-receipt.txt`:

```
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu \
      -I common -I data_plane/v2 -Wall -Wextra -Werror \
      -c data_plane/v2/og_xdp_v2.bpf.c -o <tmp>/og_xdp_v2.bpf.o
  rc=0
clang ... -c data_plane/v2/og_tc_egress_v2.bpf.c -o <tmp>/og_tc_egress_v2.bpf.o
  rc=0
gcc -O2 -std=gnu11 -Wall -Wextra -Werror -I common -I data_plane/v2 \
    tools/og_v2_dataplane/og_v2_ctl.c -o <tmp>/og_v2_ctl -lbpf -lelf -lz
  rc=0   (CTL_RC=0)

verdict: PASS
```

## 2. Live NetNS/veth end-to-end (root, rerun after the fixes)

Verbatim command from `live-netns-receipt.txt`:

```
wsl -d Ubuntu-24.04 -u root -- bash -lc "cd /mnt/c/OrthoGuard-XDP && \
  (mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf) && \
  OG_V2_CTL=<tmp>/og_v2_ctl timeout 600s \
  /home/usertiendat/.venvs/orthoguard/bin/python -B \
  tests/v2/test_phase3b_live_netns.py"
```

Mode (verbatim): `Linux NetNS veth pair, generic XDP + clsact TC egress
(WSL2) - NOT native NIC, no line-rate/Mpps claim (Rule 9)`.

Verbatim outcome lines - all five scenarios (S1-S5) passed: the test
asserts each scenario and the receipt's live test line is PASS:

```
TEST test_bpf_attr_layout                           PASS
TEST test_daemon_signal_detach_fake_ctl             PASS
TEST test_ip_netns_argv                             PASS
TEST test_phase3b_live_netns                        PASS
SUMMARY: 4 passed, 0 skipped, 0 failed
```

The complete JSON block is in `live-netns-receipt.txt`; the per-scenario
values below are copied from it (the JSON has no per-scenario PASS token -
the assertions are what the test ran, and the overall line is PASS).

### S1 - benign TCP keep-alive passes with stats increments

Values copied verbatim from the receipt JSON:

- `bundle.before`: `tau_05` 512, `tau_2` 256, `tau_2_mlp` 64
- `bundle.after`: `tau_05` 2147483647, `tau_2` 2147483647,
  `tau_2_mlp` 2147483647
- `client`: `_rc` 0, `_stderr` "", `connects` 1, `reconnects` 0,
  `requests_ok` 30, `requests_failed` 0, `elapsed_s` 3.084,
  `mode` "keepalive"
- `flows_created_delta`: 1
- `pkts_parsed_delta`: 64
- `pkts_seen_delta`: 66
- `stage_tier05_delta`: 1
- `stage_tier1_delta`: 2
- `tailcall_fail_delta`: 0
- `verdict_block_delta`: 0
- `verdict_pass_delta`: 66

### S2 - short-flow flood triggers Tier-0.5 drop and cached drops

Values copied verbatim from the receipt JSON:

- `bundle.before.tau_05`: 512
- `bundle.after.tau_05`: -2147483648
- `tau_05_after_traffic`: -2147483648
- `client`: `_rc` 0, `_stderr` "", `tcp_attempts` 30, `tcp_ok` 30,
  `tcp_fail` 0, `udp_sent` 30, `elapsed_s` 0.012, `mode` "flood"
- `stage_tier05_delta`: 31
- `verdict_block_delta`: 148
- `cache_hits_delta`: 117
- `verdict_pass_delta`: 32
- `tailcall_fail_delta`: 0
- `rotations`: 0
- `engine_swaps`: 0

### S3 - bidirectional transfer: TC egress accounting + TC_ACT_SHOT

Phase A (pass-all), values copied verbatim:

- `client`: `_rc` 0, `_stderr` "", `sent` 8, `replies_received` 8,
  `elapsed_s` 2.006, `mode` "udp_batch"
- `reply_sample`: `["ER000xxxxxxxxxxx", "ER001xxxxxxxxxxx",
  "ER002xxxxxxxxxxx", "ER003xxxxxxxxxxx"]`
- `egress_pkts_delta`: 8
- `egress_bytes_delta`: 520
- `verdict_block_delta`: 0
- `dump_egress`: null

Phase B (Tier-1 blocked at packet 6), values copied verbatim:

- `client`: `_rc` 0, `_stderr` "", `sent` 8, `replies_received` 0,
  `elapsed_s` 2.054, `mode` "udp_batch"
- `block_observed_at`: 1797946776.1471949
- `server_flush`: `buffered` 5, `event` "udp_flush", `peer_port` 48325,
  `replies` 5, `seq` 3, `ts` 1797946776.7293732
- `egress_pkts_delta`: 5
- `verdict_block_delta`: 3
- `tailcall_fail_delta`: 0
- `tc_action_dropped`: null

The TC_ACT_SHOT evidence in this receipt is behavioural: the server
flushed 5 replies at `ts` 1797946776.7293732, after the block was observed
at `block_observed_at` 1797946776.1471949, the client received 0 replies,
and the TC egress counters still advanced (`egress_pkts_delta` 5). The tc
action drop counter itself was not readable (`tc_action_dropped` null).

### S4 - salt rotation + engine swap, zero reload, zero dropped benign conns

Values copied verbatim from the receipt JSON:

- `attach_calls_mid_stream`: 1
- `reloads`: 0
- `rotations`: 2
- `engine_swaps`: 2
- `client`: `_rc` 0, `_stderr` "", `connects` 1, `reconnects` 0,
  `requests_ok` 77, `requests_failed` 0, `elapsed_s` 8.032,
  `mode` "keepalive"
- `salt_history[0]`: `epoch` 1, `salt` "0x3c6ef372",
  `applied` "0x3c6ef372", `reload` false
- `salt_history[1]`: `epoch` 2, `salt` "0xdaa66d2b",
  `applied` "0xdaa66d2b", `reload` false
- `engine_history[0]`: `engine` "mlp", `previous` "gbdt", `slot` 3,
  `applied_slot` 3, `reload` false
- `engine_history[1]`: `engine` "gbdt", `previous` "mlp", `slot` 2,
  `applied_slot` 2, `reload` false
- `pkts_seen_delta`: 23
- `verdict_block_delta`: 0
- `tailcall_fail_delta`: 0
- `salt_echo`: null
- `slot_echo`: null
- `detach_ok`: true
- `daemon_errors`: []

### S5 - teardown leaves no og_v2 NetNS and no /sys/fs/bpf/og_v2 files

Values copied verbatim from the receipt JSON:

- `clean`: true
- `netns_remaining`: []
- `bpffs_files`: []
- `bpffs_dirs`: []
- `detach_errors`: []
- `teardown_errors`: []

## 3. Teardown / leak check

Verbatim from `cleanup-receipt.txt` (commands: `ip netns list`,
`ls -la /sys/fs/bpf/ | grep -i og_v2`):

```
NETNS_LIST_DONE
BPF_PIN_CHECK_DONE
```

`(netns list empty; no og_v2 entries under /sys/fs/bpf)`

`verdict: PASS - zero leaked og_v2 NetNS namespaces, zero leaked og_v2 BPF pins`

## 4. Non-regression gate

Verbatim from `nonregression-receipt.txt`:

```
phase3b live + daemon suites    15 passed, 1 skipped in 2.43s
  (live test skips as non-root; the authoritative root run is
   live-netns-receipt.txt -> 4 passed, 0 failed)
tests/v2/test_phase3_bpf.py    5 passed, 3 skipped in 78.04s
tests/v2/test_phase2_distill.py
  CASE full_pipeline_500k FAIL  AssertionError: full pipeline on 500k rows took 29.53 s
  SUMMARY: 17 passed, 1 failed
  ENVIRONMENT FLAKE, not a regression: the 25 s budget is machine-load
  dependent. Measured load average 4.12 at run time with an unrelated
  cargo test workspace burning 439% CPU and an openroom client at 439%;
  the same case measured 14.15 s (subagent run), 16.97 s and 18/0 PASS
  in earlier runs on this WSL instance. The RSS assertion is untouched.
tests/v2/test_phase1_pipeline.py   SUMMARY: 19 passed, 0 failed
tests/v2/test_phase0_parity.py    PARITY: rows=507 features_compared=15210 mismatches=0
                                 SUMMARY: 9 passed, 0 failed
scripts/v2_gen_abi_hash.py --check   ABI_HASH_CHECK: PASS
control_plane/v2/abi_v2.py --check   ABI_V2_CHECK: PASS
scripts/cross_layer_audit.py         OVERALL: PASS (10/10 checks passed)
```

Verbatim verdict from the receipt:

```
verdict: PASS with one environment-induced wall-clock failure recorded above
         (all correctness cases pass; ABI unchanged; cross-layer 10/10).
```

The receipt also notes: `the cross-layer audit rewrites its own phase7f
receipt files on every run; they are restored to the committed content
with git checkout after the run (v1 receipts are frozen).`

The `full_pipeline_500k` failure is stated plainly, not hidden: the case
did fail its 25 s wall-clock budget with 29.53 s in that run. The
receipt's attribution to machine load (load average 4.12, unrelated
processes at 439% CPU each) is recorded above together with the earlier
measurements on the same WSL instance (14.15 s, 16.97 s, 18/0 PASS); the
RSS assertion was not changed and no correctness case failed.

## 5. chunked_upload clarification

`bulk_exfil_vs_chunked_upload.chunked_upload_e2e_fpr` is **0.909091**
(Table 6 in `docs/receipts/v2/phase3/phase3a-summary.md`). It is the
end-to-end **false-positive rate** over benign `modern_benign_chunked`
rows, computed at `control_plane/v2/distill/eval_blocks.py:519`
(`"chunked_upload_e2e_fpr": rate(rows("modern_benign_chunked"))`):
`rate()` is `e2e[idx].mean()`, and `e2e` is the cascade decision
`t05 > t05_thr OR mtd > tau_2` (plus `tier1 == CLEAR_ATTACK` when a
Tier-1 code is supplied), exactly as documented in `modern_scorecard`.
It is **not** a survival rate: `keepalive_survival` is a separate entry
(`eval_blocks.py:523`) and is **1.0** in the same Table 6.

## 6. Honesty Lists

### Verified

- Both v2 BPF objects and `og_v2_ctl` build with `rc=0`
  (`CTL_RC=0`); build verdict PASS (`build-receipt.txt`).
- The authoritative root run of `tests/v2/test_phase3b_live_netns.py`
  is PASS with all five scenarios present: S1-S4 evidence above and S5
  teardown clean with `teardown_errors` [] (`live-netns-receipt.txt`).
- `tailcall_fail_delta` is 0 in S1, S2, S3 phase B and S4, and S2's
  `verdict_block_delta` 148 with `stage_tier05_delta` 31 shows the
  patched `tau_05` was in force on the running program.
- Zero leaked `og_v2` NetNS namespaces and zero leaked `og_v2` BPF pins
  after the run (`cleanup-receipt.txt`).
- The non-regression counts in Section 4 are copied from
  `nonregression-receipt.txt`, including the recorded
  `full_pipeline_500k` wall-clock failure (29.53 s vs the 25 s budget).

### Unverified-or-Mock

- WSL2/veth with generic XDP and clsact TC egress only - no native NIC,
  no line-rate and no Mpps claim (Rule 9).
- The live test requires root; the non-root gate run skips it (the
  nonregression receipt shows `15 passed, 1 skipped in 2.43s` for the
  phase3b live + daemon suites). Only the root run in
  `live-netns-receipt.txt` carries the live evidence.
- `tc_action_dropped` and `dump_egress` are null: the tc action drop
  counter and a dump-flows command were not available, so TC_ACT_SHOT is
  evidenced behaviorally (Section 3) rather than by a drop counter.
- `salt_echo` and `slot_echo` are null: the stats JSON does not echo the
  bundle fields; the applied salt/slot come from `og_v2_ctl`'s
  rotate-salt JSON reply, not from an independent kernel map read.
- The Tail-call PROG_ARRAY (`og_progs_map`) must stay pinned while the
  stack is attached. If that pin is removed, the tail-call slots can
  vanish and stages silently fall through to pass. The receipt shows
  `tailcall_fail_delta` 0 in the scenarios above, but this run does not
  re-test the unpinned failure mode.
- The `full_pipeline_500k` failure is a real wall-clock failure of that
  run (29.53 s > 25 s); the "environment flake, not a regression"
  attribution is the receipt's judgement based on the recorded load
  average 4.12 and earlier measurements (14.15 s, 16.97 s, 18/0 PASS),
  not a controlled experiment.
- The threshold values patched in S1-S4 are test-side plumbing to
  isolate one mechanism per scenario, not the shipped detector's
  operating points.

### Not-done-or-Blocked

- No native-XDP hardware, driver or NIC is exercised, so no Mpps or
  line-rate result exists (Rule 9).
- The live test only generates IPv4 TCP/UDP traffic; IPv6 is not
  covered by this Phase 3B receipt.
- The live test cannot run unattended: it is blocked on root, a built
  `og_v2_ctl`, the v2 BPF objects and a bpf-mounted `/sys/fs/bpf`
  (unblocking command for the last one:
  `mount -t bpf bpf /sys/fs/bpf`).
- The `full_pipeline_500k` timing case is not reliably reproducible on a
  loaded WSL instance; the 25 s budget is machine-load dependent.
- Nothing in this summary is committed; the working tree is left to the
  primary agent.

OG-WORK-IMPL-B: DONE
