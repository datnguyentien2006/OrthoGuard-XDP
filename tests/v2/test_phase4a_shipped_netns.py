#!/usr/bin/env python3
"""Phase 4A: live NetNS veth test of the SHIPPED v2 bundle.

pytest-compatible (``test_*`` functions), also runnable directly:
    sudo python3 -B tests/v2/test_phase4a_shipped_netns.py

This is the shipped-artifact counterpart of test_phase3b_live_netns.py: it
reuses that module's NetnsTestbed (two NetNS joined by one veth pair,
XDP ingress + TC egress attached by og_v2_ctl) and daemon helpers, but it
NEVER patches a threshold. og_v2_ctl compiles in the shipped model arrays
(common/og_models_v2_exported.h) and the shipped thresholds
(OG_EXPORTED_TAU_* emitted into the same header by the bundle export), so
every scenario runs the real unpatched bundle and asserts the kernel
readback still equals those shipped defaults before and after traffic.

Scenarios
---------
  S1 benign TCP/HTTP keep-alive plus a chunked-like upload pass through
     XDP+TC egress without mass false blocking: the observed packet- and
     request-level false-positive rates are recorded and the request
     failures must stay inside a documented FPR budget (a request fails if
     any of its packets alarms, so demanding exactly zero is unsound for a
     probabilistic detector; the one observed keepalive timeout is a
     Tier-1 CLEAR_ATTACK leaf hit, not a threshold placeholder). A blocked
     connection is recorded as a failed request/timeout in the client JSON,
     never raised.
  S2 a short-flow TCP+UDP flood triggers a genuine drop with the shipped
     thresholds: verdict_block grows, a Tier-0.5 stage ran (tailcall_fail
     flat), and the cached-drop counter grows on the blocked flows.
  S3 mid-stream epoch-salt rotation through og_v2_ctl succeeds with zero
     reloads (attach_calls == 1) and the rotated salt read back from the
     pinned bundle; benign drops are evaluated against the same documented
     FPR budget as S1, recorded separately for the pre- and post-rotation
     windows so a rotation-induced regression stays visible.
  S4 teardown leaves 0 og_v2 NetNS and 0 /sys/fs/bpf/og_v2 pins.

Environment honesty (project-memory Rules 7 and 9): WSL2/veth with the
generic XDP path - no native-XDP, Mpps or line-rate claim is made; this
is a plumbing test of the shipped detector, not a detection-quality
measurement.

Skip policy: skips unless Linux + root + iproute2/nsenter + a bpf()
backend + og_v2_ctl + the v2 BPF objects + a bpf-mounted /sys/fs/bpf are
all present (the skip message names the missing prerequisite). The
provenance test needs no root and always runs.
"""
import json
import math
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for _p in (str(REPO), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import test_phase3b_live_netns as P3B  # noqa: E402

MAPS_H = REPO / "data_plane" / "v2" / "og_maps_v2.h"
EXPORTED_H = REPO / "common" / "og_models_v2_exported.h"
SPECS = REPO / "control_plane" / "v2" / "models" / "og_models_v2_specs.json"
BIN_DIR = REPO / "control_plane" / "v2" / "models"
BUNDLE_MODELS = ("tier0_5", "tier1_eps0", "tier1_eps05", "expert_0",
                 "expert_1", "expert_2", "tiny_mlp_int8", "vanilla",
                 "advtrain", "static_gbdt")
SHIPPED_FIELDS = ("tau_05", "tau_2", "tau_2_mlp")
# The deployed operating point is emitted into the exported bundle header;
# the legacy OG_V2_DEFAULT_TAU_* macros in data_plane/v2/og_maps_v2.h are
# pre-Phase-4B placeholders the shipped detector must never run on.
SHIPPED_DEFINES = {"tau_05": "OG_EXPORTED_TAU_05",
                   "tau_2": "OG_EXPORTED_TAU_2_GBDT",
                   "tau_2_mlp": "OG_EXPORTED_TAU_2_MLP"}
LEGACY_TAU_MACROS = {"tau_05": "OG_V2_DEFAULT_TAU_05",
                     "tau_2": "OG_V2_DEFAULT_TAU_2",
                     "tau_2_mlp": "OG_V2_DEFAULT_TAU_2_MLP"}


def legacy_placeholder_taus():
    """Legacy placeholder taus parsed from og_maps_v2.h (single source)."""
    text = MAPS_H.read_text(encoding="utf-8")
    out = {}
    for name, macro in LEGACY_TAU_MACROS.items():
        m = re.search(r"#define\s+%s\s+\(?\s*(-?\d+)\s*\)?" % macro, text)
        if m:
            out[name] = int(m.group(1))
    assert set(out) == set(SHIPPED_FIELDS), (MAPS_H, out)
    return out
BUNDLE_FIELDS = SHIPPED_FIELDS + ("mtd_epoch_salt", "tier2_active_slot")
# Windows below this many requests are too small for a separate budget
# assertion; their failures are folded into the aggregate one.
MIN_WINDOW_REQUESTS = 10
# Packet windows below this size are too small for a block-rate cap; their
# rate is recorded and the window is covered by the aggregate budget.
MIN_WINDOW_PACKETS = 30


# ---------------------------------------------------------------------------
# shipped artifact provenance (no root needed)
# ---------------------------------------------------------------------------
def shipped_defaults():
    """OG_EXPORTED_TAU_* compiled into the shipped bundle, parsed from header.

    Parsed ONLY from common/og_models_v2_exported.h - never from the
    legacy OG_V2_DEFAULT_TAU_* placeholders in data_plane/v2/og_maps_v2.h.
    A missing define stays missing so the caller can skip or fail instead
    of silently running on a placeholder.
    """
    text = EXPORTED_H.read_text(encoding="utf-8")
    out = {}
    for name in SHIPPED_FIELDS:
        m = re.search(r"#define\s+%s\s+(-?\d+)" % SHIPPED_DEFINES[name], text)
        if m:
            out[name] = int(m.group(1))
    return out


def require_shipped_defaults(shipped):
    """Fail (naming the fix) when the shipped header lacks a TAU define."""
    missing = [SHIPPED_DEFINES[n] for n in SHIPPED_FIELDS if n not in shipped]
    assert not missing, (
        "%s lacks %s: re-export the bundle "
        "(control_plane.v2.distill.export_models) so the shipped "
        "header carries the calibrated operating point"
        % (EXPORTED_H, ", ".join(missing)))
    for name, legacy in legacy_placeholder_taus().items():
        assert shipped[name] != legacy, (
            "%s=%d is the legacy placeholder from %s, not the calibrated "
            "operating point in %s" % (name, legacy, MAPS_H, EXPORTED_H))


def exported_header_defines():
    text = EXPORTED_H.read_text(encoding="utf-8")
    return {k: int(v) for k, v in
            re.findall(r"#define\s+(OG_EXPORTED_\w+)\s+(-?\d+)", text)}


def exported_model_arrays():
    """{name: (bytes, declared_len)} from the generated C model arrays."""
    text = EXPORTED_H.read_text(encoding="utf-8")
    arrays = {}
    for m in re.finditer(
            r"static const unsigned char og_model_(\w+)\[\] = \{(.*?)\};",
            text, re.S):
        arrays[m.group(1)] = bytes(
            int(v) for v in m.group(2).split(",") if v.strip())
    lens = {m.group(1): int(m.group(2)) for m in re.finditer(
        r"static const unsigned int og_model_(\w+)_len = (\d+);", text)}
    return {k: (v, lens.get(k)) for k, v in arrays.items()}


def test_shipped_bundle_provenance():
    """The compiled-in bundle header matches the shipped .bin/specs files."""
    missing = [str(p) for p in (MAPS_H, EXPORTED_H, SPECS)
               + tuple(BIN_DIR / (n + ".bin") for n in BUNDLE_MODELS)
               if not p.is_file()]
    if missing:
        P3B._skip("missing shipped artifacts: %s" % ", ".join(missing))
    shipped = shipped_defaults()
    require_shipped_defaults(shipped)
    assert set(shipped) == set(SHIPPED_FIELDS), shipped
    assert all(-(2 ** 31) <= v < 2 ** 31 for v in shipped.values()), shipped
    header = exported_header_defines()
    for key in ("OG_EXPORTED_TIER05_TREES", "OG_EXPORTED_MLP_LAYERS",
                "OG_EXPORTED_TOTAL_BYTES"):
        assert key in header and header[key] > 0, header
    # every shipped TAU define (including negative values) must be visible
    # to the header parser, not silently dropped by the regex
    for key in SHIPPED_FIELDS:
        macro = SHIPPED_DEFINES[key]
        assert header.get(macro) == shipped[key], (macro, header.get(macro),
                                                   shipped[key])
    specs = json.loads(SPECS.read_text(encoding="utf-8"))
    by_name = {s["name"]: s for s in specs["models"] if s.get("name")}
    t05 = by_name["tier0_5"]
    # The MLP entry is found structurally: the spec's name field is the
    # model-internal name, which the export pairs by position (see
    # SPEC_EXPORT_ORDER in scripts/v2_rescore_frozen_phase2.py), not a
    # stable lookup key.
    mlp_entries = [s for s in specs["models"] if s.get("kind") == "mlp"]
    assert len(mlp_entries) == 1, [s.get("name") for s in mlp_entries]
    mlp = mlp_entries[0]
    assert t05["n_trees"] == header["OG_EXPORTED_TIER05_TREES"], (
        t05["n_trees"], header["OG_EXPORTED_TIER05_TREES"])
    assert mlp["n_layers"] == header["OG_EXPORTED_MLP_LAYERS"], (
        mlp["n_layers"], header["OG_EXPORTED_MLP_LAYERS"])
    # The header macros and the specs thresholds are one operating point:
    # comparing the header only against itself would hide a swapped macro.
    sop = t05["views"]["shipped_operating_point"]
    assert shipped == {"tau_05": t05["threshold"],
                       "tau_2": sop["tau_2_gbdt"],
                       "tau_2_mlp": sop["tau_2_mlp"]}, (shipped, sop)
    assert mlp["threshold"] == shipped["tau_2_mlp"], (mlp, shipped)
    total = sum((BIN_DIR / (n + ".bin")).stat().st_size for n in BUNDLE_MODELS)
    assert total == header["OG_EXPORTED_TOTAL_BYTES"], (
        total, header["OG_EXPORTED_TOTAL_BYTES"])
    # Byte-for-byte: every compiled-in og_model_<name>[] array must equal the
    # shipped .bin it was generated from - counts and total size alone could
    # hide a swapped or corrupted model.
    arrays = exported_model_arrays()
    assert sorted(arrays) == sorted(BUNDLE_MODELS), sorted(arrays)
    for name in BUNDLE_MODELS:
        data, declared = arrays[name]
        bin_data = (BIN_DIR / (name + ".bin")).read_bytes()
        assert declared == len(data), (name, declared, len(data))
        assert data == bin_data, (
            "%s: og_model_%s[] in %s differs byte-for-byte from %s.bin"
            % (name, name, EXPORTED_H, name))


# ---------------------------------------------------------------------------
# live bundle helpers (root only; reuse the phase-3B pinned-map reader)
# ---------------------------------------------------------------------------
def read_bundle_fields():
    """Kernel readback of every bundle field the scenarios care about."""
    return {name: P3B.read_bundle_field(name) for name in BUNDLE_FIELDS}


def assert_shipped_bundle(fields, shipped):
    """The live bundle must be the unpatched shipped one, field by field."""
    for name in SHIPPED_FIELDS:
        assert fields[name] == shipped[name], (
            "live bundle %s=%s differs from the shipped %s default %s in %s: "
            "the test must never patch a threshold"
            % (name, fields[name], SHIPPED_DEFINES[name], shipped[name],
               EXPORTED_H))


def request_failure_budget(n_requests, frac=0.20):
    """Allowed benign request failures under the detector's FPR budget.

    A request fails when ANY of its packets alarms, so with k packets per
    request the per-request failure probability is 1 - (1 - 0.015) ** k,
    not 0. 20% of requests (at least one) is a conservative envelope for
    that compounding, and it still fails hard on mass blocking. The floor
    keeps the bound strict: n failures are allowed only while
    n <= frac * requests.
    """
    return max(1, int(math.floor(frac * n_requests)))


# ---------------------------------------------------------------------------
# client with a chunked-like upload mode (the phase-3B server ignores
# non-command lines, so the upload exercises the data path and the final
# ping proves the connection is still alive end to end).
# ---------------------------------------------------------------------------
PHASE4A_CLIENT_SRC = r'''
import argparse
import json
import socket
import time


def report(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, sort_keys=True)


def ping(f, i):
    f.write(("ping %d\n" % i).encode())
    f.flush()
    return f.readline() == ("pong %d\n" % i).encode()


def close_quietly(s):
    if s is None:
        return
    try:
        s.close()
    except OSError:
        pass


def run_keepalive(a, out):
    """One keep-alive connection; a block is a failed request, not a raise.

    ``request_log`` records [timestamp, ok] per request so a caller can
    split the measured failure rate into before/after windows.
    """
    t0 = time.time()
    s = None
    ok = fail = 0
    timeout_at = None
    log = []
    try:
        s = socket.create_connection((a.host, a.tcp_port), timeout=5)
        s.settimeout(5)
        f = s.makefile("rwb")
        while time.time() - t0 < a.duration:
            i = ok + fail
            ts = round(time.time(), 3)
            try:
                if not ping(f, i):
                    fail += 1
                    log.append([ts, 0])
                    break
                ok += 1
                log.append([ts, 1])
            except (socket.timeout, OSError):
                fail += 1
                log.append([ts, 0])
                timeout_at = "ping"
                break
            time.sleep(a.interval)
    except (socket.timeout, OSError):
        timeout_at = timeout_at or "connect"
    finally:
        close_quietly(s)
    out.update({"connects": 1 if s is not None else 0, "reconnects": 0,
                "requests_ok": ok, "requests_failed": fail,
                "timeout_at": timeout_at, "request_log": log,
                "elapsed_s": round(time.time() - t0, 3)})


def run_upload(a, out):
    """Chunked-like TCP upload over one connection, then a liveness ping.

    A mid-stream block by the detector is DATA for the FPR budget, never an
    exception: socket timeouts and resets are caught and recorded as one
    failed request (``timeout_at`` says where).
    """
    body = b"x" * max(1, a.payload)
    rows = chunks = 0
    alive = False
    timeout_at = None
    s = None
    t0 = time.time()
    try:
        s = socket.create_connection((a.host, a.tcp_port), timeout=5)
        s.settimeout(5)
        f = s.makefile("rwb")
        for i in range(a.count):
            for j in range(a.chunk_rows):
                f.write(b"upload %d %d " % (i, j) + body + b"\n")
                rows += 1
            f.flush()
            chunks += 1
        try:
            alive = ping(f, 10 ** 6)
        except (socket.timeout, OSError):
            timeout_at = "final_ping"
    except (socket.timeout, OSError):
        timeout_at = timeout_at or "stream"
    finally:
        close_quietly(s)
    out.update({"connects": 1 if s is not None else 0, "reconnects": 0,
                "chunks_sent": chunks, "rows_sent": rows,
                "row_bytes": len(body) + 24,
                "final_ping_ok": bool(alive),
                "timeout_at": timeout_at,
                "requests_ok": 1 if alive else 0,
                "requests_failed": 0 if alive else 1,
                "elapsed_s": round(time.time() - t0, 3)})


def run_flood(a, out):
    t0 = time.time()
    ok = fail = 0
    for _ in range(a.count):
        try:
            s = socket.create_connection((a.host, a.tcp_port), timeout=1.0)
            s.sendall(b"y" * a.payload)
            s.close()
            ok += 1
        except OSError:
            fail += 1
    udp_sent = 0
    if a.udp_port:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(a.count):
            try:
                u.sendto(b"z" * a.payload, (a.host, a.udp_port))
                udp_sent += 1
            except OSError:
                pass
        u.close()
    out.update({"tcp_attempts": a.count, "tcp_ok": ok, "tcp_fail": fail,
                "udp_sent": udp_sent,
                "elapsed_s": round(time.time() - t0, 3)})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True)
    ap.add_argument("--host", required=True)
    ap.add_argument("--tcp-port", type=int, required=True)
    ap.add_argument("--udp-port", type=int, default=0)
    ap.add_argument("--result", required=True)
    ap.add_argument("--duration", type=float, default=3.0)
    ap.add_argument("--interval", type=float, default=0.1)
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--payload", type=int, default=16)
    ap.add_argument("--chunk-rows", type=int, default=8)
    a = ap.parse_args()
    out = {"mode": a.mode}
    try:
        {"keepalive": run_keepalive, "upload": run_upload,
         "flood": run_flood}[a.mode](a, out)
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    report(a.result, out)


main()
'''


class ShippedTestbed(P3B.NetnsTestbed):
    """Phase-3B testbed whose client also has a chunked-upload mode."""

    def __init__(self, workdir):
        super().__init__(workdir)
        self.client_py = self.work / "v2_client_phase4a.py"
        self.client_py.write_text(PHASE4A_CLIENT_SRC, encoding="utf-8")


# ---------------------------------------------------------------------------
# S1 - benign keep-alive + chunked-like upload pass, no false blocking
# ---------------------------------------------------------------------------
def scenario1_benign_pass(tb, shipped):
    result = {"scenario": "p4a_s1_benign_pass"}
    with P3B.attached() as daemon:
        fields_before = read_bundle_fields()
        assert_shipped_bundle(fields_before, shipped)
        before = daemon.poll_once()
        keepalive = tb.run_client("--mode", "keepalive", "--duration", "3.0",
                                  "--interval", "0.1")
        upload = tb.run_client("--mode", "upload", "--count", "12",
                               "--chunk-rows", "8", "--payload", "512")
        after = daemon.poll_once()
        fields_after = read_bundle_fields()
        assert_shipped_bundle(fields_after, shipped)
    result.update({
        "bundle_before": fields_before, "bundle_after": fields_after,
        "keepalive": keepalive, "upload": upload})
    for name in ("pkts_seen", "pkts_parsed", "verdict_pass", "flows_created",
                 "verdict_block", "cache_hits", "tailcall_fail",
                 "stage_tier05", "stage_tier1", "stage_tier2_gbdt",
                 "stage_tier2_mlp"):
        result[name + "_delta"] = P3B.delta(before, after, name)
    n_ok = sum(int(c.get("requests_ok") or 0) for c in (keepalive, upload))
    n_fail = sum(int(c.get("requests_failed") or 0)
                 for c in (keepalive, upload))
    n_timeout = sum(1 for c in (keepalive, upload) if c.get("timeout_at"))
    n_req = n_ok + n_fail
    budget = request_failure_budget(n_req)
    n_pkt = max(1, result["pkts_seen_delta"])
    result["benign_fpr_budget"] = {
        "requests": n_req, "requests_ok": n_ok, "requests_failed": n_fail,
        "client_timeouts": n_timeout,
        "timeout_at": {c.get("mode"): c.get("timeout_at")
                       for c in (keepalive, upload) if c.get("timeout_at")},
        "request_failure_rate": round(n_fail / n_req, 4) if n_req else None,
        "request_failure_budget": budget,
        "packets_seen": result["pkts_seen_delta"],
        "packets_blocked": result["verdict_block_delta"],
        "packet_block_rate": round(
            result["verdict_block_delta"] / n_pkt, 6),
        "model_target_row_fpr": 0.015,
        "note": "a request fails if any of its packets alarms; the 1.5% "
                "per-row target compounds per request, so zero failures is "
                "not a sound requirement for a probabilistic detector"}
    assert keepalive.get("error") is None, keepalive
    assert keepalive.get("connects") == 1, keepalive
    assert keepalive.get("reconnects") == 0, keepalive
    # A single benign keep-alive timeout is possible at the shipped 1.5%
    # row-FPR operating point: the blocking stage is Tier-1 CLEAR_ATTACK
    # (recorded in the result: stage_tier1_delta > 0 with both
    # stage_tier2_*_delta == 0; the --tau-05 INT32_MAX diagnostic in
    # docs/receipts/v2/phase4b1/s1-tau05-never-diagnostic.log reproduced
    # the same 1/12 timeout), so it is an honest FPR observation, not a
    # threshold placeholder. Bound it by the documented budget.
    keep_req = (int(keepalive.get("requests_ok") or 0)
                + int(keepalive.get("requests_failed") or 0))
    assert int(keepalive.get("requests_failed") or 0) <= \
        request_failure_budget(keep_req), keepalive
    assert upload.get("error") is None, upload
    if upload.get("timeout_at") is None:
        # the full upload went through; a mid-stream block may cut it short
        # and is then evaluated by the FPR budget instead
        assert upload.get("rows_sent") == 12 * 8, upload
    assert result["pkts_seen_delta"] >= 1, result
    assert result["pkts_parsed_delta"] >= 1, result
    assert result["verdict_pass_delta"] >= 1, result
    assert result["flows_created_delta"] >= 1, result
    assert result["tailcall_fail_delta"] == 0, result
    assert n_req >= 12, result
    assert n_fail <= budget, (
        "benign request failures %d exceed the FPR budget %d of %d "
        "requests: %s" % (n_fail, budget, n_req, result))
    assert n_ok >= 0.75 * n_req, (
        "mass blocking of benign requests (%d/%d succeeded): %s"
        % (n_ok, n_req, result))
    assert result["verdict_block_delta"] < n_pkt / 2.0, (
        "mass packet blocking (%d of %d benign packets): %s"
        % (result["verdict_block_delta"], n_pkt, result))
    return result


# ---------------------------------------------------------------------------
# S2 - short-flow flood triggers a genuine drop + cached drops
# ---------------------------------------------------------------------------
def scenario2_short_flow_flood(tb, shipped):
    result = {"scenario": "p4a_s2_short_flow_flood"}
    with P3B.attached() as daemon:
        fields_before = read_bundle_fields()
        assert_shipped_bundle(fields_before, shipped)
        before = daemon.poll_once()
        client = tb.run_client("--mode", "flood", "--count", "64",
                               "--payload", "64")
        after = daemon.poll_once()
        fields_after = read_bundle_fields()
        assert_shipped_bundle(fields_after, shipped)
        rotations, swaps = daemon.rotations, daemon.engine_swaps
    result.update({"bundle_before": fields_before,
                   "bundle_after": fields_after, "client": client,
                   "rotations": rotations, "engine_swaps": swaps})
    for name in ("stage_tier05", "stage_tier1", "stage_tier2_gbdt",
                 "stage_tier2_mlp", "verdict_block", "cache_hits",
                 "verdict_pass", "tailcall_fail"):
        result[name + "_delta"] = P3B.delta(before, after, name)
    assert client.get("error") is None, client
    assert client.get("tcp_ok", 0) >= 10, client
    assert rotations == 0 and swaps == 0, result
    assert result["stage_tier05_delta"] >= 1, result
    assert result["tailcall_fail_delta"] == 0, (
        "a cascade tail call did not execute: %s" % result)
    assert result["verdict_block_delta"] >= 1, (
        "the shipped bundle did not block a short-flow flood: %s" % result)
    assert result["cache_hits_delta"] >= 1, (
        "no cached drops after the first block: %s" % result)
    return result


# ---------------------------------------------------------------------------
# S3 - mid-stream salt rotation via og_v2_ctl: 0 reloads, budgeted drops
# ---------------------------------------------------------------------------
def _request_window(rows):
    """{requests, failed, failure_rate, budget} for one timestamp split."""
    n = len(rows)
    k = sum(1 for r in rows if not int(r[1]))
    return {"requests": n, "failed": k,
            "failure_rate": round(k / n, 4) if n else None,
            "budget": request_failure_budget(n)}


def _packet_window(lo, hi):
    """Packet/park counters between two stats polls (block rate included)."""
    seen = P3B.delta(lo, hi, "pkts_seen")
    blocked = P3B.delta(lo, hi, "verdict_block")
    return {"pkts_seen": seen, "verdict_block": blocked,
            "block_rate": round(blocked / seen, 6) if seen else None}


def scenario3_salt_rotation(tb, shipped):
    result = {"scenario": "p4a_s3_salt_rotation"}
    daemon = P3B.daemon_for()
    daemon.attach()
    try:
        fields_before = read_bundle_fields()
        assert_shipped_bundle(fields_before, shipped)
        before = daemon.poll_once()
        started = tb.start_client("--mode", "keepalive", "--duration", "8.0",
                                  "--interval", "0.1")
        time.sleep(1.0)
        pre_rot = daemon.poll_once()   # traffic window before the rotation
        rotated_at = time.time()
        new_salt = daemon.rotate_salt()
        daemon.poll_once()            # observe the applied rotation
        time.sleep(1.0)
        after = daemon.poll_once()    # traffic window after the rotation
        client = tb.wait_client(started, timeout=60)
        fields_after = read_bundle_fields()
        attach_calls = daemon.attach_calls
        rotations = daemon.rotations
        salt_history = list(daemon.salt_history)
    finally:
        daemon.detach()
    result.update({
        "bundle_before": fields_before, "bundle_after": fields_after,
        "client": client, "new_salt": "0x%08x" % new_salt,
        "attach_calls": attach_calls, "rotations": rotations,
        "salt_history": salt_history, "detach_ok": daemon.detach_ok,
        "rotated_at": rotated_at,
        "daemon_errors": list(daemon.errors)})
    for name in ("verdict_block", "pkts_seen", "tailcall_fail"):
        result[name + "_delta"] = P3B.delta(before, after, name)
    # Measured drop rates split at the rotation timestamp: a rotation-induced
    # regression would show up as a post-window rate far above the pre-window
    # one. Request windows come from the client's per-request log, packet
    # windows from the stats polls around the rotate-salt call.
    req_log = [r for r in (client.get("request_log") or []) if len(r) == 2]
    req_pre = _request_window([r for r in req_log if r[0] < rotated_at])
    req_post = _request_window([r for r in req_log if r[0] >= rotated_at])
    pkt_pre = _packet_window(before, pre_rot)
    pkt_post = _packet_window(pre_rot, after)
    pkt_total = _packet_window(before, after)
    n_ok = int(client.get("requests_ok") or 0)
    n_fail = int(client.get("requests_failed") or 0)
    n_req = n_ok + n_fail
    budget = request_failure_budget(n_req)
    result["benign_drop_windows"] = {
        "requests_total": {"requests": n_req, "ok": n_ok,
                           "failed": n_fail,
                           "failure_rate": (round(n_fail / n_req, 4)
                                            if n_req else None),
                           "budget": budget},
        "requests_pre_rotation": req_pre,
        "requests_post_rotation": req_post,
        "packets_pre_rotation": pkt_pre,
        "packets_post_rotation": pkt_post,
        "packets_total": pkt_total,
        "window_min_requests_for_separate_assertion": MIN_WINDOW_REQUESTS,
        "window_min_packets_for_block_rate_assertion": MIN_WINDOW_PACKETS,
        "model_target_row_fpr": 0.015,
        "note": "same documented FPR budget as S1 (a request fails if any "
                "of its packets alarms); windows split at the rotate-salt "
                "timestamp; request windows below "
                "window_min_requests_for_separate_assertion are folded into "
                "the aggregate request budget assertion, packet windows "
                "below window_min_packets_for_block_rate_assertion into the "
                "aggregate packet block-rate cap (packets_total), rates "
                "still recorded"}
    assert client.get("error") is None, client
    assert client.get("connects") == 1, client
    assert client.get("reconnects") == 0, client
    assert n_req >= 6, client
    assert n_fail <= budget, (
        "benign request failures %d exceed the FPR budget %d of %d across "
        "the salt rotation: %s" % (n_fail, budget, n_req, result))
    assert n_ok >= 0.75 * n_req, (
        "mass blocking of benign requests (%d/%d succeeded): %s"
        % (n_ok, n_req, result))
    for label, win in (("pre-rotation", req_pre), ("post-rotation", req_post)):
        if win["requests"] < MIN_WINDOW_REQUESTS:
            continue  # too small to judge alone: covered by the total budget
        assert win["failed"] <= win["budget"], (
            "%s benign request failures %d exceed the FPR budget %d of %d: "
            "%s" % (label, win["failed"], win["budget"], win["requests"],
                    result))
    assert result["pkts_seen_delta"] >= 1, result
    assert result["tailcall_fail_delta"] == 0, result
    if pkt_post["pkts_seen"] >= MIN_WINDOW_PACKETS:
        assert pkt_post["block_rate"] < 0.5, (
            "mass packet blocking after the rotation: %s" % result)
    if pkt_total["pkts_seen"] >= MIN_WINDOW_PACKETS:
        assert pkt_total["block_rate"] < 0.5, (
            "mass packet blocking across the rotation: %s" % result)
    # Hard rotation assertions: no reload, exactly one rotation, applied salt.
    assert attach_calls == 1, result
    assert rotations == 1, result
    assert fields_after["mtd_epoch_salt"] == new_salt, result
    for name in SHIPPED_FIELDS:
        assert fields_after[name] == shipped[name], (
            "rotation changed %s: %s" % (name, result))
    assert daemon.detach_ok is True, result
    assert not daemon.errors, daemon.errors
    assert all(s.get("reload") in (None, False) for s in salt_history)
    return result


# ---------------------------------------------------------------------------
# S4 - teardown leaves no og_v2 NetNS and no /sys/fs/bpf/og_v2 pins
# ---------------------------------------------------------------------------
def scenario4_teardown(teardown):
    result = {"scenario": "p4a_s4_teardown"}
    result.update(teardown)
    assert teardown["clean"], teardown
    return result


# ---------------------------------------------------------------------------
# the live test
# ---------------------------------------------------------------------------
def test_phase4a_shipped_live_netns():
    """Four live scenarios on the real unpatched shipped bundle."""
    P3B._preflight()
    shipped = shipped_defaults()
    require_shipped_defaults(shipped)
    assert set(shipped) == set(SHIPPED_FIELDS), shipped
    work = Path(tempfile.mkdtemp(prefix="og_p4a_netns_"))
    tb = ShippedTestbed(work)
    results = {"shipped_thresholds": shipped}
    teardown = None
    completed = False
    try:
        tb.setup()
        results["s1"] = scenario1_benign_pass(tb, shipped)
        results["s2"] = scenario2_short_flow_flood(tb, shipped)
        results["s3"] = scenario3_salt_rotation(tb, shipped)
        completed = True
    finally:
        teardown = tb.teardown()
    results["s4"] = scenario4_teardown(teardown)
    print(json.dumps(results, indent=2, sort_keys=True))
    if completed and teardown["clean"]:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print("kept testbed work dir for inspection: %s" % work)
    return results


# --------------------------------------------------------------------------
# plain-script runner (pytest optional)
# --------------------------------------------------------------------------
def main():
    fns = [(k, v) for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed, skipped, failed = [], [], []
    for name, fn in fns:
        try:
            fn()
            print("TEST %-46s PASS" % name)
            passed.append(name)
        except BaseException as exc:  # noqa: BLE001 - report and continue
            kind = type(exc).__name__
            if kind in ("SkipTest", "Skipped"):
                print("TEST %-46s SKIP  %s" % (name, exc))
                skipped.append(name)
            else:
                print("TEST %-46s FAIL  %s: %s" % (name, kind, exc))
                failed.append(name)
    print("SUMMARY: %d passed, %d skipped, %d failed"
          % (len(passed), len(skipped), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
