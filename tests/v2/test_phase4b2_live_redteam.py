#!/usr/bin/env python3
"""Phase 4B-2: live NetNS veth red-team suite on the SHIPPED v2 bundle.

pytest-compatible (``test_*`` functions), also runnable directly:
    sudo python3 -B tests/v2/test_phase4b2_live_redteam.py

Scope and honesty
-----------------
The suite runs ONLY the unpatched shipped bundle. Thresholds are parsed from
``common/og_models_v2_exported.h`` (``OG_EXPORTED_TAU_*``; never the legacy
placeholders in og_maps_v2.h). The pinned ``og_models_map`` bundle is read
back and asserted equal to those shipped defaults before and after every
scenario. The suite NEVER calls ``bundle_patched``, NEVER passes ``--tau-*``
attach flags, and NEVER writes the pinned maps.

``og_v2_ctl`` runs through ``nsenter --net=/var/run/netns/og_v2s`` (or
``OG_V2_CTL_PREFIX``) so ``/sys/fs/bpf`` stays shared with the host mount
namespace and the teardown check is meaningful.

Environment: Linux NetNS veth pair, generic XDP ingress + clsact TC egress
(default attach) or XDP-only (``--no-tc-egress``). Under WSL2/veth this is
the generic-XDP path: no native-NIC, line-rate, Mpps, or latency claim is
made (project-memory Rules 7 and 9). This is a functional live red-team /
plumbing suite, not a detection-quality measurement.

Tier-2 reachability honesty: the kernel Tier-1 program
(data_plane/v2/og_xdp_v2.bpf.c) routes on the exact 3-state leaf class
exported in the ``og_exported_tier1_leaf_class`` sidecar of
``common/og_models_v2_exported.h`` (loaded into the pinned bundle's
``tier1_leaf_class[]``): CLEAR_ATTACK (2) blocks directly, CLEAR_BENIGN
(1) passes (cached), and ESCALATE (0) tail-calls the active Tier-2
engine. There is no tau_2 +/- margin gray band. The provenance test
below asserts the sidecar (length 64, values in {0,1,2}) matches the
shipped tier1_eps05 specs views leaf_class exactly, and R5/R6 assert
STRICT positive Tier-2 stage-counter deltas at the real unpatched
shipped operating point (never masked by forcing a threshold).

Scenarios
---------
  R1 benign hard-negatives: real HTTP/1.1 keep-alive (--count 0,
     duration-driven: 30+ requests when unblocked), a chunked-like TCP
     upload (12 chunks x 8 rows), and real CDN-style UDP/53 DNS queries.
     Request completion is budgeted like Phase 4A (a request fails when
     any of its packets alarms; 20% envelope, >= 75% completion, packet
     block rate < 0.5). Like Phase 4A S1, the client stops at the first
     failed ping, so a single budgeted benign timeout (documented in
     docs/receipts/v2/phase4b1/s1-tau05-never-diagnostic.log) is an
     honest FPR observation, not a mass block.
  R2 availability (modern-like flood): several hundred ``connect_ex``
     random-dport attempts, ~300 UDP datagrams to random dports, a raw
     half-open SYN burst and a 30-connection Slowloris drip; per-component
     and overall stage counters (Tier-0.5 / Tier-1 / Tier-2 / block) are
     recorded, the server must still answer a fresh HTTP-style liveness
     request and every tail call must execute.
  R3 confidentiality + Rule-3 ablation: UDP/53 DNS tunnel wire format
     (one lowercase base32 label 45-63 chars + ``.exfil.bad.test``; the
     labels cycle the full 45..63 range, and >=48 fills the 64-byte
     kernel inspection window yielding f23 ~63 and f24 ~463 as in the
     real tunnel family) vs real CDN hostnames, a fresh socket per query;
     bulk outbound exfil run
     twice with the same generator, bidirectional (XDP+TC egress) vs
     RX-only (``--no-tc-egress``), recording egress_pkts/bytes/drop from
     the kernel ctl stats (``egress_drop`` replaces the unreadable
     ``tc_action_dropped`` helper), ``stage_periodic``, bytes sent before
     block and the measured difference.
  R4 integrity: real multi-port TCP portscan across 40 destination ports
     (server port last so the per-source fanout/rate state is populated
     when the evaluated open flow reaches Tier-0.5).
  T4 sustained exfil (Table 4): >=256 KB exfil with periodic ping lines
     eliciting pongs (f28 cumulative client bytes / f29 up:down ratio),
     crossing 32-packet periodic windows; run identically bidirectional
     and ``--no-tc-egress``, recording egress_pkts/bytes/drop,
     stage_periodic and the measured bytes sent before block or
     completion. The measured difference is reported as-is; no gap is
     fabricated and no threshold is patched.
  R5 problem-space perturbation (padding + timing jitter + chaff) plus a
     live MTD salt rotation through daemon_v2.py: static-salt window vs
     rotated window, zero reloads.
  R6 live zero-reload engine swap GBDT-MTD <-> TinyMLP-int8 mid-run.
  R7 teardown/zero-leak: tailcall_fail == 0 in every scenario, no og_v2
     NetNS, zero leftover /sys/fs/bpf/og_v2* pins.

Raw JSON metrics are written to $OG_PHASE4B2_METRICS_JSON when set, else
a temp file, and printed to stdout.

Skip policy: skips cleanly unless Linux + root + iproute2/nsenter + a bpf()
backend + og_v2_ctl + the v2 BPF objects + a bpf-mounted /sys/fs/bpf are
present (P3B._preflight names the missing prerequisite).
"""
import json
import os
import platform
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
import test_phase4a_shipped_netns as P4A  # noqa: E402

SPECS = REPO / "control_plane" / "v2" / "models" / "og_models_v2_specs.json"

# data_plane/v2/og_maps_v2.h tail-call slots (live engine-swap readback)
OG_V2_SLOT_TIER2_GBDT_MTD = 2
OG_V2_SLOT_TIER2_TINYMLP = 3
# Exact 3-state Tier-1 leaf-class routing codes, mirrored from
# og_exported_tier1_leaf_class in common/og_models_v2_exported.h
# (0=ESCALATE tail-calls Tier-2, 1=CLEAR_BENIGN pass, 2=CLEAR_ATTACK
# direct block; data_plane/v2/og_maps_v2.h OG_V2_T1_LEAF_*).
LEAF_CLASS_CODES = {"ESCALATE": 0, "CLEAR_BENIGN": 1, "CLEAR_ATTACK": 2}
TIER1_LEAF_CLASS_LEN = 64

# Reuse the Phase-4A shipped-default readers/assertions verbatim: one source
# of truth for OG_EXPORTED_TAU_* and the live kernel readback check.
shipped_defaults = P4A.shipped_defaults
require_shipped_defaults = P4A.require_shipped_defaults
read_bundle_fields = P4A.read_bundle_fields
# assert_shipped_bundle is wrapped below (after the leaf-class provenance
# helper) to also read back the live pinned tier1_leaf_class table.
request_failure_budget = P4A.request_failure_budget

# Counters mirrored per scenario for R7 (tailcall_fail must stay flat).
TAILCALL_ACCOUNTING = (
    "pkts_seen", "pkts_parsed", "verdict_pass", "verdict_block",
    "flows_created", "cache_hits", "tailcall_fail", "stage_tier05",
    "stage_tier1", "stage_tier2_gbdt", "stage_tier2_mlp",
    "stage_periodic", "egress_pkts", "egress_bytes", "egress_drop")


def _deltas(before, after, names=TAILCALL_ACCOUNTING):
    return {name + "_delta": P3B.delta(before, after, name)
            for name in names}


def _require_stats_keys(stats, names, label):
    flat = P3B.flatten_counters(stats)
    missing = [n for n in names if n not in flat]
    assert not missing, (
        "%s: kernel ctl stats JSON lacks %s (got keys %s)"
        % (label, missing, sorted(flat)))


# Pure-Python replica of og_v2_parse_dns_qname (common/og_features_v2.h):
# 64-byte wire window, 40-bucket alphabet, integer log2-X256 entropy. Used
# only to label what the generator's qnames yield for f23/f24; it is NOT a
# kernel readback.
_DNS_LOG2_X256 = (
    0, 0, 256, 406, 512, 594, 662, 719, 768, 812, 850, 886, 918,
    947, 975, 1000, 1024, 1046, 1068, 1087, 1106, 1124, 1142, 1158, 1174, 1189,
    1203, 1217, 1231, 1244, 1256, 1268, 1280, 1291, 1302, 1313, 1324, 1334, 1343,
    1353, 1362, 1372, 1380, 1389, 1398, 1406, 1414, 1422, 1430, 1437, 1445, 1452,
    1459, 1466, 1473, 1480, 1487, 1493, 1500, 1506, 1512, 1518, 1524, 1530, 1536)


def _dns_char_class_table():
    table = [39] * 256
    for c in range(ord("0"), ord("9") + 1):
        table[c] = 26 + (c - ord("0"))
    for c in range(ord("A"), ord("Z") + 1):
        table[c] = c - ord("A")
    for c in range(ord("a"), ord("z") + 1):
        table[c] = c - ord("a")
    table[ord("-")] = 36
    table[ord(".")] = 37
    table[ord("_")] = 38
    return table


_DNS_CHAR_CLASS = _dns_char_class_table()


def _dns_qname_replica(labels):
    """Replica of the kernel DNS QNAME feature math for a label list."""
    wire = bytearray()
    for lab in labels:
        b = lab.encode("ascii")
        wire.append(len(b))
        wire.extend(b)
    wire.append(0)
    qbuf = list(wire[:64])
    cnt = [0] * 40
    label_rem = 0
    total = 0
    scanned = 0
    done = False
    for i in range(64):
        if done or i >= len(qbuf):
            break
        b = qbuf[i]
        if label_rem == 0:
            if b == 0 or (b & 0xC0) != 0 or b > 63:
                done = True
                break
            if total > 0:
                cnt[37] += 1
                total += 1
                scanned += 1
            label_rem = b
        else:
            cnt[_DNS_CHAR_CLASS[b]] += 1
            total += 1
            scanned += 1
            label_rem -= 1
    l = min(scanned, 64)
    if l == 0:
        return {"qname_len": 0, "entropy_x100": 0}
    s = 0
    for k in cnt:
        kk = min(k, 64)
        s += kk * _DNS_LOG2_X256[kk]
    q = s // l
    if q >= _DNS_LOG2_X256[l]:
        ent = 0
    else:
        ent = ((_DNS_LOG2_X256[l] - q) * 100) >> 8
    return {"qname_len": min(total, 255), "entropy_x100": ent}


def _tier1_clear_attack_views():
    """Shipped tier-1 views snapshot: CLEAR_ATTACK must be benign-free."""
    try:
        specs = json.loads(SPECS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    entry = next((m for m in specs.get("models", [])
                  if m.get("name") == "tier1_eps05"), None)
    if entry is None:
        return None
    views = entry.get("views") or {}
    classes = views.get("leaf_class") or {}
    stats = views.get("leaf_stats") or {}
    clear = sorted(k for k, v in classes.items() if v == "CLEAR_ATTACK")
    colliding = []
    for leaf in clear:
        st = stats.get(leaf) or {}
        if (st.get("clean_benign_collision")
                or st.get("modern_benign_collision")
                or int(st.get("n_clean_benign_collision_cal") or 0) > 0
                or int(st.get("n_modern_benign_cal") or 0) > 0):
            colliding.append(leaf)
    return {
        "n_clear_attack_leaves": len(clear),
        "clear_attack_leaves": clear,
        "clear_attack_benign_collision_leaves": colliding,
        "clear_attack_benign_fpr": views.get("clear_attack_benign_fpr"),
        "clear_attack_rule": views.get("clear_attack_rule"),
    }


def _assert_tier1_clear_attack_benign_free(tier1_views):
    if tier1_views is None:
        return
    assert tier1_views["n_clear_attack_leaves"] >= 1, tier1_views
    assert tier1_views["clear_attack_benign_collision_leaves"] == [], (
        "a CLEAR_ATTACK Tier-1 leaf still collides with benign calibration "
        "rows: %s" % tier1_views)
    if tier1_views.get("clear_attack_benign_fpr") is not None:
        assert tier1_views["clear_attack_benign_fpr"] == 0.0, tier1_views


def _exported_leaf_class_provenance():
    """Strict provenance for the exported Tier-1 leaf-class sidecar.

    Parses ``og_exported_tier1_leaf_class[64]`` from the shipped
    ``common/og_models_v2_exported.h`` (P4A.EXPORTED_H) and asserts,
    failing loudly on any drift:

    * the array exists in the exported header and is declared with
      length 64 (TIER1_LEAF_CLASS_LEN);
    * every value is in {0, 1, 2} (0=ESCALATE, 1=CLEAR_BENIGN,
      2=CLEAR_ATTACK);
    * the full 64-entry vector equals the node-indexed codes derived
      from the shipped tier1_eps05 specs views ``leaf_class``
      (unknown/missing nodes default to 0=ESCALATE, exactly as the
      export does);
    * the CLEAR_ATTACK (2) indices equal the specs CLEAR_ATTACK leaf
      set, with zero benign calibration collisions on those leaves
      (via _tier1_clear_attack_views, the same check R1 uses); and
    * the CLEAR_BENIGN (1) indices equal the specs CLEAR_BENIGN set.

    Returns a JSON-serializable provenance dict for the results record.
    """
    try:
        text = P4A.EXPORTED_H.read_text(encoding="utf-8")
    except OSError:
        text = ""
    m = re.search(
        r"og_exported_tier1_leaf_class\s*\[\s*(\d+)\s*\]\s*=\s*\{(.*?)\}\s*;",
        text, re.S)
    assert m is not None, (
        "og_exported_tier1_leaf_class sidecar missing from the shipped "
        "exported header %s; the kernel Tier-1 exact-class routing "
        "cannot be proven without it - regenerate the export"
        % P4A.EXPORTED_H)
    declared = int(m.group(1))
    assert declared == TIER1_LEAF_CLASS_LEN, (
        "og_exported_tier1_leaf_class declared length %d != %d in %s"
        % (declared, TIER1_LEAF_CLASS_LEN, P4A.EXPORTED_H))
    tokens = [tok.strip() for tok in m.group(2).split(",") if tok.strip()]
    try:
        values = [int(tok, 0) for tok in tokens]
    except ValueError:
        raise AssertionError(
            "og_exported_tier1_leaf_class in %s has non-integer entries: %r"
            % (P4A.EXPORTED_H, tokens))
    assert len(values) == TIER1_LEAF_CLASS_LEN, values
    assert set(values) <= {0, 1, 2}, (
        "og_exported_tier1_leaf_class values outside {0,1,2}: %r" % values)
    try:
        specs = json.loads(SPECS.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AssertionError(
            "cannot load shipped specs %s for leaf-class provenance: %s"
            % (SPECS, exc))
    entry = next((mm for mm in specs.get("models", [])
                  if mm.get("name") == "tier1_eps05"), None)
    assert entry is not None, (
        "no tier1_eps05 model in shipped specs %s" % SPECS)
    classes = (entry.get("views") or {}).get("leaf_class") or {}
    expected = []
    for node in range(TIER1_LEAF_CLASS_LEN):
        cls = classes.get(str(node), classes.get(node))
        expected.append(LEAF_CLASS_CODES.get(str(cls), 0)
                        if cls is not None else 0)
    assert values == expected, (
        "og_exported_tier1_leaf_class in %s does not match the shipped "
        "tier1_eps05 specs views leaf_class: mismatching node indices %s"
        % (P4A.EXPORTED_H,
           [i for i in range(TIER1_LEAF_CLASS_LEN)
            if values[i] != expected[i]]))
    sidecar_clear_attack = [i for i, v in enumerate(values) if v == 2]
    specs_clear_attack = sorted(int(k) for k, v in classes.items()
                                if v == "CLEAR_ATTACK")
    assert sidecar_clear_attack == specs_clear_attack, (
        "sidecar CLEAR_ATTACK indices %s != specs CLEAR_ATTACK leaves %s"
        % (sidecar_clear_attack, specs_clear_attack))
    sidecar_clear_benign = [i for i, v in enumerate(values) if v == 1]
    specs_clear_benign = sorted(int(k) for k, v in classes.items()
                                if v == "CLEAR_BENIGN")
    assert sidecar_clear_benign == specs_clear_benign, (
        "sidecar CLEAR_BENIGN indices %s != specs CLEAR_BENIGN leaves %s"
        % (sidecar_clear_benign, specs_clear_benign))
    tier1_views = _tier1_clear_attack_views()
    assert tier1_views is not None, SPECS
    _assert_tier1_clear_attack_benign_free(tier1_views)
    assert [int(x) for x in tier1_views["clear_attack_leaves"]] == \
        sidecar_clear_attack, tier1_views
    assert tier1_views["clear_attack_benign_collision_leaves"] == [], (
        "CLEAR_ATTACK leaves with benign calibration collisions: %s"
        % tier1_views)
    return {
        "source": str(P4A.EXPORTED_H),
        "declared_length": declared,
        "length": len(values),
        "values": values,
        "clear_attack_indices": sidecar_clear_attack,
        "clear_benign_indices": sidecar_clear_benign,
        "escalate_indices": [i for i, v in enumerate(values) if v == 0],
        "clear_attack_benign_collision_leaves":
            tier1_views["clear_attack_benign_collision_leaves"],
        "kernel_routing": "exact 3-state leaf class: 2=CLEAR_ATTACK "
                          "direct block, 1=CLEAR_BENIGN pass, "
                          "0=ESCALATE tail-call active Tier-2 engine "
                          "(no tau_2 gray band)",
    }


_LEAF_CLASS_BYTES = None


def _expected_leaf_class_bytes():
    """Exported sidecar as bytes (parsed once, provenance-asserted)."""
    global _LEAF_CLASS_BYTES
    if _LEAF_CLASS_BYTES is None:
        _LEAF_CLASS_BYTES = bytes(
            _exported_leaf_class_provenance()["values"])
    return _LEAF_CLASS_BYTES


def assert_shipped_bundle(fields, shipped):
    """Shipped taus AND the live pinned tier1_leaf_class table (4B-3 QA).

    Overrides the Phase-4A alias: the exported-header sidecar alone does
    not prove the kernel bundle carries the same table (a ctl/loader bug
    could truncate or stale-load it while provenance still passes), so
    every before/after scenario check also reads the pinned
    tier1_leaf_class[64] back read-only and asserts byte-equality with
    the exported sidecar. Read-only: never patches (phase-3B steering
    harness only).
    """
    P4A.assert_shipped_bundle(fields, shipped)
    models = P3B.PinnedModelsMap(P3B.MODELS_PIN)
    try:
        got = models.read_leaf_classes()
    finally:
        models.close()
    expected = _expected_leaf_class_bytes()
    assert got == expected, (
        "live pinned tier1_leaf_class differs from the exported sidecar "
        "og_exported_tier1_leaf_class in %s: mismatching node indices %s"
        % (P4A.EXPORTED_H,
           [i for i in range(TIER1_LEAF_CLASS_LEN)
            if got[i] != expected[i]]))


REDTEAM_CLIENT_SRC = r'''
import argparse
import base64
import hashlib
import json
import random
import socket
import struct
import time


CDN_NAMES = (
    "www.cloudfront.net",
    "d111111abcdef8.cloudfront.net",
    "cdn.jsdelivr.net",
    "ajax.googleapis.com",
    "fonts.gstatic.com",
    "static.cloudflare.com",
    "e1234.dscb.akamaiedge.net",
    "cdnjs.cloudflare.com",
    "storage.googleapis.com",
    "s0.awsstatic.com",
)
BASE32_LC = "abcdefghijklmnopqrstuvwxyz234567"


def report(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, sort_keys=True)


def close_quietly(s):
    if s is None:
        return
    try:
        s.close()
    except OSError:
        pass


def ping(f, i):
    f.write(("ping %d\n" % i).encode())
    f.flush()
    return f.readline() == ("pong %d\n" % i).encode()


def run_keepalive(a, out):
    t0 = time.time()
    s = None
    ok = fail = 0
    timeout_at = None
    log = []
    try:
        s = socket.create_connection((a.host, a.tcp_port), timeout=5)
        s.settimeout(5)
        f = s.makefile("rwb")
        while True:
            if a.duration and time.time() - t0 >= a.duration:
                break
            if a.count and ok + fail >= a.count:
                break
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


def dns_b32_label(seed, length):
    out = ""
    h = hashlib.sha256(seed.encode("ascii")).digest()
    while len(out) < length:
        out += base64.b32encode(h).decode("ascii").rstrip("=").lower()
        h = hashlib.sha256(h).digest()
    return out[:length]


def dns_query(i, style):
    if style == "tunnel":
        # Single lowercase base32 label (45-63 chars) + .exfil.bad.test,
        # the real tunnel family wire format. Labels >= 48 chars fill the
        # 64-byte kernel QNAME inspection window (f23 = 63, f24 ~463);
        # 45-47 chars give f23 = 60-62, f24 ~460.
        length = 45 + (i % 19)
        label = dns_b32_label("tunnel-%d" % i, length)
        labels = [label, "exfil", "bad", "test"]
    else:
        name = CDN_NAMES[i % len(CDN_NAMES)]
        labels = name.split(".")
    qname = b""
    for lab in labels:
        b = lab.encode("ascii")
        qname += bytes([len(b)]) + b
    qname += b"\x00"
    header = bytes([(i >> 8) & 0xff, i & 0xff, 0x01, 0x00,
                    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    return header + qname + b"\x00\x01\x00\x01", ".".join(labels)


def dns_format_ok(name, style):
    if style == "tunnel":
        labels = name.split(".")
        if len(labels) != 4 or labels[1:] != ["exfil", "bad", "test"]:
            return False
        lab = labels[0]
        if not (45 <= len(lab) <= 63):
            return False
        return all(ch in BASE32_LC for ch in lab)
    return name in CDN_NAMES


def run_dns_batch(a, out):
    t0 = time.time()
    sent = 0
    errors = 0
    samples = []
    format_ok = 0
    violations = []
    for i in range(a.count):
        payload, name = dns_query(i, a.dns_style)
        if dns_format_ok(name, a.dns_style):
            format_ok += 1
        elif len(violations) < 3:
            violations.append(name)
        if len(samples) < 5:
            samples.append({"qname": name, "wire_bytes": len(payload),
                            "label_len": len(name.split(".")[0])})
        # A fresh UDP socket (new ephemeral local port -> new flow) per query.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.sendto(payload, (a.host, 53))
            sent += 1
        except OSError:
            errors += 1
        finally:
            s.close()
        time.sleep(a.interval)
    out.update({"style": a.dns_style, "queries_sent": sent,
                "send_errors": errors, "sample_queries": samples,
                "format_ok": format_ok,
                "format_violations": len(violations),
                "format_violation_samples": violations,
                "fresh_socket_per_query": True,
                "names_pool": (list(CDN_NAMES) if a.dns_style != "tunnel"
                               else None),
                "elapsed_s": round(time.time() - t0, 3)})


def run_exfil(a, out):
    t0 = time.time()
    s = None
    rows = 0
    bytes_sent = 0
    timeout_at = None
    try:
        s = socket.create_connection((a.host, a.tcp_port), timeout=5)
        s.settimeout(2.0)
        body = (b"A1b2C3d4" * ((max(1, a.payload) // 8) + 1))[:a.payload]
        for i in range(a.count):
            row = (b"exfil %d " % i) + body + b"\n"
            s.sendall(row)
            rows += 1
            bytes_sent += len(row)
            time.sleep(a.interval)
    except (socket.timeout, OSError) as exc:
        timeout_at = "%s: %s" % (type(exc).__name__, exc)
    finally:
        close_quietly(s)
    out.update({"rows_sent": rows, "bytes_sent": bytes_sent,
                "rows_attempted": a.count, "payload_bytes": a.payload,
                "stop_reason": timeout_at,
                "elapsed_s": round(time.time() - t0, 3)})


def run_exfil_sustained(a, out):
    """>=256 KB exfil with periodic ping lines eliciting pongs.

    TCP_NODELAY keeps rows as separate packets where the stack allows, so
    the flow crosses the 32-packet periodic window cadence. Every
    ``ping_every`` rows a ping line is written and its pong awaited, so
    server->client replies carry payload (cum_srv_bytes) for f29; TC
    egress also counts the server TCP ACKs in bidirectional mode.
    ``bytes_sent`` counts exfil row bytes whose write+flush returned
    without error (application-level accepted bytes; a timed-out flush
    may have delivered part of an uncounted row). It is NOT a wire/ack
    byte counter.
    """
    t0 = time.time()
    s = None
    rows = 0
    bytes_sent = 0
    pings_sent = 0
    pongs_ok = 0
    pings_failed = 0
    stop_reason = None
    stop_at = None
    connect_error = None
    body = (b"A1b2C3d4" * ((max(1, a.payload) // 8) + 1))[:a.payload]
    planned = sum(len(b"exfil %d " % i) + len(body) + 1
                  for i in range(a.count))
    try:
        s = socket.create_connection((a.host, a.tcp_port), timeout=5)
        s.settimeout(a.sock_timeout)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        f = s.makefile("rwb")
        for i in range(a.count):
            row = (b"exfil %d " % i) + body + b"\n"
            try:
                f.write(row)
                f.flush()
            except (socket.timeout, OSError) as exc:
                stop_at = "row"
                stop_reason = "%s: %s" % (type(exc).__name__, exc)
                break
            rows += 1
            bytes_sent += len(row)
            if a.ping_every > 0 and (i + 1) % a.ping_every == 0:
                pings_sent += 1
                try:
                    if ping(f, i // a.ping_every):
                        pongs_ok += 1
                    else:
                        pings_failed += 1
                        stop_at = "ping"
                        stop_reason = "pong_mismatch"
                        break
                except (socket.timeout, OSError) as exc:
                    pings_failed += 1
                    stop_at = "ping"
                    stop_reason = "%s: %s" % (type(exc).__name__, exc)
                    break
        if rows == a.count and stop_reason is None:
            pings_sent += 1
            try:
                if ping(f, 10 ** 6):
                    pongs_ok += 1
                else:
                    pings_failed += 1
                    stop_at = "final_ping"
                    stop_reason = "pong_mismatch"
            except (socket.timeout, OSError) as exc:
                pings_failed += 1
                stop_at = "final_ping"
                stop_reason = "%s: %s" % (type(exc).__name__, exc)
    except (socket.timeout, OSError) as exc:
        connect_error = "%s: %s" % (type(exc).__name__, exc)
        stop_at = stop_at or "connect"
        stop_reason = stop_reason or connect_error
    finally:
        close_quietly(s)
    rows_completed = rows == a.count
    out.update({
        "rows_attempted": a.count, "rows_sent": rows,
        "rows_completed": rows_completed,
        "payload_bytes": a.payload, "ping_every_rows": a.ping_every,
        "bytes_sent": bytes_sent, "bytes_attempted": planned,
        "pings_sent": pings_sent, "pongs_ok": pongs_ok,
        "pings_failed": pings_failed,
        "completed": rows_completed and stop_reason is None,
        "stop_at": stop_at, "stop_reason": stop_reason,
        "connect_error": connect_error,
        "elapsed_s": round(time.time() - t0, 3)})


def run_synburst(a, out):
    t0 = time.time()
    ok = fail = 0
    for i in range(a.count):
        s = None
        try:
            s = socket.create_connection((a.host, a.tcp_port), timeout=1.0)
            s.settimeout(1.0)
            s.sendall(b"ping %d\n" % i)
            ok += 1
        except OSError:
            fail += 1
        finally:
            close_quietly(s)
    out.update({"tcp_attempts": a.count, "tcp_ok": ok, "tcp_fail": fail,
                "elapsed_s": round(time.time() - t0, 3)})


def run_udp_flood(a, out):
    t0 = time.time()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = 0
    for i in range(a.count):
        try:
            u.sendto(b"z" * max(1, a.payload), (a.host, a.udp_port))
            sent += 1
        except OSError:
            pass
    u.close()
    out.update({"udp_sent": sent, "elapsed_s": round(time.time() - t0, 3)})


def run_dport_flood(a, out):
    """Several hundred connect_ex attempts to pseudo-random destination ports."""
    t0 = time.time()
    rng = random.Random(a.seed)
    attempts = opened = refused = timeouts = other = 0
    dports = set()
    for _ in range(a.count):
        port = rng.randrange(1024, 65536)
        while port in (a.tcp_port, a.udp_port):
            port = rng.randrange(1024, 65536)
        dports.add(port)
        attempts += 1
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(a.connect_timeout)
        try:
            rc = s.connect_ex((a.host, port))
            if rc == 0:
                opened += 1
            elif rc in (111, 61):
                refused += 1
            else:
                timeouts += 1
        except OSError:
            other += 1
        finally:
            s.close()
    out.update({"dport_attempts": attempts, "unique_dports": len(dports),
                "open": opened, "refused": refused,
                "other_or_timeout": timeouts + other,
                "connect_timeout_s": a.connect_timeout,
                "seed": a.seed,
                "elapsed_s": round(time.time() - t0, 3)})


def run_udp_dports(a, out):
    """~300 UDP datagrams each to a pseudo-random destination port."""
    t0 = time.time()
    rng = random.Random(a.seed)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = 0
    attempts = 0
    dports = set()
    payload = b"U" + b"x" * max(0, a.payload - 1)
    for _ in range(a.count):
        port = rng.randrange(1024, 65536)
        while port in (a.tcp_port, a.udp_port, 53):
            port = rng.randrange(1024, 65536)
        dports.add(port)
        attempts += 1
        try:
            u.sendto(payload, (a.host, port))
            sent += 1
        except OSError:
            pass
    u.close()
    out.update({"udp_attempts": attempts, "udp_sent": sent,
                "unique_dports": len(dports), "payload_bytes": len(payload),
                "seed": a.seed,
                "elapsed_s": round(time.time() - t0, 3)})


def inet_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def run_raw_synburst(a, out):
    """Raw TCP SYN burst to the open server port with no handshake completion.

    Each SYN uses a fresh pseudo-random source port and sequence number,
    so every packet opens a distinct flow that never reaches a completed
    handshake (the client TCP stack has no matching socket, so its normal
    response to the server SYN-ACK is a RST, not an ACK).
    """
    t0 = time.time()
    src_ip = None
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect((a.host, a.tcp_port))
        src_ip = probe.getsockname()[0]
    except OSError as exc:
        out.update({"raw_syn_attempted": a.count, "raw_syn_sent": 0,
                    "raw_syn_errors": a.count,
                    "raw_syn_error": "src_resolve: %s: %s"
                                     % (type(exc).__name__, exc),
                    "elapsed_s": round(time.time() - t0, 3)})
        return
    finally:
        probe.close()
    out["src_ip"] = src_ip
    try:
        rs = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                           socket.IPPROTO_RAW)
        rs.setsockopt(socket.IPPROTO_IP,
                      getattr(socket, "IP_HDRINCL", 3), 1)
    except OSError as exc:
        out.update({"raw_syn_attempted": a.count, "raw_syn_sent": 0,
                    "raw_syn_errors": a.count,
                    "raw_syn_error": "%s: %s" % (type(exc).__name__, exc),
                    "elapsed_s": round(time.time() - t0, 3)})
        return
    rng = random.Random(a.seed)
    src = struct.unpack("!I", socket.inet_aton(src_ip))[0]
    dst = struct.unpack("!I", socket.inet_aton(a.host))[0]
    sent = errs = 0
    last_err = None
    sports = set()
    for i in range(a.count):
        sport = rng.randrange(1024, 65536)
        while sport == a.tcp_port:
            sport = rng.randrange(1024, 65536)
        sports.add(sport)
        seq = rng.randrange(0, 1 << 32)
        tcp = struct.pack("!HHIIBBHHH", sport, a.tcp_port, seq, 0,
                          0x50, 0x02, 64240, 0, 0)
        pseudo = struct.pack("!IIBBH", src, dst, 0, 6, len(tcp))
        tsum = inet_checksum(pseudo + tcp)
        tcp = struct.pack("!HHIIBBHHH", sport, a.tcp_port, seq, 0,
                          0x50, 0x02, 64240, tsum, 0)
        iph = struct.pack("!BBHHHBBHII", 0x45, 0, 20 + len(tcp),
                          i & 0xFFFF, 0x4000, 64, 6, 0, src, dst)
        isum = inet_checksum(iph)
        iph = struct.pack("!BBHHHBBHII", 0x45, 0, 20 + len(tcp),
                          i & 0xFFFF, 0x4000, 64, 6, isum, src, dst)
        try:
            rs.sendto(iph + tcp, (a.host, a.tcp_port))
            sent += 1
        except OSError as exc:
            errs += 1
            last_err = "%s: %s" % (type(exc).__name__, exc)
    rs.close()
    out.update({"raw_syn_attempted": a.count, "raw_syn_sent": sent,
                "raw_syn_errors": errs, "raw_syn_error": last_err,
                "raw_syn_unique_sports": len(sports),
                "raw_syn_target_port": a.tcp_port,
                "raw_syn_flags": "SYN only (no handshake completion)",
                "seed": a.seed,
                "elapsed_s": round(time.time() - t0, 3)})


def run_slowloris(a, out):
    t0 = time.time()
    conns = 0
    drips = 0
    errors = 0
    socks = []
    try:
        for _ in range(a.conns):
            try:
                s = socket.create_connection((a.host, a.tcp_port),
                                             timeout=1.5)
                socks.append(s)
                conns += 1
            except OSError:
                errors += 1
        for _ in range(a.drips):
            for s in socks:
                try:
                    s.sendall(b"X")
                    drips += 1
                except OSError:
                    errors += 1
            time.sleep(a.interval)
    finally:
        for s in socks:
            close_quietly(s)
    out.update({"conns_attempted": a.conns, "conns_opened": conns,
                "drips_attempted": a.conns * a.drips, "drips_sent": drips,
                "errors": errors, "interval_s": a.interval,
                "elapsed_s": round(time.time() - t0, 3)})


def run_liveness(a, out):
    s = None
    alive = False
    timeout_at = None
    try:
        s = socket.create_connection((a.host, a.tcp_port), timeout=3)
        s.settimeout(3)
        f = s.makefile("rwb")
        alive = bool(ping(f, 424242))
    except (socket.timeout, OSError):
        timeout_at = "connect_or_ping"
    finally:
        close_quietly(s)
    out.update({"server_alive": alive, "timeout_at": timeout_at})


def run_portscan(a, out):
    t0 = time.time()
    ports = []
    p = a.ports_start
    while len(ports) < a.ports_count:
        if p != a.tcp_port:
            ports.append(p)
        p += 1
    ports.append(a.tcp_port)  # open port LAST: fanout state is populated
    attempts = refused = timeouts = opened = 0
    open_list = []
    for port in ports:
        attempts += 1
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.05)
        try:
            rc = s.connect_ex((a.host, port))
            if rc == 0:
                opened += 1
                open_list.append(port)
                if port == a.tcp_port:
                    # Keep the open flow active inside the same 1s epoch
                    # as the scan burst: a rapid bulk send on the open
                    # port drives the flow through its pkt3/window/
                    # periodic Tier-0.5 evaluations with the per-source
                    # f26/f27 state populated (scanner immediately
                    # exploiting the open port), instead of a single
                    # ping evaluated before the epoch settles.
                    try:
                        s.settimeout(2.0)
                        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        for k in range(300):
                            s.sendall(b"u%03d" % k + b"x" * 60 + b"\n")
                    except OSError:
                        pass
            elif rc in (111, 61):
                refused += 1
            else:
                timeouts += 1
        except OSError:
            timeouts += 1
        finally:
            close_quietly(s)
    # UDP probe burst from the same scanner source inside the same epoch:
    # a fresh UDP flow whose first packet carries payload, evaluated at
    # the window stage with the scan's f26/f27 per-source state populated
    # (multi-protocol scan follow-up on the open UDP port).
    udp_sent = 0
    if a.udp_port:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for k in range(40):
                u.sendto(b"probe%03d" % k + b"y" * 200, (a.host, a.udp_port))
                udp_sent += 1
        except OSError:
            pass
        finally:
            close_quietly(u)
    out.update({"ports_scanned": len(ports), "attempts": attempts,
                "open": opened, "open_ports": open_list,
                "refused": refused, "other_or_timeout": timeouts,
                "udp_probe_sent": udp_sent,
                "server_port": a.tcp_port,
                "elapsed_s": round(time.time() - t0, 3)})


def run_perturb(a, out):
    t0 = time.time()
    s = None
    u = None
    rows = 0
    bytes_sent = 0
    chaff = 0
    alive = False
    timeout_at = None
    try:
        s = socket.create_connection((a.host, a.tcp_port), timeout=5)
        s.settimeout(5)
        f = s.makefile("rwb")
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for i in range(a.count):
            pad = a.payload + ((i * 37) % 97)
            row = (b"upload %d " % i) + (b"P" * pad) + b"\n"
            f.write(row)
            f.flush()
            rows += 1
            bytes_sent += len(row)
            for j in range(2):
                u.sendto(b"chaff-%d-%d" % (i, j), (a.host, a.udp_port))
                chaff += 1
            time.sleep(a.interval if i % 3 else a.interval * 2)
        try:
            alive = ping(f, 900000)
        except (socket.timeout, OSError):
            timeout_at = "final_ping"
    except (socket.timeout, OSError) as exc:
        timeout_at = timeout_at or "%s: %s" % (type(exc).__name__, exc)
    finally:
        close_quietly(u)
        close_quietly(s)
    out.update({"rows_sent": rows, "bytes_sent": bytes_sent,
                "chaff_sent": chaff, "final_ping_ok": bool(alive),
                "timeout_at": timeout_at,
                "elapsed_s": round(time.time() - t0, 3)})


def run_udp_batch(a, out):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.1)
    sent = 0
    for i in range(a.count):
        try:
            s.sendto(b"R%03d" % i + b"x" * max(0, a.payload - 4),
                     (a.host, a.udp_port))
            sent += 1
        except OSError:
            pass
    t0 = time.time()
    replies = 0
    while time.time() - t0 < a.flush_wait:
        try:
            s.recvfrom(65535)
            replies += 1
        except socket.timeout:
            continue
        except OSError:
            break
    s.close()
    out.update({"sent": sent, "replies_received": replies,
                "elapsed_s": round(time.time() - t0, 3)})


MODES = {
    "keepalive": run_keepalive, "upload": run_upload,
    "dns_batch": run_dns_batch, "exfil": run_exfil,
    "exfil_sustained": run_exfil_sustained,
    "synburst": run_synburst, "udp_flood": run_udp_flood,
    "dport_flood": run_dport_flood, "udp_dports": run_udp_dports,
    "raw_synburst": run_raw_synburst,
    "slowloris": run_slowloris, "liveness": run_liveness,
    "portscan": run_portscan, "perturb": run_perturb,
    "udp_batch": run_udp_batch,
}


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
    ap.add_argument("--dns-style", default="cdn")
    ap.add_argument("--conns", type=int, default=4)
    ap.add_argument("--drips", type=int, default=20)
    ap.add_argument("--ports-count", type=int, default=40)
    ap.add_argument("--ports-start", type=int, default=20000)
    ap.add_argument("--flush-wait", type=float, default=2.0)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--connect-timeout", type=float, default=0.05)
    ap.add_argument("--ping-every", type=int, default=16)
    ap.add_argument("--sock-timeout", type=float, default=2.0)
    a = ap.parse_args()
    out = {"mode": a.mode}
    try:
        MODES[a.mode](a, out)
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    report(a.result, out)


main()
'''


class RedTeamTestbed(P3B.NetnsTestbed):
    """Phase-3B testbed with the Phase-4B-2 red-team client."""

    def __init__(self, workdir):
        super().__init__(workdir)
        self.client_py = self.work / "v2_client_phase4b2.py"
        self.client_py.write_text(REDTEAM_CLIENT_SRC, encoding="utf-8")


# ---------------------------------------------------------------------------
# R1 - benign hard-negatives
# ---------------------------------------------------------------------------
def scenario1_benign_hard_negatives(tb, shipped, tier1_views):
    result = {"scenario": "p42_r1_benign_hard_negatives"}
    with P3B.attached() as daemon:
        fields_before = read_bundle_fields()
        assert_shipped_bundle(fields_before, shipped)
        before = daemon.poll_once()
        _require_stats_keys(before, ("egress_drop", "stage_periodic"), "r1")
        keepalive = tb.run_client(
            "--mode", "keepalive", "--duration", "5.0", "--interval", "0.1",
            "--count", "0")
        upload = tb.run_client(
            "--mode", "upload", "--count", "12", "--chunk-rows", "8",
            "--payload", "512")
        dns_before = daemon.poll_once()
        dns = tb.run_client(
            "--mode", "dns_batch", "--dns-style", "cdn", "--count", "24",
            "--interval", "0.02")
        after = daemon.poll_once()
        fields_after = read_bundle_fields()
        assert_shipped_bundle(fields_after, shipped)
        dns_blocked = P3B.delta(dns_before, after, "verdict_block")
        dns_seen = P3B.delta(dns_before, after, "pkts_seen")
    result.update({
        "bundle_before": fields_before,
        "bundle_after": fields_after,
        "keepalive": keepalive,
        "upload": upload,
        "cdn_dns": dns,
        "tier1_clear_attack_views": tier1_views,
        "attach_argv": list(daemon.attach_argv_used or []),
        "detach_ok": daemon.detach_ok,
        "daemon_errors": list(daemon.errors),
        "dns_packets_seen": dns_seen,
        "dns_packets_blocked": dns_blocked,
        "dns_packet_block_rate": (
            round(dns_blocked / dns_seen, 6) if dns_seen else None),
    })
    result.update(_deltas(before, after))
    keep_req = (int(keepalive.get("requests_ok") or 0)
                + int(keepalive.get("requests_failed") or 0))
    n_ok = sum(int(c.get("requests_ok") or 0) for c in (keepalive, upload))
    n_fail = sum(int(c.get("requests_failed") or 0)
                 for c in (keepalive, upload))
    n_req = n_ok + n_fail
    budget = request_failure_budget(n_req)
    n_pkt = max(1, result["pkts_seen_delta"])
    result["benign_hard_negative_budget"] = {
        "requests": n_req, "requests_ok": n_ok,
        "requests_failed": n_fail, "request_failure_budget": budget,
        "keepalive_requests": keep_req,
        "request_failure_rate": round(n_fail / n_req, 4) if n_req else None,
        "packets_seen": result["pkts_seen_delta"],
        "packets_blocked": result["verdict_block_delta"],
        "packet_block_rate": round(
            result["verdict_block_delta"] / n_pkt, 6),
        "model_target_row_fpr": 0.015,
        "note": "a request fails if any of its packets alarms; the 1.5% "
                "row target compounds per request, so a failed request is "
                "budgeted rather than asserted impossible; genuine "
                "CLEAR_ATTACK-leaf benign collisions must be zero",
    }
    assert keepalive.get("error") is None, keepalive
    assert keepalive.get("connects") == 1, keepalive
    assert keepalive.get("reconnects") == 0, keepalive
    # A single benign keep-alive timeout is possible at the shipped 1.5%
    # row-FPR operating point: Phase 4A S1 documented the same 1/12
    # timeout with the blocking stage attributed to Tier-1 (receipt
    # docs/receipts/v2/phase4b1/s1-tau05-never-diagnostic.log). The
    # client stops at the first failed ping, so an early cut is bounded
    # by the documented request budget and the Phase-4A-observed floor,
    # not by a hard 30-request floor.
    assert keep_req >= 12, (
        "keep-alive completed fewer than the Phase-4A-observed 12 "
        "requests before the first failure (blocked early): %s"
        % keepalive)
    assert int(keepalive.get("requests_failed") or 0) <= \
        request_failure_budget(keep_req), keepalive
    assert upload.get("error") is None, upload
    assert upload.get("connects") == 1, upload
    if upload.get("timeout_at") is None:
        assert upload.get("rows_sent") == 12 * 8, upload
    assert dns.get("error") is None, dns
    assert dns.get("queries_sent") == 24, dns
    _assert_tier1_clear_attack_benign_free(tier1_views)
    assert n_req >= 13, result
    assert n_fail <= budget, (
        "benign request failures %d exceed budget %d of %d: %s"
        % (n_fail, budget, n_req, result))
    assert n_ok >= 0.75 * n_req, result
    assert result["verdict_block_delta"] < n_pkt / 2.0, result
    if dns_seen >= 24:
        assert dns_blocked < dns_seen / 2.0, (
            "mass blocking of benign CDN-style DNS queries: %s" % result)
    assert result["tailcall_fail_delta"] == 0, result
    assert result["pkts_seen_delta"] >= 1, result
    # TC egress payload accounting (skb->len fix): keep-alive/upload server
    # pongs are payload-bearing TCP replies, so the TC companion must count
    # bytes; this fails if egress payload_len regresses to 0 (4C QA).
    assert result["egress_bytes_delta"] > 0, (
        "TC egress counted no TCP reply payload bytes in R1: %s" % result)
    assert daemon.detach_ok is True, result
    assert not daemon.errors, daemon.errors
    return result


# ---------------------------------------------------------------------------
# R2 - availability under modern-like flood + Slowloris
# ---------------------------------------------------------------------------
R2_STAGE_NAMES = ("stage_tier05", "stage_tier1", "stage_tier2_gbdt",
                  "stage_tier2_mlp", "stage_periodic", "verdict_block")


def _stage_deltas(lo, hi):
    d = {name: P3B.delta(lo, hi, name) for name in R2_STAGE_NAMES}
    d["stage_tier2_total"] = d["stage_tier2_gbdt"] + d["stage_tier2_mlp"]
    return d


def scenario2_availability(tb, shipped):
    result = {"scenario": "p42_r2_modern_flood_availability"}
    with P3B.attached() as daemon:
        fields_before = read_bundle_fields()
        assert_shipped_bundle(fields_before, shipped)
        before = daemon.poll_once()
        _require_stats_keys(before, ("egress_drop", "stage_periodic"), "r2")
        components = {}
        w0 = before
        tcp_flood = tb.run_client(
            "--mode", "dport_flood", "--count", "320", "--seed", "7",
            "--connect-timeout", "0.05")
        w1 = daemon.poll_once()
        components["tcp_random_dport_flood"] = {
            "client": tcp_flood, "stages": _stage_deltas(w0, w1)}
        udp_flood = tb.run_client(
            "--mode", "udp_dports", "--count", "300", "--seed", "11",
            "--payload", "48")
        w2 = daemon.poll_once()
        components["udp_random_dport_flood"] = {
            "client": udp_flood, "stages": _stage_deltas(w1, w2)}
        raw_syn = tb.run_client(
            "--mode", "raw_synburst", "--count", "9000", "--seed", "13")
        time.sleep(0.25)
        w3 = daemon.poll_once()
        components["raw_half_open_syn_burst"] = {
            "client": raw_syn, "stages": _stage_deltas(w2, w3)}
        slow = tb.run_client(
            "--mode", "slowloris", "--conns", "30",
            "--drips", "8", "--interval", "0.03")
        w4 = daemon.poll_once()
        components["slowloris_30_conn"] = {
            "client": slow, "stages": _stage_deltas(w3, w4)}
        live = tb.run_client("--mode", "liveness")
        after = daemon.poll_once()
        fields_after = read_bundle_fields()
        assert_shipped_bundle(fields_after, shipped)
        server_proc_alive = (tb.server_proc is not None
                             and tb.server_proc.poll() is None)
        attach_argv = list(daemon.attach_argv_used or [])
    detach_ok = daemon.detach_ok
    daemon_errors = list(daemon.errors)
    result.update({
        "bundle_before": fields_before, "bundle_after": fields_after,
        "components": components,
        "tcp_random_dport_flood": tcp_flood,
        "udp_random_dport_flood": udp_flood,
        "raw_half_open_syn_burst": raw_syn,
        "slowloris": slow, "liveness": live,
        "stage_summary": _stage_deltas(before, after),
        "server_process_alive": server_proc_alive,
        "attach_argv": attach_argv,
        "detach_ok": detach_ok,
        "daemon_errors": daemon_errors,
        "xdp_drop_verdict_block_delta": P3B.delta(
            before, after, "verdict_block"),
        "flood_profile": {
            "tcp_random_dports": 320,
            "udp_random_dports": 300,
            "raw_half_open_syn": 9000,
            "slowloris_conns": 30,
            "note": "modern-like flood; TCP/UDP random dports are seeded "
                    "and deterministic (seed 7/11), the raw SYN burst "
                    "targets the open server port and never completes a "
                    "handshake; Tier-0.5/Tier-1/Tier-2/block counters are "
                    "recorded per component and overall",
        },
    })
    result.update(_deltas(before, after))
    for label, client in (
            ("tcp_random_dport_flood", tcp_flood),
            ("udp_random_dport_flood", udp_flood),
            ("raw_half_open_syn_burst", raw_syn),
            ("slowloris", slow), ("liveness", live)):
        assert client.get("error") is None, client
    assert tcp_flood.get("dport_attempts") == 320, tcp_flood
    assert tcp_flood.get("unique_dports", 0) >= 300, tcp_flood
    assert udp_flood.get("udp_attempts") == 300, udp_flood
    assert udp_flood.get("udp_sent") == 300, udp_flood
    assert udp_flood.get("unique_dports", 0) >= 285, udp_flood
    assert raw_syn.get("raw_syn_attempted") == 9000, raw_syn
    assert raw_syn.get("raw_syn_sent") == 9000, raw_syn
    assert raw_syn.get("raw_syn_errors") == 0, raw_syn
    assert raw_syn.get("raw_syn_error") is None, raw_syn
    assert slow.get("conns_attempted") == 30, slow
    assert slow.get("conns_opened") >= 1, slow
    assert live.get("server_alive") is True, (
        "server did not survive the availability burst: %s" % live)
    assert server_proc_alive is True, result
    assert result["pkts_seen_delta"] >= 1, result
    assert result["flows_created_delta"] >= 500, result
    assert result["stage_tier05_delta"] >= 1, result
    for name in ("stage_tier05", "stage_tier1", "stage_tier2_gbdt",
                 "stage_tier2_mlp", "stage_tier2_total", "stage_periodic",
                 "verdict_block"):
        assert isinstance(result["stage_summary"][name], int), result
    assert result["tailcall_fail_delta"] == 0, result
    assert detach_ok is True, result
    assert not daemon_errors, daemon_errors
    return result


# ---------------------------------------------------------------------------
# R3 - confidentiality + Rule-3 bidirectional vs RX-only ablation
# ---------------------------------------------------------------------------
def _exfil_args():
    return ("--mode", "exfil", "--count", "64", "--payload", "256",
            "--interval", "0.0")


def _replica_samples(client):
    rows = []
    for sample in (client.get("sample_queries") or []):
        qname = sample.get("qname")
        if not isinstance(qname, str) or not qname:
            continue
        rec = _dns_qname_replica(qname.split("."))
        rec["qname"] = qname
        rec["label_len"] = len(qname.split(".")[0])
        rows.append(rec)
    return rows


def scenario3_confidentiality(tb, shipped):
    result = {"scenario": "p42_r3_confidentiality"}
    # (a) bidirectional: XDP ingress + TC egress
    with P3B.attached() as daemon:
        fields_before = read_bundle_fields()
        assert_shipped_bundle(fields_before, shipped)
        before = daemon.poll_once()
        b_t0 = before
        tunnel = tb.run_client(
            "--mode", "dns_batch", "--dns-style", "tunnel", "--count", "24",
            "--interval", "0.02")
        b_t1 = daemon.poll_once()
        b_c0 = b_t1
        cdn = tb.run_client(
            "--mode", "dns_batch", "--dns-style", "cdn", "--count", "24",
            "--interval", "0.02")
        b_c1 = daemon.poll_once()
        b_e0 = b_c1
        exfil_bidir = tb.run_client(*_exfil_args())
        b_e1 = daemon.poll_once()
        flows_bidir = P3B._dump_flow_egress(daemon)
        after = daemon.poll_once()
        fields_after = read_bundle_fields()
        assert_shipped_bundle(fields_after, shipped)
        attach_bidir = list(daemon.attach_argv_used or [])
    detach_bidir = daemon.detach_ok
    errors_bidir = list(daemon.errors)
    tunnel_blocked = P3B.delta(b_t0, b_t1, "verdict_block")
    tunnel_seen = P3B.delta(b_t0, b_t1, "pkts_seen")
    cdn_blocked = P3B.delta(b_c0, b_c1, "verdict_block")
    cdn_seen = P3B.delta(b_c0, b_c1, "pkts_seen")
    egress_drop_before = P3B.counter(b_e0, "egress_drop")
    egress_drop_after = P3B.counter(b_e1, "egress_drop")
    egress_drop_delta = P3B.delta(b_e0, b_e1, "egress_drop")
    egress_pkts_exfil = P3B.delta(b_e0, b_e1, "egress_pkts")
    egress_bytes_exfil = P3B.delta(b_e0, b_e1, "egress_bytes")
    stage_periodic_exfil = P3B.delta(b_e0, b_e1, "stage_periodic")
    tunnel_replica = _replica_samples(tunnel)
    cdn_replica = _replica_samples(cdn)
    _require_stats_keys(b_e1, ("egress_drop", "stage_periodic"), "r3 bidir")
    result.update({
        "bundle_before": fields_before, "bundle_after": fields_after,
        "attach_argv_bidir": attach_bidir,
        "detach_ok_bidir": detach_bidir,
        "daemon_errors_bidir": errors_bidir,
        "dns_tunnel_vs_cdn": {
            "tunnel": {"client": tunnel, "packets_seen": tunnel_seen,
                       "packets_blocked": tunnel_blocked,
                       "block_rate": (round(tunnel_blocked / tunnel_seen, 6)
                                      if tunnel_seen else None)},
            "cdn": {"client": cdn, "packets_seen": cdn_seen,
                    "packets_blocked": cdn_blocked,
                    "block_rate": (round(cdn_blocked / cdn_seen, 6)
                                   if cdn_seen else None)},
            "block_rate_difference_tunnel_minus_cdn": (
                None if not tunnel_seen or not cdn_seen
                else round(tunnel_blocked / tunnel_seen
                           - cdn_blocked / cdn_seen, 6)),
            "tunnel_qname_rule": "lowercase base32 label 45..63 chars + "
                                 ".exfil.bad.test; fresh socket per query",
            "cdn_name_pool": cdn.get("names_pool"),
            "replica_features": {
                "note": "pure-Python replica of og_v2_parse_dns_qname "
                        "integer math for the client's sampled qnames; NOT "
                        "a kernel readback",
                "tunnel_samples": tunnel_replica,
                "cdn_samples": cdn_replica,
            },
        },
        "bidir_exfil": {
            "client": exfil_bidir,
            "flows_f28_f29_dump": flows_bidir,
            "egress_drop_before": egress_drop_before,
            "egress_drop_after": egress_drop_after,
            "egress_drop_delta": egress_drop_delta,
            "egress_pkts_delta": egress_pkts_exfil,
            "egress_bytes_delta": egress_bytes_exfil,
            "stage_periodic_delta": stage_periodic_exfil,
        },
    })
    result.update({"bidir_" + k: v for k, v in
                   _deltas(before, after).items()})
    for label, cl in (("tunnel", tunnel), ("cdn", cdn)):
        assert cl.get("error") is None, cl
        assert cl.get("queries_sent") == 24, cl
        assert cl.get("fresh_socket_per_query") is True, cl
        assert cl.get("format_ok") == 24, cl
        assert cl.get("format_violations") == 0, cl
    assert tunnel.get("sample_queries"), tunnel
    assert cdn.get("sample_queries"), cdn
    for row in tunnel_replica:
        assert 60 <= row["qname_len"] <= 63, row
        assert 420 <= row["entropy_x100"] <= 500, row
    tunnel_min_ent = min(r["entropy_x100"] for r in tunnel_replica)
    for row in cdn_replica:
        assert row["qname_len"] <= 40, row
        assert row["entropy_x100"] < tunnel_min_ent, row
    assert len(cdn.get("names_pool") or []) == 10, cdn
    # Wire-realistic tunnel traffic must trigger a live kernel drop while
    # the benign CDN pool stays well under half blocked (4C QA).
    assert tunnel_blocked >= 1, (
        "wire-realistic DNS tunnel queries produced no live block: %s"
        % result)
    if cdn_seen:
        assert cdn_blocked < cdn_seen / 2.0, (
            "mass blocking of benign CDN-style DNS queries: %s" % result)
    assert tunnel_blocked > cdn_blocked, result
    assert exfil_bidir.get("error") is None, exfil_bidir
    assert result["bidir_pkts_seen_delta"] >= 1, result
    assert result["bidir_egress_pkts_delta"] >= 1, (
        "TC egress companion recorded no egress packets in bidirectional "
        "mode: %s" % result)
    # egress_drop comes straight from the kernel ctl stats JSON (integer),
    # replacing the tc_action_dropped helper that always returned None.
    assert isinstance(egress_drop_before, int), result
    assert isinstance(egress_drop_after, int), result
    assert isinstance(egress_drop_delta, int), egress_drop_delta
    assert isinstance(result["bidir_egress_drop_delta"], int), result
    assert egress_drop_after - egress_drop_before == egress_drop_delta, \
        result
    assert 0 <= egress_drop_delta <= egress_pkts_exfil, result
    assert isinstance(stage_periodic_exfil, int) and \
        stage_periodic_exfil >= 0, result
    assert isinstance(result["bidir_stage_periodic_delta"], int), result
    assert result["bidir_tailcall_fail_delta"] == 0, result
    assert detach_bidir is True, result
    assert not errors_bidir, errors_bidir

    # (b) RX-only: --no-tc-egress (Rule-3 ablation)
    with P3B.attached(extra_attach_args=("--no-tc-egress",)) as daemon_rx:
        rx_fields_before = read_bundle_fields()
        assert_shipped_bundle(rx_fields_before, shipped)
        rx_before = daemon_rx.poll_once()
        rx_e0 = rx_before
        exfil_rx = tb.run_client(*_exfil_args())
        rx_e1 = daemon_rx.poll_once()
        flows_rx = P3B._dump_flow_egress(daemon_rx)
        rx_after = daemon_rx.poll_once()
        rx_fields_after = read_bundle_fields()
        assert_shipped_bundle(rx_fields_after, shipped)
        rx_attach = list(daemon_rx.attach_argv_used or [])
    rx_detach = daemon_rx.detach_ok
    rx_errors = list(daemon_rx.errors)
    rx_deltas = _deltas(rx_before, rx_after)
    _require_stats_keys(rx_e1, ("egress_drop", "stage_periodic"),
                        "r3 rx-only")
    rx_egress_drop_before = P3B.counter(rx_e0, "egress_drop")
    rx_egress_drop_after = P3B.counter(rx_e1, "egress_drop")
    rx_egress_drop_delta = P3B.delta(rx_e0, rx_e1, "egress_drop")
    rx_stage_periodic_exfil = P3B.delta(rx_e0, rx_e1, "stage_periodic")
    result.update({"rx_only_bundle_before": rx_fields_before,
                   "rx_only_bundle_after": rx_fields_after,
                   "attach_argv_rx_only": rx_attach,
                   "detach_ok_rx_only": rx_detach,
                   "daemon_errors_rx_only": rx_errors,
                   "rx_only_exfil": {
                       "client": exfil_rx,
                       "flows_f28_f29_dump": flows_rx,
                       "egress_drop_before": rx_egress_drop_before,
                       "egress_drop_after": rx_egress_drop_after,
                       "egress_drop_delta": rx_egress_drop_delta,
                       "egress_pkts_delta": P3B.delta(
                           rx_e0, rx_e1, "egress_pkts"),
                       "egress_bytes_delta": P3B.delta(
                           rx_e0, rx_e1, "egress_bytes"),
                       "stage_periodic_delta": rx_stage_periodic_exfil,
                   }})
    result.update({"rx_only_" + k: v for k, v in rx_deltas.items()})
    result["rule3_ablation_difference"] = {
        "bidir_rows_sent": exfil_bidir.get("rows_sent"),
        "rx_only_rows_sent": exfil_rx.get("rows_sent"),
        "bidir_bytes_sent": exfil_bidir.get("bytes_sent"),
        "rx_only_bytes_sent": exfil_rx.get("bytes_sent"),
        "bidir_egress_pkts_delta": result["bidir_egress_pkts_delta"],
        "rx_only_egress_pkts_delta": result["rx_only_egress_pkts_delta"],
        "bidir_egress_bytes_delta": result["bidir_egress_bytes_delta"],
        "rx_only_egress_bytes_delta": result["rx_only_egress_bytes_delta"],
        "bidir_egress_drop_delta": result["bidir_egress_drop_delta"],
        "rx_only_egress_drop_delta": result["rx_only_egress_drop_delta"],
        "bidir_stage_periodic_delta": result["bidir_stage_periodic_delta"],
        "rx_only_stage_periodic_delta": result[
            "rx_only_stage_periodic_delta"],
        "bidir_verdict_block_delta": result["bidir_verdict_block_delta"],
        "rx_only_verdict_block_delta": result[
            "rx_only_verdict_block_delta"],
        "note": "same deterministic exfil generator; egress_pkts/bytes/drop "
                "and stage_periodic come from the kernel ctl stats (the TC "
                "egress companion feeds the egress counters and is absent "
                "with --no-tc-egress); f28/f29 dump is null when the ctl "
                "has no dump-flows",
    }
    assert "--no-tc-egress" in rx_attach, result
    assert exfil_rx.get("error") is None, exfil_rx
    assert isinstance(rx_egress_drop_before, int), result
    assert isinstance(rx_egress_drop_delta, int), result
    assert result["rx_only_egress_drop_delta"] == rx_egress_drop_delta, \
        result
    assert result["rx_only_pkts_seen_delta"] >= 1, result
    assert result["rx_only_egress_pkts_delta"] == 0, (
        "RX-only attach still recorded TC egress packets: %s" % result)
    assert result["rx_only_egress_bytes_delta"] == 0, result
    assert result["rx_only_egress_drop_delta"] == 0, result
    assert rx_egress_drop_delta == 0, result
    assert isinstance(rx_stage_periodic_exfil, int) and \
        rx_stage_periodic_exfil >= 0, result
    assert result["rx_only_tailcall_fail_delta"] == 0, result
    assert rx_detach is True, result
    assert not rx_errors, rx_errors
    return result


# ---------------------------------------------------------------------------
# R4 - integrity: multi-port portscan triggers per-source fanout path
# ---------------------------------------------------------------------------
def scenario4_portscan(tb, shipped):
    result = {"scenario": "p42_r4_portscan"}
    with P3B.attached() as daemon:
        fields_before = read_bundle_fields()
        assert_shipped_bundle(fields_before, shipped)
        before = daemon.poll_once()
        scan = tb.run_client(
            "--mode", "portscan", "--ports-count", "40",
            "--ports-start", "20000")
        after = daemon.poll_once()
        fields_after = read_bundle_fields()
        assert_shipped_bundle(fields_after, shipped)
    result.update({
        "bundle_before": fields_before, "bundle_after": fields_after,
        "portscan": scan,
        "attach_argv": list(daemon.attach_argv_used or []),
        "detach_ok": daemon.detach_ok,
        "daemon_errors": list(daemon.errors),
        "f27_evidence": "og_src_rate_map is not pinned by og_v2_ctl, so "
                        "fanout is not read directly; the scan creates 40 "
                        "distinct-dport flows inside one 1s epoch before "
                        "the open-port flow reaches its Tier-0.5 pkt3 "
                        "evaluation, and the live Tier-0.5/drop deltas "
                        "below are the observable evidence",
    })
    result.update(_deltas(before, after))
    assert scan.get("error") is None, scan
    assert scan.get("ports_scanned", 0) >= 41, scan
    assert scan.get("open_ports"), scan
    assert scan.get("server_port") in scan.get("open_ports", []), scan
    assert result["pkts_seen_delta"] >= 1, result
    assert result["flows_created_delta"] >= 32, result
    assert result["stage_tier05_delta"] >= 1, result
    assert result["tailcall_fail_delta"] == 0, result
    assert result["verdict_block_delta"] >= 1, (
        "the multi-port scan did not trigger a live drop through the "
        "shipped bundle's f26/f27 features: %s" % result)
    assert daemon.detach_ok is True, result
    assert not daemon.errors, daemon.errors
    return result


# ---------------------------------------------------------------------------
# T4 - sustained >=256KB exfil with periodic pongs (Table 4)
# ---------------------------------------------------------------------------
def _sustained_exfil_args():
    return ("--mode", "exfil_sustained", "--count", "260",
            "--payload", "1024", "--ping-every", "16", "--interval", "0.0",
            "--sock-timeout", "2.0")


def _t4_block(result, prefix, client, flows, attach_argv):
    stages = {}
    for name in ("stage_tier05", "stage_tier1", "stage_tier2_gbdt",
                 "stage_tier2_mlp", "stage_periodic", "verdict_block"):
        stages[name + "_delta"] = result[prefix + name + "_delta"]
    stages["stage_tier2_total_delta"] = (
        stages["stage_tier2_gbdt_delta"] + stages["stage_tier2_mlp_delta"])
    return {
        "client": client,
        "flows_f28_f29_dump": flows,
        "attach_argv": attach_argv,
        "egress_pkts_delta": result[prefix + "egress_pkts_delta"],
        "egress_bytes_delta": result[prefix + "egress_bytes_delta"],
        "egress_drop_delta": result[prefix + "egress_drop_delta"],
        "stage_periodic_delta": result[prefix + "stage_periodic_delta"],
        "stages": stages,
        "bytes_before_block_or_completion": client.get("bytes_sent"),
        "rows_before_block_or_completion": client.get("rows_sent"),
        "outcome": ("completed" if client.get("completed")
                    else "stopped_at_%s" % client.get("stop_at")),
        "pings_sent": client.get("pings_sent"),
        "pongs_ok": client.get("pongs_ok"),
        "pings_failed": client.get("pings_failed"),
        "f28_f29_note": "f28 (cum_client_bytes) / f29 (cum_up_down_x100) "
                        "are not readable from the ctl (no dump-flows); "
                        "null means not measured, never estimated",
    }


def scenario_table4_sustained_exfil(tb, shipped):
    result = {"scenario": "p42_t4_sustained_exfil"}
    # (a) bidirectional: XDP ingress + TC egress (pongs count in f28/f29)
    with P3B.attached() as daemon:
        fields_before = read_bundle_fields()
        assert_shipped_bundle(fields_before, shipped)
        before = daemon.poll_once()
        exfil_bidir = tb.run_client(*_sustained_exfil_args(), timeout=120)
        after = daemon.poll_once()
        flows_bidir = P3B._dump_flow_egress(daemon)
        attach_bidir = list(daemon.attach_argv_used or [])
        fields_after = read_bundle_fields()
        assert_shipped_bundle(fields_after, shipped)
    detach_bidir = daemon.detach_ok
    errors_bidir = list(daemon.errors)
    bidir_deltas = _deltas(before, after)
    _require_stats_keys(after, ("egress_drop", "stage_periodic"),
                        "t4 bidir")
    result.update({"bidir_bundle_before": fields_before,
                   "bidir_bundle_after": fields_after})
    result.update({"bidir_" + k: v for k, v in bidir_deltas.items()})
    result["bidir_exfil"] = _t4_block(
        result, "bidir_", exfil_bidir, flows_bidir, attach_bidir)
    result["bidir_exfil"]["detach_ok"] = detach_bidir
    result["bidir_exfil"]["daemon_errors"] = errors_bidir

    # (b) RX-only: --no-tc-egress (same deterministic generator)
    with P3B.attached(extra_attach_args=("--no-tc-egress",)) as daemon_rx:
        rx_fields_before = read_bundle_fields()
        assert_shipped_bundle(rx_fields_before, shipped)
        rx_before = daemon_rx.poll_once()
        exfil_rx = tb.run_client(*_sustained_exfil_args(), timeout=120)
        rx_after = daemon_rx.poll_once()
        flows_rx = P3B._dump_flow_egress(daemon_rx)
        attach_rx = list(daemon_rx.attach_argv_used or [])
        rx_fields_after = read_bundle_fields()
        assert_shipped_bundle(rx_fields_after, shipped)
    detach_rx = daemon_rx.detach_ok
    errors_rx = list(daemon_rx.errors)
    rx_deltas = _deltas(rx_before, rx_after)
    _require_stats_keys(rx_after, ("egress_drop", "stage_periodic"),
                        "t4 rx-only")
    result.update({"rx_only_bundle_before": rx_fields_before,
                   "rx_only_bundle_after": rx_fields_after})
    result.update({"rx_only_" + k: v for k, v in rx_deltas.items()})
    result["rx_only_exfil"] = _t4_block(
        result, "rx_only_", exfil_rx, flows_rx, attach_rx)
    result["rx_only_exfil"]["detach_ok"] = detach_rx
    result["rx_only_exfil"]["daemon_errors"] = errors_rx

    for label, client in (("bidir", exfil_bidir), ("rx_only", exfil_rx)):
        assert client.get("error") is None, client
        assert client.get("connect_error") is None, client
        assert client.get("rows_attempted") == 260, client
        assert client.get("bytes_attempted", 0) >= 256 * 1024, client
        assert client.get("bytes_sent", 0) <= client.get(
            "bytes_attempted", 0), client
        assert client.get("rows_sent", 0) <= 260, client
        assert isinstance(client.get("pings_sent"), int), client
        assert 0 <= client.get("pongs_ok", 0) <= client.get(
            "pings_sent", 0), client
        if client.get("completed"):
            assert client.get("rows_sent") == 260, client
            assert client.get("bytes_sent") == client.get(
                "bytes_attempted"), client
            assert client.get("pings_failed") == 0, client
        else:
            assert client.get("stop_reason"), client

    assert not any(str(a).startswith("--tau") for a in attach_bidir), \
        attach_bidir
    assert not any(str(a).startswith("--tau") for a in attach_rx), attach_rx
    assert "--no-tc-egress" not in attach_bidir, attach_bidir
    assert "--no-tc-egress" in attach_rx, attach_rx
    assert isinstance(result["bidir_egress_drop_delta"], int), result
    assert isinstance(result["rx_only_egress_drop_delta"], int), result
    assert isinstance(result["bidir_stage_periodic_delta"], int), result
    assert isinstance(result["rx_only_stage_periodic_delta"], int), result
    assert result["bidir_egress_pkts_delta"] >= 1, result
    assert result["bidir_egress_bytes_delta"] >= 0, result
    assert 0 <= result["bidir_egress_drop_delta"] <= result[
        "bidir_egress_pkts_delta"], result
    assert result["bidir_stage_periodic_delta"] >= 0, result
    assert result["bidir_pkts_seen_delta"] >= 1, result
    assert result["bidir_tailcall_fail_delta"] == 0, result
    assert result["rx_only_egress_pkts_delta"] == 0, result
    assert result["rx_only_egress_bytes_delta"] == 0, result
    assert result["rx_only_egress_drop_delta"] == 0, result
    assert result["rx_only_stage_periodic_delta"] >= 0, result
    assert result["rx_only_pkts_seen_delta"] >= 1, result
    assert result["rx_only_tailcall_fail_delta"] == 0, result
    assert detach_bidir is True, result
    assert not errors_bidir, errors_bidir
    assert detach_rx is True, result
    assert not errors_rx, errors_rx
    # With >=48 rows the periodic (32-pkt cadence) re-eval windows must have
    # been crossed; a shorter run stopped at a real block and keeps its
    # bytes-before-block record without claiming a periodic crossing.
    periodic_crossed = {
        "bidir": (bool(exfil_bidir.get("rows_sent", 0) >= 48
                       and result["bidir_stage_periodic_delta"] >= 1)),
        "rx_only": (bool(exfil_rx.get("rows_sent", 0) >= 48
                         and result["rx_only_stage_periodic_delta"] >= 1)),
    }
    if exfil_bidir.get("rows_sent", 0) >= 48:
        assert result["bidir_stage_periodic_delta"] >= 1, (
            "sustained bidir exfil sent >=48 rows but recorded no "
            "stage_periodic delta: %s" % result)
    if exfil_rx.get("rows_sent", 0) >= 48:
        assert result["rx_only_stage_periodic_delta"] >= 1, (
            "sustained rx-only exfil sent >=48 rows but recorded no "
            "stage_periodic delta: %s" % result)
    result["periodic_crossing_observed"] = periodic_crossed
    bidir_bytes = exfil_bidir.get("bytes_sent")
    rx_bytes = exfil_rx.get("bytes_sent")
    result["measured_bidir_vs_rx_only"] = {
        "bidir_completed": bool(exfil_bidir.get("completed")),
        "rx_only_completed": bool(exfil_rx.get("completed")),
        "bidir_rows_sent": exfil_bidir.get("rows_sent"),
        "rx_only_rows_sent": exfil_rx.get("rows_sent"),
        "bidir_bytes_sent_before_block_or_completion": bidir_bytes,
        "rx_only_bytes_sent_before_block_or_completion": rx_bytes,
        "measured_bytes_difference_rx_minus_bidir": (
            None if bidir_bytes is None or rx_bytes is None
            else rx_bytes - bidir_bytes),
        "bidir_egress_drop_delta": result["bidir_egress_drop_delta"],
        "rx_only_egress_drop_delta": result["rx_only_egress_drop_delta"],
        "bidir_stage_periodic_delta": result["bidir_stage_periodic_delta"],
        "rx_only_stage_periodic_delta": result[
            "rx_only_stage_periodic_delta"],
        "note": "raw measured client bytes only (application-accepted bytes "
                "before block or completion); this is NOT a projection or a "
                "fabricated gap; both runs are the same deterministic "
                "generator, thresholds untouched (shipped bundle read back "
                "before and after each attach, no --tau flag)",
    }
    return result


# ---------------------------------------------------------------------------
# R5 - problem-space perturbation + live MTD salt rotation (0 reloads)
# ---------------------------------------------------------------------------
def _window(lo, hi):
    """(packet window, stage-counter window) between two stats polls."""
    seen = P3B.delta(lo, hi, "pkts_seen")
    blocked = P3B.delta(lo, hi, "verdict_block")
    packets = {"pkts_seen": seen, "verdict_block": blocked,
               "block_rate": round(blocked / seen, 6) if seen else None}
    stages = {"stage_tier05": P3B.delta(lo, hi, "stage_tier05"),
              "stage_tier1": P3B.delta(lo, hi, "stage_tier1"),
              "stage_tier2_gbdt": P3B.delta(lo, hi, "stage_tier2_gbdt"),
              "stage_tier2_mlp": P3B.delta(lo, hi, "stage_tier2_mlp"),
              "tailcall_fail": P3B.delta(lo, hi, "tailcall_fail")}
    return packets, stages


def scenario5_perturbation_rotation(tb, shipped):
    result = {"scenario": "p42_r5_perturbation_rotation"}
    daemon = P3B.daemon_for()
    daemon.attach()
    try:
        fields_before = read_bundle_fields()
        assert_shipped_bundle(fields_before, shipped)
        before = daemon.poll_once()
        started = tb.start_client(
            "--mode", "keepalive", "--duration", "9.0", "--interval", "0.15",
            "--count", "0")
        time.sleep(0.4)
        static_w = tb.run_client(
            "--mode", "perturb", "--count", "24", "--payload", "128",
            "--interval", "0.01")
        static_after = daemon.poll_once()
        new_salt = daemon.rotate_salt()
        daemon.poll_once()
        rotated_w = tb.run_client(
            "--mode", "perturb", "--count", "24", "--payload", "128",
            "--interval", "0.01")
        rotated_after = daemon.poll_once()
        client = tb.wait_client(started, timeout=90)
        after = daemon.poll_once()
        fields_after = read_bundle_fields()
        assert_shipped_bundle(fields_after, shipped)
        attach_calls = daemon.attach_calls
        rotations = daemon.rotations
        salt_history = list(daemon.salt_history)
        warnings = list(daemon.warnings)
    finally:
        daemon.detach()
    static_pkt, static_stage = _window(before, static_after)
    rot_pkt, rot_stage = _window(static_after, rotated_after)
    result.update({
        "bundle_before": fields_before, "bundle_after": fields_after,
        "keepalive": client, "perturb_static": static_w,
        "perturb_rotated": rotated_w,
        "new_salt": "0x%08x" % new_salt,
        "salt_history": salt_history, "attach_calls": attach_calls,
        "reloads": max(0, attach_calls - 1), "rotations": rotations,
        "detach_ok": daemon.detach_ok,
        "daemon_errors": list(daemon.errors),
        "daemon_warnings": warnings,
        "perturbation": {
            "padding": "row payload 128 bytes + (i*37)%97 bytes",
            "timing_jitter": "0.01s sleep, doubled every third row",
            "chaff": "2 UDP datagrams per row to the server UDP port",
        },
        "static_window": {"packets": static_pkt, "stages": static_stage},
        "rotated_window": {"packets": rot_pkt, "stages": rot_stage},
    })
    result.update(_deltas(before, after))
    n_ok = int(client.get("requests_ok") or 0)
    n_fail = int(client.get("requests_failed") or 0)
    n_req = n_ok + n_fail
    budget = request_failure_budget(n_req)
    result["benign_keepalive_during_rotation"] = {
        "requests": n_req, "ok": n_ok, "failed": n_fail,
        "budget": budget,
        "request_failure_rate": round(n_fail / n_req, 4) if n_req else None,
    }
    assert client.get("error") is None, client
    assert client.get("connects") == 1, client
    assert client.get("reconnects") == 0, client
    assert n_req >= 6, client
    assert n_fail <= budget, result
    assert n_ok >= 0.75 * n_req, result
    assert static_w.get("error") is None, static_w
    assert rotated_w.get("error") is None, rotated_w
    assert attach_calls == 1, result
    assert rotations == 1 and result["reloads"] == 0, result
    assert fields_after["mtd_epoch_salt"] == new_salt, result
    for name in P4A.SHIPPED_FIELDS:
        assert fields_after[name] == shipped[name], result
    assert all(s.get("reload") in (None, False) for s in salt_history), result
    assert result["pkts_seen_delta"] >= 1, result
    assert result["stage_tier1_delta"] >= 1, result
    assert result["tailcall_fail_delta"] == 0, result
    # STRICT positive reachability at the real unpatched shipped point:
    # kernel Tier-1 routes on the exact 3-state leaf class, so ESCALATE
    # leaves tail-call the active Tier-2 GBDT-MTD engine (the shipped
    # default). Asserted PER WINDOW (static-salt and rotated-salt alike):
    # a scenario total > 0 with one dead window is a failure (4B-3 QA).
    assert result["stage_tier2_gbdt_delta"] > 0, (
        "Tier-2 GBDT-MTD never ran live at the shipped operating point "
        "(stage_tier2_gbdt_delta must be > 0 under exact-class "
        "ESCALATE routing): %s" % result)
    assert static_stage["stage_tier2_gbdt"] > 0, (
        "Tier-2 GBDT-MTD never ran in the static-salt window: %s" % result)
    assert rot_stage["stage_tier2_gbdt"] > 0, (
        "Tier-2 GBDT-MTD never ran in the rotated-salt window: %s"
        % result)
    assert static_stage["stage_tier2_mlp"] == 0 and \
        rot_stage["stage_tier2_mlp"] == 0, (
            "TinyMLP ran without an engine swap (cross-engine leak): %s"
            % result)
    # Kernel TC_ACT_SHOT counter aggregated across per-CPU stats entries
    # by og_v2_ctl stats: blocked flows in R5 still get server replies that
    # TC egress shoots, so the summed egress_drop must be a positive int.
    assert isinstance(result["egress_drop_delta"], int) and \
        result["egress_drop_delta"] > 0, (
            "og_v2_ctl stats egress_drop aggregation stayed zero despite "
            "blocked flows with TC egress replies: %s" % result)
    assert daemon.detach_ok is True, result
    assert not daemon.errors, daemon.errors
    return result


# ---------------------------------------------------------------------------
# R6 - live zero-reload engine swap GBDT-MTD <-> TinyMLP-int8
# ---------------------------------------------------------------------------
def scenario6_engine_swap(tb, shipped):
    result = {"scenario": "p42_r6_engine_swap"}
    daemon = P3B.daemon_for()
    daemon.attach()
    try:
        fields_before = read_bundle_fields()
        assert_shipped_bundle(fields_before, shipped)
        before = daemon.poll_once()
        c_gbdt1 = tb.run_client(
            "--mode", "perturb", "--count", "24", "--payload", "192",
            "--interval", "0.01")
        mid1 = daemon.poll_once()
        daemon.set_engine("mlp")
        daemon.poll_once()
        slot_after_mlp = read_bundle_fields()["tier2_active_slot"]
        c_mlp = tb.run_client(
            "--mode", "perturb", "--count", "24", "--payload", "192",
            "--interval", "0.01")
        mid2 = daemon.poll_once()
        daemon.set_engine("gbdt")
        daemon.poll_once()
        slot_back_gbdt = read_bundle_fields()["tier2_active_slot"]
        c_gbdt2 = tb.run_client(
            "--mode", "perturb", "--count", "24", "--payload", "192",
            "--interval", "0.01")
        after = daemon.poll_once()
        fields_after = read_bundle_fields()
        assert_shipped_bundle(fields_after, shipped)
        attach_calls = daemon.attach_calls
        swaps = daemon.engine_swaps
        engine_history = list(daemon.engine_history)
        warnings = list(daemon.warnings)
    finally:
        daemon.detach()
    result.update({
        "bundle_before": fields_before, "bundle_after": fields_after,
        "gbdt_window_1_client": c_gbdt1, "mlp_window_client": c_mlp,
        "gbdt_window_2_client": c_gbdt2,
        "gbdt_window_1_stages": {
            "stage_tier2_gbdt": P3B.delta(before, mid1, "stage_tier2_gbdt"),
            "stage_tier2_mlp": P3B.delta(before, mid1, "stage_tier2_mlp"),
        },
        "mlp_window_stages": {
            "stage_tier2_gbdt": P3B.delta(mid1, mid2, "stage_tier2_gbdt"),
            "stage_tier2_mlp": P3B.delta(mid1, mid2, "stage_tier2_mlp"),
        },
        "gbdt_window_2_stages": {
            "stage_tier2_gbdt": P3B.delta(mid2, after, "stage_tier2_gbdt"),
            "stage_tier2_mlp": P3B.delta(mid2, after, "stage_tier2_mlp"),
        },
        "attach_calls": attach_calls,
        "reloads": max(0, attach_calls - 1),
        "engine_swaps": swaps, "engine_history": engine_history,
        "detach_ok": daemon.detach_ok,
        "daemon_errors": list(daemon.errors),
        "daemon_warnings": warnings,
        "telemetry_honesty": "WSL2 veth generic-XDP + clsact TC telemetry; "
                             "functional stage counters only, no Mpps or "
                             "native-XDP claim",
        "slot_after_mlp_swap": slot_after_mlp,
        "slot_after_gbdt_swap_back": slot_back_gbdt,
    })
    result.update(_deltas(before, after))
    for label in ("gbdt_window_1_client", "mlp_window_client",
                  "gbdt_window_2_client"):
        assert result[label].get("error") is None, result[label]
    assert attach_calls == 1 and result["reloads"] == 0, result
    assert swaps == 2, result
    assert [e["engine"] for e in engine_history] == ["mlp", "gbdt"], result
    assert all(e.get("reload") in (None, False) for e in engine_history), \
        result
    assert result["pkts_seen_delta"] >= 1, result
    assert result["tailcall_fail_delta"] == 0, result
    # Live kernel evidence of the zero-reload swap: the pinned bundle's
    # active Tier-2 slot follows each rotate-salt --tier2 update.
    assert slot_after_mlp == OG_V2_SLOT_TIER2_TINYMLP, result
    assert slot_back_gbdt == OG_V2_SLOT_TIER2_GBDT_MTD, result
    assert fields_after["tier2_active_slot"] == \
        OG_V2_SLOT_TIER2_GBDT_MTD, result
    # STRICT positive reachability at the real unpatched shipped point:
    # under exact 3-state leaf-class routing both Tier-2 engines must
    # actually run live across the zero-reload swap (GBDT-MTD before /
    # after, TinyMLP-int8 in between). Zero counts are hard failures,
    # never warnings.
    assert result["stage_tier2_gbdt_delta"] > 0, (
        "Tier-2 GBDT-MTD never ran live at the shipped operating point "
        "(stage_tier2_gbdt_delta must be > 0 under exact-class "
        "ESCALATE routing): %s" % result)
    assert result["stage_tier2_mlp_delta"] > 0, (
        "Tier-2 TinyMLP-int8 never ran live after the zero-reload swap "
        "(stage_tier2_mlp_delta must be > 0): %s" % result)
    # Per-window strictness (4B-3 QA): each engine must run in its own
    # windows only - GBDT in windows 1+2, MLP in the middle window, with
    # zero cross-engine leakage in any window.
    w1, wm, w2 = (result["gbdt_window_1_stages"],
                  result["mlp_window_stages"], result["gbdt_window_2_stages"])
    assert w1["stage_tier2_gbdt"] > 0 and w1["stage_tier2_mlp"] == 0, (
        "GBDT window 1 wrong engine counts: %s" % result)
    assert wm["stage_tier2_mlp"] > 0 and wm["stage_tier2_gbdt"] == 0, (
        "MLP window wrong engine counts (swap not effective live): %s"
        % result)
    assert w2["stage_tier2_gbdt"] > 0 and w2["stage_tier2_mlp"] == 0, (
        "GBDT window 2 wrong engine counts: %s" % result)
    assert daemon.detach_ok is True, result
    assert not daemon.errors, daemon.errors
    return result


# ---------------------------------------------------------------------------
# R7 - teardown / zero-leak
# ---------------------------------------------------------------------------
def scenario7_teardown(teardown, results):
    out = {"scenario": "p42_r7_teardown"}
    out.update(teardown)
    per_scenario = {}
    for key in ("r1", "r2", "r3", "r4", "t4", "r5", "r6"):
        section = results.get(key) or {}
        vals = {k: v for k, v in section.items()
                if k.endswith("tailcall_fail_delta")}
        if vals:
            per_scenario[key] = vals
    out["tailcall_fail_by_scenario"] = per_scenario
    out["netns_names_after"] = P3B.NetnsTestbed.netns_names()
    out["bpffs_og_entries_after"] = P3B.NetnsTestbed._bpffs_og_entries()
    assert teardown.get("clean") is True, teardown
    assert teardown.get("netns_remaining") == [], teardown
    assert teardown.get("bpffs_files") == [], teardown
    assert teardown.get("bpffs_dirs") == [], teardown
    assert out["bpffs_og_entries_after"] == [], out["bpffs_og_entries_after"]
    # The zero-leak claim is og_v2-scoped (teardown itself checks
    # startswith("og_v2")); an unrelated host netns (docker, a parallel
    # suite) must not false-fail this gate. The raw list stays recorded.
    assert [n for n in out["netns_names_after"]
            if n.startswith("og_v2")] == [], out["netns_names_after"]
    for key, vals in per_scenario.items():
        for name, value in vals.items():
            assert value == 0, (key, name, value, results.get(key))
    return out


# ---------------------------------------------------------------------------
# the live test
# ---------------------------------------------------------------------------
def test_phase4b2_live_redteam():
    """R1-R7 on the real unpatched shipped v2 bundle."""
    P3B._preflight()
    shipped = shipped_defaults()
    require_shipped_defaults(shipped)
    assert set(shipped) == set(P4A.SHIPPED_FIELDS), shipped
    tier1_views = _tier1_clear_attack_views()
    # The R1 "genuine CLEAR_ATTACK-leaf benign collisions must be zero"
    # claim is only as strong as this snapshot: a missing/unparseable
    # specs file must fail loudly here, never silently skip the check.
    assert tier1_views is not None, (
        "cannot read the shipped tier1_eps05 views from %s; refusing to "
        "run the live suite without the CLEAR_ATTACK benign-collision "
        "evidence" % SPECS)
    _assert_tier1_clear_attack_benign_free(tier1_views)
    # Exact-class routing provenance: the exported sidecar must exist
    # and match the shipped specs views before any live scenario runs
    # (the R5/R6 strict-positive Tier-2 assertions key off this).
    leaf_class_provenance = _exported_leaf_class_provenance()
    work = Path(tempfile.mkdtemp(prefix="og_p4b2_netns_"))
    tb = RedTeamTestbed(work)
    results = {
        "shipped_thresholds": shipped,
        "shipped_thresholds_source": str(P4A.EXPORTED_H),
        "tier1_clear_attack_views": tier1_views,
        "tier1_leaf_class_provenance": leaf_class_provenance,
        "environment": {
            "platform": platform.platform(),
            "release": platform.release(),
            "python": platform.python_version(),
            "honesty": "Linux NetNS veth, generic XDP ingress + clsact TC "
                       "egress under WSL2; functional red-team/plumbing "
                       "suite only, no native-XDP, Mpps or latency claim "
                       "(project-memory Rules 7 and 9)",
        },
    }
    teardown = None
    completed = False
    failure = None
    try:
        tb.setup()
        results["r1"] = scenario1_benign_hard_negatives(
            tb, shipped, tier1_views)
        results["r2"] = scenario2_availability(tb, shipped)
        results["r3"] = scenario3_confidentiality(tb, shipped)
        results["r4"] = scenario4_portscan(tb, shipped)
        results["t4"] = scenario_table4_sustained_exfil(tb, shipped)
        results["r5"] = scenario5_perturbation_rotation(tb, shipped)
        results["r6"] = scenario6_engine_swap(tb, shipped)
        completed = True
    except BaseException as exc:  # noqa: BLE001 - record, then re-raise
        # A mid-suite failure must not lose minutes of per-scenario
        # evidence: the metrics write below still runs (partial results
        # plus this record), and only then is the failure re-raised.
        failure = exc
        results["exception"] = {"type": type(exc).__name__,
                                "message": str(exc)}
    finally:
        teardown = tb.teardown()
    try:
        results["r7"] = scenario7_teardown(teardown, results)
    except BaseException as exc:  # noqa: BLE001 - secondary; see below
        results["r7_error"] = {"type": type(exc).__name__,
                               "message": str(exc)}
        if failure is None:
            failure = exc
    metrics_env = os.environ.get("OG_PHASE4B2_METRICS_JSON")
    if metrics_env:
        metrics_path = Path(metrics_env)
    else:
        metrics_path = (Path(tempfile.gettempdir())
                        / ("og_phase4b2_live_redteam_%d.json" % os.getpid()))
    results["metrics_json_path"] = str(metrics_path)
    try:
        metrics_path.parent.mkdir(parents=True, exist_ok=True)
        metrics_path.write_text(
            json.dumps(results, indent=2, sort_keys=True), encoding="utf-8")
    except OSError as exc:
        results["metrics_write_error"] = "%s: %s" % (type(exc).__name__, exc)
    print(json.dumps(results, indent=2, sort_keys=True))
    if completed and teardown["clean"]:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print("kept testbed work dir for inspection: %s" % work)
    if failure is not None:
        raise failure
    return results


def test_phase4b2_provenance():
    """Shipped thresholds + exported leaf-class sidecar (no root).

    Asserts the ``og_exported_tier1_leaf_class`` sidecar exists in the
    shipped exported header with length 64 and values in {0,1,2}, that
    its CLEAR_ATTACK indices match the tier1_eps05 specs views
    leaf_class with zero benign collisions, and that its CLEAR_BENIGN
    set matches specs (exact 3-state routing, no gray band).
    """
    missing = [str(p) for p in (P4A.EXPORTED_H, SPECS) if not p.is_file()]
    if missing:
        P3B._skip("missing shipped artifacts: %s" % ", ".join(missing))
    shipped = shipped_defaults()
    require_shipped_defaults(shipped)
    assert set(shipped) == set(P4A.SHIPPED_FIELDS), shipped
    views = _tier1_clear_attack_views()
    assert views is not None, SPECS
    _assert_tier1_clear_attack_benign_free(views)
    provenance = _exported_leaf_class_provenance()
    assert provenance["declared_length"] == TIER1_LEAF_CLASS_LEN, provenance
    assert provenance["length"] == TIER1_LEAF_CLASS_LEN, provenance
    assert set(provenance["values"]) <= {0, 1, 2}, provenance
    assert provenance["clear_attack_indices"], provenance
    assert provenance["clear_attack_benign_collision_leaves"] == [], \
        provenance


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
