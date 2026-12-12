#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 5 victim telemetry collection + outcome oracle.

Read-only, caller-context note: ``collect_victim_telemetry`` ASSUMES the
calling process already runs inside the victim netns (``og_vic``); the
orchestrator wraps it with ``ip netns exec``.  The ``netns`` argument is
therefore recorded in the result only and is never used to enter a
namespace here.  Every collection step records its own failure and never
raises, so a missing log / unreachable status endpoint degrades to an
``error`` field instead of aborting a wave.

Formats matched to the on-disk sources (read, not executed, at authoring
time): ``testbed/nginx_victim.conf`` (status endpoint on 8080, combined
access log, error log under /tmp/og_testbed/nginx/), the stub_status body
(``Active connections: N`` / ``Reading: N Writing: N Waiting: N``),
``testbed/tls_c2_server.py`` c2_stats.json keys (``valid`` etc.), and the
``og-read-ringbuf`` consumer in ``data_plane/og_loader.c`` which emits
flat suspect-event dicts with keys src_ip/dst_ip/src_port/dst_port/proto
(ports host order, per ``og_flow_key`` in ``data_plane/og_common.h``).
Outcome-oracle events also accept the nested ``event["key"]`` form.
"""

import argparse
import json
import random
import re
import subprocess
import time
import urllib.request

_ACCESS_RE = re.compile(
    r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<port>\d+))?\s+-\s+\S+\s+"
    r"\[(?P<when>[^\]]+)\]\s+\"(?P<method>\S+)\s+(?P<path>\S+)"
    r"(?:\s+HTTP/(?P<ver>[\d.]+))?\"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)")
_LOOSE_RE = re.compile(
    r"^(?P<ip>\S+)\s+.*\"(?P<method>\S+)\s+(?P<path>\S+)"
    r"(?:\s+HTTP/[\d.]+)?\"\s+(?P<status>\d{3})\b")
_ACTIVE_RE = re.compile(r"Active connections:\s*(\d+)")
_RW_RE = re.compile(r"Reading:\s*(\d+)\s+Writing:\s*(\d+)\s+Waiting:\s*(\d+)")
_IPPORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$")


def _tail_lines(path, tail_lines):
    """Last ``tail_lines`` lines of ``path`` via seek-from-end chunked reads."""
    if tail_lines is None or int(tail_lines) <= 0:
        return []
    want = int(tail_lines)
    chunks = []
    newlines = 0
    with open(path, "rb") as fh:
        fh.seek(0, 2)
        pos = fh.tell()
        while pos > 0 and newlines <= want:
            step = min(8192, pos)
            pos -= step
            fh.seek(pos)
            chunk = fh.read(step)
            chunks.append(chunk)
            newlines += chunk.count(b"\n")
    data = b"".join(reversed(chunks))
    return data.decode("utf-8", errors="replace").splitlines()[-want:]


def _collect_nginx_status(status_url):
    try:
        with urllib.request.urlopen(status_url, timeout=3) as resp:
            text = resp.read().decode("utf-8", errors="replace")
    except Exception as exc:  # recorded, never raised
        return {"error": str(exc)}
    m_active = _ACTIVE_RE.search(text)
    m_rw = _RW_RE.search(text)
    if not m_active or not m_rw:
        return {"error": "unparseable nginx_status body"}
    return {"active": int(m_active.group(1)),
            "reading": int(m_rw.group(1)),
            "writing": int(m_rw.group(2)),
            "waiting": int(m_rw.group(3))}


def _bucket(status):
    if status == 200:
        return "200"
    if status == 408:
        return "408"
    if status == 499:
        return "499"
    if 500 <= status <= 599:
        return "5xx"
    return "other"


def _parse_access_line(line):
    m = _ACCESS_RE.match(line)
    if m:
        port = m.group("port")
        return {"src_ip": m.group("ip"),
                "src_port": int(port) if port else None,
                "status": int(m.group("status")),
                "path": m.group("path")}
    m = _LOOSE_RE.match(line)
    if not m:
        return None
    ip = m.group("ip")
    src_port = None
    mp = _IPPORT_RE.match(ip)
    if mp:
        ip, src_port = mp.group(1), int(mp.group(2))
    return {"src_ip": ip, "src_port": src_port,
            "status": int(m.group("status")), "path": m.group("path")}


def _collect_access(path, tail_lines):
    by_status = {"200": 0, "408": 0, "499": 0, "5xx": 0, "other": 0,
                 "total": 0}
    try:
        lines = _tail_lines(path, tail_lines)
    except Exception as exc:  # recorded, never raised
        return {"entries": [], "tuples": [], "by_status": by_status,
                "error": str(exc)}
    entries = []
    for line in lines:
        parsed = _parse_access_line(line)
        if parsed is None:
            continue
        entries.append(parsed)
        by_status[_bucket(parsed["status"])] += 1
        by_status["total"] += 1
    return {"entries": entries, "tuples": entries, "by_status": by_status}


def _collect_error_log(path, tail_lines):
    try:
        lines = _tail_lines(path, tail_lines)
    except Exception as exc:  # recorded, never raised
        return {"lines": 0, "timeout_lines": 0, "error": str(exc)}
    timeout_lines = 0
    for line in lines:
        if "408" in line or "timeout" in line.lower():
            timeout_lines += 1
    return {"lines": int(len(lines)), "timeout_lines": int(timeout_lines)}


def _collect_sockets():
    base = {"count": 0, "estab": 0, "syn_recv": 0, "close_wait": 0,
            "entries_sample": []}
    try:
        proc = subprocess.run(["ss", "-tan"], capture_output=True,
                              text=True, timeout=5)
    except Exception as exc:  # recorded, never raised
        base["error"] = str(exc)
        return base
    entries = []
    for line in (proc.stdout or "").splitlines():
        if not any(p in line for p in (":8080", ":8443", ":9443")):
            continue
        toks = line.split()
        state = toks[0] if toks else ""
        entries.append({"state": state,
                        "local": toks[3] if len(toks) > 3 else "",
                        "peer": toks[4] if len(toks) > 4 else ""})
    base.update({
        "count": int(len(entries)),
        "estab": int(sum(1 for e in entries if e["state"] == "ESTAB")),
        "syn_recv": int(sum(1 for e in entries if e["state"] == "SYN-RECV")),
        "close_wait": int(sum(1 for e in entries
                              if e["state"] == "CLOSE-WAIT")),
        "entries_sample": entries[:50]})
    return base


def _load_c2_stats(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def collect_victim_telemetry(netns="og_vic",
                             status_url="http://10.10.2.2:8080/nginx_status",
                             access_log="/tmp/og_testbed/nginx/access.log",
                             error_log="/tmp/og_testbed/nginx/error.log",
                             c2_stats_path="/tmp/og_testbed/c2_stats.json",
                             tail_lines=20000):
    """Collect victim signals; assumes caller is already inside ``netns``."""
    return {
        "netns": netns,
        "nginx_status": _collect_nginx_status(status_url),
        "access": _collect_access(access_log, tail_lines),
        "error_log": _collect_error_log(error_log, tail_lines),
        "sockets": _collect_sockets(),
        "c2_stats": _load_c2_stats(c2_stats_path),
        "collected_at": float(time.time()),
    }


def _event_get(event, name):
    if isinstance(event, dict):
        for nest in ("key", "flow_key"):
            sub = event.get(nest)
            if isinstance(sub, dict) and name in sub:
                return sub.get(name)
        return event.get(name)
    key = getattr(event, "key", None) or getattr(event, "flow_key", None)
    if key is not None:
        if isinstance(key, dict) and name in key:
            return key.get(name)
        if hasattr(key, name):
            return getattr(key, name)
    return getattr(event, name, None)


def _as_int(value):
    if value is None or value == "":
        return None
    try:
        return int(value)
    except Exception:
        try:
            return int(float(str(value)))
        except Exception:
            return None


def _as_ip(value):
    return None if value is None else str(value)


def _access_sets(telemetry):
    access = telemetry.get("access") if isinstance(telemetry, dict) else None
    if isinstance(access, list):
        entries = access
    elif isinstance(access, dict):
        entries = access.get("entries") or access.get("tuples") or []
    else:
        entries = []
    err_tuples, ok_tuples = set(), set()
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        ip = _as_ip(entry.get("src_ip"))
        status = _as_int(entry.get("status"))
        if ip is None or status is None:
            continue
        if status in (408, 499):
            err_tuples.add(ip)
        elif status == 200:
            ok_tuples.add(ip)
    return err_tuples, ok_tuples


def _c2_confirmed(telemetry, c2_delta):
    if c2_delta is not None:
        try:
            if float(c2_delta) > 0:
                return True
        except Exception:
            pass
    stats = telemetry.get("c2_stats") if isinstance(telemetry, dict) else None
    if isinstance(stats, dict):
        for key in ("valid_beacons", "delivered", "valid"):
            val = _as_int(stats.get(key))
            if val is not None and val > 0:
                return True
    return False


class OutcomeOracle:
    """Victim-ground-truth labeller for suspect events (rules a-e)."""

    @staticmethod
    def label_events(events, telemetry, noise_eta=0.0, confidence_gating=True,
                     rng=None, c2_delta=None, seed=42):
        telemetry = telemetry if isinstance(telemetry, dict) else {}
        st = telemetry.get("nginx_status")
        st = st if isinstance(st, dict) else {}
        active = _as_int(st.get("active", st.get("active_connections"))) or 0
        reading = _as_int(st.get("reading")) or 0
        saturated = active >= 40 or reading >= 20
        err_tuples, ok_tuples = _access_sets(telemetry)
        c2_ok = _c2_confirmed(telemetry, c2_delta)
        eta = float(noise_eta or 0.0)
        if rng is None:
            rng = random.Random(seed)
        labels = []
        counts = {"attack": 0, "benign": 0, "abstain": 0}
        noise_flips = 0
        for index, event in enumerate(list(events or [])):
            dst_port = _as_int(_event_get(event, "dst_port"))
            src_ip = _as_ip(_event_get(event, "src_ip"))
            label, confidence, reason = None, 0.0, None
            if dst_port == 9443 and c2_ok:
                label, confidence, reason = 1, 0.9, "c2_endpoint_confirmed"
            elif dst_port == 8080 and (saturated or src_ip in err_tuples):
                label, confidence = 1, 0.9
                reason = ("nginx_saturation" if saturated
                          else "client_408_499_burst")
            elif (dst_port in (8080, 8443) and not saturated
                    and src_ip is not None and src_ip in ok_tuples):
                label, confidence, reason = 0, 0.9, "http200_tuple"
            elif dst_port == 8443 and not saturated:
                label, confidence, reason = 0, 0.85, "tls_clean"
            if label is None:
                if confidence_gating:
                    label, confidence, reason = "ABSTAIN", 0.0, "ambiguous"
                else:
                    label = 1 if dst_port == 9443 else 0
                    confidence, reason = 0.5, "fallback_ungated"
            if label != "ABSTAIN" and eta > 0.0:
                try:
                    draw = float(rng.random())
                except TypeError:
                    draw = float(rng.random(1)[0])
                if draw < eta:
                    label = 0 if label == 1 else 1
                    reason = reason + "+noise_flip"
                    noise_flips += 1
            if label == 1:
                counts["attack"] += 1
            elif label == 0:
                counts["benign"] += 1
            else:
                counts["abstain"] += 1
            labels.append({"index": int(index), "label": label,
                           "confidence": float(confidence), "reason": reason})
        return {"labels": labels, "counts": counts,
                "noise_flips": int(noise_flips), "noise_eta": float(eta)}


def _main(argv=None):
    parser = argparse.ArgumentParser(
        description="Collect victim telemetry (assumes caller is already "
                    "inside the victim netns; --netns is recorded only).")
    parser.add_argument("--netns", default="og_vic")
    parser.add_argument("--out", default=None,
                        help="optional file to also write the JSON line to")
    args = parser.parse_args(argv)
    line = json.dumps(collect_victim_telemetry(netns=args.netns))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(line + "\n")
    print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())