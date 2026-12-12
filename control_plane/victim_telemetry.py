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
import os
import random
import re
import subprocess
import threading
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


def _read_lines_from_offset(path, offset):
    """(lines, bytes_read, offset_reset) reading path[offset:] to EOF.

    A file that shrank since offset was recorded (offset < 0 or beyond
    EOF) yields ([], 0, True) so callers record an offset reset instead of
    silently reading a middle slice of a replaced file.
    """
    off = int(offset)
    with open(path, "rb") as fh:
        fh.seek(0, 2)
        size = fh.tell()
        if off < 0 or off > size:
            return [], 0, True
        fh.seek(off)
        data = fh.read()
    return data.decode("utf-8", errors="replace").splitlines(), len(data), False


def _file_size(path):
    try:
        return int(os.path.getsize(path))
    except Exception:
        return 0


def _parse_access_lines(lines):
    """Parse access-log lines into entry dicts (same rules as the tail path)."""
    entries = []
    for line in lines or []:
        parsed = _parse_access_line(line)
        if parsed is not None:
            entries.append(parsed)
    return entries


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


def _collect_access(path, tail_lines, offset=None):
    by_status = {"200": 0, "408": 0, "499": 0, "5xx": 0, "other": 0,
                 "total": 0}
    if offset is not None:
        try:
            lines, bytes_read, offset_reset = _read_lines_from_offset(
                path, offset)
        except Exception as exc:  # recorded, never raised
            return {"entries": [], "tuples": [], "by_status": by_status,
                    "error": str(exc), "offset_used": offset,
                    "bytes_read": 0, "offset_reset": False}
        entries = _parse_access_lines(lines)
        for parsed in entries:
            by_status[_bucket(parsed["status"])] += 1
            by_status["total"] += 1
        return {"entries": entries, "tuples": entries,
                "by_status": by_status, "offset_used": offset,
                "bytes_read": int(bytes_read),
                "offset_end": (int(offset) + int(bytes_read)
                               if not offset_reset else _file_size(path)),
                "offset_reset": bool(offset_reset)}
    try:
        lines = _tail_lines(path, tail_lines)
    except Exception as exc:  # recorded, never raised
        return {"entries": [], "tuples": [], "by_status": by_status,
                "error": str(exc)}
    entries = _parse_access_lines(lines)
    for parsed in entries:
        by_status[_bucket(parsed["status"])] += 1
        by_status["total"] += 1
    return {"entries": entries, "tuples": entries, "by_status": by_status}


def _error_timeout_count(lines):
    timeout_lines = 0
    for line in lines or []:
        if "408" in line or "timeout" in line.lower():
            timeout_lines += 1
    return int(timeout_lines)


def _collect_error_log(path, tail_lines, offset=None):
    if offset is not None:
        try:
            lines, bytes_read, offset_reset = _read_lines_from_offset(
                path, offset)
        except Exception as exc:  # recorded, never raised
            return {"lines": 0, "timeout_lines": 0, "error": str(exc),
                    "offset_used": offset, "bytes_read": 0,
                    "offset_reset": False}
        return {"lines": int(len(lines)),
                "timeout_lines": _error_timeout_count(lines),
                "offset_used": offset, "bytes_read": int(bytes_read),
                "offset_end": (int(offset) + int(bytes_read)
                               if not offset_reset else _file_size(path)),
                "offset_reset": bool(offset_reset)}
    try:
        lines = _tail_lines(path, tail_lines)
    except Exception as exc:  # recorded, never raised
        return {"lines": 0, "timeout_lines": 0, "error": str(exc)}
    return {"lines": int(len(lines)),
            "timeout_lines": _error_timeout_count(lines)}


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


def _c2_valid_count(data):
    """Valid-beacon counter from c2_stats data: first present key wins.

    Keys are checked in the order valid_beacons, delivered, valid (the
    same order the outcome oracle uses); a present-but-zero key returns
    0 rather than falling through to a later key.
    """
    if not isinstance(data, dict):
        return 0
    for key in ("valid_beacons", "delivered", "valid"):
        if key in data:
            val = _as_int(data.get(key))
            return int(val) if val is not None else 0
    return 0


def collect_victim_telemetry(netns="og_vic",
                             status_url="http://10.10.2.2:8080/nginx_status",
                             access_log="/tmp/og_testbed/nginx/access.log",
                             error_log="/tmp/og_testbed/nginx/error.log",
                             c2_stats_path="/tmp/og_testbed/c2_stats.json",
                             tail_lines=20000, access_offset=None,
                             error_offset=None):
    """Collect victim signals; assumes caller is already inside ``netns``.

    When access_offset / error_offset is not None, the corresponding log
    is read from that byte offset to EOF instead of by tail lines, and
    the result records offset_used / bytes_read / offset_reset (True
    when the file shrank below the offset, yielding no lines).
    """
    return {
        "netns": netns,
        "nginx_status": _collect_nginx_status(status_url),
        "access": _collect_access(access_log, tail_lines,
                                  offset=access_offset),
        "error_log": _collect_error_log(error_log, tail_lines,
                                        offset=error_offset),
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


_BY_STATUS_KEYS = ("200", "408", "499", "5xx", "other", "total")


def _by_status_from_access(access):
    if isinstance(access, dict):
        bs = access.get("by_status")
        if isinstance(bs, dict):
            out = {}
            for key in _BY_STATUS_KEYS:
                val = _as_int(bs.get(key))
                out[key] = int(val) if val is not None else 0
            if "total" not in bs:
                out["total"] = sum(out[k] for k in _BY_STATUS_KEYS[:-1])
            return out
        entries = access.get("entries") or access.get("tuples") or []
    elif isinstance(access, list):
        entries = access
    else:
        entries = []
    out = {key: 0 for key in _BY_STATUS_KEYS}
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        status = _as_int(entry.get("status"))
        if status is None:
            continue
        out[_bucket(status)] += 1
        out["total"] += 1
    return out


class VictimTelemetrySampler:
    """Poll victim telemetry on a daemon thread and summarise a window.

    Default polling (sampler_fn is None) calls collect_victim_telemetry
    with advancing access/error offsets recorded at start, so each poll
    raw access counts are the delta since the previous poll; the sampler
    sums those deltas into cumulative window-since-start counts.

    sampler_fn contract (injected fakes in tests): a callable taking
    netns and returning a collect-shaped telemetry dict. Its access
    by_status counts are read as cumulative-window shaped (since sampler
    start): a non-decreasing sequence is taken at face value (final poll
    is the window), while a sequence that decreases is assumed to be
    per-poll deltas and is summed. Error/ok tuples are the union over
    polls of the src_ip values in each poll access entries/tuples
    (collect stores every parsed line in entries, aliased as tuples;
    the entries present per poll are what the union is built from).
    """

    def __init__(self, netns="og_vic", interval=0.75, sampler_fn=None,
                 access_log="/tmp/og_testbed/nginx/access.log",
                 error_log="/tmp/og_testbed/nginx/error.log",
                 c2_stats_path="/tmp/og_testbed/c2_stats.json"):
        self.netns = netns
        try:
            _interval = float(interval)
        except Exception:
            _interval = 0.75
        if not (_interval > 0) or _interval != _interval or _interval in (float("inf"), float("-inf")):
            _interval = 0.75
        self.interval = _interval
        self.sampler_fn = sampler_fn
        self.access_log = access_log
        self.error_log = error_log
        self.c2_stats_path = c2_stats_path
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread = None
        self.samples = []
        self._samples = self.samples
        self._poll_errors = []
        self._access_offset = 0
        self._error_offset = 0
        self._access_offset_start = 0
        self._error_offset_start = 0
        self._c2_baseline = None
        self._start_monotonic = None
        self._started = False
        self._stopped = False
        self._summary = None
        self._cum_by_status = {key: 0 for key in _BY_STATUS_KEYS}
        self._prev_raw_by_status = None
        self._fake_delta_mode = False
        self._error_tuples_set = set()
        self._ok_tuples_set = set()

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return self
        with self._lock:
            del self.samples[:]
            self._poll_errors = []
            self._cum_by_status = {key: 0 for key in _BY_STATUS_KEYS}
            self._prev_raw_by_status = None
            self._fake_delta_mode = False
            self._error_tuples_set = set()
            self._ok_tuples_set = set()
        self._stop_event.clear()
        self._access_offset = _file_size(self.access_log)
        self._error_offset = _file_size(self.error_log)
        self._access_offset_start = int(self._access_offset)
        self._error_offset_start = int(self._error_offset)
        c2_data = _load_c2_stats(self.c2_stats_path)
        self._c2_baseline = (_c2_valid_count(c2_data)
                             if isinstance(c2_data, dict) else None)
        self._start_monotonic = time.monotonic()
        self._started = True
        self._stopped = False
        self._summary = None
        thread = threading.Thread(target=self._run,
                                  name="victim-telemetry-sampler",
                                  daemon=True)
        self._thread = thread
        thread.start()
        return self

    def _run(self):
        while not self._stop_event.is_set():
            self._poll_once()
            if self._stop_event.wait(self.interval):
                break

    def _poll_once(self):
        try:
            if self.sampler_fn is not None:
                telemetry = self.sampler_fn(self.netns)
            else:
                telemetry = collect_victim_telemetry(
                    netns=self.netns, access_log=self.access_log,
                    error_log=self.error_log,
                    c2_stats_path=self.c2_stats_path,
                    access_offset=self._access_offset,
                    error_offset=self._error_offset)
                _acc = telemetry.get("access") if isinstance(telemetry, dict) else None
                _err = telemetry.get("error_log") if isinstance(telemetry, dict) else None
                self._access_offset = (int(_acc["offset_end"])
                                       if isinstance(_acc, dict)
                                       and isinstance(_acc.get("offset_end"), int)
                                       else _file_size(self.access_log))
                self._error_offset = (int(_err["offset_end"])
                                      if isinstance(_err, dict)
                                      and isinstance(_err.get("offset_end"), int)
                                      else _file_size(self.error_log))
        except Exception as exc:  # a failed poll never kills the loop
            with self._lock:
                self._poll_errors.append(str(exc))
            return None
        if not isinstance(telemetry, dict):
            telemetry = {}
        st_raw = telemetry.get("nginx_status")
        st_raw = st_raw if isinstance(st_raw, dict) else {}

        def _count(mapping, *names):
            for name in names:
                val = _as_int(mapping.get(name))
                if val is not None:
                    return int(val)
            return 0

        st = {"active": _count(st_raw, "active", "active_connections"),
              "reading": _count(st_raw, "reading"),
              "writing": _count(st_raw, "writing"),
              "waiting": _count(st_raw, "waiting")}
        sock_raw = telemetry.get("sockets")
        sock_raw = sock_raw if isinstance(sock_raw, dict) else {}
        socks = {"count": _count(sock_raw, "count"),
                 "estab": _count(sock_raw, "estab"),
                 "syn_recv": _count(sock_raw, "syn_recv"),
                 "close_wait": _count(sock_raw, "close_wait")}
        raw_by = _by_status_from_access(telemetry.get("access"))
        err_new, ok_new = _access_sets(telemetry)
        c2_stats = telemetry.get("c2_stats")
        c2_present = isinstance(c2_stats, dict)
        c2_valid = _c2_valid_count(c2_stats) if c2_present else 0
        if self._start_monotonic is not None:
            elapsed = float(time.monotonic() - self._start_monotonic)
        else:
            elapsed = 0.0
        with self._lock:
            if self.sampler_fn is None:
                for key in _BY_STATUS_KEYS:
                    self._cum_by_status[key] = int(
                        self._cum_by_status.get(key, 0)) + int(raw_by.get(key, 0))
            elif self._prev_raw_by_status is None:
                self._cum_by_status = dict(raw_by)
            elif (not self._fake_delta_mode and all(
                    int(raw_by.get(k, 0)) >= int(self._prev_raw_by_status.get(k, 0))
                    for k in _BY_STATUS_KEYS)):
                self._cum_by_status = dict(raw_by)
            else:
                self._fake_delta_mode = True
                for key in _BY_STATUS_KEYS:
                    self._cum_by_status[key] = int(
                        self._cum_by_status.get(key, 0)) + int(raw_by.get(key, 0))
            self._prev_raw_by_status = dict(raw_by)
            self._error_tuples_set.update(err_new)
            self._ok_tuples_set.update(ok_new)
            window_by = dict(self._cum_by_status)
            sample = {
                "t": elapsed,
                "nginx_status": dict(st),
                "active": st["active"], "reading": st["reading"],
                "writing": st["writing"], "waiting": st["waiting"],
                "sockets": dict(socks),
                "count": socks["count"], "estab": socks["estab"],
                "syn_recv": socks["syn_recv"],
                "close_wait": socks["close_wait"],
                "access": telemetry.get("access"),
                "access_by_status": dict(window_by),
                "by_status": dict(window_by),
                "access_by_status_raw": dict(raw_by),
                "error_tuples": sorted(err_new),
                "ok_tuples": sorted(ok_new),
                "c2_valid": int(c2_valid),
                "c2_stats_present": bool(c2_present),
                "c2_stats": c2_stats if c2_present else None,
            }
            self.samples.append(sample)
        return sample

    def _compute_summary(self):
        with self._lock:
            samples = list(self.samples)
            window_by = dict(self._cum_by_status)
            error_tuples = sorted(self._error_tuples_set)
            ok_tuples = sorted(self._ok_tuples_set)

        def _peak(field):
            vals = []
            for sample in samples:
                st = sample.get("nginx_status") if isinstance(sample, dict) else None
                if isinstance(st, dict) and field in st:
                    vals.append(int(st.get(field) or 0))
                elif isinstance(sample, dict) and field in sample:
                    vals.append(int(sample.get(field) or 0))
            return int(max(vals)) if vals else 0

        def _sock_peak(field):
            vals = []
            for sample in samples:
                socks = sample.get("sockets") if isinstance(sample, dict) else None
                if isinstance(socks, dict) and field in socks:
                    vals.append(int(socks.get(field) or 0))
                elif isinstance(sample, dict) and field in sample:
                    vals.append(int(sample.get(field) or 0))
            return int(max(vals)) if vals else 0

        if samples and samples[-1].get("c2_stats_present"):
            final_c2 = int(samples[-1].get("c2_valid") or 0)
        else:
            final_data = _load_c2_stats(self.c2_stats_path)
            final_c2 = (_c2_valid_count(final_data)
                        if isinstance(final_data, dict) else 0)
        baseline = self._c2_baseline
        if baseline is None:
            c2_delta = int(max(0, int(final_c2)))
        else:
            c2_delta = int(max(0, int(final_c2) - int(baseline)))
        if self._start_monotonic is not None:
            duration = float(max(0.0, time.monotonic() - self._start_monotonic))
        else:
            duration = 0.0
        if self._started:
            access_offset_end = _file_size(self.access_log)
        else:
            access_offset_end = int(self._access_offset_start)
        return {
            "samples": int(len(samples)),
            "duration_s": float(duration),
            "peak_active": _peak("active"),
            "peak_reading": _peak("reading"),
            "peak_writing": _peak("writing"),
            "peak_waiting": _peak("waiting"),
            "window_408": int(window_by.get("408", 0)),
            "window_499": int(window_by.get("499", 0)),
            "window_5xx": int(window_by.get("5xx", 0)),
            "window_200": int(window_by.get("200", 0)),
            "window_total": int(window_by.get("total", 0)),
            "window_c2_delta": int(c2_delta),
            "window_estab_peak": _sock_peak("estab"),
            "window_syn_recv_peak": _sock_peak("syn_recv"),
            "window_close_wait_peak": _sock_peak("close_wait"),
            "error_tuples": error_tuples,
            "ok_tuples": ok_tuples,
            "access_offset_start": int(self._access_offset_start),
            "access_offset_end": int(access_offset_end),
            "c2_baseline": baseline,
        }

    def stop(self):
        self._stop_event.set()
        thread = self._thread
        alive = False
        if thread is not None and thread.is_alive():
            try:
                timeout = float(self.interval) + 5.0
            except Exception:
                timeout = 5.75
            thread.join(timeout=timeout)
            alive = thread.is_alive()
        if self._started and not self._stopped and not alive:
            self._poll_once()
        self._stopped = True
        self._summary = self._compute_summary()
        return self._summary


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
        window = telemetry.get("window")
        window = window if isinstance(window, dict) else {}
        for src in (window, telemetry):
            if isinstance(src, dict):
                if (_as_int(src.get("peak_active")) or 0) >= 40 or (
                        _as_int(src.get("peak_reading")) or 0) >= 20:
                    saturated = True
        err_tuples, ok_tuples = _access_sets(telemetry)
        for src in (window, telemetry):
            if isinstance(src, dict):
                for key, target in (("error_tuples", err_tuples),
                                    ("ok_tuples", ok_tuples)):
                    vals = src.get(key)
                    if isinstance(vals, (list, tuple, set, frozenset)):
                        for ip in vals:
                            ip_str = _as_ip(ip)
                            if ip_str is not None:
                                target.add(ip_str)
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