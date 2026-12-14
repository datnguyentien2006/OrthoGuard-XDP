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
Outcome-oracle events also accept the nested event["key"] form.

Forensic labelling (Phase 7D-2): ForensicLogTailer tails the nginx
og_forensic pipe log from an exact byte-offset window start, and
OutcomeOracle labels ringbuf events by EXACT (src_ip, src_port,
server_port) forensic tuple match (plus an optional NDR triage feed
keyed by exact (src_ip, src_port) for events with no forensic
match).  There is no port-based inference and no global
saturation/C2-confirmation input to labelling; legacy telemetry-dict
callers of OutcomeOracle keep working with those inputs ignored
(access entries are normalised as forensic outcomes).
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


def _safe_int(value, default=0):
    try:
        return int(value)
    except Exception:
        try:
            return int(float(str(value).strip()))
        except Exception:
            return int(default)


def _safe_float(value, default=0.0):
    try:
        return float(value)
    except Exception:
        try:
            return float(str(value).strip())
        except Exception:
            return float(default)


def _parse_access_line(line):
    """Parse one access-log line.

    The og_forensic pipe format (11 fields, $time_iso8601 first: ts,
    remote_addr, remote_port, server_port, status, request_time,
    request_length, bytes_sent, server_protocol, host, request_uri)
    is parsed when the line carries at least 10 pipe separators;
    otherwise the legacy combined/NCSA regex path is used unchanged.
    Pipe records expose the canonical og_forensic names plus
    src_ip/src_port/dst_port/path/uri aliases.  Malformed numeric
    pipe fields default to 0; a pipe line with a field count other
    than 11 returns None.
    """
    if line is None:
        return None
    if isinstance(line, bytes):
        line = line.decode("utf-8", errors="replace")
    text = str(line).rstrip("\r\n")
    if text.count("|") >= 10:
        parts = text.split("|")
        if len(parts) > 11:
            parts = parts[:10] + ["|".join(parts[10:])]
        if len(parts) != 11:
            return None
        f = [p.strip() for p in parts]
        uri = f[10]
        return {"ts_iso": f[0], "time_iso8601": f[0],
                "remote_addr": f[1], "src_ip": f[1],
                "remote_port": _safe_int(f[2], 0),
                "src_port": _safe_int(f[2], 0),
                "server_port": _safe_int(f[3], 0),
                "dst_port": _safe_int(f[3], 0),
                "status": _safe_int(f[4], 0),
                "request_time": _safe_float(f[5], 0.0),
                "request_length": _safe_int(f[6], 0),
                "bytes_sent": _safe_int(f[7], 0),
                "server_protocol": f[8], "host": f[9],
                "request_uri": uri, "path": uri, "uri": uri}
    m = _ACCESS_RE.match(text)
    if m:
        port = m.group("port")
        return {"src_ip": m.group("ip"),
                "src_port": int(port) if port else None,
                "status": int(m.group("status")),
                "path": m.group("path")}
    m = _LOOSE_RE.match(text)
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


def _as_float(value, default=None):
    if value is None or value == "":
        return default
    try:
        return float(value)
    except Exception:
        return default


def _event_first(event, names):
    """First non-empty _event_get value among names, else None."""
    for name in names:
        val = _event_get(event, name)
        if val is not None and val != "":
            return val
    return None


def _as_ip(value):
    return None if value is None else str(value)


def _tuple_sort_key(key):
    try:
        ip, sport, server_port = key
    except Exception:
        return (str(key), -1, -1)
    return ("" if ip is None else str(ip),
            -1 if sport is None else _safe_int(sport, -1),
            -1 if server_port is None else _safe_int(server_port, -1))


def _outcome_to_dict(outcome):
    if isinstance(outcome, dict):
        return dict(outcome)
    if hasattr(outcome, "_asdict"):
        try:
            return dict(outcome._asdict())
        except Exception:
            pass
    if hasattr(outcome, "__dict__"):
        try:
            return dict(vars(outcome))
        except Exception:
            pass
    return {}


def _entry_tuple_key(entry):
    """(src_ip, src_port, server_port) for an outcome/entry dict.

    Missing pieces are None (never inferred): ip from
    remote_addr/src_ip/ip, port from remote_port/src_port/sport,
    server port from server_port/dst_port.
    """
    if not isinstance(entry, dict):
        entry = _outcome_to_dict(entry)
    ip = None
    for name in ("remote_addr", "src_ip", "ip"):
        if entry.get(name) is not None:
            ip = str(entry.get(name))
            break
    sport = None
    for name in ("remote_port", "src_port", "sport"):
        if entry.get(name) is not None:
            sport = _as_int(entry.get(name))
            break
    server_port = None
    for name in ("server_port", "dst_port"):
        if entry.get(name) is not None:
            server_port = _as_int(entry.get(name))
            break
    return ip, sport, server_port


def _entries_from_source(source):
    """Entry/outcome dicts from a telemetry dict, list, or tailer."""
    if source is None:
        return []
    if isinstance(source, dict):
        access = source.get("access")
        if isinstance(access, dict):
            entries = access.get("entries") or access.get("tuples") or []
        elif isinstance(access, (list, tuple)):
            entries = access
        else:
            entries = source.get("entries") or source.get("tuples") or []
        return list(entries or [])
    if isinstance(source, (list, tuple, set, frozenset)):
        return list(source)
    snap_fn = getattr(source, "snapshot", None) or getattr(
        source, "outcomes_by_tuple", None)
    if callable(snap_fn):
        try:
            snap = snap_fn()
        except Exception:
            snap = None
        if isinstance(snap, dict):
            out = []
            for vals in snap.values():
                if isinstance(vals, (list, tuple)):
                    out.extend(vals)
                elif vals is not None:
                    out.append(vals)
            return out
    for attr in ("records", "_records"):
        vals = getattr(source, attr, None)
        if isinstance(vals, (list, tuple)):
            return list(vals)
    return []


def _access_sets(telemetry):
    """(err_tuples, ok_tuples) keyed by exact (src_ip, src_port, server_port).

    Replaces the former IP-only sets: each key is the exact
    (src_ip, src_port, server_port) tuple (missing ports None) of an
    access entry in a telemetry dict (or a bare entry list / tailer,
    via _entries_from_source).  Status 408/499 keys go to
    err_tuples, status 200 keys to ok_tuples.  The only caller is
    VictimTelemetrySampler in this module.
    """
    err_tuples, ok_tuples = set(), set()
    for entry in _entries_from_source(telemetry):
        if not isinstance(entry, dict):
            entry = _outcome_to_dict(entry)
            if not entry:
                continue
        ip, sport, server_port = _entry_tuple_key(entry)
        status = _as_int(entry.get("status"))
        if ip is None or status is None:
            continue
        key = (ip, sport, server_port)
        if status in (408, 499):
            err_tuples.add(key)
        elif status == 200:
            ok_tuples.add(key)
    return err_tuples, ok_tuples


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
    polls of exact (src_ip, src_port, server_port) keys from each
    poll access entries/tuples (collect stores every parsed line
    in entries, aliased as tuples; the entries present per poll
    are what the union is built from).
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
                "error_tuples": sorted(err_new, key=_tuple_sort_key),
                "ok_tuples": sorted(ok_new, key=_tuple_sort_key),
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
            error_tuples = sorted(self._error_tuples_set,
                                  key=_tuple_sort_key)
            ok_tuples = sorted(self._ok_tuples_set,
                                  key=_tuple_sort_key)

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


class ForensicLogTailer:
    """Incremental tailer for the nginx og_forensic access log.

    Byte offset is tracked across poll() calls; only complete
    (newline-terminated) lines are consumed, so a partially written
    final line is left for the next poll.  start_at_eof() /
    reset_to_eof() set the offset to the current file size and
    clear the accumulated index and window counters (window start,
    zero leakage from before the window).  If the file shrinks below
    the offset (truncation/rotation) the offset resets to 0 and the
    file is re-read from the start; already indexed records are
    kept.  Malformed lines are skipped and counted in
    malformed_count.  Records are indexed by exact
    (remote_addr, remote_port, server_port) tuple to a list of
    outcomes (all kept); outcome_for(src, sport, server_port)
    returns the list for that exact tuple.
    """

    def __init__(self, path):
        self.path = path
        self._offset = 0
        self._lock = threading.RLock()
        self.malformed_count = 0
        self.last_error = None
        self._records = []
        self._by_tuple = {}
        self._counts = {"http_200_count": 0, "http_408_499_count": 0,
                        "http_5xx_count": 0}
        self.poll_count = 0

    @property
    def offset(self):
        return int(self._offset)

    @offset.setter
    def offset(self, value):
        try:
            self._offset = max(0, int(value))
        except Exception:
            self._offset = 0

    @property
    def records(self):
        with self._lock:
            return list(self._records)

    @property
    def index(self):
        return self.snapshot()

    @property
    def _outcomes(self):
        return self.snapshot()

    @property
    def malformed_lines(self):
        return int(self.malformed_count)

    def start_at_eof(self):
        """Offset to current EOF; clear index/window (zero leakage)."""
        with self._lock:
            self._offset = _file_size(self.path)
            self._records = []
            self._by_tuple = {}
            self._counts = {"http_200_count": 0,
                            "http_408_499_count": 0, "http_5xx_count": 0}
            self.malformed_count = 0
            self.last_error = None
        return self

    def reset_to_eof(self):
        """Alias of start_at_eof: a fresh window from current EOF."""
        return self.start_at_eof()

    def reset(self):
        return self.start_at_eof()

    def poll(self):
        """Read new complete lines since offset; return new records.

        Handles truncation: file size below the tracked offset
        resets the offset to 0 before reading.  A trailing partial
        line (no newline yet) is not consumed.
        """
        new_records = []
        with self._lock:
            try:
                size = int(os.path.getsize(self.path))
            except Exception as exc:
                self.last_error = str(exc)
                return []
            if size < self._offset:
                self._offset = 0
            if size <= self._offset:
                return []
            try:
                with open(self.path, "rb") as fh:
                    fh.seek(self._offset)
                    data = fh.read()
            except Exception as exc:
                self.last_error = str(exc)
                return []
            last_nl = data.rfind(b"\n")
            if last_nl < 0:
                return []
            chunk = data[:last_nl + 1]
            self._offset += len(chunk)
            self.poll_count += 1
            text = chunk.decode("utf-8", errors="replace")
            for raw in text.splitlines():
                if not raw.strip():
                    continue
                parsed = _parse_access_line(raw)
                if parsed is None:
                    self.malformed_count += 1
                    continue
                new_records.append(parsed)
                self._records.append(parsed)
                self._by_tuple.setdefault(
                    _entry_tuple_key(parsed), []).append(parsed)
                status = _as_int(parsed.get("status"))
                if status == 200:
                    self._counts["http_200_count"] += 1
                elif status in (408, 499):
                    self._counts["http_408_499_count"] += 1
                elif status is not None and 500 <= status <= 599:
                    self._counts["http_5xx_count"] += 1
            if new_records:
                self.last_error = None
        return new_records

    def outcome_for(self, src_ip, src_port, server_port=None):
        """Outcomes for an exact tuple (fresh lines polled first).

        With server_port omitted, outcomes for (src_ip, src_port)
        on any server port are returned.  [] when nothing matches.
        """
        try:
            self.poll()
        except Exception:
            pass
        ip = None if src_ip is None else str(src_ip)
        sport = _as_int(src_port)
        with self._lock:
            if server_port is not None:
                key = (ip, sport, _as_int(server_port))
                return list(self._by_tuple.get(key, []))
            out = []
            for key, vals in self._by_tuple.items():
                if key[0] == ip and key[1] == sport:
                    out.extend(vals)
            return out

    def snapshot(self):
        """Copy of the per-tuple map {(src, sport, server): [outcomes]}."""
        try:
            self.poll()
        except Exception:
            pass
        with self._lock:
            return {k: list(v) for k, v in self._by_tuple.items()}

    def outcomes_by_tuple(self):
        return self.snapshot()

    def by_tuple(self):
        return self.snapshot()

    def tuple_map(self):
        return self.snapshot()

    def per_tuple_snapshot(self):
        return self.snapshot()

    def window_deltas(self):
        """Status counts since the last start/reset (fresh poll first):

        http_200_count, http_408_499_count, http_5xx_count (for
        circuit-breaker reuse), plus malformed_count.
        """
        try:
            self.poll()
        except Exception:
            pass
        with self._lock:
            out = dict(self._counts)
            out["malformed_count"] = int(self.malformed_count)
            return out

    def window_counts(self):
        return self.window_deltas()


def _outcome_field(outcome, names, default=None):
    for name in names:
        val = outcome.get(name) if isinstance(outcome, dict) else None
        if val is not None and val != "":
            return val
    return default


def _normalize_key(key):
    """Mapping key -> (ip, sport|None, server_port|None), or None."""
    if isinstance(key, (list, tuple)):
        if len(key) >= 3:
            return (None if key[0] is None else str(key[0]),
                    _as_int(key[1]), _as_int(key[2]))
        if len(key) == 2:
            return (None if key[0] is None else str(key[0]),
                    _as_int(key[1]), None)
        if len(key) == 1:
            return (None if key[0] is None else str(key[0]), None, None)
        return None
    if isinstance(key, str):
        parts = [p.strip() for p in key.strip().split(":")]
        if len(parts) == 2 and parts[0]:
            return parts[0], _as_int(parts[1]), None
        if len(parts) >= 3 and parts[0]:
            return parts[0], _as_int(parts[1]), _as_int(parts[2])
    return None


def _normalize_forensic_outcomes(source):
    """Normalise forensic input to (by_exact, by_pair) outcome maps.

    Accepted forms: a ForensicLogTailer (polled fresh, then its
    per-tuple snapshot is used), a dict {(src_ip, src_port,
    server_port): [outcome, ...]} (2-tuple or "ip:port" keys lack a
    server port), a list of outcome dicts/objects, or a legacy
    telemetry dict whose access entries are used as outcomes (all
    other telemetry keys, including window IP lists, are ignored).
    Outcomes that carry no server port go to by_pair only, so the
    pair fallback never overrides an exact-tuple miss on port.
    """
    by_exact = {}
    by_pair = {}

    def add(outcome):
        if not isinstance(outcome, dict):
            outcome = _outcome_to_dict(outcome)
        if not outcome:
            return
        ip, sport, server = _entry_tuple_key(outcome)
        if ip is None:
            return
        by_exact.setdefault((ip, sport, server), []).append(outcome)
        if server is None:
            by_pair.setdefault((ip, sport), []).append(outcome)

    def add_all(outcomes):
        for oc in outcomes or []:
            add(oc)

    def add_mapping(mapping):
        for key, val in mapping.items():
            kk = _normalize_key(key)
            vals = (list(val) if isinstance(
                val, (list, tuple, set, frozenset)) else [val])
            for oc in vals:
                if not isinstance(oc, dict):
                    oc = _outcome_to_dict(oc)
                merged = dict(oc)
                if kk is not None:
                    kip, ksport, kserver = kk
                    cip, csport, cserver = _entry_tuple_key(merged)
                    if cip is None and kip is not None:
                        merged.setdefault("src_ip", kip)
                        merged.setdefault("remote_addr", kip)
                    if csport is None and ksport is not None:
                        merged.setdefault("src_port", ksport)
                        merged.setdefault("remote_port", ksport)
                    if cserver is None and kserver is not None:
                        merged.setdefault("server_port", kserver)
                        merged.setdefault("dst_port", kserver)
                add(merged)

    def visit(src):
        if src is None:
            return
        if isinstance(src, ForensicLogTailer):
            try:
                src.poll()
            except Exception:
                pass
            add_mapping(src.snapshot())
            return
        if isinstance(src, dict):
            handled = False
            for name in ("forensic_outcomes", "forensic", "outcomes"):
                if src.get(name) is not None:
                    visit(src.get(name))
                    handled = True
            entries = _entries_from_source(src)
            if entries:
                add_all(entries)
                handled = True
            if handled:
                return
            if (any(k in src for k in ("status", "remote_addr", "src_ip"))
                    and _entry_tuple_key(src)[0] is not None):
                add(src)
                return
            add_mapping(src)
            return
        if isinstance(src, (list, tuple, set, frozenset)):
            add_all(list(src))
            return
        if (callable(getattr(src, "outcome_for", None))
                or callable(getattr(src, "snapshot", None))
                or callable(getattr(src, "outcomes_by_tuple", None))):
            try:
                poll_fn = getattr(src, "poll", None)
                if callable(poll_fn):
                    poll_fn()
            except Exception:
                pass
            snap = None
            for meth in ("snapshot", "outcomes_by_tuple", "by_tuple",
                         "tuple_map"):
                fn = getattr(src, meth, None)
                if callable(fn):
                    try:
                        snap = fn()
                    except Exception:
                        snap = None
                    if isinstance(snap, dict):
                        break
            if isinstance(snap, dict):
                add_mapping(snap)
                return
            add_all(_entries_from_source(src))
            return
        add_all(_entries_from_source(src))

    visit(source)
    return by_exact, by_pair


def _ndr_entry_fields(entry):
    if isinstance(entry, bool):
        raw = {}
    elif isinstance(entry, (int, float)):
        raw = {"label": entry}
    elif isinstance(entry, dict):
        raw = dict(entry)
    else:
        raw = _outcome_to_dict(entry)
    label = None
    for name in ("label", "y", "verdict", "class"):
        if raw.get(name) is not None:
            label = _as_int(raw.get(name))
            break
    conf_present = False
    conf = None
    for name in ("confidence", "conf", "score"):
        if raw.get(name) is not None:
            val = _as_float(raw.get(name))
            if val is not None:
                conf_present = True
                conf = float(val)
            break
    policy = None
    for name in ("action_policy", "policy"):
        if raw.get(name):
            policy = str(raw.get(name))
            break
    ip = None
    for name in ("src_ip", "remote_addr", "ip"):
        if raw.get(name) is not None:
            ip = str(raw.get(name))
            break
    sport = None
    for name in ("src_port", "remote_port", "sport"):
        if raw.get(name) is not None:
            sport = _as_int(raw.get(name))
            break
    return {"src_ip": ip, "src_port": sport, "label": label,
            "conf_present": bool(conf_present), "conf": conf,
            "action_policy": policy}


def _normalize_ndr_feed(feed):
    """Normalise an NDR triage feed to {(src_ip, src_port): fields}.

    Accepted forms: a list of {src_ip, src_port, label, ...} dicts,
    a dict {(src_ip, src_port): entry-or-label}, "ip:port" string
    keys, a single-entry dict, or {ip: [entries]}.  Entries without
    a 0/1 label are dropped.
    """
    out = {}
    if feed is None:
        return out

    def store(ip, sport, entry):
        fields = _ndr_entry_fields(entry)
        use_ip = fields["src_ip"] if fields["src_ip"] is not None else ip
        use_sport = (fields["src_port"]
                     if fields["src_port"] is not None else sport)
        if use_ip is None or fields["label"] not in (0, 1):
            return
        out[(str(use_ip), use_sport)] = fields

    if isinstance(feed, dict):
        if (any(k in feed for k in ("src_ip", "remote_addr"))
                and any(k in feed for k in ("label", "y"))):
            fields = _ndr_entry_fields(feed)
            store(fields["src_ip"], fields["src_port"], feed)
            return out
        for key, val in feed.items():
            kk = _normalize_key(key)
            ip = kk[0] if kk else None
            sport = kk[1] if kk else None
            if isinstance(val, (list, tuple, set, frozenset)):
                items = list(val)
                if items and all(
                        isinstance(x, dict) or hasattr(x, "__dict__")
                        for x in items):
                    for entry in items:
                        store(ip, sport, entry)
                    continue
            store(ip, sport, val)
        return out
    if isinstance(feed, (list, tuple, set, frozenset)):
        for entry in feed:
            store(None, None, entry)
        return out
    for entry in _entries_from_source(feed):
        store(None, None, entry)
    return out


class OutcomeOracle:
    """Victim-ground-truth labeller by exact forensic tuple.

    Legacy callers passing a telemetry dict as the second argument
    (optionally with a c2_delta keyword) keep working: access
    entries in that dict are normalised as forensic outcomes and
    every other legacy input is accepted (via **kwargs / dict keys)
    and ignored.  There is no port-based inference and no global
    saturation or C2-confirmation input to labelling.
    """

    @staticmethod
    def label_events(ringbuf_events=None, forensic_outcomes=None,
                     ndr_triage_feed=None, noise_eta=0.0,
                     confidence_gating=True, rng=None, seed=42, **kwargs):
        """Label ringbuf events; return the legacy result shape.

        Returns {"labels": [{"index", "label", "confidence",
        "reason", "action_policy"}], "counts": {"attack", "benign",
        "abstain"}, "noise_flips", "noise_eta"} with label 1
        (attack), 0 (benign) or "ABSTAIN".

        Rules, per event with exact key (src_ip, src_port, dst_port):

        - attack, conf 0.90: a matching forensic outcome with
          status 408/499, request_time >= 5.0, and (request_length
          < 512 or ("/assets/large" in request_uri and
          bytes_sent < 200000 and request_time >= 5.0)).
        - benign, conf 0.90: a matching outcome with status 200 and
          (request_time < 3.0 or request_uri startswith "/sse" or
          "/upload" in request_uri).  A flash-crowd 200 under
          saturation is still benign: no global saturation input
          exists here at all.
        - NDR triage (only when there is NO forensic match): an
          exact (src_ip, src_port) feed entry supplies the label
          with conf 0.90 when the feed entry carries a confidence
          (confidence/conf/score) else 0.85; the record carries
          action_policy from the feed entry, defaulting to
          "SOFT_RATE_LIMIT" for attack labels.  No feed entry ->
          ABSTAIN whatever dst_port is.
        - ABSTAIN otherwise (gated): no exact match, a 408/499 with
          request_time < 5.0 only, or any other ambiguous outcome
          (e.g. 200 with request_time >= 3 and no /sse or /upload).
        - Ungated (confidence_gating=False): the benign-default
          fallback label 0, conf 0.5, reason "fallback_ungated"
          (never a port-based attack).

        noise_eta flips non-ABSTAIN labels with probability eta
        (one rng draw per accepted label, in event order) after
        forensic/NDR labelling, using rng or random.Random(seed).

        Back-compat: the old events/telemetry keyword names, a
        float third positional (old noise_eta), and legacy kwargs
        such as c2_delta are accepted; c2_delta and any other
        legacy kwarg are ignored by design.
        """
        if ringbuf_events is None and kwargs.get("events") is not None:
            ringbuf_events = kwargs.pop("events")
        if forensic_outcomes is None:
            for alias in ("telemetry", "telemetry_dict", "forensic",
                          "outcomes", "tailer", "forensic_log"):
                if kwargs.get(alias) is not None:
                    forensic_outcomes = kwargs.pop(alias)
                    break
        if ndr_triage_feed is None:
            for alias in ("ndr_feed", "triage_feed", "ndr", "feed"):
                if kwargs.get(alias) is not None:
                    ndr_triage_feed = kwargs.pop(alias)
                    break
        kwargs.pop("c2_delta", None)
        if isinstance(ndr_triage_feed, bool):
            ndr_triage_feed = None
        elif isinstance(ndr_triage_feed, (int, float)):
            noise_eta = float(ndr_triage_feed)
            ndr_triage_feed = None
        try:
            eta = float(noise_eta or 0.0)
        except Exception:
            eta = 0.0
        if rng is None:
            rng = random.Random(seed)
        by_exact, by_pair = _normalize_forensic_outcomes(forensic_outcomes)
        ndr_map = _normalize_ndr_feed(ndr_triage_feed)
        labels = []
        counts = {"attack": 0, "benign": 0, "abstain": 0}
        noise_flips = 0
        for index, event in enumerate(list(ringbuf_events or [])):
            src_ip_raw = _event_first(
                event, ("src_ip", "remote_addr", "ip"))
            src_ip = None if src_ip_raw is None else str(src_ip_raw)
            src_port = _as_int(_event_first(
                event, ("src_port", "remote_port", "sport")))
            dst_port = _as_int(_event_first(
                event, ("dst_port", "server_port")))
            outcomes = []
            if src_ip is not None and src_port is not None:
                if dst_port is not None:
                    outcomes = list(
                        by_exact.get((src_ip, src_port, dst_port), []))
                    if not outcomes:
                        outcomes = list(by_pair.get((src_ip, src_port), []))
                else:
                    outcomes = list(by_pair.get((src_ip, src_port), []))
            label, confidence, reason = None, 0.0, None
            action_policy = None
            if outcomes:
                attack = False
                benign = False
                for oc in outcomes:
                    if not isinstance(oc, dict):
                        oc = _outcome_to_dict(oc)
                    status = _as_int(_outcome_field(oc, ("status",)))
                    req_time = _as_float(_outcome_field(
                        oc, ("request_time", "request_time_float")), 0.0)
                    req_len_val = _as_int(_outcome_field(
                        oc, ("request_length",)))
                    req_len = 0 if req_len_val is None else req_len_val
                    bytes_val = _as_int(_outcome_field(
                        oc, ("bytes_sent",)))
                    bytes_sent = 0 if bytes_val is None else bytes_val
                    uri = str(_outcome_field(
                        oc, ("request_uri", "uri", "path",
                             "request_path"), "") or "")
                    if (status in (408, 499) and req_time >= 5.0
                            and (req_len < 512
                                 or ("/assets/large" in uri
                                     and bytes_sent < 200000
                                     and req_time >= 5.0))):
                        attack = True
                        break
                    if status == 200 and (
                            req_time < 3.0 or uri.startswith("/sse")
                            or "/upload" in uri):
                        benign = True
                if attack:
                    label, confidence, reason = (
                        1, 0.9, "forensic_408_499_slow")
                elif benign:
                    label, confidence, reason = (
                        0, 0.9, "forensic_200")
            if label is None and not outcomes:
                ndr_entry = (ndr_map.get((src_ip, src_port))
                             if src_ip is not None else None)
                if ndr_entry is not None:
                    nlabel = ndr_entry.get("label")
                    if nlabel in (0, 1):
                        label = int(nlabel)
                        confidence = (0.90 if ndr_entry.get("conf_present")
                                      else 0.85)
                        reason = "ndr_triage"
                        action_policy = ndr_entry.get("action_policy")
                        if action_policy is None and label == 1:
                            action_policy = "SOFT_RATE_LIMIT"
            if label is None:
                if confidence_gating:
                    label, confidence = "ABSTAIN", 0.0
                    reason = ("ambiguous_forensic_outcome" if outcomes
                              else "no_forensic_match")
                else:
                    label, confidence, reason = (
                        0, 0.5, "fallback_ungated")
            if label != "ABSTAIN" and eta > 0.0:
                try:
                    draw = float(rng.random())
                except TypeError:
                    draw = float(rng.random(1)[0])
                if draw < eta:
                    label = 0 if label == 1 else 1
                    reason = (reason or "") + "+noise_flip"
                    noise_flips += 1
            if label == 1:
                counts["attack"] += 1
            elif label == 0:
                counts["benign"] += 1
            else:
                counts["abstain"] += 1
            labels.append({"index": int(index), "label": label,
                           "confidence": float(confidence),
                           "reason": reason,
                           "action_policy": action_policy})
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