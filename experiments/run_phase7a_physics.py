#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 7A physics verification (post-setup, NO XDP).

Run AFTER testbed/setup_testbed.sh has created the testbed
(og_att / og_mid / og_vic, nginx + upload_sink + https-backend up,
no XDP attached by this script; this script never runs setup,
teardown, attach, or any kernel mutation beyond the measurement
commands and traffic it generates as root in the namespaces).

Tests (each records pass/fail plus the measured values behind it;
exit 0 only if every test passes):
  7A-1  offloads off (ethtool -k per netns endpoint) + MTU 1500 +
        IPv6 ping6/curl + pcap frame-size / TCP-segment count on a
        large download (pcap parsed manually with stdlib struct).
  7A-2  paced chunked upload (200 + bytes_read == sent) + RUDY via
        slowhttptest against /upload with concurrent probe-only
        benign traffic; stub_status reading/active polled during
        the window and the nginx forensic access log parsed for
        408/499 lines. Pass if probe_success < 0.50 OR
        reading >= 50 OR a forensic 408/499 line with remote_port
        and request_time present (fields >= 11) is found.
  7A-3a deadlock: tls_c2_server --mode raw-tls on 127.0.0.1:19444,
        10 stall sockets held open, then 20 stdlib TLS clients x
        5 newline-JSON beacons on persistent connections (ack
        lines read and tolerated/ignored per the B2 raw-tls
        protocol: server replies one ok line per beacon).
        Pass if stats beacons_received == 100 and
        handshakes_ok >= 20 within 20 s.
  7A-3b shared port: benign HTTPS/HTTP2 curl, an SSE curl, and
        attack_tls_c2 --transport https-c2 to port 8443 run
        concurrently inside og_att while tcpdump watches
        veth_wan in og_mid. Pass if the HTTP/2 request returns
        200, SSE frames > 0, https-c2 attempted and delivered
        beacons > 0, tcpdump port-8443 frames > 0 and port-9443
        frames == 0 during the window.
  7A-4  CPU audit: attack_slowloris (160 conns, 6 s) and a short
        eot_adaptive_attacker run sampled via /proc/<pid>/stat
        (utime+stime over wall time); assert cpu_pct < 15 and
        zero BlockingIOError occurrences in stderr.
  7A-5  modern benign profiles (HTTP/2, SSE, chunked upload --
        executed inline with curl / http.client; note
        attack_engine/live_multi_benign.py now also exposes these
        via --profile {http2,sse,chunked_upload,...} -- plus the
        existing api/assets traffic via live_multi_benign.py's
        real flags), each asserting completions == attempts; then
        control_plane/test_phase7a_hygiene.py --mode unit must
        exit 0; forensic-log lines newly written during the test
        are counted per profile bucket.

CLI fidelity (verified against the files on disk at write time):
- live_multi_benign.py: --duration/--target/--source-ips/--seed/
  --concurrency/--flash/--noise/--probe-only/--output only.
- benign_traffic.py --probe-only: --target/--duration/
  --source-ip/--seed/--probe-interval (plus --probe-only).
- attack_slowloris.py: --mode/--conns/--duration/--target/
  --port/--source-ip/--seed.
- attack_tls_c2.py: --transport {raw-tls,https-c2}, --host alias
  of --target, --port, --sni, --duration, --clients/--conns,
  --source-ip, --beacons-per-conn, --seed, -k/--insecure.
- tls_c2_server.py: --mode {https-backend,raw-tls} --host --port
  --cert --key --stats; raw-tls stats keys include
  beacons_received / handshakes_ok (legacy aliases valid/total).
- eot_adaptive_attacker.py: --family/--budget (required),
  --duration/--target/--port/--source-ip/--seed/--candidates.
- testbed/nginx_victim.conf: forensic log_format og_forensic has
  11 pipe-separated fields (time_iso8601, remote_addr,
  remote_port, server_port, status, request_time,
  request_length, bytes_sent, server_protocol, host,
  request_uri) written to /tmp/og_testbed/nginx/access.log; that
  file has NO stub_status location at write time, so the stub
  helper tries /stub_status then /nginx_status, validates the
  body really looks like stub_status output, and otherwise
  records "unavailable".
- testbed/upload_sink.py: POST /upload -> 200 JSON with
  bytes_read; GET /sse -> "data: ..." frames.
- testbed/setup_testbed.sh generates www/assets/large.bin
  (262144 bytes); the large download uses that real asset name
  (discovered on disk).

Receipts: docs/receipts/phase7a-physics-verify.json (top-level
values are dicts only) and phase7a-physics-summary.txt, written
even when a test raises. Every subprocess/thread/socket wait is
bounded; every background process started here is terminated in
finally blocks. Stdlib only.
"""

import argparse
import http.client
import json
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT_PATH = Path(__file__).resolve()
VENV_PY = "/home/usertiendat/.venvs/orthoguard/bin/python"
PY = VENV_PY if os.path.exists(VENV_PY) else sys.executable

LIVE_MULTI = REPO / "attack_engine" / "live_multi_benign.py"
BENIGN = REPO / "attack_engine" / "benign_traffic.py"
SLOWLORIS = REPO / "attack_engine" / "attack_slowloris.py"
TLS_C2_ATTACKER = REPO / "attack_engine" / "attack_tls_c2.py"
EOT_ATTACKER = REPO / "attack_engine" / "eot_adaptive_attacker.py"
HYGIENE_TEST = REPO / "control_plane" / "test_phase7a_hygiene.py"
TLS_C2_SERVER = REPO / "testbed" / "tls_c2_server.py"
NGINX_CONF = REPO / "testbed" / "nginx_victim.conf"
RECEIPT_JSON = REPO / "docs" / "receipts" / "phase7a-physics-verify.json"
RECEIPT_TXT = REPO / "docs" / "receipts" / "phase7a-physics-summary.txt"

VICTIM_IP = "10.10.2.2"
ATT_IP = "10.10.1.2"
VIC6 = "fd00:10:2::2"
RULE9_DISCLAIMER = (
    "Environment disclaimer (Rule 9): results were obtained under WSL2 "
    "using veth/NetNS with no XDP attached by this script; no "
    "line-rate or native-XDP claim is made from these results."
)

_NS_PREFIX = {}
_NS_METHOD = {}
_BG = []


def _num(v):
    return "%g" % float(v)


def _as_int(v, default=0):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _as_float(v, default=None):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _fmt(v):
    if isinstance(v, bool):
        return str(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return "%.4f" % v
    if v is None:
        return "None"
    if isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=True)[:600]
    return str(v)[:600]


def _tail(text, n=2000):
    return (text or "")[-n:]


def _timeout_text(v):
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="ignore")
    return str(v)


def parse_json_lastline(text):
    """Last stdout line that parses as a JSON object (sibling pattern)."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    for ln in reversed(lines):
        try:
            obj = json.loads(ln)
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    raise ValueError("no JSON object line in stdout")


def _find_ns_pid(ns):
    try:
        res = subprocess.run(["ip", "netns", "pids", ns],
                             capture_output=True, text=True, timeout=15)
        for tok in (res.stdout or "").split():
            try:
                v = int(tok)
            except ValueError:
                continue
            if v > 1:
                return v
    except Exception:
        pass
    target = None
    for base in ("/var/run/netns", "/run/netns"):
        try:
            target = os.stat(os.path.join(base, ns)).st_ino
            break
        except OSError:
            continue
    if target is not None:
        try:
            names = os.listdir("/proc")
        except OSError:
            return None
        for name in names:
            if not name.isdigit():
                continue
            try:
                if os.stat("/proc/%s/ns/net" % name).st_ino == target:
                    return int(name)
            except OSError:
                continue
    return None


def ns_prefix(ns):
    """nsenter prefix for a netns: -t <pid> -n when a pid in the
    netns exists, else the netns-file form (recorded in _NS_METHOD)."""
    if not ns:
        return []
    if ns in _NS_PREFIX:
        return list(_NS_PREFIX[ns])
    pid = _find_ns_pid(ns)
    if pid:
        prefix = ["nsenter", "-t", str(pid), "-n", "--"]
        method = "nsenter -t %d -n" % pid
    else:
        nsfile = None
        for base in ("/var/run/netns", "/run/netns"):
            cand = os.path.join(base, ns)
            if os.path.exists(cand):
                nsfile = cand
                break
        if not nsfile:
            raise RuntimeError("cannot resolve netns %s (no pid, no %s file)"
                               % (ns, "/var/run/netns/" + ns))
        prefix = ["nsenter", "--net=" + nsfile, "--"]
        method = ("nsenter --net=%s (fallback: no pid found in %s)"
                  % (nsfile, ns))
    _NS_PREFIX[ns] = prefix
    _NS_METHOD[ns] = method
    return list(prefix)


def run(cmd, ns=None, timeout=120, workdir=None):
    full = ns_prefix(ns) + [str(c) for c in cmd]
    return subprocess.run(full, capture_output=True, text=True,
                          timeout=timeout, cwd=workdir)


def run_capture(cmd, ns=None, timeout=120, workdir=None):
    """run() converting TimeoutExpired into a recorded result dict."""
    full = ns_prefix(ns) + [str(c) for c in cmd]
    try:
        res = subprocess.run(full, capture_output=True, text=True,
                             timeout=timeout, cwd=workdir)
        return {"rc": int(res.returncode), "stdout": res.stdout or "",
                "stderr": res.stderr or "", "timeout": False,
                "argv": full}
    except subprocess.TimeoutExpired as exc:
        return {"rc": None, "stdout": _timeout_text(exc.stdout),
                "stderr": _timeout_text(exc.stderr), "timeout": True,
                "argv": full}


def _close_files(handle):
    for fh in handle.get("_files", []):
        try:
            fh.close()
        except Exception:
            pass
    handle["_files"] = []


def start_bg(cmd, ns=None, stdout_path=None, stderr_path=None, cwd=None,
             tag="bg"):
    full = ns_prefix(ns) + [str(c) for c in cmd]
    handles = []
    out_fh = subprocess.PIPE
    err_fh = subprocess.PIPE
    if stdout_path:
        Path(stdout_path).parent.mkdir(parents=True, exist_ok=True)
        out_fh = open(stdout_path, "w", encoding="utf-8", newline="\n")
        handles.append(out_fh)
    if stderr_path:
        Path(stderr_path).parent.mkdir(parents=True, exist_ok=True)
        err_fh = open(stderr_path, "w", encoding="utf-8", newline="\n")
        handles.append(err_fh)
    proc = subprocess.Popen(full, stdout=out_fh, stderr=err_fh,
                            text=True, cwd=cwd, start_new_session=True)
    handle = {"proc": proc, "cmd": full, "tag": tag,
              "stdout_path": stdout_path, "stderr_path": stderr_path,
              "_files": handles}
    _BG.append(handle)
    return handle


def stop_bg(handle, timeout=10):
    proc = handle["proc"]
    if proc.poll() is not None:
        _close_files(handle)
        return proc.returncode
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (OSError, ProcessLookupError):
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        rc = proc.wait(timeout=float(timeout))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (OSError, ProcessLookupError):
            try:
                proc.kill()
            except Exception:
                pass
        try:
            rc = proc.wait(timeout=10)
        except Exception:
            rc = None
    _close_files(handle)
    return rc


def wait_bg(handle, timeout=60):
    proc = handle["proc"]
    timed_out = False
    try:
        rc = proc.wait(timeout=float(timeout))
    except subprocess.TimeoutExpired:
        timed_out = True
        rc = stop_bg(handle, timeout=10)
        return {"rc": rc, "timeout": True}
    _close_files(handle)
    return {"rc": rc, "timeout": timed_out}


def cleanup_all_bg():
    for handle in reversed(list(_BG)):
        try:
            if handle["proc"].poll() is None:
                stop_bg(handle, timeout=5)
        except Exception:
            pass


def _read_text_file(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _tool_first_line(name, extra_args):
    path = shutil.which(name)
    if not path:
        return {"path": None, "first_line": None, "rc": None}
    cap = run_capture([name] + list(extra_args), timeout=10)
    first = None
    for src in (cap["stdout"], cap["stderr"]):
        for line in (src or "").splitlines():
            if line.strip():
                first = line.strip()
                break
        if first:
            break
    return {"path": path, "first_line": first, "rc": cap["rc"]}


def _record_cmd(cap):
    return {"rc": cap["rc"], "timeout": cap["timeout"],
            "stdout_tail": _tail(cap["stdout"], 500),
            "stderr_tail": _tail(cap["stderr"], 1000)}


# ---------------------------------------------------------------- paced upload

def _paced_upload_worker(argv):
    """Worker mode: this same file re-executed inside og_att so the
    HTTP client runs in the attacker netns (source 10.10.1.2)."""
    p = argparse.ArgumentParser(description="paced chunked upload worker")
    p.add_argument("--host", default=VICTIM_IP)
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--path", default="/upload")
    p.add_argument("--total", type=int, default=65536)
    p.add_argument("--chunk", type=int, default=8192)
    p.add_argument("--delay", type=float, default=0.15)
    p.add_argument("--source-ip", default=ATT_IP)
    args = p.parse_args(argv)
    sent = [0]

    def gen():
        remaining = int(args.total)
        while remaining > 0:
            n = min(int(args.chunk), remaining)
            data = b"x" * n
            sent[0] += n
            yield data
            remaining -= n
            if remaining > 0 and args.delay > 0:
                time.sleep(float(args.delay))

    conn = http.client.HTTPConnection(
        args.host, int(args.port), timeout=20,
        source_address=(args.source_ip, 0))
    try:
        conn.request("POST", args.path, body=gen(),
                     headers={"Content-Type": "application/octet-stream"},
                     encode_chunked=True)
        resp = conn.getresponse()
        body = resp.read()
        status = int(resp.status)
    except Exception as exc:
        print(json.dumps({"status": None, "sent": int(sent[0]),
                          "bytes_read": None, "response": None,
                          "error": "%s: %s" % (type(exc).__name__, exc)},
                         sort_keys=True), flush=True)
        return 1
    finally:
        try:
            conn.close()
        except Exception:
            pass
    text = body.decode("utf-8", errors="replace")
    parsed_resp = None
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            parsed_resp = {k: obj.get(k) for k in ("status", "bytes_read")}
    except ValueError:
        parsed_resp = None
    result = {"status": status, "sent": int(sent[0]),
              "bytes_read": (parsed_resp or {}).get("bytes_read"),
              "response": parsed_resp,
              "response_body_tail": text[-300:]}
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


def paced_upload(total=65536, chunk=8192, delay=0.15):
    argv = [PY, str(SCRIPT_PATH), "--paced-upload-worker",
            "--host", VICTIM_IP, "--port", "8080", "--path", "/upload",
            "--total", str(int(total)), "--chunk", str(int(chunk)),
            "--delay", str(float(delay)), "--source-ip", ATT_IP]
    cap = run_capture(argv, ns="og_att", timeout=60)
    try:
        parsed = parse_json_lastline(cap["stdout"])
    except ValueError as exc:
        parsed = {"_parse_error": str(exc),
                  "_stdout_tail": _tail(cap["stdout"], 1000)}
    sent = parsed.get("sent")
    bread = parsed.get("bytes_read")
    return {"rc": cap["rc"], "timeout": cap["timeout"],
            "status": parsed.get("status"), "sent": sent,
            "bytes_read": bread,
            "bytes_match": bool(sent is not None and bread is not None
                                and int(sent) == int(bread)),
            "response": parsed.get("response"),
            "response_body_tail": parsed.get("response_body_tail"),
            "stderr_tail": _tail(cap["stderr"], 1000)}


# ---------------------------------------------------------------- forensic log

# Indices in testbed/nginx_victim.conf log_format og_forensic:
# time|remote_addr|remote_port|server_port|status|request_time|
# request_length|bytes_sent|server_protocol|host|request_uri
_FLD = {"remote_addr": 1, "remote_port": 2, "server_port": 3,
        "status": 4, "request_time": 5, "request_length": 6,
        "bytes_sent": 7, "server_protocol": 8, "host": 9,
        "request_uri": 10}


def forensic_log_path():
    candidates = []
    try:
        conf = NGINX_CONF.read_text(encoding="utf-8", errors="replace")
    except OSError:
        conf = ""
    for m in re.finditer(r"access_log\s+(\S+)", conf):
        p = m.group(1).rstrip(";")
        if p and p != "off" and p not in candidates:
            candidates.append(p)
    candidates.append("/tmp/og_testbed/nginx/access.log")
    for p in candidates:
        if os.path.exists(p):
            return p, candidates
    return candidates[0] if candidates else "/tmp/og_testbed/nginx/access.log", candidates


def forensic_count(path):
    if not os.path.exists(path):
        return {"path": path, "exists": False, "line_count": None,
                "error": "forensic log not found"}
    n = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for _line in fh:
                n += 1
    except OSError as exc:
        return {"path": path, "exists": True, "line_count": None,
                "error": "%s: %s" % (type(exc).__name__, exc)}
    return {"path": path, "exists": True, "line_count": n, "error": None}


def _parse_forensic_line(line):
    fields = line.rstrip("\r\n").split("|")
    rec = {"fields_count": len(fields)}
    if len(fields) >= 11:
        rec["remote_addr"] = fields[_FLD["remote_addr"]]
        rec["remote_port"] = fields[_FLD["remote_port"]]
        rec["server_port"] = fields[_FLD["server_port"]]
        rec["status"] = _as_int(fields[_FLD["status"]], -1)
        rec["request_time"] = fields[_FLD["request_time"]]
        rec["request_time_float"] = _as_float(fields[_FLD["request_time"]])
        rec["server_protocol"] = fields[_FLD["server_protocol"]]
        rec["host"] = fields[_FLD["host"]]
        rec["request_uri"] = fields[_FLD["request_uri"]]
    return rec


def forensic_from(path, start_line=0, cap=20000):
    """Parse log lines at index >= start_line. Returns (records, info)."""
    info = {"path": path, "start_line": int(start_line),
            "lines_read": 0, "truncated": False, "exists": False}
    if not os.path.exists(path):
        info["error"] = "forensic log not found"
        return [], info
    info["exists"] = True
    records = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh):
                if idx < start_line:
                    continue
                if len(records) >= cap:
                    info["truncated"] = True
                    break
                records.append(_parse_forensic_line(line))
                info["lines_read"] += 1
    except OSError as exc:
        info["error"] = "%s: %s" % (type(exc).__name__, exc)
    return records, info


def _forensic_408_499(records):
    samples = []
    n408 = 0
    n499 = 0
    ok = False
    for r in records:
        st = r.get("status")
        if st == 408:
            n408 += 1
        elif st == 499:
            n499 += 1
        else:
            continue
        has_rp = bool(r.get("remote_port")) and r.get("remote_port") != "-"
        has_rt = r.get("request_time_float") is not None
        if r.get("fields_count", 0) >= 11 and has_rp and has_rt:
            ok = True
        if len(samples) < 5:
            samples.append({"status": st,
                            "fields_count": r.get("fields_count"),
                            "remote_port": r.get("remote_port"),
                            "request_time": r.get("request_time"),
                            "server_port": r.get("server_port"),
                            "request_uri": r.get("request_uri")})
    return {"count_408": n408, "count_499": n499, "samples": samples,
            "any_with_remote_port_and_request_time": bool(ok)}


# ---------------------------------------------------------------- stub_status

def _parse_stub_body(body):
    active_m = re.search(r"Active connections:\s*(\d+)", body or "")
    rw_m = re.search(r"Reading:\s*(\d+)\s+Writing:\s*(\d+)\s+Waiting:\s*(\d+)",
                     body or "")
    if not active_m or not rw_m:
        return None
    return {"active": int(active_m.group(1)), "reading": int(rw_m.group(1)),
            "writing": int(rw_m.group(2)), "waiting": int(rw_m.group(3))}


def fetch_stub_status(ns="og_att"):
    tried = []
    for path in ("/stub_status", "/nginx_status"):
        cap = run_capture(
            ["curl", "-s", "--max-time", "3", "-w", "\n%{http_code}",
             "http://%s:8080%s" % (VICTIM_IP, path)],
            ns=ns, timeout=15)
        raw = cap["stdout"] or ""
        body, _, code_s = raw.rpartition("\n")
        code = _as_int(code_s.strip(), None) if code_s.strip() else None
        parsed = _parse_stub_body(body)
        tried.append({"path": path, "rc": cap["rc"], "http_code": code,
                      "stub_parsed": parsed is not None})
        if parsed is not None:
            out = dict(parsed)
            out.update({"available": True, "path_used": path,
                        "http_code": code, "tried": tried})
            return out
    return {"available": False, "status": "unavailable", "tried": tried,
            "active": None, "reading": None, "writing": None,
            "waiting": None}


# ---------------------------------------------------------------- curl helpers

def _curl_http2_once():
    argv = ["curl", "--http2", "-k", "-s", "-o", "/dev/null",
            "-w", "%{http_code} %{http_version}", "--max-time", "10",
            "--resolve", "www.victim.local:8443:%s" % VICTIM_IP,
            "https://www.victim.local:8443/api/small"]
    cap = run_capture(argv, ns="og_att", timeout=20)
    toks = (cap["stdout"] or "").strip().split()
    code = _as_int(toks[0], None) if toks else None
    version = toks[1] if len(toks) > 1 else None
    return {"rc": cap["rc"], "timeout": cap["timeout"],
            "http_code": code, "http_version": version,
            "stderr_tail": _tail(cap["stderr"], 500)}


def _curl_sse():
    argv = ["curl", "-sN", "--max-time", "12",
            "http://%s:8080/sse?events=4&interval_ms=500" % VICTIM_IP]
    cap = run_capture(argv, ns="og_att", timeout=25)
    body = cap["stdout"] or ""
    lines = body.splitlines()
    frames = sum(1 for ln in lines if ln.startswith("data:"))
    nonempty = sum(1 for ln in lines if ln.strip())
    return {"rc": cap["rc"], "timeout": cap["timeout"],
            "frames_data_lines": int(frames),
            "nonempty_lines": int(nonempty),
            "body_tail": body[-500:],
            "stderr_tail": _tail(cap["stderr"], 500)}


# ---------------------------------------------------------------- pcap parse

def parse_pcap_file(path):
    """Manual stdlib pcap parse (Ethernet linktype 1 assumed iff the
    header says so; the value is recorded and checked by callers)."""
    out = {"path": path, "exists": False}
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        return out
    out["exists"] = True
    out["file_bytes"] = len(data)
    if len(data) < 24:
        out["error"] = "pcap shorter than 24-byte global header"
        return out
    magic = data[:4]
    out["magic_hex"] = magic.hex()
    table = {bytes.fromhex("a1b2c3d4"): (">", "us"),
             bytes.fromhex("d4c3b2a1"): ("<", "us"),
             bytes.fromhex("a1b23c4d"): (">", "ns"),
             bytes.fromhex("4d3cb2a1"): ("<", "ns")}
    if magic not in table:
        out["error"] = "unrecognised pcap magic %s" % magic.hex()
        return out
    endian, resolution = table[magic]
    out["endianness"] = endian
    out["ts_resolution"] = resolution
    try:
        (_vmaj, _vmin, _tz, _sig, snaplen, linktype) = struct.unpack_from(
            endian + "HHiIII", data, 4)
    except struct.error as exc:
        out["error"] = "global header unpack failed: %s" % exc
        return out
    out["snaplen"] = int(snaplen)
    out["linktype"] = int(linktype)
    frames = 0
    truncated = 0
    max_len = 0
    tcp_ipv4 = 0
    tcp_payload = 0
    ipv4 = 0
    port_frames = {"8443": 0, "9443": 0}
    lens_over_1514 = 0
    off = 24
    fmt = endian + "IIII"
    while off + 16 <= len(data):
        try:
            _ts_sec, _ts_frac, incl, orig = struct.unpack_from(fmt, data, off)
        except struct.error:
            truncated += 1
            break
        off += 16
        if incl > len(data) - off:
            truncated += 1
            break
        frame = data[off:off + incl]
        off += incl
        frames += 1
        if incl > max_len:
            max_len = incl
        if incl > 1514:
            lens_over_1514 += 1
        if linktype == 1 and incl >= 14:
            ethertype = struct.unpack_from(">H", frame, 12)[0]
            ip_off = 14
            if ethertype == 0x8100 and incl >= 18:
                ethertype = struct.unpack_from(">H", frame, 16)[0]
                ip_off = 18
            if ethertype == 0x0800 and incl >= ip_off + 20:
                ipv4 += 1
                proto = frame[ip_off + 9]
                if proto == 6:
                    tcp_ipv4 += 1
                    ihl = (frame[ip_off] & 0x0F) * 4
                    if ihl >= 20 and incl >= ip_off + ihl + 20:
                        sport, dport = struct.unpack_from(
                            ">HH", frame, ip_off + ihl)
                        if sport in (8443, 9443):
                            port_frames[str(sport)] += 1
                        if dport in (8443, 9443):
                            port_frames[str(dport)] += 1
                        tcp_hlen = (frame[ip_off + ihl + 12] >> 4) * 4
                        ip_total = struct.unpack_from(
                            ">H", frame, ip_off + 2)[0]
                        if (tcp_hlen >= 20
                                and ip_total - ihl - tcp_hlen > 0):
                            tcp_payload += 1
    out.update({"packet_count": int(frames),
                "truncated_records": int(truncated),
                "max_frame_len": int(max_len),
                "frames_over_1514": int(lens_over_1514),
                "ipv4_frames": int(ipv4),
                "tcp_frames_ipv4_proto6": int(tcp_ipv4),
                "tcp_payload_segments": int(tcp_payload),
                "port_frames": port_frames,
                "bytes_consumed": int(off)})
    return out


# ---------------------------------------------------------------- 7A-1

def test_7a1():
    rec = {"pass": False, "status": "fail", "checks": {}, "errors": []}
    ifaces = [("og_att", "veth_att"), ("og_mid", "veth_wan"),
              ("og_mid", "veth_lan"), ("og_vic", "veth_vic")]
    want = ("generic-segmentation-offload", "tcp-segmentation-offload",
            "generic-receive-offload")
    per_iface = {}
    ethtool_ok = True
    mtu_ok = True
    for ns, iface in ifaces:
        key = "%s:%s" % (ns, iface)
        entry = {}
        try:
            cap = run_capture(["ethtool", "-k", iface], ns=ns, timeout=20)
        except Exception as exc:
            cap = {"rc": None, "stdout": "", "stderr": str(exc),
                   "timeout": False}
        feats = {}
        matched = []
        for line in (cap["stdout"] or "").splitlines():
            name, sep, rest = line.partition(":")
            name = name.strip()
            if sep and name in want:
                val = rest.strip().split()[0] if rest.strip() else ""
                feats[name] = val
                matched.append(line.strip())
        entry["ethtool_rc"] = cap["rc"]
        entry["features"] = feats
        entry["offload_off"] = {k: (feats.get(k) == "off") for k in want}
        entry["matched_lines"] = matched
        if not all(entry["offload_off"].values()):
            ethtool_ok = False
        try:
            mcap = run_capture(["ip", "-o", "link", "show", "dev", iface],
                               ns=ns, timeout=20)
        except Exception as exc:
            mcap = {"rc": None, "stdout": "", "stderr": str(exc),
                    "timeout": False}
        m = re.search(r"\bmtu\s+(\d+)", mcap["stdout"] or "")
        entry["mtu"] = int(m.group(1)) if m else None
        entry["mtu_rc"] = mcap["rc"]
        if entry["mtu"] != 1500:
            mtu_ok = False
        per_iface[key] = entry
    rec["ethtool_mtu"] = per_iface
    rec["checks"]["offloads_off_all"] = bool(ethtool_ok)
    rec["checks"]["mtu_1500_all"] = bool(mtu_ok)

    # IPv6 reachability from the attacker namespace.
    try:
        pcap6 = run_capture(["ping6", "-c", "3", "-W", "2", VIC6],
                            ns="og_att", timeout=30)
    except Exception as exc:
        pcap6 = {"rc": None, "stdout": "", "stderr": str(exc),
                 "timeout": False}
    pout = pcap6["stdout"] or ""
    pm = re.search(r"(\d+)\s+packets transmitted,\s*(\d+)(?:\s+\d+)?\s*"
                   r"(?:packets\s+)?received.*?([0-9]+(?:\.[0-9]+)?)%\s*"
                   r"packet loss", pout, re.S)
    ping_rec = {"rc": pcap6["rc"], "timeout": pcap6["timeout"],
                "transmitted": int(pm.group(1)) if pm else None,
                "received": int(pm.group(2)) if pm else None,
                "loss_pct": float(pm.group(3)) if pm else None,
                "stderr_tail": _tail(pcap6["stderr"], 300)}
    ping_ok = bool(pm and int(pm.group(2)) >= 3
                   and float(pm.group(3)) == 0.0)
    rec["ping6"] = ping_rec
    rec["checks"]["ping6_zero_loss"] = ping_ok

    try:
        c6 = run_capture(
            ["curl", "-6", "-k", "-s", "-o", "/dev/null",
             "-w", "%{http_code}", "--max-time", "10",
             "https://[%s]:8443/api/small" % VIC6],
            ns="og_att", timeout=20)
    except Exception as exc:
        c6 = {"rc": None, "stdout": "", "stderr": str(exc), "timeout": False}
    code6 = _as_int((c6["stdout"] or "").strip(), None)
    rec["curl6"] = {"rc": c6["rc"], "http_code": code6,
                    "timeout": c6["timeout"],
                    "stderr_tail": _tail(c6["stderr"], 500)}
    curl6_ok = (code6 == 200)
    rec["checks"]["curl6_200"] = bool(curl6_ok)

    # GSO frame check: capture on veth_wan (og_mid) during a large
    # download from og_att.
    pcap_path = "/tmp/og_testbed/large_dl.pcap"
    try:
        Path(pcap_path).unlink()
    except OSError:
        pass
    asset_cands = [Path("/tmp/og_testbed/www/assets/large.bin"),
                   Path("/tmp/og_testbed/www/assets/large")]
    asset_path = None
    asset_size = None
    for cand in asset_cands:
        if cand.exists():
            asset_path = cand
            asset_size = cand.stat().st_size
            break
    if asset_path is None:
        asset_path = asset_cands[0]
        asset_name = "large.bin"
    else:
        asset_name = asset_path.name
    downloads = 4 if (asset_size is None or asset_size < 262144) else 1
    gso = {"asset_path": str(asset_path), "asset_size": asset_size,
           "asset_url": "/assets/" + asset_name,
           "downloads": int(downloads), "download_results": [],
           "pcap_path": pcap_path}
    td = None
    try:
        td = start_bg(
            ["tcpdump", "-i", "veth_wan", "-w", pcap_path, "-c", "400",
             "port", "8080"],
            ns="og_mid", stdout_path="/tmp/og_testbed/logs/phase7a_tcpdump.out",
            stderr_path="/tmp/og_testbed/logs/phase7a_tcpdump.err",
            tag="7a1-tcpdump")
        time.sleep(1.0)
        gso["tcpdump_alive_after_1s"] = td["proc"].poll() is None
        for _i in range(downloads):
            dcap = run_capture(
                ["curl", "-s", "-o", "/dev/null", "--max-time", "30",
                 "-w", "%{http_code} %{size_download}",
                 "http://%s:8080/assets/%s" % (VICTIM_IP, asset_name)],
                ns="og_att", timeout=45)
            toks = (dcap["stdout"] or "").strip().split()
            gso["download_results"].append(
                {"rc": dcap["rc"], "timeout": dcap["timeout"],
                 "http_code": _as_int(toks[0], None) if toks else None,
                 "size_download": _as_int(toks[1], None) if len(toks) > 1 else None,
                 "stderr_tail": _tail(dcap["stderr"], 300)})
        time.sleep(0.5)
    except Exception as exc:
        rec["errors"].append("7A-1 gso section: %s: %s"
                             % (type(exc).__name__, exc))
    finally:
        if td is not None:
            gso["tcpdump_rc"] = stop_bg(td, timeout=10)
    time.sleep(0.5)
    pdata = parse_pcap_file(pcap_path)
    gso["pcap"] = pdata
    expected_seg = None
    if asset_size:
        expected_seg = (asset_size / 1460.0) * 0.8 * downloads
    gso["expected_segments_floor_0.8"] = expected_seg
    max_ok = bool(pdata.get("linktype") == 1
                  and pdata.get("max_frame_len") is not None
                  and pdata.get("max_frame_len") <= 1514)
    seg_ok = bool((pdata.get("tcp_payload_segments") or 0) >= 150)
    gso["max_frame_len_le_1514"] = max_ok
    gso["tcp_segments_ge_150"] = seg_ok
    rec["gso_frame_check"] = gso
    rec["checks"]["max_frame_len_le_1514"] = max_ok
    rec["checks"]["tcp_segments_ge_150"] = seg_ok

    rec["pass"] = bool(ethtool_ok and mtu_ok and ping_ok and curl6_ok
                       and max_ok and seg_ok)
    rec["status"] = "pass" if rec["pass"] else "fail"
    return rec


# ---------------------------------------------------------------- 7A-2

def test_7a2():
    rec = {"pass": False, "status": "fail", "errors": []}
    try:
        up = paced_upload(total=65536, chunk=8192, delay=0.15)
    except Exception as exc:
        up = {"error": "%s: %s" % (type(exc).__name__, exc)}
    rec["paced_upload"] = up
    rec["paced_upload_ok"] = bool(
        up.get("status") == 200 and up.get("bytes_match"))

    try:
        _shelp = run_capture(["slowhttptest", "-h"], timeout=10)
        rec["slowhttptest_help"] = {"rc": _shelp["rc"],
                                   "stdout_tail": _tail(_shelp["stdout"], 1500),
                                   "stderr_tail": _tail(_shelp["stderr"], 1500)}
    except Exception as exc:
        rec["slowhttptest_help"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
    slow_argv = ["slowhttptest", "-B", "-c", "100", "-g", "-i", "10",
                 "-r", "50", "-t", "POST", "-u",
                 "http://%s:8080/upload" % VICTIM_IP, "-l", "12"]
    rec["slowhttptest_argv"] = slow_argv
    Path("/tmp/og_testbed").mkdir(parents=True, exist_ok=True)
    _fpath_pre, _fcands_pre = forensic_log_path()
    _snap_pre = forensic_count(_fpath_pre)
    _forensic_start_line = _snap_pre.get("line_count") or 0
    rec["forensic_before_rudy_window"] = _snap_pre
    stub_samples = []
    stub_last = {"available": False, "status": "unavailable"}
    slow_res = {"rc": None}
    probe_res = {"rc": None}
    probe_parsed = {}
    slow = None
    probe = None
    try:
        slow = start_bg(
            slow_argv, ns="og_att",
            stdout_path="/tmp/og_testbed/phase7a_slowhttp.out",
            stderr_path="/tmp/og_testbed/phase7a_slowhttp.err",
            cwd="/tmp/og_testbed", tag="7a2-slowhttptest")
        probe_argv = [PY, str(BENIGN), "--probe-only", "--target", VICTIM_IP,
                      "--duration", "10", "--source-ip", ATT_IP,
                      "--seed", "42", "--probe-interval", "0.5"]
        rec["benign_probe_argv"] = probe_argv
        probe = start_bg(
            probe_argv, ns="og_att",
            stdout_path="/tmp/og_testbed/phase7a_probe.out",
            stderr_path="/tmp/og_testbed/phase7a_probe.err",
            tag="7a2-probe")
        t0 = time.monotonic()
        while slow["proc"].poll() is None and time.monotonic() - t0 < 18:
            try:
                s = fetch_stub_status(ns="og_att")
            except Exception as exc:
                s = {"available": False, "status": "unavailable",
                     "error": "%s: %s" % (type(exc).__name__, exc)}
            stub_last = s
            if s.get("available"):
                stub_samples.append(
                    {"t_rel_s": round(time.monotonic() - t0, 2),
                     "active": s.get("active"), "reading": s.get("reading"),
                     "writing": s.get("writing"), "waiting": s.get("waiting"),
                     "path_used": s.get("path_used")})
            time.sleep(1.0)
        slow_res = wait_bg(slow, timeout=40)
        probe_res = wait_bg(probe, timeout=30)
    except Exception as exc:
        rec["errors"].append("7A-2 rudy/probe section: %s: %s"
                             % (type(exc).__name__, exc))
    finally:
        if slow is not None and slow["proc"].poll() is None:
            stop_bg(slow, timeout=5)
        if probe is not None and probe["proc"].poll() is None:
            stop_bg(probe, timeout=5)
    rec["slowhttptest"] = {
        "rc": slow_res.get("rc"), "timeout": slow_res.get("timeout"),
        "stdout_tail": _tail(_read_text_file(
            "/tmp/og_testbed/phase7a_slowhttp.out"), 1000),
        "stderr_tail": _tail(_read_text_file(
            "/tmp/og_testbed/phase7a_slowhttp.err"), 1000)}
    try:
        probe_parsed = parse_json_lastline(
            _read_text_file("/tmp/og_testbed/phase7a_probe.out"))
    except ValueError as exc:
        probe_parsed = {"_parse_error": str(exc)}
    rec["probe_rc"] = probe_res.get("rc")
    pa = probe_parsed.get("flows_attempted")
    pc = probe_parsed.get("flows_completed")
    probe_success = (float(pc) / float(pa)) if (pa and pc is not None) else None
    samples = probe_parsed.get("probe_samples")
    readings = []
    if isinstance(samples, list):
        for s in samples:
            if isinstance(s, dict) and s.get("reading") is not None:
                readings.append(_as_int(s.get("reading")))
    rec["probe"] = {
        "flows_attempted": pa, "flows_completed": pc,
        "http_200": probe_parsed.get("http_200"),
        "errors": probe_parsed.get("errors"),
        "probe_success": probe_success,
        "probe_samples_count": len(samples) if isinstance(samples, list) else None,
        "reading_max_from_probe": max(readings) if readings else None,
        "nginx_active_max": probe_parsed.get("nginx_active_max"),
        "stderr_tail": _tail(_read_text_file(
            "/tmp/og_testbed/phase7a_probe.err"), 500)}
    reading_vals = [s["reading"] for s in stub_samples
                    if s.get("reading") is not None]
    if readings:
        reading_vals.extend(readings)
    reading_max = max(reading_vals) if reading_vals else None
    rec["stub_status"] = {
        "samples": stub_samples,
        "samples_count": len(stub_samples),
        "reading_max": reading_max,
        "active_max": (max([s["active"] for s in stub_samples])
                       if stub_samples else None),
        "last_fetch": stub_last if not stub_samples else {
            k: stub_last.get(k) for k in
            ("available", "path_used", "active", "reading", "http_code")},
        "status": ("available" if stub_samples else "unavailable")}
    if not stub_samples:
        rec["stub_status"]["note"] = (
            "stub_status unavailable: no /stub_status or /nginx_status "
            "response parsed as stub_status output during the window")

    time.sleep(2.0)  # let nginx flush 408/499 lines for closed slow bodies
    fpath, fcands = forensic_log_path()
    records, finfo = forensic_from(fpath, start_line=_forensic_start_line)
    agg = _forensic_408_499(records)
    rec["forensic"] = {"path": fpath, "candidates": fcands, "info": finfo,
                       "lines_parsed": len(records),
                       "count_408": agg["count_408"],
                       "count_499": agg["count_499"],
                       "samples": agg["samples"],
                       "any_408_499_with_remote_port_and_request_time":
                           agg["any_with_remote_port_and_request_time"]}

    crit_probe = bool(probe_success is not None and probe_success < 0.50)
    crit_reading = bool(reading_max is not None and reading_max >= 50)
    crit_forensic = bool(agg["any_with_remote_port_and_request_time"])
    rec["criteria"] = {"probe_lt_0.50": crit_probe,
                       "reading_ge_50": crit_reading,
                       "forensic_408_499_ok": crit_forensic}
    rec["pass"] = bool(crit_probe or crit_reading or crit_forensic)
    rec["status"] = "pass" if rec["pass"] else "fail"
    return rec


# ---------------------------------------------------------------- 7A-3a

def _deadlock_client(idx, results, lock, seq_state, ctx):
    counts = {"handshake_ok": False, "sent_ok": 0, "ack_ok": 0, "error": ""}
    sock = None
    fh = None
    try:
        raw = socket.create_connection(("127.0.0.1", 19444), timeout=5)
        raw.settimeout(5)
        sock = ctx.wrap_socket(raw, server_hostname="127.0.0.1")
        counts["handshake_ok"] = True
        fh = sock.makefile("rb")
        for _i in range(5):
            with lock:
                seq_state[0] += 1
                seq = seq_state[0]
            payload = (json.dumps({"cmd": "beacon", "seq": seq}) + "\n").encode()
            sock.sendall(payload)
            counts["sent_ok"] += 1
            line = fh.readline()  # ack line: read, content tolerated/ignored
            if not line:
                counts["error"] = "eof awaiting ack"
                break
            counts["ack_ok"] += 1
    except Exception as exc:
        counts["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        for obj in (fh, sock):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass
    results[idx] = counts


def _sanitize_stats(obj):
    out = {}
    if not isinstance(obj, dict):
        return {"_not_a_dict": str(type(obj))}
    for k in ("mode", "connections_accepted", "handshakes_ok",
              "handshakes_failed", "beacons_received",
              "unique_client_tuples", "active_connections",
              "valid", "valid_beacons", "invalid", "total",
              "first_ts", "last_ts"):
        if k in obj:
            out[k] = obj[k]
    if isinstance(obj.get("client_tuples"), list):
        out["client_tuples_count"] = len(obj["client_tuples"])
    if isinstance(obj.get("received_seqs"), list):
        out["received_seqs_count"] = len(obj["received_seqs"])
    return out


def test_7a3a():
    rec = {"pass": False, "status": "fail", "errors": []}
    stats_path = "/tmp/og_testbed/phase7a_deadlock_stats.json"
    try:
        Path(stats_path).unlink()
    except OSError:
        pass
    Path("/tmp/og_testbed/logs").mkdir(parents=True, exist_ok=True)
    server_argv = [PY, str(TLS_C2_SERVER), "--mode", "raw-tls",
                   "--host", "127.0.0.1", "--port", "19444",
                   "--cert", "/tmp/og_testbed/certs/victim.crt",
                   "--key", "/tmp/og_testbed/certs/victim.key",
                   "--stats", stats_path]
    rec["server_argv"] = server_argv
    server = None
    stalls = []
    stall_info = {"silent_opened": 0, "garbage_opened": 0, "errors": []}
    client_results = {}
    stats_final = {}
    server_rc = None
    try:
        server = start_bg(
            server_argv, ns=None,
            stdout_path="/tmp/og_testbed/logs/phase7a_deadlock_server.out",
            stderr_path="/tmp/og_testbed/logs/phase7a_deadlock_server.err",
            tag="7a3a-server")
        listening = False
        t_listen = time.monotonic()
        while time.monotonic() - t_listen < 10:
            if server["proc"].poll() is not None:
                break
            if "listening" in _read_text_file(server["stdout_path"] or ""):
                listening = True
                break
            time.sleep(0.2)
        rec["server_listening_seen"] = listening
        rec["server_exited_early"] = server["proc"].poll() is not None
        # 10 stall sockets: 5 silent, 5 garbage, all held open.
        for i in range(10):
            try:
                s = socket.create_connection(("127.0.0.1", 19444), timeout=5)
                if i >= 5:
                    s.sendall(b"garbage-not-json\r\n")
                    stall_info["garbage_opened"] += 1
                else:
                    stall_info["silent_opened"] += 1
                stalls.append(s)
            except Exception as exc:
                stall_info["errors"].append(
                    "%s: %s" % (type(exc).__name__, exc))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        lock = threading.Lock()
        seq_state = [0]
        threads = []
        t_start = time.monotonic()
        for idx in range(20):
            t = threading.Thread(
                target=_deadlock_client,
                args=(idx, client_results, lock, seq_state, ctx),
                daemon=True)
            t.start()
            threads.append(t)
        # Poll stats for up to 20 s from client launch.
        deadline = t_start + 20.0
        stats_now = {}
        while time.monotonic() < deadline:
            try:
                stats_now = json.loads(Path(stats_path).read_text(
                    encoding="utf-8"))
            except (OSError, ValueError):
                stats_now = {}
            if (stats_now.get("beacons_received") == 100
                    and (stats_now.get("handshakes_ok") or 0) >= 20):
                break
            if all(not t.is_alive() for t in threads):
                # give the stats writer a brief settle, then stop polling
                time.sleep(0.5)
                try:
                    stats_now = json.loads(Path(stats_path).read_text(
                        encoding="utf-8"))
                except (OSError, ValueError):
                    pass
                break
            time.sleep(0.25)
        for t in threads:
            t.join(timeout=10)
        rec["stats_wait_elapsed_s"] = round(time.monotonic() - t_start, 3)
        try:
            stats_final = json.loads(Path(stats_path).read_text(
                encoding="utf-8"))
        except (OSError, ValueError) as exc:
            rec["errors"].append("final stats read: %s: %s"
                                 % (type(exc).__name__, exc))
    except Exception as exc:
        rec["errors"].append("7A-3a section: %s: %s"
                             % (type(exc).__name__, exc))
    finally:
        for s in stalls:
            try:
                s.close()
            except Exception:
                pass
        if server is not None:
            server_rc = stop_bg(server, timeout=10)
    rec["stall_sockets"] = stall_info
    hs_client = sum(1 for v in client_results.values()
                    if v.get("handshake_ok"))
    rec["clients"] = {
        "count": len(client_results),
        "handshakes_ok_client_side": int(hs_client),
        "sent_ok_total": int(sum(v.get("sent_ok", 0)
                                 for v in client_results.values())),
        "ack_ok_total": int(sum(v.get("ack_ok", 0)
                                for v in client_results.values())),
        "per_client": [client_results.get(i, {}) for i in range(20)]}
    rec["server_stats"] = _sanitize_stats(stats_final)
    rec["server_rc"] = server_rc
    rec["server_stderr_tail"] = _tail(_read_text_file(
        "/tmp/og_testbed/logs/phase7a_deadlock_server.err"), 1000)
    beacons = stats_final.get("beacons_received")
    hs = stats_final.get("handshakes_ok")
    rec["criteria"] = {"beacons_received_100": bool(beacons == 100),
                       "handshakes_ok_ge_20": bool((hs or 0) >= 20)}
    rec["pass"] = bool(beacons == 100 and (hs or 0) >= 20)
    rec["status"] = "pass" if rec["pass"] else "fail"
    return rec


# ---------------------------------------------------------------- 7A-3b

def test_7a3b():
    rec = {"pass": False, "status": "fail", "errors": []}
    pcap_path = "/tmp/og_testbed/phase7a_shared_port.pcap"
    try:
        Path(pcap_path).unlink()
    except OSError:
        pass
    h2_argv = ["curl", "--http2", "-k", "-s", "-o", "/dev/null",
               "-w", "%{http_code} %{http_version}", "--max-time", "15",
               "--resolve", "www.victim.local:8443:%s" % VICTIM_IP,
               "https://www.victim.local:8443/api/small"]
    sse_argv = ["curl", "-sN", "--max-time", "10",
                "http://%s:8080/sse?events=4&interval_ms=500" % VICTIM_IP]
    c2_argv = [PY, str(TLS_C2_ATTACKER), "--transport", "https-c2",
               "--host", VICTIM_IP, "--port", "8443",
               "--sni", "c2.victim.local", "--duration", "6",
               "--clients", "2", "--beacons-per-conn", "3",
               "--source-ip", ATT_IP, "--seed", "42"]
    c2_fallback_argv = [PY, str(TLS_C2_ATTACKER), "--transport", "https-c2",
                        "--host", VICTIM_IP, "--port", "8443",
                        "--sni", "c2.victim.local", "--duration", "4",
                        "--clients", "1", "--source-ip", ATT_IP,
                        "--seed", "42"]
    rec["http2_argv"] = h2_argv
    rec["sse_argv"] = sse_argv
    rec["https_c2_argv"] = c2_argv
    td = None
    h2 = sse_h = c2 = None
    h2_res = {"rc": None, "timeout": None}
    h2_text = ""
    sse = {"frames_data_lines": 0}
    c2_parsed = {}
    c2_block = {"primary": None, "fallback": None}
    try:
        td = start_bg(
            ["tcpdump", "-i", "veth_wan", "-w", pcap_path, "-c", "10000",
             "port 8443 or port 9443"],
            ns="og_mid",
            stdout_path="/tmp/og_testbed/logs/phase7a_3b_tcpdump.out",
            stderr_path="/tmp/og_testbed/logs/phase7a_3b_tcpdump.err",
            tag="7a3b-tcpdump")
        time.sleep(1.0)
        rec["tcpdump_alive_after_1s"] = td["proc"].poll() is None
        h2 = start_bg(h2_argv, ns="og_att",
                      stdout_path="/tmp/og_testbed/phase7a_3b_http2.out",
                      stderr_path="/tmp/og_testbed/phase7a_3b_http2.err",
                      tag="7a3b-http2")
        sse_h = start_bg(sse_argv, ns="og_att",
                         stdout_path="/tmp/og_testbed/phase7a_3b_sse.out",
                         stderr_path="/tmp/og_testbed/phase7a_3b_sse.err",
                         tag="7a3b-sse")
        c2 = start_bg(c2_argv, ns="og_att",
                      stdout_path="/tmp/og_testbed/phase7a_3b_c2.out",
                      stderr_path="/tmp/og_testbed/phase7a_3b_c2.err",
                      tag="7a3b-c2")
        h2_res = wait_bg(h2, timeout=25)
        sse_res = wait_bg(sse_h, timeout=25)
        c2_res = wait_bg(c2, timeout=45)
        h2_text = _read_text_file("/tmp/og_testbed/phase7a_3b_http2.out")
        sse_body = _read_text_file("/tmp/og_testbed/phase7a_3b_sse.out")
        sse_lines = sse_body.splitlines()
        sse = {"rc": sse_res.get("rc"), "timeout": sse_res.get("timeout"),
               "frames_data_lines": int(sum(
                   1 for ln in sse_lines if ln.startswith("data:"))),
               "nonempty_lines": int(sum(
                   1 for ln in sse_lines if ln.strip())),
               "body_tail": sse_body[-500:],
               "stderr_tail": _tail(_read_text_file(
                   "/tmp/og_testbed/phase7a_3b_sse.err"), 500)}
        try:
            c2_parsed = parse_json_lastline(
                _read_text_file("/tmp/og_testbed/phase7a_3b_c2.out"))
            c2_block["primary"] = {"rc": c2_res.get("rc"),
                                   "timeout": c2_res.get("timeout"),
                                   "parsed": c2_parsed}
        except ValueError as exc:
            c2_block["primary"] = {"rc": c2_res.get("rc"),
                                   "timeout": c2_res.get("timeout"),
                                   "parse_error": str(exc),
                                   "stdout_tail": _tail(_read_text_file(
                                       "/tmp/og_testbed/phase7a_3b_c2.out"), 1000)}
            # Honest fallback: minimal real-flag invocation, still
            # inside the tcpdump window; both attempts are recorded.
            try:
                fb = run_capture(c2_fallback_argv, ns="og_att", timeout=30)
                try:
                    c2_parsed = parse_json_lastline(fb["stdout"])
                except ValueError as exc2:
                    c2_parsed = {}
                    fb_block = {"rc": fb["rc"], "timeout": fb["timeout"],
                                "parse_error": str(exc2),
                                "stdout_tail": _tail(fb["stdout"], 1000)}
                else:
                    fb_block = {"rc": fb["rc"], "timeout": fb["timeout"],
                                "parsed": c2_parsed}
                fb_block["stderr_tail"] = _tail(fb["stderr"], 500)
                c2_block["fallback"] = fb_block
            except Exception as exc3:
                c2_block["fallback"] = {
                    "error": "%s: %s" % (type(exc3).__name__, exc3)}
        time.sleep(1.0)
    except Exception as exc:
        rec["errors"].append("7A-3b section: %s: %s"
                             % (type(exc).__name__, exc))
    finally:
        for _h in (h2, sse_h, c2):
            if _h is not None:
                try:
                    stop_bg(_h, timeout=10)
                except Exception:
                    pass
        if td is not None:
            rec["tcpdump_rc"] = stop_bg(td, timeout=10)
    toks = h2_text.strip().split()
    http_code = _as_int(toks[0], None) if toks else None
    http_ver = toks[1] if len(toks) > 1 else None
    rec["http2"] = {"rc": h2_res.get("rc"), "timeout": h2_res.get("timeout"),
                    "http_code": http_code, "http_version": http_ver,
                    "stderr_tail": _tail(_read_text_file(
                        "/tmp/og_testbed/phase7a_3b_http2.err"), 500)}
    rec["sse"] = sse
    rec["https_c2"] = c2_block
    attempted = c2_parsed.get("beacons_attempted")
    delivered = c2_parsed.get("beacons_delivered")
    rec["https_c2_summary"] = {"beacons_attempted": attempted,
                               "beacons_delivered": delivered,
                               "errors": c2_parsed.get("errors"),
                               "connections": c2_parsed.get("connections")}
    time.sleep(0.5)
    pdata = parse_pcap_file(pcap_path)
    rec["tcpdump_pcap"] = pdata
    port_frames = pdata.get("port_frames") or {}
    c8443 = port_frames.get("8443", 0)
    c9443 = port_frames.get("9443", 0)
    rec["criteria"] = {
        "http2_200": bool(http_code == 200),
        "sse_frames_gt_0": bool((sse.get("frames_data_lines") or 0) > 0),
        "c2_attempted_gt_0": bool((attempted or 0) > 0),
        "c2_delivered_gt_0": bool((delivered or 0) > 0),
        "port8443_gt_0": bool(c8443 > 0),
        "port9443_eq_0": bool(c9443 == 0)}
    rec["pass"] = bool(http_code == 200
                       and (sse.get("frames_data_lines") or 0) > 0
                       and (attempted or 0) > 0 and (delivered or 0) > 0
                       and c8443 > 0 and c9443 == 0)
    rec["status"] = "pass" if rec["pass"] else "fail"
    return rec


# ---------------------------------------------------------------- 7A-4

def _read_proc_ticks(pid):
    try:
        text = Path("/proc/%d/stat" % int(pid)).read_text(
            encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    try:
        rest = text.rsplit(")", 1)[1].split()
        return int(rest[11]) + int(rest[12])  # utime + stime (fields 14+15)
    except (IndexError, ValueError):
        return None


def _cpu_audit_run(label, argv, ns, hard_timeout):
    out_path = "/tmp/og_testbed/phase7a_%s.out" % label
    err_path = "/tmp/og_testbed/phase7a_%s.err" % label
    handle = start_bg(argv, ns=ns, stdout_path=out_path,
                      stderr_path=err_path, tag="7a4-" + label)
    proc = handle["proc"]
    try:
        hz = int(os.sysconf("SC_CLK_TCK"))
    except (ValueError, OSError, AttributeError):
        hz = 100
    samples = []
    t0 = time.monotonic()
    deadline = t0 + float(hard_timeout)
    while proc.poll() is None and time.monotonic() < deadline:
        ticks = _read_proc_ticks(proc.pid)
        if ticks is not None:
            samples.append((time.monotonic() - t0, ticks))
        time.sleep(0.4)
    res = wait_bg(handle, timeout=15)
    wall_s = round(time.monotonic() - t0, 3)
    cpu_pct = None
    sampled_wall = None
    if len(samples) >= 2:
        sampled_wall = samples[-1][0] - samples[0][0]
        if sampled_wall > 0:
            cpu_pct = ((samples[-1][1] - samples[0][1]) / float(hz)
                       / sampled_wall * 100.0)
    err_text = _read_text_file(err_path)
    out_text = _read_text_file(out_path)
    try:
        parsed = parse_json_lastline(out_text)
    except ValueError as exc:
        parsed = {"_parse_error": str(exc)}
    blocking = err_text.count("BlockingIOError") + out_text.count("BlockingIOError")
    tracebacks = (err_text.count("Traceback (most recent call last)")
                  + out_text.count("Traceback (most recent call last)"))
    return {"argv": [str(a) for a in argv], "rc": res.get("rc"),
            "timeout": res.get("timeout"), "pid": int(proc.pid),
            "hz": int(hz), "wall_s": wall_s,
            "sampled_wall_s": (round(sampled_wall, 3)
                               if sampled_wall is not None else None),
            "samples_count": len(samples),
            "first_ticks": samples[0][1] if samples else None,
            "last_ticks": samples[-1][1] if samples else None,
            "cpu_pct": (round(float(cpu_pct), 3) if cpu_pct is not None
                        else None),
            "blockingioerror_count": int(blocking),
            "traceback_count": int(tracebacks),
            "parsed": parsed,
            "stderr_tail": _tail(err_text, 1000)}


def test_7a4():
    rec = {"pass": False, "status": "fail", "errors": []}
    slow_argv = [PY, str(SLOWLORIS), "--mode", "baseline", "--conns", "160",
                 "--duration", "6", "--target", VICTIM_IP, "--port", "8080",
                 "--source-ip", ATT_IP, "--seed", "42"]
    # EoT sampling is process ticks from spawn (startup included by
    # construction); a 16s live window measures the live phase
    # (a busy-spinning loop would read ~100% at any length).
    eot_argv = [PY, str(EOT_ATTACKER), "--family", "slowloris",
                "--budget", "B0", "--duration", "16", "--target", VICTIM_IP,
                "--port", "8080", "--source-ip", ATT_IP, "--seed", "42",
                "--candidates", "40"]
    try:
        slow = _cpu_audit_run("slowloris", slow_argv, ns="og_att",
                              hard_timeout=30)
    except Exception as exc:
        slow = {"error": "%s: %s" % (type(exc).__name__, exc)}
        rec["errors"].append("slowloris audit: %s" % slow["error"])
    try:
        eot = _cpu_audit_run("eot", eot_argv, ns="og_att", hard_timeout=90)
    except Exception as exc:
        eot = {"error": "%s: %s" % (type(exc).__name__, exc)}
        rec["errors"].append("eot audit: %s" % eot["error"])
    rec["slowloris"] = slow
    rec["eot_adaptive"] = eot

    def _ok(block):
        cpu = block.get("cpu_pct")
        return bool(cpu is not None and float(cpu) < 15.0
                    and block.get("blockingioerror_count") == 0)

    rec["criteria"] = {
        "slowloris_cpu_lt_15_and_no_blockingioerror": _ok(slow),
        "eot_cpu_lt_15_and_no_blockingioerror": _ok(eot)}
    rec["pass"] = bool(rec["criteria"][
        "slowloris_cpu_lt_15_and_no_blockingioerror"]
        and rec["criteria"]["eot_cpu_lt_15_and_no_blockingioerror"])
    rec["status"] = "pass" if rec["pass"] else "fail"
    return rec


# ---------------------------------------------------------------- 7A-5

def test_7a5():
    rec = {"pass": False, "status": "fail", "errors": []}
    fpath, fcands = forensic_log_path()
    snap = forensic_count(fpath)
    start_line = snap.get("line_count") or 0
    rec["forensic_snapshot_before"] = snap
    rec["forensic_path"] = fpath

    sub = {}
    # HTTP/2 profile: 3 attempts, completion must equal attempts.
    h2_results = [_curl_http2_once() for _i in range(3)]
    h2_done = sum(1 for r in h2_results if r.get("http_code") == 200)
    sub["http2"] = {"attempted": 3, "completed": int(h2_done),
                    "results": h2_results,
                    "pass": bool(h2_done == 3)}
    # SSE profile: 1 attempt, frames > 0.
    try:
        sse = _curl_sse()
    except Exception as exc:
        sse = {"error": "%s: %s" % (type(exc).__name__, exc),
               "frames_data_lines": 0}
    sse_done = 1 if (sse.get("frames_data_lines") or 0) > 0 else 0
    sub["sse"] = {"attempted": 1, "completed": int(sse_done),
                  "frames_data_lines": sse.get("frames_data_lines"),
                  "result": sse, "pass": bool(sse_done == 1)}
    # Chunked-upload profile (inline paced http.client worker).
    try:
        up = paced_upload(total=32768, chunk=8192, delay=0.15)
    except Exception as exc:
        up = {"error": "%s: %s" % (type(exc).__name__, exc)}
    up_done = 1 if (up.get("status") == 200 and up.get("bytes_match")) else 0
    sub["chunked_upload"] = {"attempted": 1, "completed": int(up_done),
                             "result": up, "pass": bool(up_done == 1)}
    # Existing api/assets traffic via live_multi_benign real flags.
    lm_argv = [PY, str(LIVE_MULTI), "--duration", "6", "--target", VICTIM_IP,
               "--source-ips", ATT_IP, "--seed", "42", "--concurrency", "4"]
    try:
        lm_cap = run_capture(lm_argv, ns="og_att", timeout=90)
        try:
            lm_parsed = parse_json_lastline(lm_cap["stdout"])
        except ValueError as exc:
            lm_parsed = {"_parse_error": str(exc)}
    except Exception as exc:
        lm_cap = {"rc": None, "stdout": "", "stderr": str(exc),
                  "timeout": False}
        lm_parsed = {"_parse_error": "%s: %s" % (type(exc).__name__, exc)}
    lm_att = lm_parsed.get("flows_attempted")
    lm_comp = lm_parsed.get("flows_completed")
    lm_pass = bool(lm_att and lm_comp is not None and int(lm_att) > 0
                   and int(lm_comp) == int(lm_att))
    sub["api_assets_live_multi"] = {
        "argv": lm_argv, "rc": lm_cap["rc"], "timeout": lm_cap["timeout"],
        "attempted": lm_att, "completed": lm_comp,
        "completion_rate": lm_parsed.get("completion_rate"),
        "per_profile": lm_parsed.get("per_profile"),
        "pass": lm_pass,
        "stderr_tail": _tail(lm_cap["stderr"], 500)}
    rec["profiles"] = sub

    # Hygiene unit test (sibling deliverable; missing file recorded).
    hyg = {"path": str(HYGIENE_TEST), "exists": HYGIENE_TEST.exists()}
    if hyg["exists"]:
        try:
            hcap = run_capture([PY, str(HYGIENE_TEST), "--mode", "unit"],
                               timeout=180)
            hyg.update({"rc": hcap["rc"], "timeout": hcap["timeout"],
                        "stdout_tail": _tail(hcap["stdout"], 1500),
                        "stderr_tail": _tail(hcap["stderr"], 1500)})
        except Exception as exc:
            hyg.update({"rc": None,
                        "error": "%s: %s" % (type(exc).__name__, exc)})
    else:
        hyg["error"] = "hygiene test file not present at run time"
    hyg["pass"] = bool(hyg.get("rc") == 0)
    rec["hygiene_unit"] = hyg

    # Forensic lines newly written during this test, per bucket.
    time.sleep(1.0)
    records, finfo = forensic_from(fpath, start_line=start_line)
    buckets = {"http2": 0, "sse": 0, "chunked_upload": 0,
               "api_assets": 0, "other": 0}
    for r in records:
        uri = r.get("request_uri") or ""
        proto = r.get("server_protocol") or ""
        path_only = uri.split("?", 1)[0]
        if proto.startswith("HTTP/2"):
            buckets["http2"] += 1
        elif path_only.startswith("/sse"):
            buckets["sse"] += 1
        elif path_only.startswith("/upload"):
            buckets["chunked_upload"] += 1
        elif path_only.startswith("/api/small") or path_only.startswith("/assets/"):
            buckets["api_assets"] += 1
        else:
            buckets["other"] += 1
    rec["forensic_new_lines"] = {
        "info": finfo, "lines_parsed": len(records), "buckets": buckets,
        "candidates": fcands}
    forensic_ok = bool(all(buckets[k] > 0 for k in
                           ("http2", "sse", "chunked_upload", "api_assets")))
    rec["criteria"] = {
        "http2_completion_eq_attempts": bool(sub["http2"]["pass"]),
        "sse_completion_eq_attempts": bool(sub["sse"]["pass"]),
        "chunked_completion_eq_attempts": bool(sub["chunked_upload"]["pass"]),
        "live_multi_completion_eq_attempts": bool(lm_pass),
        "hygiene_rc0": bool(hyg["pass"]),
        "forensic_bucket_each_gt_0": forensic_ok}
    rec["pass"] = bool(sub["http2"]["pass"] and sub["sse"]["pass"]
                       and sub["chunked_upload"]["pass"] and lm_pass
                       and hyg["pass"] and forensic_ok)
    rec["status"] = "pass" if rec["pass"] else "fail"
    return rec


# ---------------------------------------------------------------- summary/main

def _dump(lines, prefix, obj, depth=0):
    if isinstance(obj, dict):
        for k, v in obj.items():
            _dump(lines, "%s.%s" % (prefix, k) if prefix else str(k), v,
                  depth + 1)
    elif isinstance(obj, list):
        if len(obj) > 8:
            lines.append("  %s = [list len=%d first=%s]"
                         % (prefix, len(obj), _fmt(obj[0])[:200]))
        else:
            for i, v in enumerate(obj):
                _dump(lines, "%s[%d]" % (prefix, i), v, depth + 1)
    else:
        lines.append("  %s = %s" % (prefix, _fmt(obj)))


def render_summary(receipt):
    lines = []
    lines.append("OrthoGuard-XDP Phase 7A physics verification summary")
    lines.append("phase = phase7a-physics")
    summ = receipt.get("summary") or {}
    lines.append("all_pass = %s" % _fmt(summ.get("all_pass")))
    lines.append("failed_tests = %s" % _fmt(summ.get("failed")))
    lines.append("runtime_s = %s" % _fmt(summ.get("runtime_s")))
    lines.append("  python = %s" % ((receipt.get("phase") or {}).get("python")))
    lines.append("  %s" % RULE9_DISCLAIMER)
    tests = receipt.get("tests") or {}
    for key in ("7A-1", "7A-2", "7A-3a", "7A-3b", "7A-4", "7A-5"):
        blk = tests.get(key)
        if not isinstance(blk, dict):
            continue
        lines.append("")
        lines.append("== %s status=%s pass=%s =="
                     % (key, blk.get("status"), _fmt(blk.get("pass"))))
        _dump(lines, key, blk)
    lines.append("")
    lines.append("== Environment ==")
    _dump(lines, "environment", receipt.get("environment") or {})
    lines.append("")
    lines.append("== Tools ==")
    _dump(lines, "tools", receipt.get("tools") or {})
    return "\n".join(lines) + "\n"


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "--paced-upload-worker":
        return _paced_upload_worker(argv[1:])
    t_start = time.monotonic()
    receipt = {
        "phase": {"name": "phase7a-physics",
                  "generated_unix": int(time.time()),
                  "repo": str(REPO),
                  "python": PY,
                  "sys_executable": sys.executable,
                  "contract": ("runs after testbed/setup_testbed.sh; "
                               "testbed up, no XDP attached by this script")},
        "environment": {},
        "tools": {},
        "tests": {},
        "summary": {"all_pass": False, "failed": [], "runtime_s": None},
        "errors": {"top_error": None},
    }
    test_funcs = [("7A-1", test_7a1), ("7A-2", test_7a2),
                  ("7A-3a", test_7a3a), ("7A-3b", test_7a3b),
                  ("7A-4", test_7a4), ("7A-5", test_7a5)]
    try:
        try:
            uname = run_capture(["uname", "-a"], timeout=15)
            receipt["environment"]["uname"] = (uname["stdout"] or "").strip()
        except Exception as exc:
            receipt["environment"]["uname_error"] = (
                "%s: %s" % (type(exc).__name__, exc))
        try:
            nproc = run_capture(["nproc"], timeout=15)
            receipt["environment"]["nproc"] = _as_int(
                (nproc["stdout"] or "").strip(), None)
        except Exception:
            receipt["environment"]["nproc"] = None
        try:
            nslist = run_capture(["ip", "netns", "list"], timeout=15)
            receipt["environment"]["netns_list"] = [
                ln.split()[0] for ln in (nslist["stdout"] or "").splitlines()
                if ln.strip()]
            receipt["environment"]["netns_list_rc"] = nslist["rc"]
        except Exception as exc:
            receipt["environment"]["netns_list_error"] = (
                "%s: %s" % (type(exc).__name__, exc))
        receipt["tools"] = {
            "curl": _tool_first_line("curl", ["--version"]),
            "ethtool": _tool_first_line("ethtool", ["--version"]),
            "tcpdump": _tool_first_line("tcpdump", ["--version"]),
            "slowhttptest": _tool_first_line("slowhttptest", ["-h"]),
            "ping6": _tool_first_line("ping6", ["-V"]),
        }
        for key, func in test_funcs:
            try:
                rec = func()
            except Exception as exc:
                rec = {"pass": False, "status": "fail",
                       "error": "%s: %s" % (type(exc).__name__, exc)}
            if not isinstance(rec, dict):
                rec = {"pass": False, "status": "fail",
                       "error": "test returned non-dict"}
            rec.setdefault("pass", False)
            rec.setdefault("status", "pass" if rec["pass"] else "fail")
            receipt["tests"][key] = rec
            print("%s status=%s" % (key, rec.get("status")), flush=True)
    except Exception as exc:
        receipt["errors"]["top_error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        cleanup_all_bg()
        receipt["environment"]["nsenter_methods"] = dict(_NS_METHOD)
        failed = [k for k, _f in test_funcs
                  if not ((receipt["tests"].get(k) or {}).get("pass"))]
        receipt["summary"] = {
            "all_pass": bool(not failed and len(receipt["tests"]) == len(test_funcs)),
            "failed": failed,
            "runtime_s": round(time.monotonic() - t_start, 3)}
        RECEIPT_JSON.parent.mkdir(parents=True, exist_ok=True)
        with open(RECEIPT_JSON, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(receipt, fh, indent=2, sort_keys=True)
            fh.write("\n")
        with open(RECEIPT_TXT, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_summary(receipt))
        print("run_phase7a_physics: receipts written to %s and %s"
              % (RECEIPT_JSON, RECEIPT_TXT), flush=True)
    return 0 if receipt["summary"]["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())