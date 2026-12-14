#!/usr/bin/env python3
"""Real multi-profile benign traffic for OrthoGuard-XDP (Phase 4.5B + 7A).

Mixes small/medium/large HTTP downloads and TLS keep-alive sessions
against the multi-profile nginx victim, with an optional legitimate
Flash Crowd (ab) burst and optional background UDP/ICMP noise.
Exactly one JSON object is printed to stdout.

Phase 7A adds --profile http2 (curl --http2 against the TLS victim),
--profile sse (server-sent events) and --profile chunked_upload
(paced manual-chunked POST /upload).  The default --profile mixed
preserves the Phase-4.5B behaviour, CLI and JSON keys unchanged;
the new profiles are additive (per_profile gains total / median_ms
/ p95_ms, and for the new profiles errors is a list of messages,
with error_count kept as the integer count).
"""

import argparse
import http.client
import json
import random
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time

STOP = threading.Event()

LEGACY_PROFILES = ("small", "medium", "large", "tls")
NEW_PROFILES = ("http2", "sse", "chunked_upload")
ALL_PROFILES = LEGACY_PROFILES + NEW_PROFILES
# .bin asset names must match setup_testbed.sh www assets; non-.bin paths 404 (completion ~0.33).
HTTP2_PATHS = ("/api/small", "/assets/medium.bin", "/assets/large.bin")
HTTP2_HOSTNAME = "www.victim.local"
MAX_ERROR_MESSAGES = 50
DEFAULT_SSE_EVENTS = 8
DEFAULT_SSE_INTERVAL_MS = 800
SSE_TIMEOUT_S = 15.0


def _signal_handler(signum, frame):
    STOP.set()


def _tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def _checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += struct.unpack("!H", data[i:i + 2])[0]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


class MultiBenign:
    def __init__(self, args):
        self.args = args
        self.deadline = time.monotonic() + float(args.duration)
        self.lock = threading.Lock()
        self.counters = {
            "attempted": 0, "completed": 0, "errors": 0,
            "bytes": 0, "noise_sent": 0, "noise_errors": 0,
        }
        self.per_profile = {
            p: {"attempted": 0, "completed": 0, "errors": 0}
            for p in ALL_PROFILES
        }
        self.per_profile_latencies = {p: [] for p in ALL_PROFILES}
        self.per_profile_error_messages = {p: [] for p in ALL_PROFILES}
        self.profile_details = {
            "http2": {"http_200": 0, "paths": list(HTTP2_PATHS),
                      "ipv6": bool(getattr(args, "ipv6", False)),
                      "parallel": bool(getattr(args, "parallel", False))},
            "sse": {"events": int(getattr(args, "sse_events", DEFAULT_SSE_EVENTS)),
                    "interval_ms": int(getattr(args, "sse_interval_ms", DEFAULT_SSE_INTERVAL_MS)),
                    "use_tls": bool(getattr(args, "use_tls", False)),
                    "frames": [], "expected_min_frames": None},
            "chunked_upload": {"uploads": 0, "bytes_sent": 0, "bytes_read": [],
                               "mismatches": 0,
                               "upload_bytes": int(getattr(args, "upload_bytes", 32768)),
                               "chunk_bytes": int(getattr(args, "chunk_bytes", 8192)),
                               "chunk_delay_ms": int(getattr(args, "chunk_delay_ms", 100))},
        }
        self.latencies_ms = []
        self.flash_result = None
        self.sources = [s.strip() for s in str(args.source_ips).split(",")
                        if s.strip()] or ["10.10.1.2"]
        self.ctx = _tls_context()

    def _count(self, profile, ok, body_len=0, lat_ms=None, error=None):
        with self.lock:
            self.counters["attempted"] += 1
            self.per_profile[profile]["attempted"] += 1
            if ok:
                self.counters["completed"] += 1
                self.per_profile[profile]["completed"] += 1
                self.counters["bytes"] += int(body_len)
                if lat_ms is not None:
                    self.latencies_ms.append(float(lat_ms))
                    self.per_profile_latencies[profile].append(float(lat_ms))
            else:
                self.counters["errors"] += 1
                self.per_profile[profile]["errors"] += 1
                messages = self.per_profile_error_messages[profile]
                if error and len(messages) < MAX_ERROR_MESSAGES:
                    messages.append(str(error)[:300])

    def worker(self, idx):
        rng = random.Random(int(self.args.seed) * 7919 + idx * 104729)
        source = self.sources[idx % len(self.sources)]
        target = self.args.target
        http_conn = None
        tls_conn = None
        forced = getattr(self.args, "profile", "mixed")
        if forced in LEGACY_PROFILES:
            profiles = ((forced, 1.0),)
        else:
            profiles = (("small", 0.4), ("medium", 0.2), ("large", 0.1),
                        ("tls", 0.3))
        paths = {"small": "/api/small", "medium": "/assets/medium.bin",
                 "large": "/assets/large.bin", "tls": "/api/small"}
        while not STOP.is_set() and time.monotonic() < self.deadline:
            r = rng.random()
            acc = 0.0
            profile = "small"
            for name, w in profiles:
                acc += w
                if r < acc:
                    profile = name
                    break
            t0 = time.monotonic()
            ok = False
            body_len = 0
            error_msg = None
            try:
                if profile == "tls":
                    if tls_conn is None:
                        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        raw.settimeout(5.0)
                        raw.bind((source, 0))
                        raw.connect((target, 8443))
                        tls_conn = http.client.HTTPSConnection(
                            target, 8443, timeout=5.0, context=self.ctx)
                        tls_conn.sock = self.ctx.wrap_socket(
                            raw, server_hostname=target)
                    tls_conn.request("GET", paths["tls"])
                    resp = tls_conn.getresponse()
                    body = resp.read()
                    ok = (resp.status == 200)
                    if not ok:
                        error_msg = "tls status %s" % resp.status
                    body_len = len(body)
                else:
                    if http_conn is None:
                        http_conn = http.client.HTTPConnection(
                            target, 8080, timeout=5.0,
                            source_address=(source, 0))
                    http_conn.request("GET", paths[profile])
                    resp = http_conn.getresponse()
                    body = resp.read()
                    ok = (resp.status == 200)
                    if not ok:
                        error_msg = "http status %s" % resp.status
                    body_len = len(body)
            except Exception as exc:
                ok = False
                error_msg = "%s: %s" % (type(exc).__name__, exc)
                for conn in (http_conn, tls_conn):
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
                http_conn = None
                tls_conn = None
                STOP.wait(0.05)
            self._count(profile, ok, body_len,
                        (time.monotonic() - t0) * 1000.0 if ok else None,
                        error=error_msg)
        for conn in (http_conn, tls_conn):
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def probe_worker(self):
        source = self.sources[0]
        target = self.args.target
        conn = http.client.HTTPConnection(
            target, 8080, timeout=5.0, source_address=(source, 0))
        while not STOP.is_set() and time.monotonic() < self.deadline:
            t0 = time.monotonic()
            ok = False
            try:
                conn.request("GET", "/api/small")
                resp = conn.getresponse()
                resp.read()
                ok = (resp.status == 200)
            except Exception:
                ok = False
                try:
                    conn.close()
                except Exception:
                    pass
                STOP.wait(0.05)
                conn = http.client.HTTPConnection(
                    target, 8080, timeout=5.0, source_address=(source, 0))
            self._count("small", ok, 0,
                        (time.monotonic() - t0) * 1000.0 if ok else None)
        try:
            conn.close()
        except Exception:
            pass

    def flash_thread(self):
        delay = 0.25 * float(self.args.duration)
        if STOP.wait(delay):
            return
        url = "http://%s:8080/api/small" % self.args.target
        try:
            proc = subprocess.Popen(
                ["ab", "-n", "1500", "-c", "30", "-s", "2", url],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                out, err = proc.communicate(
                    timeout=max(1.0, self.deadline - time.monotonic() + 20.0))
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    out, err = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out, err = proc.communicate(timeout=5)
            res = subprocess.CompletedProcess(proc.args, proc.returncode,
                                              stdout=out, stderr=err)
            completed = None
            failed = None
            for line in (res.stdout or "").splitlines():
                if line.startswith("Complete requests:"):
                    try:
                        completed = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        pass
                elif line.startswith("Failed requests:"):
                    try:
                        failed = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        pass
            self.flash_result = {"completed": completed, "failed": failed,
                                 "rc": int(res.returncode)}
        except Exception as exc:
            self.flash_result = {"completed": None, "failed": None,
                                 "rc": -1, "error": str(exc)[:300]}

    def noise_thread(self):
        rng = random.Random(int(self.args.seed) + 31337)
        seq = 0
        while not STOP.is_set() and time.monotonic() < self.deadline:
            seq += 1
            src = self.sources[seq % len(self.sources)]
            try:
                us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                us.settimeout(0.2)
                us.bind((src, 0))
                tid = rng.getrandbits(16)
                pkt = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
                pkt += b"\x03www\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
                us.sendto(pkt, (self.args.target, 53))
                us.close()
                with self.lock:
                    self.counters["noise_sent"] += 1
            except Exception:
                with self.lock:
                    self.counters["noise_errors"] += 1
            if seq % 4 == 0:
                try:
                    rs = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                                       socket.IPPROTO_ICMP)
                    rs.settimeout(0.2)
                    ident = rng.getrandbits(16)
                    payload = b"og45b"
                    hdr0 = struct.pack("!BBHHH", 8, 0, 0, ident, seq & 0xFFFF)
                    csum = _checksum(hdr0 + payload)
                    pkt = struct.pack("!BBHHH", 8, 0, csum, ident,
                                      seq & 0xFFFF) + payload
                    rs.sendto(pkt, (self.args.target, 0))
                    rs.close()
                    with self.lock:
                        self.counters["noise_sent"] += 1
                except Exception:
                    with self.lock:
                        self.counters["noise_errors"] += 1
            STOP.wait(0.05)

    @staticmethod
    def _p95_ms(sorted_lats):
        if not sorted_lats:
            return 0.0
        return float(sorted_lats[int(0.95 * (len(sorted_lats) - 1))])

    def _finalize_per_profile(self):
        """Legacy keys preserved; total/median_ms/p95_ms added.

        Legacy profiles (small/medium/large/tls) keep errors as the
        integer count, exactly as before.  New profiles (http2/sse/
        chunked_upload) follow the Phase-7A shape: errors is a list
        of messages, with error_count carrying the integer count.
        Every profile also carries errors_list with the messages.
        """
        result = {}
        for profile in ALL_PROFILES:
            stats = self.per_profile[profile]
            lats = sorted(self.per_profile_latencies[profile])
            messages = list(self.per_profile_error_messages[profile])
            entry = {
                "attempted": int(stats["attempted"]),
                "total": int(stats["attempted"]),
                "completed": int(stats["completed"]),
                "median_ms": float(statistics.median(lats)) if lats else 0.0,
                "p95_ms": self._p95_ms(lats),
                "error_count": int(stats["errors"]),
                "errors_list": messages,
            }
            if profile in NEW_PROFILES:
                entry["errors"] = messages
            else:
                entry["errors"] = int(stats["errors"])
            result[profile] = entry
        return result

    def _http2_command(self, path):
        if getattr(self.args, "ipv6", False):
            url = "https://%s:8443%s" % (HTTP2_HOSTNAME, path)
            resolve = "%s:8443:[fd00:10:2::2]" % HTTP2_HOSTNAME
        else:
            url = "https://%s:8443%s" % (HTTP2_HOSTNAME, path)
            resolve = "%s:8443:%s" % (HTTP2_HOSTNAME, self.args.target)
        return ["curl", "--http2", "-k", "-s", "-o", "/dev/null",
                "-w", "%{http_code} %{time_total}", url,
                "--resolve", resolve]

    def _http2_once(self, path):
        t0 = time.monotonic()
        try:
            proc = subprocess.run(self._http2_command(path),
                                  capture_output=True, text=True, timeout=10.0)
        except subprocess.TimeoutExpired:
            return False, None, "curl timeout path=%s" % path
        except Exception as exc:
            return False, None, "curl %s: %s" % (type(exc).__name__, exc)
        lat_ms = (time.monotonic() - t0) * 1000.0
        fields = (proc.stdout or "").strip().split()
        code = None
        if fields:
            try:
                code = int(fields[0])
            except ValueError:
                code = None
            if len(fields) >= 2:
                try:
                    lat_ms = float(fields[1]) * 1000.0
                except ValueError:
                    pass
        if proc.returncode != 0:
            return False, None, "curl rc=%d path=%s stderr=%s" % (
                int(proc.returncode), path, (proc.stderr or "").strip()[:200])
        if code != 200:
            return False, None, "http2 status %s path=%s" % (code, path)
        return True, lat_ms, None

    def http2_worker(self, idx):
        offset = int(idx)
        seq = 0
        while not STOP.is_set() and time.monotonic() < self.deadline:
            path = HTTP2_PATHS[(offset + seq) % len(HTTP2_PATHS)]
            seq += 1
            ok, lat_ms, error_msg = self._http2_once(path)
            if ok:
                with self.lock:
                    self.profile_details["http2"]["http_200"] += 1
                self._count("http2", True, 0, lat_ms)
            else:
                self._count("http2", False, 0, None, error=error_msg)
                STOP.wait(0.05)

    def _sse_once(self, source):
        events = int(self.args.sse_events)
        interval_ms = int(self.args.sse_interval_ms)
        use_tls = bool(getattr(self.args, "use_tls", False))
        ipv6 = bool(getattr(self.args, "ipv6", False))
        path = "/sse?events=%d&interval_ms=%d" % (events, interval_ms)
        t0 = time.monotonic()
        frames = 0
        status_line = ""
        error_msg = None
        sock = None
        try:
            family = socket.AF_INET6 if ipv6 else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(SSE_TIMEOUT_S)
            if source and (":" in str(source)) == (family == socket.AF_INET6):
                try:
                    sock.bind((source, 0))
                except OSError:
                    pass
            if ipv6:
                connect_addr = ("fd00:10:2::2", 8443 if use_tls else 8080)
            else:
                connect_addr = (self.args.target, 8443 if use_tls else 8080)
            sock.connect(connect_addr)
            if use_tls:
                sock = self.ctx.wrap_socket(sock, server_hostname=HTTP2_HOSTNAME)
                sock.settimeout(SSE_TIMEOUT_S)
                host_hdr = "%s:%d" % (HTTP2_HOSTNAME, connect_addr[1])
            else:
                host_hdr = "%s:%d" % (connect_addr[0], connect_addr[1])
            request = (
                "GET %s HTTP/1.1\r\nHost: %s\r\nAccept: text/event-stream\r\n"
                "Connection: close\r\n\r\n" % (path, host_hdr))
            sock.sendall(request.encode("ascii"))
            buf = bytearray()
            while not STOP.is_set():
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    error_msg = "sse timeout after %d frame(s)" % frames
                    break
                except ssl.SSLError as exc:
                    error_msg = "sse tls error %s" % exc
                    break
                if not chunk:
                    break
                buf.extend(chunk)
                if not status_line:
                    line = bytes(buf).split(b"\r\n", 1)[0]
                    status_line = line.decode("utf-8", errors="replace")
                frames = bytes(buf).count(b"data:")
                if frames >= events:
                    break
            else:
                error_msg = error_msg or "sse stopped before completion"
        except Exception as exc:
            error_msg = "%s: %s" % (type(exc).__name__, exc)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        duration_ms = (time.monotonic() - t0) * 1000.0
        expected_min = max(0, events - 1)
        ok = bool(error_msg is None and frames >= expected_min
                  and status_line.startswith("HTTP/"))
        if not ok and error_msg is None:
            if not status_line.startswith("HTTP/"):
                error_msg = "sse bad/no status line %r" % status_line[:80]
            elif frames < expected_min:
                error_msg = "sse frames %d < expected >=%d" % (frames, expected_min)
        return ok, duration_ms, error_msg, frames

    def sse_worker(self, idx):
        source = self.sources[int(idx) % len(self.sources)]
        events = int(self.args.sse_events)
        expected_min = max(0, events - 1)
        with self.lock:
            self.profile_details["sse"]["expected_min_frames"] = expected_min
        while not STOP.is_set() and time.monotonic() < self.deadline:
            ok, duration_ms, error_msg, frames = self._sse_once(source)
            with self.lock:
                self.profile_details["sse"]["frames"].append(int(frames))
            if ok:
                self._count("sse", True, 0, duration_ms)
            else:
                self._count("sse", False, 0, None,
                            error=error_msg or "sse frames %d < %d" % (frames, expected_min))
                STOP.wait(0.05)

    def _chunked_upload_once(self):
        total = int(self.args.upload_bytes)
        chunk_bytes = int(self.args.chunk_bytes)
        delay_s = int(self.args.chunk_delay_ms) / 1000.0
        use_tls = bool(getattr(self.args, "use_tls", False))
        t0 = time.monotonic()
        sent = 0
        body = b""
        error_msg = None
        conn = None
        bytes_read = None
        try:
            if use_tls:
                conn = http.client.HTTPSConnection(
                    self.args.target, 8443, timeout=15.0, context=self.ctx)
            else:
                source = self.sources[0]
                if ":" in str(self.args.target):
                    conn = http.client.HTTPConnection(
                        self.args.target, 8080, timeout=15.0)
                else:
                    conn = http.client.HTTPConnection(
                        self.args.target, 8080, timeout=15.0,
                        source_address=(source, 0))
            conn.putrequest("POST", "/upload", skip_accept_encoding=True)
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Transfer-Encoding", "chunked")
            conn.endheaders()
            offset = 0
            while offset < total and not STOP.is_set():
                n = min(chunk_bytes, total - offset)
                piece = bytes(65 + ((offset + i) % 26) for i in range(n))
                conn.send(("%x\r\n" % n).encode("ascii") + piece + b"\r\n")
                offset += n
                sent = offset
                if offset < total:
                    STOP.wait(delay_s)
            conn.send(b"0\r\n\r\n")
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                error_msg = "chunked_upload status %s" % resp.status
            else:
                try:
                    payload = json.loads(body.decode("utf-8", errors="replace"))
                except Exception:
                    payload = None
                if isinstance(payload, dict) and "bytes_read" not in payload:
                    for alias in ("bytes_received", "received", "n"):
                        if alias in payload:
                            payload = dict(payload)
                            payload["bytes_read"] = payload[alias]
                            break
                if not isinstance(payload, dict) or "bytes_read" not in payload:
                    error_msg = "chunked_upload missing bytes_read in response %r" % (
                        body[:200],)
                else:
                    try:
                        bytes_read = int(payload["bytes_read"])
                    except Exception:
                        bytes_read = None
                        error_msg = "chunked_upload bad bytes_read %r" % (
                            payload.get("bytes_read"),)
                    if bytes_read is not None and bytes_read != sent:
                        error_msg = (
                            "chunked_upload bytes_read mismatch: read=%d sent=%d"
                            % (bytes_read, sent))
        except Exception as exc:
            error_msg = "%s: %s" % (type(exc).__name__, exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        lat_ms = (time.monotonic() - t0) * 1000.0
        ok = bool(error_msg is None and bytes_read is not None and bytes_read == sent)
        return ok, lat_ms, error_msg, sent, bytes_read

    def chunked_worker(self, idx):
        while not STOP.is_set() and time.monotonic() < self.deadline:
            ok, lat_ms, error_msg, sent, bytes_read = self._chunked_upload_once()
            with self.lock:
                details = self.profile_details["chunked_upload"]
                details["uploads"] += 1
                details["bytes_sent"] += int(sent)
                details["bytes_read"].append(bytes_read)
                if error_msg and "mismatch" in str(error_msg):
                    details["mismatches"] += 1
            if ok:
                # body_len 0: bytes_downloaded stays download-only;
                # upload byte counts live in profile_details.
                self._count("chunked_upload", True, 0, lat_ms)
            else:
                self._count("chunked_upload", False, 0, None, error=error_msg)
                STOP.wait(0.05)

    def run(self):
        profile = getattr(self.args, "profile", "mixed")
        if self.args.probe_only:
            threads = [threading.Thread(target=self.probe_worker,
                                        daemon=True)]
        elif profile == "http2":
            n_threads = int(self.args.concurrency) if getattr(self.args, "parallel", False) else 1
            threads = [threading.Thread(target=self.http2_worker, args=(i,),
                                        daemon=True) for i in range(max(1, n_threads))]
        elif profile == "sse":
            threads = [threading.Thread(target=self.sse_worker, args=(i,),
                                        daemon=True)
                       for i in range(int(self.args.concurrency))]
        elif profile == "chunked_upload":
            threads = [threading.Thread(target=self.chunked_worker, args=(i,),
                                        daemon=True)
                       for i in range(int(self.args.concurrency))]
        else:
            threads = [threading.Thread(target=self.worker, args=(i,),
                                        daemon=True)
                       for i in range(int(self.args.concurrency))]
        if self.args.flash and not self.args.probe_only and profile == "mixed":
            threads.append(threading.Thread(target=self.flash_thread,
                                            daemon=True))
        if self.args.noise:
            threads.append(threading.Thread(target=self.noise_thread,
                                            daemon=True))
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=max(0.0, self.deadline - time.monotonic()) + 30)
            if time.monotonic() >= self.deadline:
                pass
        att = self.counters["attempted"]
        comp = self.counters["completed"]
        lats = sorted(self.latencies_ms)
        result = {
            "flows_attempted": int(att),
            "flows_completed": int(comp),
            "completion_rate": (comp / float(att)) if att else 0.0,
            "http_errors": int(self.counters["errors"]),
            "median_ms": float(statistics.median(lats)) if lats else 0.0,
            "p95_ms": float(lats[int(0.95 * (len(lats) - 1))]) if lats else 0.0,
            "latency_sample_count": int(len(lats)),
            "bytes_downloaded": int(self.counters["bytes"]),
            "per_profile": self._finalize_per_profile(),
            "profile": getattr(self.args, "profile", "mixed"),
            "profile_details": self.profile_details,
            "duration_s": float(self.args.duration),
            "flash_ab": self.flash_result,
            "noise_sent": int(self.counters["noise_sent"]) if self.args.noise else None,
            "noise_errors": int(self.counters["noise_errors"]) if self.args.noise else None,
            "probe_success": (comp / float(att)) if (self.args.probe_only and att) else (0.0 if self.args.probe_only else None),
        }
        return result


def build_parser():
    p = argparse.ArgumentParser(description="Multi-profile benign traffic")
    p.add_argument("--duration", type=float, default=20.0)
    p.add_argument("--target", default="10.10.2.2")
    p.add_argument("--source-ips", default="10.10.1.2,10.10.1.3")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--concurrency", type=int, default=8)
    p.add_argument("--flash", action="store_true")
    p.add_argument("--noise", action="store_true")
    p.add_argument("--probe-only", action="store_true")
    p.add_argument("--output", default=None)
    p.add_argument("--profile", default="mixed",
                   choices=["mixed", "small", "medium", "large", "tls",
                            "http2", "sse", "chunked_upload"],
                   help="mixed (Phase-4.5B default) or a single profile; "
                        "http2/sse/chunked_upload are Phase-7A profiles")
    p.add_argument("--parallel", action="store_true",
                   help="http2: run curl requests in parallel threads "
                        "(default sequential)")
    p.add_argument("--ipv6", action="store_true",
                   help="http2/sse: use [fd00:10:2::2] instead of the IPv4 target")
    p.add_argument("--use-tls", action="store_true",
                   help="sse/chunked_upload: use HTTPS on 8443 via "
                        "www.victim.local instead of HTTP on 8080")
    p.add_argument("--sse-events", type=int, default=DEFAULT_SSE_EVENTS)
    p.add_argument("--sse-interval-ms", type=int, default=DEFAULT_SSE_INTERVAL_MS)
    p.add_argument("--upload-bytes", type=int, default=32768,
                   help="chunked_upload total body bytes (spec 16-64 KiB)")
    p.add_argument("--chunk-bytes", type=int, default=8192,
                   help="chunked_upload chunk size (spec 4-16 KiB)")
    p.add_argument("--chunk-delay-ms", type=int, default=100,
                   help="chunked_upload delay between chunks (spec 50-150 ms)")
    return p


def main(argv=None):
    import signal as _signal
    _signal.signal(_signal.SIGTERM, _signal_handler)
    _signal.signal(_signal.SIGINT, _signal_handler)
    args = build_parser().parse_args(argv)
    result = MultiBenign(args).run()
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(result, sort_keys=True) + "\n")
        except OSError as exc:
            print("live_multi_benign: cannot write --output: %s" % exc,
                  file=sys.stderr)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
