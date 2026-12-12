#!/usr/bin/env python3
"""Real multi-profile benign traffic for OrthoGuard-XDP (Phase 4.5B).

Mixes small/medium/large HTTP downloads and TLS keep-alive sessions
against the multi-profile nginx victim, with an optional legitimate
Flash Crowd (ab) burst and optional background UDP/ICMP noise.
Exactly one JSON object is printed to stdout.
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
            for p in ("small", "medium", "large", "tls")
        }
        self.latencies_ms = []
        self.flash_result = None
        self.sources = [s.strip() for s in str(args.source_ips).split(",")
                        if s.strip()] or ["10.10.1.2"]
        self.ctx = _tls_context()

    def _count(self, profile, ok, body_len=0, lat_ms=None):
        with self.lock:
            self.counters["attempted"] += 1
            self.per_profile[profile]["attempted"] += 1
            if ok:
                self.counters["completed"] += 1
                self.per_profile[profile]["completed"] += 1
                self.counters["bytes"] += int(body_len)
                if lat_ms is not None:
                    self.latencies_ms.append(float(lat_ms))
            else:
                self.counters["errors"] += 1
                self.per_profile[profile]["errors"] += 1

    def worker(self, idx):
        rng = random.Random(int(self.args.seed) * 7919 + idx * 104729)
        source = self.sources[idx % len(self.sources)]
        target = self.args.target
        http_conn = None
        tls_conn = None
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
                    body_len = len(body)
            except Exception:
                ok = False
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
                        (time.monotonic() - t0) * 1000.0 if ok else None)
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

    def run(self):
        if self.args.probe_only:
            threads = [threading.Thread(target=self.probe_worker,
                                        daemon=True)]
        else:
            threads = [threading.Thread(target=self.worker, args=(i,),
                                        daemon=True)
                       for i in range(int(self.args.concurrency))]
        if self.args.flash and not self.args.probe_only:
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
            "per_profile": self.per_profile,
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
