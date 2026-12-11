#!/usr/bin/env python3
"""Benign live HTTP/HTTPS traffic generator for OrthoGuard-XDP Phase 1.

Rule 8: live sockets only. Normal mode generates short-lived, new
connections (one GET / per connection, Connection: close) from worker
threads until the duration deadline. Probe-only mode runs a single
loop that (a) performs counted benign GET / requests and (b) separately
scrapes the victim /nginx_status endpoint (not counted in flows_*) for
victim-side saturation telemetry (active/reading/writing/waiting).

Only the final JSON object is printed to stdout, exactly once, even on
SIGTERM/SIGINT (a stop flag is set and the finally block prints).
"""

import argparse
import http.client
import json
import math
import random
import re
import signal
import ssl
import statistics
import sys
import threading
import time

STOP = threading.Event()


def _signal_handler(signum, frame):
    STOP.set()


def build_parser():
    parser = argparse.ArgumentParser(description="Benign traffic generator (live sockets)")
    parser.add_argument("--target", default="10.10.2.2")
    parser.add_argument("--duration", type=float, default=20.0)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--source-ip", default="10.10.1.2")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--https-prob", type=float, default=0.3)
    parser.add_argument("--output", default=None, help="optional: also write JSON result here")
    parser.add_argument("--probe-only", action="store_true",
                        help="single-loop mode: counted GET / probes plus /nginx_status scraping")
    parser.add_argument("--probe-interval", type=float, default=1.0)
    return parser


def make_ssl_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def latency_stats(latencies_ms):
    if not latencies_ms:
        return 0.0, 0.0, 0
    ordered = sorted(latencies_ms)
    median = float(statistics.median(ordered))
    rank = int(math.ceil(0.95 * len(ordered)))
    idx = min(max(rank - 1, 0), len(ordered) - 1)
    return median, float(ordered[idx]), len(ordered)


def do_counted_request(target, source_ip, use_https, ssl_ctx, timeout=5.0):
    """One new connection, GET /, fully read. Returns (status, latency_ms)."""
    start = time.monotonic()
    if use_https:
        conn = http.client.HTTPSConnection(
            target, 8443, timeout=timeout,
            source_address=(source_ip, 0), context=ssl_ctx,
        )
    else:
        conn = http.client.HTTPConnection(
            target, 8080, timeout=timeout, source_address=(source_ip, 0)
        )
    try:
        conn.request("GET", "/", headers={"Host": target, "Connection": "close"})
        resp = conn.getresponse()
        resp.read()
        return resp.status, (time.monotonic() - start) * 1000.0
    finally:
        conn.close()


def scrape_nginx_status(target, source_ip, timeout=5.0):
    """Fetch /nginx_status (not counted as a flow); return parsed dict or None."""
    conn = http.client.HTTPConnection(
        target, 8080, timeout=timeout, source_address=(source_ip, 0)
    )
    try:
        conn.request("GET", "/nginx_status", headers={"Host": target, "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()
    active_m = re.search(r"Active connections:\s*(\d+)", body)
    rw_m = re.search(r"Reading:\s*(\d+)\s+Writing:\s*(\d+)\s+Waiting:\s*(\d+)", body)
    acc_m = re.search(r"accepts\s+handled\s+requests\s*\n\s*(\d+)\s+(\d+)\s+(\d+)", body)
    if not active_m or not rw_m:
        return None
    sample = {
        "active": int(active_m.group(1)),
        "reading": int(rw_m.group(1)),
        "writing": int(rw_m.group(2)),
        "waiting": int(rw_m.group(3)),
    }
    if acc_m:
        sample["accepts"] = int(acc_m.group(1))
        sample["handled"] = int(acc_m.group(2))
        sample["requests"] = int(acc_m.group(3))
    return sample


class Counters:
    def __init__(self):
        self.lock = threading.Lock()
        self.flows_attempted = 0
        self.flows_completed = 0
        self.http_200 = 0
        self.errors = 0
        self.latencies_ms = []

    def note_attempt(self):
        with self.lock:
            self.flows_attempted += 1

    def note_success(self, status, latency_ms):
        with self.lock:
            self.flows_completed += 1
            if status == 200:
                self.http_200 += 1
            self.latencies_ms.append(latency_ms)

    def note_error(self):
        with self.lock:
            self.errors += 1

    def snapshot(self):
        with self.lock:
            return (self.flows_attempted, self.flows_completed, self.http_200,
                    self.errors, list(self.latencies_ms))


def worker_normal(tid, args, ssl_ctx, counters, deadline):
    rng = random.Random(args.seed * 100003 + tid)
    while not STOP.is_set() and time.monotonic() < deadline:
        use_https = rng.random() < args.https_prob
        counters.note_attempt()
        try:
            status, latency_ms = do_counted_request(
                args.target, args.source_ip, use_https, ssl_ctx, timeout=5.0
            )
            counters.note_success(status, latency_ms)
        except (OSError, http.client.HTTPException, ssl.SSLError):
            counters.note_error()


def run_probe(args, counters, deadline, start_mono):
    samples = []
    while not STOP.is_set() and time.monotonic() < deadline:
        counters.note_attempt()
        try:
            status, latency_ms = do_counted_request(
                args.target, args.source_ip, False, None, timeout=5.0
            )
            counters.note_success(status, latency_ms)
        except (OSError, http.client.HTTPException):
            counters.note_error()
        try:
            parsed = scrape_nginx_status(args.target, args.source_ip, timeout=5.0)
        except (OSError, http.client.HTTPException):
            parsed = None
        if parsed is not None:
            sample = {"t_rel": round(time.monotonic() - start_mono, 3)}
            sample.update(parsed)
            samples.append(sample)
        STOP.wait(max(0.0, args.probe_interval))
    return samples


def main(argv=None):
    args = build_parser().parse_args(argv)
    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)

    start_mono = time.monotonic()
    deadline = start_mono + args.duration
    ssl_ctx = make_ssl_context()
    counters = Counters()
    result = None
    probe_samples = []
    try:
        if args.probe_only:
            probe_samples = run_probe(args, counters, deadline, start_mono)
        else:
            threads = []
            for tid in range(args.concurrency):
                t = threading.Thread(
                    target=worker_normal, args=(tid, args, ssl_ctx, counters, deadline),
                    daemon=True,
                )
                t.start()
                threads.append(t)
            for t in threads:
                t.join()
    finally:
        elapsed = time.monotonic() - start_mono
        attempted, completed, http200, errors, latencies = counters.snapshot()
        median_ms, p95_ms, n_lat = latency_stats(latencies)
        result = {
            "flows_attempted": attempted,
            "flows_completed": completed,
            "http_200": http200,
            "errors": errors,
            "median_latency_ms": median_ms,
            "p95_latency_ms": p95_ms,
            "latency_sample_count": n_lat,
            "duration_s": elapsed,
            "source_ip": args.source_ip,
        }
        if args.probe_only:
            actives = [s["active"] for s in probe_samples]
            waitings = [s["waiting"] for s in probe_samples]
            result["probe_samples"] = probe_samples
            result["nginx_active_mean"] = (sum(actives) / len(actives)) if actives else 0.0
            result["nginx_active_max"] = max(actives) if actives else 0
            result["nginx_waiting_mean"] = (sum(waitings) / len(waitings)) if waitings else 0.0
            result["nginx_waiting_max"] = max(waitings) if waitings else 0
            result["last_sample"] = probe_samples[-1] if probe_samples else None
        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as fh:
                    json.dump(result, fh, sort_keys=True)
                    fh.write("\n")
            except OSError as exc:
                print("benign_traffic: cannot write --output: %s" % exc, file=sys.stderr)
        print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
