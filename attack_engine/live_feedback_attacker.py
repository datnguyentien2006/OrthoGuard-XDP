#!/usr/bin/env python3
"""Live-feedback adaptive TLS C2 attacker for OrthoGuard-XDP (Phase 4.5B).

Replaces the Phase 4B offline EoT simulator with a true closed-loop
attacker: for each budget B0..B4 it executes short live probe rounds
through the enforcing XDP middlebox over real TLS sockets, scores
candidates by live delivered beacons (client-observed server ok
responses; no epoch_salt knowledge), picks the winner live, then runs
a fresh confirmation evaluation. Transport evasion includes the
TCP_MAXSEG socket option (genuine record segmentation), payload
padding, jittered timing, and dummy heartbeat connections.
Exactly one JSON object is printed to stdout.
"""

import argparse
import json
import math
import random
import socket
import ssl
import sys
import threading
import time

STOP = threading.Event()


def _signal_handler(signum, frame):
    STOP.set()


BUDGETS = ("B0", "B1", "B2", "B3", "B4")

# theta keys: tcp_maxseg, pad_bytes, interval_ms, jitter_frac, dummy_ratio
RANGES = {
    "B0": {"tcp_maxseg": (1460, 1460), "pad_bytes": (0, 0),
           "interval_ms": (250, 250), "jitter_frac": (0.0, 0.0),
           "dummy_ratio": (0.0, 0.0)},
    "B1": {"tcp_maxseg": (1000, 1460), "pad_bytes": (64, 256),
           "interval_ms": (200, 400), "jitter_frac": (0.0, 0.3),
           "dummy_ratio": (0.0, 0.0)},
    "B2": {"tcp_maxseg": (700, 1200), "pad_bytes": (256, 1024),
           "interval_ms": (150, 600), "jitter_frac": (0.0, 0.6),
           "dummy_ratio": (0.0, 0.3)},
    "B3": {"tcp_maxseg": (400, 900), "pad_bytes": (512, 2048),
           "interval_ms": (100, 900), "jitter_frac": (0.0, 1.0),
           "dummy_ratio": (0.0, 0.6)},
    "B4": {"tcp_maxseg": (256, 700), "pad_bytes": (1024, 4096),
           "interval_ms": (50, 1500), "jitter_frac": (0.0, 1.0),
           "dummy_ratio": (0.0, 1.0)},
}
INT_KEYS = {"tcp_maxseg", "pad_bytes", "interval_ms"}


def _tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def _c2_port(args):
    return int(getattr(args, 'port', None) or 9443)


def _c2_sni(args):
    return getattr(args, 'sni', None) or getattr(args, 'target', 'c2.victim.local')


def _https_beacon_frame(body, sni):
    return (b'POST /v1/beacon HTTP/1.1\r\nHost: ' + sni.encode()
            + b'\r\nContent-Type: application/json\r\nContent-Length: '
            + str(len(body)).encode() + b'\r\nConnection: keep-alive\r\n\r\n' + body)


def _sample(rng, ranges):
    th = {}
    for k, (lo, hi) in ranges.items():
        if k in INT_KEYS:
            th[k] = int(rng.randint(int(lo), int(hi)))
        else:
            th[k] = float(rng.uniform(float(lo), float(hi)))
    return th


def _default_candidate(ranges):
    th = {}
    for k, (lo, hi) in ranges.items():
        if k == "tcp_maxseg":
            th[k] = int(hi)
        elif k == "interval_ms":
            th[k] = int(math.sqrt(max(1.0, float(lo) * float(hi))))
        elif k in INT_KEYS:
            th[k] = int(lo)
        else:
            th[k] = float(lo)
    return th


def run_window(theta, seconds, args, seed_offset):
    ctx = _tls_context()
    rng = random.Random(int(args.seed) + seed_offset)
    lock = threading.Lock()
    counters = {"attempted": 0, "delivered": 0, "errors": 0,
                "bytes_sent": 0, "dummy_sent": 0}
    pad = int(theta["pad_bytes"])
    mss = int(theta["tcp_maxseg"])
    interval_s = float(theta["interval_ms"]) / 1000.0
    jit = float(theta["jitter_frac"])
    dummy_ratio = float(theta["dummy_ratio"])
    deadline = time.monotonic() + float(seconds)

    def connect_tls():
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(2.0)
        raw.bind((args.source_ip, 0))
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, mss)
        except (OSError, AttributeError):
            with lock:
                counters["errors"] += 1
        raw.connect((args.target, _c2_port(args)))
        return ctx.wrap_socket(raw, server_hostname=_c2_sni(args))

    def beacon():
        with lock:
            counters["attempted"] += 1
            seq = counters["attempted"]
        payload = {"cmd": "beacon", "seq": seq}
        if pad > 0:
            payload["pad"] = "x" * pad
        raw_data = (json.dumps(payload) + "\n").encode()
        data = _https_beacon_frame(raw_data, _c2_sni(args)) if getattr(args, 'transport', 'raw-tls') == 'https-c2' else raw_data
        ssock = connect_tls()
        try:
            with lock:
                counters["bytes_sent"] += len(data)
            ssock.sendall(data)
            received = b""
            ssock.settimeout(1.0)
            recv_deadline = time.monotonic() + 2.0
            while time.monotonic() < recv_deadline and len(received) < 65536:
                try:
                    chunk = ssock.recv(4096)
                except (socket.timeout, ssl.SSLError, OSError):
                    break
                if not chunk:
                    break
                received += chunk
            if getattr(args, 'transport', 'raw-tls') == 'https-c2':
                ok_count = 1 if b" 200 " in received.split(b"\r\n", 1)[0] else 0
            else:
                ok_count = sum(1 for tok in received.replace(b'"ok"', b'ok').split() if tok == b'ok')
            with lock:
                counters["delivered"] += int(ok_count)
            return ok_count > 0
        finally:
            try:
                ssock.close()
            except OSError:
                pass

    def dummy():
        ssock = connect_tls()
        try:
            with lock:
                counters["dummy_sent"] += 1
            if getattr(args, 'transport', 'raw-tls') == 'https-c2':
                ssock.sendall(_https_beacon_frame(b'{"cmd":"ping"}\n', _c2_sni(args)))
            else:
                ssock.sendall(b'{"cmd":"ping"}\n')
            ssock.settimeout(0.5)
            try:
                ssock.recv(4096)
            except (socket.timeout, ssl.SSLError, OSError):
                pass
        finally:
            try:
                ssock.close()
            except OSError:
                pass

    def worker():
        while not STOP.is_set() and time.monotonic() < deadline:
            try:
                if dummy_ratio > 0 and rng.random() < dummy_ratio:
                    dummy()
                beacon()
            except Exception:
                with lock:
                    counters["errors"] += 1
            if STOP.is_set():
                break
            wait_s = interval_s * (1.0 + rng.uniform(-jit, jit)) if jit else interval_s
            STOP.wait(max(0.01, wait_s))

    threads = [threading.Thread(target=worker, daemon=True)
               for _ in range(int(args.count))]
    start = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.monotonic()) + 10)
    actual = max(0.001, time.monotonic() - start)
    att = counters["attempted"]
    avg_app = (counters["bytes_sent"] / float(att)) if att else 0.0
    return {
        "beacons_attempted": int(att),
        "beacons_delivered": int(counters["delivered"]),
        "asr_live": (counters["delivered"] / float(att)) if att else 0.0,
        "effective_beacons_per_sec": counters["delivered"] / actual,
        "bytes_sent": int(counters["bytes_sent"]),
        "overhead_pct": ((avg_app - 60.0) / 60.0 * 100.0) if att else 0.0,
        "dummy_sent": int(counters["dummy_sent"]),
        "errors": int(counters["errors"]),
        "window_s": float(actual),
    }


def build_parser():
    p = argparse.ArgumentParser(description="Live-feedback adaptive attacker")
    p.add_argument("--budget", choices=list(BUDGETS), required=True)
    p.add_argument("--duration", type=float, default=15.0,
                   help="confirmation duration seconds")
    p.add_argument("--probe-duration", type=float, default=2.0)
    p.add_argument("--candidates", type=int, default=5)
    p.add_argument("--target", default="10.10.2.2")
    p.add_argument("--port", type=int, default=9443)
    p.add_argument("--transport", choices=["raw-tls", "https-c2"], default="raw-tls")
    p.add_argument("--sni", default="c2.victim.local")
    p.add_argument("--source-ip", default="10.10.1.2")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--count", type=int, default=4)
    p.add_argument("--output", default=None)
    return p


def main(argv=None):
    import signal as _signal
    _signal.signal(_signal.SIGTERM, _signal_handler)
    _signal.signal(_signal.SIGINT, _signal_handler)
    args = build_parser().parse_args(argv)
    ranges = RANGES[args.budget]
    if args.budget == "B0":
        candidates = [_default_candidate(ranges)]
    else:
        rng = random.Random(int(args.seed) * 1009
                            + BUDGETS.index(args.budget) * 7919 + 4242)
        candidates = [_default_candidate(ranges)]
        for _ in range(max(1, int(args.candidates) - 1)):
            candidates.append(_sample(rng, ranges))
    probe_results = []
    best_idx = 0
    best_key = None
    for i, theta in enumerate(candidates):
        res = run_window(theta, float(args.probe_duration), args,
                         1000 + i * 77)
        ratio = res["asr_live"]
        entry = {"theta": theta, "attempted": res["beacons_attempted"],
                 "delivered": res["beacons_delivered"],
                 "asr_live": ratio, "score": int(res["beacons_delivered"])}
        probe_results.append(entry)
        key = (int(res["beacons_delivered"]), ratio,
               -int(theta["pad_bytes"]))
        if best_key is None or key > best_key:
            best_key = key
            best_idx = i
    winner = candidates[best_idx]
    live = run_window(winner, float(args.duration), args, 555000)
    result = {
        "budget": args.budget,
        "theta": winner,
        "probe": {"duration_s": float(args.probe_duration),
                  "candidates": probe_results,
                  "chosen_index": int(best_idx)},
        "live": live,
        "asr_live": float(live["asr_live"]),
        "effective_beacons_per_sec": float(live["effective_beacons_per_sec"]),
        "bandwidth_overhead_pct": float(live["overhead_pct"]),
        "duration_s": float(args.duration),
        "seed": int(args.seed),
    }
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(result, sort_keys=True) + "\n")
        except OSError as exc:
            print("live_feedback_attacker: cannot write --output: %s" % exc,
                  file=sys.stderr)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
