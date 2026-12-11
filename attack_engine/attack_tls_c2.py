#!/usr/bin/env python3
"""TLS 1.3 C2 beacon live-socket attack agent for OrthoGuard-XDP Phase 1.

Rule 8: live sockets only. Each beacon is a fresh TCP connection
bound to the attacker source IP, wrapped in TLS 1.3 (unverified,
SNI = victim IP), carrying one JSON line to the victim C2 server in
testbed/tls_c2_server.py. ``beacons_delivered`` here is the client's
own view (reply parsed with status ok); the experiment's authoritative
delivery count is the victim server's cumulative ``valid`` counter
delta, recorded by the orchestrator.

- baseline: fixed {"cmd": "beacon", "seq": n} beacons every 0.25 s.
- evasive: padded payloads (random 50-600 x's), uniform 0.1-1.5 s
  sleeps, and ~25% burst probability sending 2-4 extra back-to-back
  beacons (seq increments per beacon).

Counters are kept per client thread and summed at the end. SIGTERM /
SIGINT stops gracefully; exactly one JSON object is printed.
"""

import argparse
import json
import random
import signal
import socket
import ssl
import sys
import threading
import time

STOP = threading.Event()


def _signal_handler(signum, frame):
    STOP.set()


def build_parser():
    parser = argparse.ArgumentParser(description="TLS C2 beacon attack (live sockets)")
    parser.add_argument("--mode", choices=["baseline", "evasive"], default="baseline")
    parser.add_argument("--duration", type=float, default=20.0)
    parser.add_argument("--clients", type=int, default=4)
    parser.add_argument("--target", default="10.10.2.2")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--source-ip", default="10.10.1.2")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", default=None)
    return parser


class SeqAllocator:
    def __init__(self):
        self.lock = threading.Lock()
        self.value = 0

    def next(self):
        with self.lock:
            self.value += 1
            return self.value


def make_ssl_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def recv_line(sock, cap=4096):
    data = bytearray()
    while len(data) < cap:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
        if b"\n" in chunk:
            break
    return bytes(data)


def send_beacon(args, ssl_ctx, payload_dict, counters):
    """One beacon attempt. counters is the per-client dict (no lock needed
    unless shared; each client thread owns its dict). Returns delivered bool."""
    encoded = (json.dumps(payload_dict) + "\n").encode("utf-8")
    counters["beacons_attempted"] += 1
    counters["bytes_sent"] += len(encoded)
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        sock.bind((args.source_ip, 0))
        sock.connect((args.target, args.port))
        tls_sock = ssl_ctx.wrap_socket(sock, server_hostname=args.target)
        sock = tls_sock
        tls_sock.sendall(encoded)
        raw = recv_line(tls_sock, cap=4096)
        try:
            reply = json.loads(raw.decode("utf-8", errors="replace").strip())
        except ValueError:
            reply = None
        if isinstance(reply, dict) and reply.get("status") == "ok":
            counters["beacons_delivered"] += 1
            return True
        return False
    except (OSError, ssl.SSLError):
        counters["errors"] += 1
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def client_thread(idx, args, ssl_ctx, seqs, counters, deadline):
    rng = random.Random(args.seed * 100003 + idx)
    while not STOP.is_set() and time.monotonic() < deadline:
        seq = seqs.next()
        payload = {"cmd": "beacon", "seq": seq}
        if args.mode == "evasive":
            payload["pad"] = "x" * rng.randint(50, 600)
        send_beacon(args, ssl_ctx, payload, counters)

        if args.mode == "evasive" and rng.random() < 0.25:
            extra = rng.randint(2, 4)
            for _ in range(extra):
                if STOP.is_set() or time.monotonic() >= deadline:
                    break
                seq = seqs.next()
                burst_payload = {"cmd": "beacon", "seq": seq,
                                 "pad": "x" * rng.randint(50, 600)}
                send_beacon(args, ssl_ctx, burst_payload, counters)

        if STOP.is_set() or time.monotonic() >= deadline:
            break
        if args.mode == "baseline":
            STOP.wait(0.25)
        else:
            STOP.wait(rng.uniform(0.1, 1.5))


def main(argv=None):
    args = build_parser().parse_args(argv)
    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)

    start = time.monotonic()
    deadline = start + args.duration
    ssl_ctx = make_ssl_context()
    seqs = SeqAllocator()
    per_client = [
        {"beacons_attempted": 0, "beacons_delivered": 0, "errors": 0, "bytes_sent": 0}
        for _ in range(args.clients)
    ]
    threads = []
    for idx in range(args.clients):
        t = threading.Thread(
            target=client_thread,
            args=(idx, args, ssl_ctx, seqs, per_client[idx], deadline),
            daemon=True,
        )
        t.start()
        threads.append(t)
    while not STOP.is_set() and time.monotonic() < deadline:
        STOP.wait(min(0.25, max(0.0, deadline - time.monotonic())))
    STOP.set()
    for t in threads:
        t.join(timeout=6.0)

    attempted = sum(c["beacons_attempted"] for c in per_client)
    delivered = sum(c["beacons_delivered"] for c in per_client)
    errors = sum(c["errors"] for c in per_client)
    bytes_sent = sum(c["bytes_sent"] for c in per_client)
    result = {
        "mode": args.mode,
        "duration_s": time.monotonic() - start,
        "clients": args.clients,
        "beacons_attempted": attempted,
        "beacons_delivered": delivered,
        "delivered_ratio": (delivered / attempted) if attempted else 0.0,
        "errors": errors,
        "bytes_sent": bytes_sent,
    }
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(result, fh, sort_keys=True)
                fh.write("\n")
        except OSError as exc:
            print("attack_tls_c2: cannot write --output: %s" % exc, file=sys.stderr)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
