#!/usr/bin/env python3
"""LRU flow-map eviction pressure agent for OrthoGuard-XDP Phase 1.

Mechanism: non-blocking SYN generation. Each attempt binds a socket
to an auto-assigned ephemeral source port, calls connect_ex(), and
closes immediately; the kernel emits SYN for initiated attempts,
cycling across multiple victim destination ports (8080, 8443, 9443
by default). Each SYN is a distinct 5-tuple traversing og_mid XDP
ingress, so distinct tuples are intended to exceed 4000 and overflow
the 2048-entry LRU flow map (Rule 6a self-defense evaluation). The
agent performs no address mutation itself: ephemeral auto-assignment
plus destination port rotation creates the tuple diversity.

Counter redefinition (non-blocking redesign): "connect_ok" no longer
means a completed handshake; it counts connect_ex calls initiated
without immediate error (rc 0/EINPROGRESS/EAGAIN/EWOULDBLOCK), i.e.
a SYN emitted by the kernel. "syns_sent" is added and equals that
initiated count. "attempts" counts loop iterations initiated, and
"errors" counts bind/connect_ex immediate failures.

Live sockets only (Rule 8). SIGTERM/SIGINT stops gracefully; exactly
one JSON object is printed to stdout.
"""

import argparse
import errno
import json
import random
import signal
import socket
import sys
import threading
import time

STOP = threading.Event()


def _signal_handler(signum, frame):
    STOP.set()


def build_parser():
    parser = argparse.ArgumentParser(description="LRU eviction pressure (live sockets)")
    parser.add_argument("--duration", type=float, default=20.0)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--target", default="10.10.2.2")
    parser.add_argument("--ports", default="8080,8443,9443",
                        help="comma-separated destination ports to cycle")
    parser.add_argument("--source-ip", default="10.10.1.2")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", default=None)
    return parser


def parse_ports(text):
    ports = []
    for part in text.split(","):
        part = part.strip()
        if part:
            ports.append(int(part))
    if not ports:
        raise ValueError("--ports must contain at least one port")
    return ports


class Counters:
    def __init__(self):
        self.lock = threading.Lock()
        self.attempts = 0
        self.connect_ok = 0
        self.syns_sent = 0
        self.errors = 0
        self.distinct_tuples = set()

    def note_attempt(self):
        with self.lock:
            self.attempts += 1

    def note_initiated(self, tup):
        # connect_ex initiated without immediate error: kernel emits SYN.
        # connect_ok and syns_sent both count exactly this event set.
        with self.lock:
            self.connect_ok += 1
            self.syns_sent += 1
            self.distinct_tuples.add(tup)

    def note_error(self):
        with self.lock:
            self.errors += 1

    def snapshot(self):
        with self.lock:
            return (self.attempts, self.connect_ok, self.syns_sent,
                    self.errors, len(self.distinct_tuples))


def worker(idx, args, ports, counters, deadline):
    # Seed is accepted for reproducibility of any future jitter; the
    # current deterministic port cycling does not consume randomness.
    _rng = random.Random(args.seed * 100003 + idx)
    iteration = 0
    while not STOP.is_set() and time.monotonic() < deadline:
        dst_port = ports[(idx + iteration) % len(ports)]
        iteration += 1
        counters.note_attempt()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            sock.bind((args.source_ip, 0))
            actual_src_port = sock.getsockname()[1]
            tup = (args.source_ip, int(actual_src_port), int(dst_port))
            rc = sock.connect_ex((args.target, dst_port))
            if rc in (0, errno.EINPROGRESS, errno.EAGAIN, errno.EWOULDBLOCK):
                # Initiated: kernel emits SYN for this tuple (closing
                # immediately afterwards does not retract the emitted SYN).
                counters.note_initiated(tup)
            else:
                counters.note_error()
        except OSError:
            counters.note_error()
        finally:
            try:
                sock.close()
            except OSError:
                pass


def main(argv=None):
    args = build_parser().parse_args(argv)
    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print("attack_lru_eviction: %s" % exc, file=sys.stderr)
        return 2

    start = time.monotonic()
    deadline = start + args.duration
    counters = Counters()
    threads = []
    for idx in range(args.workers):
        t = threading.Thread(target=worker, args=(idx, args, ports, counters, deadline), daemon=True)
        t.start()
        threads.append(t)
    while not STOP.is_set() and time.monotonic() < deadline:
        STOP.wait(min(0.25, max(0.0, deadline - time.monotonic())))
    STOP.set()
    for t in threads:
        t.join(timeout=6.0)

    attempts, connect_ok, syns_sent, errors, distinct = counters.snapshot()
    result = {
        "duration_s": time.monotonic() - start,
        "workers": args.workers,
        "attempts": attempts,
        "connect_ok": connect_ok,
        "syns_sent": syns_sent,
        "errors": errors,
        "distinct_client_tuples": distinct,
        "ports": ports,
    }
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(result, fh, sort_keys=True)
                fh.write("\n")
        except OSError as exc:
            print("attack_lru_eviction: cannot write --output: %s" % exc, file=sys.stderr)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
