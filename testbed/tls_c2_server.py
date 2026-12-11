#!/usr/bin/env python3
"""TLS 1.3 C2 beacon victim server for OrthoGuard-XDP Phase 1.

Stdlib only. Each TCP connection is wrapped in TLS 1.3, one JSON line is
read (up to 64 KiB, until newline or EOF), and the connection counts as
valid iff the payload parses as a JSON object with ``cmd == "beacon"``.
Counters are written atomically to the stats file after every connection
so the experiment orchestrator can compute victim-confirmed delivery as
the delta of ``valid`` before/after a session (Rule 8: live sockets only,
victim-confirmed delivery, never client self-report alone).

Stats JSON keys: total, valid, invalid, first_ts, last_ts, received_seqs
(list of integer ``seq`` values observed on valid beacons, in arrival
order as recorded by handler threads).
"""

import argparse
import json
import os
import signal
import socketserver
import ssl
import threading
import time

MAX_PAYLOAD_BYTES = 64 * 1024


class StatsStore:
    """Thread-safe counters with atomic stats-file writes."""

    def __init__(self, stats_path):
        self.stats_path = stats_path
        self.lock = threading.Lock()
        self.total = 0
        self.valid = 0
        self.invalid = 0
        self.first_ts = None
        self.last_ts = None
        self.received_seqs = []

    def record(self, is_valid, seq):
        now = time.time()
        with self.lock:
            self.total += 1
            if is_valid:
                self.valid += 1
                if type(seq) is int:
                    self.received_seqs.append(seq)
            else:
                self.invalid += 1
            if self.first_ts is None:
                self.first_ts = now
            self.last_ts = now
            snapshot = self._snapshot_locked()
        self._write_atomic(snapshot)

    def flush(self):
        with self.lock:
            snapshot = self._snapshot_locked()
        self._write_atomic(snapshot)

    def _snapshot_locked(self):
        return {
            "total": self.total,
            "valid": self.valid,
            "invalid": self.invalid,
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
            "received_seqs": list(self.received_seqs),
        }

    def _write_atomic(self, snapshot):
        directory = os.path.dirname(os.path.abspath(self.stats_path))
        os.makedirs(directory, exist_ok=True)
        tmp_path = os.path.join(
            directory, ".%s.tmp.%d" % (os.path.basename(self.stats_path), os.getpid())
        )
        with self.lock:
            with open(tmp_path, "w", encoding="utf-8") as fh:
                json.dump(snapshot, fh, sort_keys=True)
                fh.write("\n")
            os.replace(tmp_path, self.stats_path)


class C2Handler(socketserver.StreamRequestHandler):
    # StreamRequestHandler gives us buffered rfile/wfile over the
    # TLS-wrapped socket assigned in main().
    def handle(self):
        store = self.server.stats_store
        is_valid = False
        seq = None
        try:
            data = bytearray()
            while len(data) < MAX_PAYLOAD_BYTES:
                chunk = self.rfile.read1(4096) if hasattr(self.rfile, "read1") else self.rfile.read(4096)
                if not chunk:
                    break
                data.extend(chunk)
                if b"\n" in chunk:
                    break
            text = bytes(data[:MAX_PAYLOAD_BYTES]).decode("utf-8", errors="replace").strip()
            obj = None
            if text:
                try:
                    obj = json.loads(text)
                except ValueError:
                    obj = None
            if isinstance(obj, dict) and obj.get("cmd") == "beacon":
                is_valid = True
                seq = obj.get("seq")
            reply = b'{"status":"ok"}\n' if is_valid else b'{"status":"invalid"}\n'
            try:
                self.wfile.write(reply)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
        except (ConnectionResetError, BrokenPipeError, OSError, ssl.SSLError):
            is_valid = False
        finally:
            store.record(is_valid, seq)


class C2Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True  # SO_REUSEADDR
    daemon_threads = True


def build_parser():
    parser = argparse.ArgumentParser(description="OrthoGuard TLS 1.3 C2 beacon victim server")
    parser.add_argument("--host", default="10.10.2.2")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--stats", default="/tmp/og_testbed/c2_stats.json")
    return parser


def main():
    args = build_parser().parse_args()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certfile=args.cert, keyfile=args.key)

    store = StatsStore(args.stats)
    store.flush()

    server = C2Server((args.host, args.port), C2Handler)
    server.stats_store = store
    server.socket = context.wrap_socket(server.socket, server_side=True)

    def _shutdown(signum, frame):
        try:
            store.flush()
        except OSError:
            pass
        # shutdown() must be called from a thread other than serve_forever().
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print(
        "tls_c2_server listening host=%s port=%d stats=%s" % (args.host, args.port, args.stats),
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        try:
            store.flush()
        except OSError:
            pass
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
