#!/usr/bin/env python3
"""TLS 1.3 C2 beacon live-socket attack agent for OrthoGuard-XDP Phase 7A.

Rule 8: live sockets only. Beacons travel over persistent TLS
connections (one connection carries up to --beacons-per-conn beacons,
then the client reconnects if time remains). ``beacons_delivered``
here is the client's own view (server ack / HTTP 200 status ok); the
experiment's authoritative delivery count is the victim server's
beacon counter delta, recorded by the orchestrator.

Transports (--transport):
- raw-tls (default, compat): TLS 1.3 (unverified, SNI = --sni) to
  testbed/tls_c2_server.py --mode raw-tls; one newline-delimited JSON
  beacon per line on the persistent connection. The server answers
  b"ok\n" per line (the legacy JSON {"status":"ok"} reply is also
  accepted). Cadence: beacons are sent back-to-back on a connection,
  then the baseline 0.25 s / evasive uniform 0.1-1.5 s interval (plus
  optional --jitter-ms) elapses before reconnecting.
- https-c2: TLS 1.3 with ALPN http/1.1 and SNI = --sni to the TLS
  front (e.g. nginx on the victim), then real HTTP/1.1
  ``POST /v1/beacon`` requests with a JSON body and Content-Length on
  the same keep-alive connection; the response status line, headers
  (Content-Length or chunked) and body are parsed minimally.

Modes: baseline sends {"cmd": "beacon", "seq": n}; evasive adds
random 50-600 x padding, uniform 0.1-1.5 s sleeps, and ~25% of
connections send 2-4 extra back-to-back beacons. --padding-bytes adds
a fixed pad length on top in both modes. --maxseg sets TCP_MAXSEG
before connect where the platform exposes it. Certificate
verification is OFF by default (testbed client, -k/--insecure);
--cafile opts into verification against a CA file.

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
    parser.add_argument("--transport", choices=["raw-tls", "https-c2"], default="raw-tls")
    parser.add_argument("--duration", type=float, default=20.0)
    parser.add_argument("--clients", "--conns", dest="clients", type=int, default=4,
                        help="concurrent client threads (alias --conns)")
    parser.add_argument("--target", "--host", dest="target", default="10.10.2.2",
                        help="server host/IP (alias --host)")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--sni", default="c2.victim.local",
                        help="TLS server_name (empty = use --target)")
    parser.add_argument("--source-ip", default="10.10.1.2",
                        help="bind source IP (empty = OS-chosen, for local smoke)")
    parser.add_argument("--beacons-per-conn", type=int, default=5,
                        help="beacons per persistent connection before reconnecting")
    parser.add_argument("--padding-bytes", type=int, default=0,
                        help="extra fixed 'pad' bytes appended to every beacon")
    parser.add_argument("--jitter-ms", type=float, default=0.0,
                        help="add uniform 0..jitter-ms to each inter-connection sleep")
    parser.add_argument("--maxseg", type=int, default=0,
                        help="TCP_MAXSEG before connect (0 = OS default)")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="per-socket timeout seconds")
    parser.add_argument("-k", "--insecure", action="store_true",
                        help="disable certificate verification (already the default)")
    parser.add_argument("--cafile", default=None,
                        help="if given, verify the server against this CA file")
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


class _BufferedReader:
    """Buffered line/exact reader over a blocking (timeout) socket."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()

    def readline(self, limit=64 * 1024):
        while True:
            idx = self.buf.find(b"\n")
            if idx >= 0:
                line = bytes(self.buf[: idx + 1])
                del self.buf[: idx + 1]
                return line
            if len(self.buf) > limit:
                raise ValueError("line too long")
            chunk = self.sock.recv(4096)
            if not chunk:
                if self.buf:
                    line = bytes(self.buf)
                    self.buf.clear()
                    return line
                return b""
            self.buf.extend(chunk)

    def readexactly(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(min(65536, max(1, n - len(self.buf))))
            if not chunk:
                raise ConnectionError("eof before %d bytes" % n)
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


def make_ssl_context(args):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if args.transport == "https-c2":
        ctx.set_alpn_protocols(["http/1.1"])
    if args.cafile:
        ctx.load_verify_locations(cafile=args.cafile)
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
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


def _raw_ack_ok(raw):
    if not raw:
        return False
    text = raw.strip()
    if text == b"ok":
        return True
    try:
        reply = json.loads(text.decode("utf-8", errors="replace"))
    except ValueError:
        return False
    return isinstance(reply, dict) and reply.get("status") == "ok"


def _build_payload(args, rng, seq):
    payload = {"cmd": "beacon", "seq": seq}
    pad = args.padding_bytes
    if args.mode == "evasive":
        pad += rng.randint(50, 600)
    if pad > 0:
        payload["pad"] = "x" * pad
    return payload


def _open_connection(args, ssl_ctx):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(args.timeout)
        if args.maxseg and hasattr(socket, "TCP_MAXSEG"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, int(args.maxseg))
        if args.source_ip:
            sock.bind((args.source_ip, 0))
        sock.connect((args.target, args.port))
        return ssl_ctx.wrap_socket(sock, server_hostname=(args.sni or args.target))
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _read_http_response(reader):
    status_line = reader.readline()
    if not status_line:
        raise ConnectionError("eof before HTTP status line")
    parts = status_line.decode("iso-8859-1").strip().split()
    code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    headers = {}
    while True:
        line = reader.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        name, sep, value = line.decode("iso-8859-1").partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = bytearray()
        while True:
            size_line = reader.readline()
            if not size_line:
                raise ConnectionError("eof in chunk size")
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while True:
                    trailer = reader.readline()
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                break
            body.extend(reader.readexactly(size))
            reader.readexactly(2)
        return code, headers, bytes(body)
    length_raw = headers.get("content-length")
    if length_raw is not None:
        try:
            length = int(length_raw)
        except ValueError:
            length = 0
        return code, headers, (reader.readexactly(length) if length > 0 else b"")
    return code, headers, b""


def _run_raw_connection(args, ssl_ctx, seqs, counters, rng, deadline):
    tls_sock = _open_connection(args, ssl_ctx)
    counters["connections"] += 1
    try:
        reader = _BufferedReader(tls_sock)
        count = args.beacons_per_conn
        if args.mode == "evasive" and rng.random() < 0.25:
            count += rng.randint(2, 4)
        for _ in range(count):
            if STOP.is_set() or time.monotonic() >= deadline:
                break
            seq = seqs.next()
            encoded = (json.dumps(_build_payload(args, rng, seq)) + "\n").encode("utf-8")
            counters["beacons_attempted"] += 1
            counters["bytes_sent"] += len(encoded)
            try:
                tls_sock.sendall(encoded)
                raw = reader.readline()
            except (BlockingIOError, OSError, ssl.SSLError, ValueError):
                counters["errors"] += 1
                break
            if _raw_ack_ok(raw):
                counters["beacons_delivered"] += 1
            else:
                break  # empty/garbled ack: protocol desync, reconnect
    finally:
        try:
            tls_sock.close()
        except OSError:
            pass


def _run_https_connection(args, ssl_ctx, seqs, counters, rng, deadline):
    tls_sock = _open_connection(args, ssl_ctx)
    counters["connections"] += 1
    try:
        reader = _BufferedReader(tls_sock)
        host_header = args.sni or args.target
        count = args.beacons_per_conn
        if args.mode == "evasive" and rng.random() < 0.25:
            count += rng.randint(2, 4)
        for _ in range(count):
            if STOP.is_set() or time.monotonic() >= deadline:
                break
            seq = seqs.next()
            body = json.dumps(_build_payload(args, rng, seq)).encode("utf-8")
            head = (
                "POST /v1/beacon HTTP/1.1\r\n"
                "Host: %s\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: %d\r\n"
                "Connection: keep-alive\r\n"
                "\r\n" % (host_header, len(body))
            ).encode("iso-8859-1")
            request = head + body
            counters["beacons_attempted"] += 1
            counters["bytes_sent"] += len(request)
            try:
                tls_sock.sendall(request)
                code, headers, resp_body = _read_http_response(reader)
            except (BlockingIOError, OSError, ssl.SSLError, ValueError):
                counters["errors"] += 1
                break
            delivered = False
            if code == 200:
                try:
                    reply = json.loads(resp_body.decode("utf-8", errors="replace"))
                except ValueError:
                    reply = None
                delivered = isinstance(reply, dict) and reply.get("status") == "ok"
            if delivered:
                counters["beacons_delivered"] += 1
            else:
                break
            if "close" in headers.get("connection", "").lower():
                break
    finally:
        try:
            tls_sock.close()
        except OSError:
            pass


def client_thread(idx, args, ssl_ctx, seqs, counters, deadline):
    rng = random.Random(args.seed * 100003 + idx)
    while not STOP.is_set() and time.monotonic() < deadline:
        try:
            if args.transport == "https-c2":
                _run_https_connection(args, ssl_ctx, seqs, counters, rng, deadline)
            else:
                _run_raw_connection(args, ssl_ctx, seqs, counters, rng, deadline)
        except (BlockingIOError, OSError, ssl.SSLError):
            # Open/handshake failure: count it, then fall through to the
            # inter-connection wait below (never a busy reconnect spin).
            counters["errors"] += 1
            counters["connection_errors"] += 1
        if STOP.is_set() or time.monotonic() >= deadline:
            break
        if args.mode == "baseline":
            delay = 0.25
        else:
            delay = rng.uniform(0.1, 1.5)
        if args.jitter_ms > 0:
            delay += rng.uniform(0.0, args.jitter_ms / 1000.0)
        STOP.wait(delay)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.clients < 1:
        parser.error("--clients/--conns must be >= 1")
    if args.beacons_per_conn < 1:
        parser.error("--beacons-per-conn must be >= 1")
    if args.padding_bytes < 0 or args.jitter_ms < 0 or args.maxseg < 0:
        parser.error("--padding-bytes/--jitter-ms/--maxseg must be >= 0")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")
    if args.duration < 0:
        parser.error("--duration must be >= 0")
    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)

    try:
        ssl_ctx = make_ssl_context(args)
    except (OSError, ssl.SSLError) as exc:
        print("attack_tls_c2: cannot build SSL context: %s" % exc, file=sys.stderr)
        return 2

    start = time.monotonic()
    deadline = start + args.duration
    seqs = SeqAllocator()
    per_client = [
        {
            "beacons_attempted": 0,
            "beacons_delivered": 0,
            "errors": 0,
            "connection_errors": 0,
            "connections": 0,
            "bytes_sent": 0,
        }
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
    connections = sum(c["connections"] for c in per_client)
    bytes_sent = sum(c["bytes_sent"] for c in per_client)
    result = {
        "mode": args.mode,
        "transport": args.transport,
        "sni": args.sni or args.target,
        "target": args.target,
        "port": args.port,
        "duration_s": time.monotonic() - start,
        "clients": args.clients,
        "beacons_per_conn": args.beacons_per_conn,
        "connections": connections,
        "beacons_attempted": attempted,
        "beacons_delivered": delivered,
        "delivered_ratio": (delivered / attempted) if attempted else 0.0,
        "errors": errors,
        "bytes_sent": bytes_sent,
        "padding_bytes": args.padding_bytes,
        "jitter_ms": args.jitter_ms,
        "maxseg": args.maxseg,
    }
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(result, fh, sort_keys=True)
                fh.write("\n")
        except OSError as exc:
            print("attack_tls_c2: cannot write --output: %s" % exc, file=sys.stderr)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())