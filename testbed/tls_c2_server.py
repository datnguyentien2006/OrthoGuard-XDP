#!/usr/bin/env python3
"""TLS C2 beacon victim server for OrthoGuard-XDP Phase 7A (stdlib only).

Deadlock-free by construction: the listening socket is NEVER wrapped
with SSL. (The Phase 1 server called ``wrap_socket`` on the listening
socket, so a client that connects and stalls the handshake could stall
the accept path.) Two modes:

https-backend (default)
    Plain asyncio HTTP/1.1 server (no TLS at this layer; a front such
    as nginx terminates TLS and proxies here, passing the real client
    as ``X-Real-IP`` / ``X-Real-Port``). Binds ``--host``/``--port``
    (defaults 127.0.0.1:19443). Per connection it loops reading
    multiple keep-alive requests until EOF or a 10 s per-read timeout,
    parsing request line + headers and the body (Content-Length or
    chunked). ``POST /v1/beacon`` counts one beacon and replies
    ``200 {"status":"ok","beacon":<n>}``; ``GET /health`` replies 200;
    anything else replies 404. The recorded client tuple is
    ``X-Real-IP``/``X-Real-Port`` when present, else the TCP peer.

raw-tls
    Plain TCP listener(s). Each accepted socket is wrapped per
    connection (``server_side=True``, ``do_handshake_on_connect=False``)
    and the blocking handshake runs in an executor thread under
    ``asyncio.wait_for`` with a 3.0 s timeout, so a stalled handshake
    times out independently and can never block the accept loop. After
    the handshake the connection carries newline-delimited JSON
    beacons; every non-empty line counts one beacon and is answered
    with a single ``ok\n`` acknowledgement line (chosen ack semantics:
    the raw-tls client tolerates both ``ok`` and the legacy JSON
    status reply). Per-read timeout 5.0 s; an idle peer is closed.
    ``--legacy-c2-port`` additionally listens on 10.10.2.2:9443
    (compat only, default off).

Stats are written atomically (temp file + ``os.replace``) on every
change to ``--stats`` (default /tmp/og_testbed/c2_stats.json). Keys:
connections_accepted, handshakes_ok, handshakes_failed,
beacons_received, unique_client_tuples (count of distinct client
tuples seen; the sorted tuples themselves are under client_tuples),
active_connections. Legacy compat aliases are kept for the existing
telemetry/orchestrators: valid / valid_beacons (beacon-valid count),
invalid, total (= valid+invalid), first_ts, last_ts, received_seqs.

Counting semantics: in https-backend mode every POST /v1/beacon is a
valid beacon and handshakes_ok counts connections whose first
well-formed HTTP request line was parsed (TLS is terminated upstream,
so there is no handshake at this layer; documented here rather than
silently reporting 0). In raw-tls mode handshakes_ok/failed are the
real TLS handshake outcomes and a line is valid iff it parses as a
JSON object with cmd == "beacon". SIGTERM/SIGINT shut down gracefully.
"""

import argparse
import asyncio
import json
import os
import signal
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial

MAX_LINE_BYTES = 64 * 1024
MAX_HEADER_BYTES = 256 * 1024
MAX_HEADER_LINES = 100
MAX_BODY_BYTES = 16 * 1024 * 1024
HTTP_READ_TIMEOUT = 10.0
RAW_HANDSHAKE_TIMEOUT = 3.0
RAW_READ_TIMEOUT = 5.0
LEGACY_HOST = "10.10.2.2"
LEGACY_PORT = 9443
DEFAULT_CERT = "/tmp/og_testbed/certs/victim.crt"
DEFAULT_KEY = "/tmp/og_testbed/certs/victim.key"


class StatsStore:
    """Counters mutated only on the event-loop thread (executor threads
    never touch the store), written atomically on every change."""

    def __init__(self, stats_path, mode):
        self.stats_path = stats_path
        self.mode = mode
        self.connections_accepted = 0
        self.handshakes_ok = 0
        self.handshakes_failed = 0
        self.beacons_received = 0
        self.valid_count = 0
        self.invalid_count = 0
        self.active_connections = 0
        self.client_tuples = set()
        self.first_ts = None
        self.last_ts = None
        self.received_seqs = []
        self._write_counter = 0

    def _touch(self):
        now = time.time()
        if self.first_ts is None:
            self.first_ts = now
        self.last_ts = now

    def connection_accepted(self):
        self.connections_accepted += 1
        self.active_connections += 1
        self._touch()
        self._write()

    def connection_closed(self):
        self.active_connections = max(0, self.active_connections - 1)
        self._write()

    def handshake_ok(self):
        self.handshakes_ok += 1
        self._write()

    def handshake_failed(self):
        self.handshakes_failed += 1
        self._write()

    def note_client_tuple(self, client_tuple):
        if client_tuple and client_tuple not in self.client_tuples:
            self.client_tuples.add(client_tuple)
            self._write()

    def record_beacon(self, client_tuple, is_valid, seq):
        self.beacons_received += 1
        if is_valid:
            self.valid_count += 1
        else:
            self.invalid_count += 1
        if client_tuple:
            self.client_tuples.add(client_tuple)
        if type(seq) is int:
            self.received_seqs.append(seq)
        self._touch()
        self._write()

    def record_invalid(self):
        self.invalid_count += 1
        self._touch()
        self._write()

    def flush(self):
        self._write()

    def _snapshot(self):
        return {
            "mode": self.mode,
            "connections_accepted": self.connections_accepted,
            "handshakes_ok": self.handshakes_ok,
            "handshakes_failed": self.handshakes_failed,
            "beacons_received": self.beacons_received,
            "unique_client_tuples": len(self.client_tuples),
            "client_tuples": sorted(self.client_tuples),
            "active_connections": self.active_connections,
            # Legacy compat aliases (valid-beacon delta consumers).
            "valid": self.valid_count,
            "valid_beacons": self.valid_count,
            "invalid": self.invalid_count,
            "total": self.valid_count + self.invalid_count,
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
            "received_seqs": list(self.received_seqs),
        }

    def _write(self):
        directory = os.path.dirname(os.path.abspath(self.stats_path))
        self._write_counter += 1
        tmp_path = os.path.join(
            directory,
            ".%s.tmp.%d.%d"
            % (os.path.basename(self.stats_path), os.getpid(), self._write_counter),
        )
        try:
            os.makedirs(directory, exist_ok=True)
            with open(tmp_path, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(self._snapshot(), fh, sort_keys=True)
                fh.write("\n")
            os.replace(tmp_path, self.stats_path)
        except OSError as exc:
            print(
                "tls_c2_server: cannot write stats %s: %s" % (self.stats_path, exc),
                file=sys.stderr,
                flush=True,
            )
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _peer_str(peer):
    try:
        return "%s:%d" % (str(peer[0]), int(peer[1]))
    except (TypeError, ValueError, IndexError):
        return "unknown:0"


def _json_obj(data):
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = str(data)
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _seq_of(obj):
    if isinstance(obj, dict):
        seq = obj.get("seq")
        if type(seq) is int:
            return seq
    return None


def _is_beacon_obj(obj):
    return isinstance(obj, dict) and obj.get("cmd") == "beacon"


async def _readline(reader, timeout):
    return await asyncio.wait_for(reader.readline(), timeout)


async def _send_http(writer, code, payload, close_after):
    reasons = {
        200: "OK",
        400: "Bad Request",
        404: "Not Found",
        413: "Payload Too Large",
        431: "Request Header Fields Too Large",
    }
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    conn_word = "close" if close_after else "keep-alive"
    head = (
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %d\r\n"
        "Connection: %s\r\n"
        "\r\n" % (code, reasons.get(code, "OK"), len(body), conn_word)
    ).encode("iso-8859-1")
    writer.write(head + body)
    await asyncio.wait_for(writer.drain(), 10.0)


def _wants_close(version, headers):
    conn = headers.get("connection", "").lower()
    if "close" in conn:
        return True
    if version == "HTTP/1.0" and "keep-alive" not in conn:
        return True
    return False


def _effective_client_tuple(peer_str, headers):
    peer_ip, _, peer_port = peer_str.rpartition(":")
    ip = headers.get("x-real-ip", "").strip() or peer_ip or "unknown"
    port_raw = headers.get("x-real-port", "").strip()
    port = int(port_raw) if port_raw.isdigit() else (int(peer_port) if peer_port.isdigit() else 0)
    return "%s:%d" % (ip, port)


async def handle_https_client(reader, writer, store, read_timeout):
    """Keep-alive loop: multiple HTTP/1.1 requests per connection."""
    peer = writer.get_extra_info("peername")
    peer_str = _peer_str(peer)
    first_request_done = False
    try:
        while True:
            try:
                line = await _readline(reader, read_timeout)
                while line in (b"\r\n", b"\n"):
                    line = await _readline(reader, read_timeout)
                if not line:
                    break  # client EOF between requests
                parts = line.decode("iso-8859-1").strip().split()
                if len(parts) != 3 or not parts[2].upper().startswith("HTTP/"):
                    if not first_request_done:
                        store.handshake_failed()
                        first_request_done = True
                    store.record_invalid()
                    await _send_http(writer, 400, {"status": "error", "error": "bad_request"}, True)
                    break
                if not first_request_done:
                    store.handshake_ok()
                    first_request_done = True
                method = parts[0].upper()
                path = parts[1].split("?", 1)[0]
                version = parts[2].upper()

                headers = {}
                header_bytes = 0
                header_too_large = False
                while True:
                    hline = await _readline(reader, read_timeout)
                    if not hline:
                        raise ConnectionError("eof in headers")
                    header_bytes += len(hline)
                    if header_bytes > MAX_HEADER_BYTES:
                        header_too_large = True
                        break
                    if hline in (b"\r\n", b"\n"):
                        break
                    name, sep, value = hline.decode("iso-8859-1").partition(":")
                    if sep:
                        headers[name.strip().lower()] = value.strip()
                if header_too_large:
                    store.record_invalid()
                    await _send_http(writer, 431, {"status": "error", "error": "headers_too_large"}, True)
                    break

                close_after = _wants_close(version, headers)
                body = b""
                body_error = None
                if "chunked" in headers.get("transfer-encoding", "").lower():
                    chunks = []
                    total = 0
                    while True:
                        sline = await _readline(reader, read_timeout)
                        if not sline:
                            raise ConnectionError("eof in chunk size")
                        try:
                            size = int(sline.split(b";")[0].strip() or b"0", 16)
                        except ValueError:
                            size = -1
                        if size < 0:
                            body_error = 400
                            break
                        if size == 0:
                            while True:
                                tline = await _readline(reader, read_timeout)
                                if tline in (b"\r\n", b"\n", b""):
                                    break
                            break
                        total += size
                        if total > MAX_BODY_BYTES:
                            body_error = 413
                            break
                        chunks.append(await asyncio.wait_for(reader.readexactly(size), read_timeout))
                        await asyncio.wait_for(reader.readexactly(2), read_timeout)
                    if body_error is None:
                        body = b"".join(chunks)
                elif "content-length" in headers:
                    try:
                        length = int(headers["content-length"])
                    except ValueError:
                        length = -1
                    if length < 0:
                        body_error = 400
                    elif length > MAX_BODY_BYTES:
                        body_error = 413
                    elif length:
                        body = await asyncio.wait_for(reader.readexactly(length), read_timeout)
                if body_error is not None:
                    err = "bad_request" if body_error == 400 else "payload_too_large"
                    store.record_invalid()
                    await _send_http(writer, body_error, {"status": "error", "error": err}, True)
                    break

                if method == "GET" and path == "/health":
                    await _send_http(
                        writer, 200,
                        {"status": "ok", "beacon": store.beacons_received},
                        close_after,
                    )
                elif method == "POST" and path == "/v1/beacon":
                    client_tuple = _effective_client_tuple(peer_str, headers)
                    obj = _json_obj(body)
                    store.record_beacon(client_tuple, True, _seq_of(obj))
                    await _send_http(
                        writer, 200,
                        {"status": "ok", "beacon": store.beacons_received},
                        close_after,
                    )
                else:
                    store.record_invalid()
                    await _send_http(
                        writer, 404,
                        {"status": "error", "error": "not_found"},
                        close_after,
                    )
                if close_after:
                    break
            except (asyncio.TimeoutError, TimeoutError, ConnectionError,
                    asyncio.IncompleteReadError, ValueError, OSError):
                break
    finally:
        try:
            writer.close()
        except Exception:
            pass
        try:
            await writer.wait_closed()
        except Exception:
            pass


def _do_handshake(tls_sock, timeout):
    tls_sock.settimeout(timeout)
    tls_sock.do_handshake()


async def handle_raw_client(raw_sock, addr, store, ssl_context,
                            handshake_timeout, read_timeout, executor):
    """One accepted plain socket -> per-connection TLS wrap + beacon loop."""
    loop = asyncio.get_running_loop()
    peer_str = _peer_str(addr)
    tls_sock = None
    try:
        try:
            raw_sock.setblocking(True)
            tls_sock = ssl_context.wrap_socket(
                raw_sock, server_side=True, do_handshake_on_connect=False
            )
            raw_sock = None  # ownership transferred to the SSLSocket
            await asyncio.wait_for(
                loop.run_in_executor(executor, partial(_do_handshake, tls_sock, handshake_timeout)),
                timeout=handshake_timeout,
            )
        except (asyncio.TimeoutError, TimeoutError, BlockingIOError, OSError, ssl.SSLError):
            store.handshake_failed()
            return
        store.handshake_ok()
        tls_sock.settimeout(read_timeout)

        async def _process_line(line):
            text = line.strip()
            if not text:
                return True
            obj = _json_obj(text)
            store.record_beacon(peer_str, _is_beacon_obj(obj), _seq_of(obj))
            try:
                await asyncio.wait_for(
                    loop.run_in_executor(executor, partial(tls_sock.sendall, b"ok\n")),
                    timeout=read_timeout,
                )
            except (asyncio.TimeoutError, TimeoutError, BlockingIOError, OSError, ssl.SSLError):
                return False
            return True

        buffer = bytearray()
        alive = True
        while alive:
            try:
                chunk = await asyncio.wait_for(
                    loop.run_in_executor(executor, partial(tls_sock.recv, 4096)),
                    timeout=read_timeout,
                )
            except ssl.SSLWantReadError:
                await asyncio.sleep(0.01)
                continue
            except (asyncio.TimeoutError, TimeoutError, BlockingIOError, OSError, ssl.SSLError):
                break
            if not chunk:
                if buffer.strip():
                    await _process_line(bytes(buffer))
                break
            buffer.extend(chunk)
            while b"\n" in buffer:
                raw_line, _, rest = buffer.partition(b"\n")
                buffer = bytearray(rest)
                if not await _process_line(raw_line):
                    alive = False
                    break
            if alive and len(buffer) > MAX_LINE_BYTES:
                store.record_invalid()
                break
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass
        elif raw_sock is not None:
            try:
                raw_sock.close()
            except Exception:
                pass
        store.connection_closed()


def _make_listener(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.listen(128)
        sock.setblocking(False)
        return sock
    except Exception:
        sock.close()
        raise


async def _accept_loop(listen_sock, store, ssl_context, handshake_timeout,
                       read_timeout, executor, client_tasks, stop_event):
    loop = asyncio.get_running_loop()
    while not stop_event.is_set():
        try:
            conn, addr = await loop.sock_accept(listen_sock)
        except asyncio.CancelledError:
            raise
        except (ConnectionAbortedError, ConnectionResetError, OSError):
            if stop_event.is_set():
                break
            await asyncio.sleep(0.05)
            continue
        store.connection_accepted()
        store.note_client_tuple(_peer_str(addr))
        task = asyncio.create_task(
            handle_raw_client(conn, addr, store, ssl_context,
                              handshake_timeout, read_timeout, executor)
        )
        client_tasks.add(task)
        task.add_done_callback(client_tasks.discard)


async def serve(args):
    mode = args.mode
    if args.port is not None:
        port = args.port
    elif mode == "https-backend":
        port = 19443
    else:
        port = 9443
    if args.read_timeout is not None:
        read_timeout = args.read_timeout
    elif mode == "https-backend":
        read_timeout = HTTP_READ_TIMEOUT
    else:
        read_timeout = RAW_READ_TIMEOUT

    ssl_context = None
    if mode == "raw-tls":
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3
        ssl_context.maximum_version = ssl.TLSVersion.TLSv1_3
        try:
            ssl_context.load_cert_chain(certfile=args.cert, keyfile=args.key)
        except (OSError, ssl.SSLError) as exc:
            print(
                "tls_c2_server: cannot load cert/key %s %s: %s" % (args.cert, args.key, exc),
                file=sys.stderr, flush=True,
            )
            return 2

    store = StatsStore(args.stats, mode)
    store.flush()

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except (NotImplementedError, RuntimeError, ValueError):
            signal.signal(sig, lambda signum, frame: stop_event.set())

    client_tasks = set()
    if mode == "https-backend":
        if args.legacy_c2_port:
            print(
                "tls_c2_server: --legacy-c2-port ignored in https-backend mode",
                file=sys.stderr, flush=True,
            )

        async def _https_client(reader, writer):
            task = asyncio.current_task()
            if task is not None:
                client_tasks.add(task)
            store.connection_accepted()
            try:
                await handle_https_client(reader, writer, store, read_timeout)
            finally:
                store.connection_closed()
                if task is not None:
                    client_tasks.discard(task)

        try:
            server = await asyncio.start_server(
                _https_client, args.host, port, limit=1024 * 1024, reuse_address=True
            )
        except OSError as exc:
            print(
                "tls_c2_server: cannot bind %s:%d: %s" % (args.host, port, exc),
                file=sys.stderr, flush=True,
            )
            return 2
        bound_host, bound_port = args.host, port
        if server.sockets:
            bound_host, bound_port = server.sockets[0].getsockname()[:2]
        print(
            "tls_c2_server listening mode=%s host=%s port=%d stats=%s"
            % (mode, bound_host, bound_port, args.stats),
            flush=True,
        )
        try:
            await stop_event.wait()
        finally:
            server.close()
            await server.wait_closed()
            for task in list(client_tasks):
                task.cancel()
            if client_tasks:
                await asyncio.gather(*list(client_tasks), return_exceptions=True)
    else:
        binds = [(args.host, port)]
        if args.legacy_c2_port:
            legacy = (LEGACY_HOST, LEGACY_PORT)
            if legacy not in binds:
                binds.append(legacy)
            else:
                print(
                    "tls_c2_server: --legacy-c2-port %s:%d already the primary bind; skipping duplicate"
                    % legacy,
                    file=sys.stderr, flush=True,
                )
        executor = ThreadPoolExecutor(max_workers=32, thread_name_prefix="og-tls-handshake")
        listeners = []
        accept_tasks = []
        try:
            for bind_host, bind_port in binds:
                try:
                    listen_sock = _make_listener(bind_host, bind_port)
                except OSError as exc:
                    print(
                        "tls_c2_server: cannot bind %s:%d: %s" % (bind_host, bind_port, exc),
                        file=sys.stderr, flush=True,
                    )
                    return 2
                listeners.append(listen_sock)
                accept_tasks.append(asyncio.create_task(
                    _accept_loop(listen_sock, store, ssl_context,
                                 args.handshake_timeout, read_timeout,
                                 executor, client_tasks, stop_event)
                ))
                print(
                    "tls_c2_server listening mode=%s host=%s port=%d stats=%s"
                    % (mode, bind_host, bind_port, args.stats),
                    flush=True,
                )
            await stop_event.wait()
        finally:
            for task in accept_tasks:
                task.cancel()
            if accept_tasks:
                await asyncio.gather(*accept_tasks, return_exceptions=True)
            for listen_sock in listeners:
                try:
                    listen_sock.close()
                except OSError:
                    pass
            for task in list(client_tasks):
                task.cancel()
            if client_tasks:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*list(client_tasks), return_exceptions=True), timeout=2.0
                    )
                except (asyncio.TimeoutError, TimeoutError):
                    pass
            try:
                executor.shutdown(wait=False, cancel_futures=True)
            except TypeError:
                executor.shutdown(wait=False)
    store.flush()
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description="OrthoGuard TLS C2 beacon victim server")
    parser.add_argument("--mode", choices=["https-backend", "raw-tls"], default="https-backend",
                        help="https-backend: plain HTTP/1.1 (TLS terminated upstream); raw-tls: per-connection TLS")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=None,
                        help="default 19443 (https-backend) / 9443 (raw-tls)")
    parser.add_argument("--cert", default=DEFAULT_CERT)
    parser.add_argument("--key", default=DEFAULT_KEY)
    parser.add_argument("--stats", default="/tmp/og_testbed/c2_stats.json")
    parser.add_argument("--legacy-c2-port", action="store_true",
                        help="raw-tls only: also listen on 10.10.2.2:9443 (compat, default off)")
    parser.add_argument("--handshake-timeout", type=float, default=RAW_HANDSHAKE_TIMEOUT,
                        help="raw-tls handshake timeout seconds (default 3.0)")
    parser.add_argument("--read-timeout", type=float, default=None,
                        help="per-read timeout seconds (default 10 https-backend / 5 raw-tls)")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.port is not None and not (1 <= args.port <= 65535):
        parser.error("--port must be 1..65535")
    if args.handshake_timeout <= 0:
        parser.error("--handshake-timeout must be > 0")
    if args.read_timeout is not None and args.read_timeout <= 0:
        parser.error("--read-timeout must be > 0")
    try:
        return asyncio.run(serve(args))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())