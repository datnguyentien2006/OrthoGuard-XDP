#!/usr/bin/env python3
"""Non-blocking asyncio upload/SSE sink for the OrthoGuard-XDP testbed.

Stdlib only. Bound inside og_vic on 127.0.0.1:18081 by default.

Routes (HTTP/1.1, one request per connection, Connection: close):
  - POST /upload       Read the full request body -- Content-Length or
                       Transfer-Encoding: chunked, counted streaming so
                       large bodies are never held in memory -- then
                       reply 200 JSON {"status":"ok","bytes_read":N}
                       where N is the decoded body byte count.
  - GET  /sse          text/event-stream. Query: events (default 8)
                       frames, interval_ms (default 900) base delay
                       plus random jitter (0-10% of interval) between
                       frames. Each frame is one data: <json> line
                       (JSON payload 60-120 bytes), then the stream
                       closes after the last frame.
  - GET  /health       200 JSON {"status":"ok"}.

Malformed request lines/headers/bodies get a 400 JSON reply; a peer
that EOFs or resets mid-request is dropped cleanly. All reads/writes
await, so idle or slow peers never busy-loop the event loop.
"""

import argparse
import asyncio
import json
import random
import sys
from urllib.parse import parse_qs, urlsplit

_HEADER_TERMINATOR = b"\r\n\r\n"
_READ_CHUNK = 65536
_STATUS_TEXT = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
}


class _BadRequest(Exception):
    """Peer sent a malformed request or body framing (-> 400)."""


class _ClientDisconnected(Exception):
    """Peer EOFed/reset before a complete request arrived."""


async def _send_json(writer, status, payload):
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    header = (
        f"HTTP/1.1 {status} {_STATUS_TEXT[status]}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    writer.write(header + body)
    await writer.drain()


def _parse_request_header(block):
    """Parse request line + headers from a block ending in CRLFCRLF."""
    text = block[: -len(_HEADER_TERMINATOR)].decode("iso-8859-1")
    lines = text.split("\r\n")
    parts = lines[0].split() if lines else []
    if len(parts) != 3:
        raise _BadRequest("bad request line")
    method, target, version = parts
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise _BadRequest("bad HTTP version")
    headers = {}
    for line in lines[1:]:
        if not line:
            continue
        if ":" not in line:
            raise _BadRequest("bad header line")
        name, value = line.split(":", 1)
        name = name.strip().lower()
        if not name:
            raise _BadRequest("empty header name")
        value = value.strip()
        headers[name] = f"{headers[name]}, {value}" if name in headers else value
    return method, target, headers


async def _read_exactly(reader, count):
    try:
        return await reader.readexactly(count)
    except asyncio.IncompleteReadError as exc:
        raise _ClientDisconnected from exc


async def _read_line(reader):
    try:
        line = await reader.readline()
    except asyncio.LimitOverrunError as exc:
        raise _BadRequest("line too long") from exc
    if line == b"":
        raise _ClientDisconnected
    return line


async def _read_chunked_body(reader):
    """Consume a chunked body; return decoded byte count (framing excluded)."""
    total = 0
    while True:
        size_line = await _read_line(reader)
        try:
            size_text = size_line.strip().split(b";", 1)[0].decode("ascii")
            size = int(size_text, 16)
        except (UnicodeDecodeError, ValueError) as exc:
            raise _BadRequest("bad chunk size") from exc
        if size < 0:
            raise _BadRequest("negative chunk size")
        if size == 0:
            # Optional trailer headers, terminated by an empty line.
            while True:
                trailer = await _read_line(reader)
                if trailer in (b"\r\n", b"\n"):
                    break
            return total
        remaining = size
        while remaining:
            chunk = await _read_exactly(reader, min(remaining, _READ_CHUNK))
            total += len(chunk)
            remaining -= len(chunk)
        if await _read_exactly(reader, 2) != b"\r\n":
            raise _BadRequest("bad chunk terminator")


async def _read_content_length_body(reader, headers):
    raw = headers.get("content-length")
    if raw is None:
        return 0
    try:
        length = int(raw)
    except ValueError as exc:
        raise _BadRequest("bad Content-Length") from exc
    if length < 0:
        raise _BadRequest("negative Content-Length")
    remaining = length
    while remaining:
        chunk = await _read_exactly(reader, min(remaining, _READ_CHUNK))
        remaining -= len(chunk)
    return length


async def _read_request_body(reader, headers):
    # Transfer-Encoding wins over Content-Length (HTTP/1.1 semantics).
    transfer_encoding = headers.get("transfer-encoding", "").lower()
    tokens = [part.strip() for part in transfer_encoding.split(",") if part.strip()]
    if "chunked" in tokens:
        return await _read_chunked_body(reader)
    return await _read_content_length_body(reader, headers)


def _query_int(params, name, default, low, high):
    raw = params.get(name, [None])[0]
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(low, min(high, value))


def _sse_payload(seq):
    """One JSON event payload padded to a 60-120 byte target length."""
    target = random.randint(70, 110)
    payload = {"seq": seq, "event": "sse", "pad": ""}
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    pad_len = target - len(encoded)
    if pad_len > 0:
        payload["pad"] = "x" * pad_len
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return encoded


async def _handle_sse(writer, params):
    events = _query_int(params, "events", 8, 0, 10000)
    interval_ms = _query_int(params, "interval_ms", 900, 0, 60000)
    writer.write(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/event-stream\r\n"
        b"Cache-Control: no-cache\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )
    await writer.drain()
    interval_s = interval_ms / 1000.0
    for seq in range(events):
        if seq:
            jitter = random.uniform(0.0, interval_s * 0.1) if interval_s > 0 else 0.0
            await asyncio.sleep(interval_s + jitter)
        writer.write(b"data: " + _sse_payload(seq) + b"\n\n")
        await writer.drain()


async def _handle_client(reader, writer):
    try:
        try:
            header_block = await reader.readuntil(_HEADER_TERMINATOR)
        except asyncio.IncompleteReadError:
            return  # Peer EOFed before a complete header block.
        except asyncio.LimitOverrunError:
            await _send_json(writer, 400, {"status": "error", "error": "headers too large"})
            return
        try:
            method, target, headers = _parse_request_header(header_block)
        except _BadRequest:
            await _send_json(writer, 400, {"status": "error", "error": "bad request"})
            return

        parsed = urlsplit(target)
        path = parsed.path or "/"

        if path == "/health":
            if method != "GET":
                await _send_json(writer, 405, {"status": "error", "error": "method not allowed"})
                return
            await _send_json(writer, 200, {"status": "ok"})
            return

        if path == "/upload":
            if method != "POST":
                await _send_json(writer, 405, {"status": "error", "error": "method not allowed"})
                return
            if headers.get("expect", "").lower() == "100-continue":
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                await writer.drain()
            try:
                bytes_read = await _read_request_body(reader, headers)
            except _BadRequest:
                await _send_json(writer, 400, {"status": "error", "error": "bad request body"})
                return
            await _send_json(writer, 200, {"status": "ok", "bytes_read": bytes_read})
            return

        if path == "/sse":
            if method != "GET":
                await _send_json(writer, 405, {"status": "error", "error": "method not allowed"})
                return
            await _handle_sse(writer, parse_qs(parsed.query))
            return

        await _send_json(writer, 404, {"status": "error", "error": "not found"})
    except (_ClientDisconnected, ConnectionResetError, BrokenPipeError):
        return
    except Exception as exc:  # A bad peer must never kill the server loop.
        print(f"upload_sink: unhandled client error: {exc!r}", file=sys.stderr, flush=True)
    finally:
        try:
            writer.close()
        except Exception:
            pass
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def _run(host, port):
    server = await asyncio.start_server(_handle_client, host, port, reuse_address=True)
    print(f"upload_sink listening host={host} port={port}", flush=True)
    async with server:
        await server.serve_forever()


def build_parser():
    parser = argparse.ArgumentParser(description="OrthoGuard-XDP asyncio upload/SSE sink")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18081)
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    try:
        asyncio.run(_run(args.host, args.port))
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
