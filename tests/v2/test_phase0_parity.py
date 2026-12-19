#!/usr/bin/env python3
"""Phase 0 v2 parity suite: independent Python oracle + synthetic captures.

Pure stdlib (struct, math, subprocess, argparse, random, socket, json,
tempfile). No scapy. The C extractor is tools/og_extract_v2/og-extract-v2
(override --extractor); a missing binary is a hard failure, never a skip.

The oracle re-implements the documented ABI v2 semantics from
common/og_features_v2.h independently of the C code. Artifacts go to a
TemporaryDirectory outside the repository.
"""
import argparse
import json
import math
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_EXTRACTOR = os.path.join(REPO, "tools", "og_extract_v2",
                                "og-extract-v2")
WINDOW_PKTS = 32
SMALL_PKT_MAX = 100
MIN_PKTS_EVAL = 6
DNS_MAX_INSPECT = 64
DNS_ALPHABET = 40
LINKTYPE_ETH = 1
LINKTYPE_RAW = 101
LINKTYPE_SLL = 113
LINKTYPE_SLL2 = 276


def log2_x256(k):
    return int(math.floor(256.0 * math.log2(k) + 0.5)) if k > 0 else 0


LUT = [log2_x256(k) for k in range(65)]


def clamp(v, lo=0, hi=2147483647):
    return max(lo, min(hi, v))


def swar_popcount64(x):
    x &= (1 << 64) - 1
    x = x - ((x >> 1) & 0x5555555555555555)
    x = (x & 0x3333333333333333) + ((x >> 2) & 0x3333333333333333)
    x = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0F
    return ((x * 0x0101010101010101) & ((1 << 64) - 1)) >> 56


def dns_bucket(c):
    if 97 <= c <= 122:
        return c - 97
    if 65 <= c <= 90:
        return c - 65
    if 48 <= c <= 57:
        return 26 + c - 48
    return {45: 36, 46: 37, 95: 38}.get(c, 39)


def entropy_hist(cnt, n):
    if n == 0:
        return 0
    n = min(n, 64)
    total = sum(c * LUT[c] for c in cnt if c)
    q = total // n
    if q >= LUT[n]:
        return 0
    return ((LUT[n] - q) * 100) >> 8


def dns_entropy_x100(qname):
    cnt = [0] * DNS_ALPHABET
    for c in qname[:DNS_MAX_INSPECT]:
        cnt[dns_bucket(c)] += 1
    return entropy_hist(cnt, min(len(qname), DNS_MAX_INSPECT))


# --------------------------------------------------------------------------
# Protocol parsers (mirror of the ABI header, written independently)
# --------------------------------------------------------------------------

def parse_tls_ch(payload):
    """Returns (sni_len, cipher_cnt) or None when not a ClientHello."""
    if len(payload) < 6:
        return None
    if not (payload[0] == 0x16 and payload[1] == 0x03 and payload[5] == 0x01):
        return None
    if len(payload) < 44:
        return None
    sid = payload[43]
    if sid > 32:
        return None
    off = 44 + sid
    if off + 2 > len(payload):
        return None
    cs = (payload[off] << 8) | payload[off + 1]
    cipher = min(cs // 2, 255)
    off += 2 + cs
    if off + 1 > len(payload):
        return None
    comp = payload[off]
    if comp > 32:
        return None
    off += 1 + comp
    if off + 2 > len(payload):
        return None
    off += 2
    sni = 0
    for _ in range(16):
        if off + 4 > len(payload):
            break
        etype = (payload[off] << 8) | payload[off + 1]
        elen = (payload[off + 2] << 8) | payload[off + 3]
        off += 4
        if off + elen > len(payload):
            break
        if etype == 0 and elen >= 5:
            if off + 5 > len(payload):
                break
            list_len = (payload[off] << 8) | payload[off + 1]
            if list_len + 2 > elen:
                break
            if payload[off + 2] != 0:
                break
            name_len = (payload[off + 3] << 8) | payload[off + 4]
            sni = min(name_len, 255)
            break
        off += elen
    return sni, cipher


def parse_dns_qname(payload, dport, proto):
    """Returns (qname_len, entropy_x100) or None."""
    if dport != 53:
        return None
    if proto == 17:
        q = payload
    elif proto == 6:
        if len(payload) < 2:
            return None
        q = payload[2:]
    else:
        return None
    if len(q) < 12:
        return None
    if q[2] & 0x80:
        return None
    if q[4] == 0 and q[5] == 0:
        return None
    win = q[12:12 + DNS_MAX_INSPECT]
    cnt = [0] * DNS_ALPHABET
    inspected = 0
    qlen = 0
    li = 0
    rem = 0
    for i in range(DNS_MAX_INSPECT):
        if i >= len(win):
            break
        if rem == 0:
            l = win[i]
            if l == 0 or l >= 0xC0 or l > 63:
                break
            if li > 0:
                cnt[37] += 1
                inspected += 1
                if qlen < 255:
                    qlen += 1
            if inspected >= DNS_MAX_INSPECT:
                break
            li += 1
            rem = l
            continue
        c = win[i]
        rem -= 1
        cnt[dns_bucket(c)] += 1
        inspected += 1
        if qlen < 255:
            qlen += 1
    return qlen, entropy_hist(cnt, inspected)


# --------------------------------------------------------------------------
# Reference flow engine (independent state machine)
# --------------------------------------------------------------------------

class Flow:
    def __init__(self, fid, client_is_a, ts, af, proto):
        self.fid = fid
        self.client_is_a = client_is_a
        self.first_ts = ts
        self.last_seen = ts
        self.af = af
        self.proto = proto
        self.total = 0
        self.client_pkts = 0
        self.cum_client = 0
        self.cum_srv = 0
        self.stage_emitted = 0
        self.syn_ts = 0
        self.synack_ts = 0
        self.rtt_us = 0
        self.win_bytes = 0
        self.win_min = 0
        self.win_max = 0
        self.win_small = 0
        self.win_pkts = 0
        self.win_start = 0
        self.ewma_pkt = 0
        self.ewma_iat = 0
        self.win_min_iat = 0
        self.win_max_iat = 0
        self.win_psh = 0
        self.win_ack = 0
        self.win_ctrl = 0
        self.win_srv_pkts = 0
        self.win_srv_bytes = 0
        self.last_pkt = 0
        self.early = [0, 0, 0]
        self.tls_sni = 0
        self.tls_cipher = 0
        self.dns_len = 0
        self.dns_ent = 0


def ewma_u32(e, c):
    return ((e * 3 + c) >> 2) & 0xFFFFFFFF


def update_window(f, frame_len, payload_len, ts, flags):
    win_before = f.win_pkts
    client_before = f.client_pkts
    if win_before == 0:
        f.win_start = ts
        f.win_min = frame_len
        f.win_max = frame_len
        f.ewma_pkt = frame_len
    else:
        f.ewma_pkt = ewma_u32(f.ewma_pkt & 0xFFFFFFFF, frame_len & 0xFFFFFFFF)
        f.win_min = min(f.win_min, frame_len)
        f.win_max = max(f.win_max, frame_len)
    f.win_bytes += frame_len
    if frame_len <= SMALL_PKT_MAX:
        f.win_small += 1
    if client_before > 0 and f.last_pkt != 0 and ts >= f.last_pkt:
        iat = (ts - f.last_pkt) // 1000
        if client_before == 1:
            f.ewma_iat = iat
        else:
            f.ewma_iat = ewma_u32(f.ewma_iat & 0xFFFFFFFF, iat & 0xFFFFFFFF)
        if win_before <= 1:
            f.win_min_iat = iat
            f.win_max_iat = iat
        else:
            f.win_min_iat = min(f.win_min_iat, iat)
            f.win_max_iat = max(f.win_max_iat, iat)
    f.win_pkts += 1
    if flags & 0x08:
        f.win_psh += 1
    if flags & 0x10:
        f.win_ack += 1
    if flags & 0x2B:
        f.win_ctrl += 1
    f.last_pkt = ts
    f.client_pkts += 1
    f.total += 1
    f.cum_client += payload_len
    if f.win_pkts > WINDOW_PKTS:
        f.win_bytes = frame_len
        f.win_min = frame_len
        f.win_max = frame_len
        f.win_small = 1 if frame_len <= SMALL_PKT_MAX else 0
        f.win_pkts = 1
        f.win_start = ts
        f.win_psh = 1 if flags & 0x08 else 0
        f.win_ack = 1 if flags & 0x10 else 0
        f.win_ctrl = 1 if flags & 0x2B else 0
        f.win_min_iat = 0
        f.win_max_iat = 0
        f.win_srv_pkts = 0
        f.win_srv_bytes = 0


def update_server(f, payload_len):
    f.total += 1
    f.cum_srv += payload_len
    f.win_srv_pkts += 1
    f.win_srv_bytes += payload_len


def extract_features(f, src_rate, src_fanout):
    out = [0] * 32
    wp = f.win_pkts
    srv = f.win_srv_pkts
    out[0] = clamp(f.win_bytes)
    out[1] = clamp(f.ewma_pkt)
    out[2] = clamp(f.win_min)
    out[3] = clamp(f.win_max)
    if wp > 0 and f.win_max >= f.win_min:
        out[4] = clamp(f.win_max - f.win_min)
    out[5] = clamp(f.win_small)
    out[6] = clamp(wp)
    if wp > 0 and f.win_start != 0 and f.last_pkt >= f.win_start:
        out[7] = clamp((f.last_pkt - f.win_start) // 1000)
    out[8] = clamp(f.ewma_iat)
    if wp > 1:
        out[9] = clamp(f.win_min_iat)
        out[10] = clamp(f.win_max_iat)
        if f.win_max_iat >= f.win_min_iat:
            out[11] = clamp(f.win_max_iat - f.win_min_iat)
    out[12] = clamp(f.rtt_us)
    out[13] = clamp(f.win_psh)
    out[14] = clamp(f.win_ack)
    out[15] = clamp(srv)
    out[16] = clamp(f.win_srv_bytes)
    out[17] = clamp((wp * 100) // (srv + 1))
    out[18] = clamp(f.early[0])
    out[19] = clamp(f.early[1])
    out[20] = clamp(f.early[2])
    out[21] = clamp(f.tls_sni)
    out[22] = clamp(f.tls_cipher)
    out[23] = clamp(f.dns_len)
    out[24] = clamp(f.dns_ent)
    out[25] = clamp(f.win_ctrl)
    out[26] = clamp(max(1, src_rate))
    out[27] = clamp(max(1, min(64, src_fanout)))
    out[28] = clamp(f.cum_client)
    up, down = f.cum_client, f.cum_srv
    if up > ((1 << 64) - 1) // 100:
        ratio = 1000000
    else:
        ratio = (up * 100) // (down + 1)
    out[29] = clamp(min(ratio, 1000000), 0, 1000000)
    return out


class Oracle:
    def __init__(self, period=32, idle_timeout=60):
        self.period = period
        self.idle_timeout = idle_timeout
        self.flows = {}
        self.order = []
        self.src = {}
        self.next_fid = 1
        self.rows = []
        self.stats = {"total_packets": 0, "total_flows": 0,
                      "short_flows": 0, "snapshots": {1: 0, 2: 0, 3: 0, 4: 0}}

    def _src(self, ip, ts, dport):
        sec = ts // 1000000000
        st = self.src.get(ip)
        if st is None or st[0] != sec:
            st = [sec, 0, 0]
            self.src[ip] = st
        st[1] += 1
        st[2] |= 1 << (((dport * 2654435761) >> 26) & 63)
        return st

    def _src_read(self, ip, ts):
        st = self.src.get(ip)
        if not st or st[0] != ts // 1000000000:
            return 0, 0
        return st[1], swar_popcount64(st[2])

    def _emit(self, f, stage):
        rate, fan = self._src_read(self._client_ip(f), f.last_seen)
        feats = extract_features(f, rate, fan)
        self.stats["snapshots"][stage] += 1
        self.rows.append({
            "flow_id": f.fid, "pkt_idx": f.total, "eval_stage": stage,
            "is_short": 1 if f.total < MIN_PKTS_EVAL else 0,
            "first_ts_us": f.first_ts // 1000,
            "snap_ts_us": f.last_seen // 1000,
            "src_ip": f.client_ip, "dst_ip": f.server_ip,
            "src_port": f.client_port, "dst_port": f.server_port,
            "features": feats,
        })

    def _client_ip(self, f):
        return f.client_ip

    def _maybe(self, f, stage, bit):
        if f.stage_emitted & bit:
            return
        f.stage_emitted |= bit
        self._emit(f, stage)

    def flush(self, f):
        if f.total < 3 and not (f.stage_emitted & 0x02):
            f.stage_emitted |= 0x02
            self._emit(f, 2)
        if f.total < MIN_PKTS_EVAL:
            self.stats["short_flows"] += 1

    def packet(self, pkt):
        """pkt: dict(frame_len, src_ip, dst_ip, sport, dport, proto,
        tcp_flags, payload, ts_ns)."""
        self.stats["total_packets"] += 1
        key = tuple(sorted([(pkt["src_ip"], pkt["sport"]),
                            (pkt["dst_ip"], pkt["dport"])]))
        f = self.flows.get(key)
        if f is not None and self.idle_timeout > 0 and \
                pkt["ts_ns"] > f.last_seen and \
                pkt["ts_ns"] - f.last_seen > self.idle_timeout * 10**9:
            self.flush(f)
            del self.flows[key]
            f = None
        if f is None:
            x_is_a = (pkt["src_ip"], pkt["sport"]) == key[0]
            if pkt["proto"] == 6 and (pkt["tcp_flags"] & 0x02) and \
                    not (pkt["tcp_flags"] & 0x10):
                cia = x_is_a
            elif pkt["proto"] == 6 and (pkt["tcp_flags"] & 0x02) and \
                    (pkt["tcp_flags"] & 0x10):
                cia = not x_is_a
            else:
                cia = x_is_a
            f = Flow(self.next_fid, cia, pkt["ts_ns"], 4, pkt["proto"])
            self.next_fid += 1
            self.flows[key] = f
            self.order.append(key)
            self.stats["total_flows"] += 1
            f.client_ip = key[0][0] if cia else key[1][0]
            f.server_ip = key[1][0] if cia else key[0][0]
            f.client_port = key[0][1] if cia else key[1][1]
            f.server_port = key[1][1] if cia else key[0][1]
            srv_port = pkt["dport"] if cia else pkt["sport"]
            self._src(f.client_ip, pkt["ts_ns"], srv_port)
        f.last_seen = pkt["ts_ns"]
        x_is_a = (pkt["src_ip"], pkt["sport"]) == key[0]
        is_client = (bool(f.client_is_a) == x_is_a)
        payload_len = len(pkt["payload"])
        if is_client:
            if pkt["proto"] == 6 and (pkt["tcp_flags"] & 0x02) and \
                    not (pkt["tcp_flags"] & 0x10) and f.syn_ts == 0:
                f.syn_ts = pkt["ts_ns"]
            if f.client_pkts < 3:
                f.early[f.client_pkts] = min(payload_len, 65535)
            if payload_len > 0:
                if pkt["proto"] == 6:
                    r = parse_tls_ch(pkt["payload"])
                    if r is not None:
                        f.tls_sni, f.tls_cipher = r
                r = parse_dns_qname(pkt["payload"], pkt["dport"], pkt["proto"])
                if r is not None:
                    f.dns_len, f.dns_ent = r
            update_window(f, pkt["frame_len"], payload_len, pkt["ts_ns"],
                          pkt["tcp_flags"])
            if f.total == 1 and (f.tls_sni or f.tls_cipher or f.dns_len):
                self._maybe(f, 1, 1)
            if f.total == 3:
                self._maybe(f, 2, 2)
            if f.total == MIN_PKTS_EVAL:
                self._maybe(f, 3, 4)
            if f.total > MIN_PKTS_EVAL and self.period > 0 and \
                    (f.total - MIN_PKTS_EVAL) % self.period == 0:
                f.stage_emitted |= 8
                self._emit(f, 4)
        else:
            if pkt["proto"] == 6 and (pkt["tcp_flags"] & 0x02) and \
                    (pkt["tcp_flags"] & 0x10) and f.synack_ts == 0:
                f.synack_ts = pkt["ts_ns"]
            if f.syn_ts and f.synack_ts and f.synack_ts >= f.syn_ts:
                f.rtt_us = (f.synack_ts - f.syn_ts) // 1000
            update_server(f, payload_len)

    def finish(self):
        for key in self.order:
            if key in self.flows:
                self.flush(self.flows[key])
        return self.rows


# --------------------------------------------------------------------------
# Synthetic capture builders
# --------------------------------------------------------------------------

def _ip4(addr):
    return socket.inet_aton(addr)


def _ip6(addr):
    return socket.inet_pton(socket.AF_INET6, addr)


def eth(payload, etype=0x0800, vlan=None):
    hdr = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
    for tci in (vlan or []):
        hdr += struct.pack("!HH", 0x8100, tci)
    return hdr + struct.pack("!H", etype) + payload


def ip4(src, dst, proto, payload, ttl=64):
    tot = 20 + len(payload)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, 1, 0, ttl, proto, 0,
                       _ip4(src), _ip4(dst)) + payload


def ip6(src, dst, proto, payload):
    return struct.pack("!IHBB", 0x60000000, len(payload), proto, 64) + \
        _ip6(src) + _ip6(dst) + payload


def tcp(sport, dport, payload=b"", flags=0x10, seq=1):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, (5 << 4),
                       flags, 65535, 0, 0) + payload


def udp(sport, dport, payload=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def frame4(src, dst, proto, l4, sport, dport, flags=0x10, payload=b""):
    if proto == 6:
        seg = tcp(sport, dport, payload, flags)
    elif proto == 17:
        seg = udp(sport, dport, payload)
    else:
        seg = l4
    return eth(ip4(src, dst, proto, seg))


def write_pcap(path, linktype, records, big_endian=False, ns=False):
    e = ">" if big_endian else "<"
    magic = 0xa1b23c4d if ns else 0xa1b2c3d4
    with open(path, "wb") as fh:
        fh.write(struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 65535,
                             linktype))
        for ts_ns, frame in records:
            if ns:
                sec, frac = divmod(ts_ns, 10**9)
            else:
                sec, frac = divmod(ts_ns // 1000, 10**6)
            fh.write(struct.pack(e + "IIII", sec, frac, len(frame),
                                 len(frame)))
            fh.write(frame)


def write_pcapng(path, linktype, records, tsresol=6):
    def block(btype, body):
        total = 12 + len(body)
        pad = (4 - len(body) % 4) % 4
        return struct.pack("<II", btype, total) + body + b"\x00" * pad + \
            struct.pack("<I", total)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    opt = struct.pack("<HHB", 9, 1, tsresol) + b"\x00" * 3
    opt += struct.pack("<HH", 0, 0)
    idb = block(0x00000001, struct.pack("<HHI", linktype, 0, 65535) + opt)
    with open(path, "wb") as fh:
        fh.write(shb)
        fh.write(idb)
        for ts_ns, frame in records:
            if tsresol == 9:
                ts = ts_ns
            else:
                ts = ts_ns // 1000
            body = struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF,
                               len(frame), len(frame)) + frame
            fh.write(block(0x00000006, body))


def mk_tls_ch(sni, cipher_count, version=0x0303):
    ciphers = b"".join(struct.pack("!H", 0x1301 + i)
                      for i in range(cipher_count))
    cs = struct.pack("!H", len(ciphers)) + ciphers
    comp = b"\x01\x00"
    ext = b""
    if sni is not None:
        name = sni.encode()
        sni_body = struct.pack("!H", len(name) + 3) + b"\x00" + \
            struct.pack("!H", len(name)) + name
        ext += struct.pack("!HH", 0, len(sni_body)) + sni_body
    ext += struct.pack("!HH", 0x000B, 2) + b"\x01\x00"
    exts = struct.pack("!H", len(ext)) + ext
    body = struct.pack("!H", version) + b"\x42" * 32 + b"\x00" + cs + comp + \
        exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def mk_dns(qname):
    labels = b""
    for part in qname.split("."):
        labels += bytes([len(part)]) + part.encode()
    labels += b"\x00"
    return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + \
        b"\x00\x01\x00\x01"


# --------------------------------------------------------------------------
# Extractors
# --------------------------------------------------------------------------

CSV_COLS = ["source_tag", "label", "flow_id", "src_ip", "dst_ip",
            "src_port", "dst_port", "proto", "first_ts_us", "snap_ts_us",
            "pkt_idx", "eval_stage", "is_short_flow"] + \
    ["f%d" % i for i in range(30)]


def run_c(extractor, pcap, extra=None, timeout=120):
    cmd = [extractor, "-i", pcap] + (extra or [])
    res = subprocess.run(cmd, capture_output=True, text=True,
                         timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError("extractor rc=%d stderr=%s"
                           % (res.returncode, res.stderr[-800:]))
    rows = []
    lines = res.stdout.splitlines()
    if not lines:
        raise RuntimeError("extractor produced no output")
    header = lines[0].split(",")
    if header != CSV_COLS:
        raise RuntimeError("CSV header mismatch: %s" % header[:15])
    for line in lines[1:]:
        parts = line.split(",")
        rows.append({
            "src_ip": parts[3], "dst_ip": parts[4],
            "src_port": int(parts[5]), "dst_port": int(parts[6]),
            "flow_id": int(parts[2]), "pkt_idx": int(parts[10]),
            "eval_stage": int(parts[11]), "is_short": int(parts[12]),
            "features": [int(v) for v in parts[13:43]],
        })
    return rows


def compare_rows(c_rows, o_rows):
    # flow_id is an allocation-order artifact; match on the flow identity
    # (client/server tuple) + snapshot position + stage.
    def key(r):
        return (r["src_ip"], r["dst_ip"], r["src_port"], r["dst_port"],
                r["pkt_idx"], r["eval_stage"])

    c_map = {key(r): r for r in c_rows}
    o_map = {key(r): r for r in o_rows}
    mismatches = []
    for k in sorted(set(c_map) | set(o_map)):
        if k not in c_map or k not in o_map:
            mismatches.append((k, "row missing", c_map.get(k), o_map.get(k)))
            continue
        cr, orr = c_map[k], o_map[k]
        if cr["is_short"] != orr["is_short"]:
            mismatches.append((k, "is_short", cr["is_short"], orr["is_short"]))
        for i, (cv, ov) in enumerate(zip(cr["features"], orr["features"])):
            if cv != ov:
                mismatches.append((k, "f%d" % i, cv, ov))
    return mismatches


# --------------------------------------------------------------------------
# Cases
# --------------------------------------------------------------------------

def case_dns_exfil(extractor, tmp):
    q = "a9f4c8e1b2d7x3k9q2m8z4w7n5p1v6t0evil.com"
    pkt = frame4("10.0.0.1", "8.8.8.8", 17, b"", 40000, 53,
                 payload=mk_dns(q))
    p = os.path.join(tmp, "dns_exfil.pcap")
    write_pcap(p, LINKTYPE_ETH, [(1000000, pkt)])
    o = Oracle()
    o.packet({"frame_len": len(pkt), "src_ip": "10.0.0.1",
              "dst_ip": "8.8.8.8", "sport": 40000, "dport": 53, "proto": 17,
              "tcp_flags": 0, "payload": mk_dns(q), "ts_ns": 1000000})
    orows = o.finish()
    crows = run_c(extractor, p)
    exp = parse_dns_qname(mk_dns(q), 53, 17)
    assert exp is not None, "oracle failed to parse DNS"
    assert crows[0]["features"][23] == exp[0], crows[0]["features"][23]
    assert crows[0]["features"][24] == exp[1], crows[0]["features"][24]
    stages = sorted(r["eval_stage"] for r in crows)
    assert stages == [1, 2], stages
    assert all(r["is_short"] == 1 for r in crows)
    assert not compare_rows(crows, orows)


def case_dns_benign(extractor, tmp):
    for q in ("aaaa.com", "www.google.com"):
        pkt = frame4("10.0.0.1", "8.8.8.8", 17, b"", 40000, 53,
                     payload=mk_dns(q))
        p = os.path.join(tmp, "dns_b.pcap")
        write_pcap(p, LINKTYPE_ETH, [(1000000, pkt)])
        crows = run_c(extractor, p)
        exp = parse_dns_qname(mk_dns(q), 53, 17)
        assert crows[0]["features"][24] == exp[1], (q, crows[0])
    exp_a = parse_dns_qname(mk_dns("aaaa.com"), 53, 17)[1]
    exp_g = parse_dns_qname(mk_dns("www.google.com"), 53, 17)[1]
    assert exp_a < exp_g, (exp_a, exp_g)


def case_tls_sni(extractor, tmp):
    ch = mk_tls_ch("api.example.com", 18)
    pkt = frame4("10.0.0.1", "10.0.0.2", 6, tcp(41000, 8443, ch, 0x18),
                 41000, 8443, flags=0x18, payload=ch)
    p = os.path.join(tmp, "tls.pcap")
    write_pcap(p, LINKTYPE_ETH, [(1000000, pkt)])
    crows = run_c(extractor, p)
    assert crows[0]["features"][21] == 15, crows[0]["features"][21]
    assert crows[0]["features"][22] == 18, crows[0]["features"][22]
    assert crows[0]["eval_stage"] == 1


def case_tls_no_sni(extractor, tmp):
    ch = mk_tls_ch(None, 3)
    pkt = frame4("10.0.0.1", "10.0.0.2", 6, tcp(41000, 8443, ch, 0x18),
                 41000, 8443, flags=0x18, payload=ch)
    p = os.path.join(tmp, "tls2.pcap")
    write_pcap(p, LINKTYPE_ETH, [(1000000, pkt)])
    crows = run_c(extractor, p)
    assert crows[0]["features"][21] == 0
    assert crows[0]["features"][22] == 3


def case_port_scan(extractor, tmp):
    recs = []
    ts = 1000000000
    for i in range(25):
        f = frame4("10.0.0.9", "10.0.0.5", 6,
                   tcp(50000 + i, 1000 + i, b"", 0x02), 50000 + i, 1000 + i,
                   flags=0x02)
        recs.append((ts + i * 10000000, f))
    p = os.path.join(tmp, "scan.pcap")
    write_pcap(p, LINKTYPE_ETH, recs)
    crows = run_c(extractor, p)
    stage2 = [r for r in crows if r["eval_stage"] == 2]
    assert len(stage2) == 25, len(stage2)
    for r in stage2:
        assert r["features"][26] == 25, r["features"][26]
        assert r["features"][25] == 1, r["features"][25]
    bitmap = 0
    for i in range(25):
        bitmap |= 1 << ((((1000 + i) * 2654435761) >> 26) & 63)
    assert all(r["features"][27] == max(1, swar_popcount64(bitmap))
               for r in stage2)


def case_bulk(extractor, tmp):
    recs = []
    ts = 1000000000
    payload = b"x" * 1400
    for i in range(45):
        f = frame4("10.0.0.1", "10.0.0.2", 6, tcp(40000, 80, payload, 0x18),
                   40000, 80, flags=0x18, payload=payload)
        recs.append((ts, f))
        ts += 1000000
    for i in range(10):
        f = frame4("10.0.0.2", "10.0.0.1", 6, tcp(80, 40000, b"ack", 0x10),
                   80, 40000, flags=0x10, payload=b"ack")
        recs.append((ts, f))
        ts += 1000000
    p = os.path.join(tmp, "bulk.pcap")
    write_pcap(p, LINKTYPE_ETH, recs)
    # Uncapped: this case pins the original (pre-cap) periodic contract.
    crows = run_c(extractor, p, ["--max-snaps-per-flow", "0"])
    first = [r for r in crows if r["eval_stage"] == 3][0]
    per = [r for r in crows if r["eval_stage"] == 4][0]
    assert first["pkt_idx"] == 6, first["pkt_idx"]
    assert per["pkt_idx"] == 38, per["pkt_idx"]
    # After two rollovers, the window is small but lifetime bytes grow.
    assert per["features"][0] <= 32 * 1400
    assert per["features"][28] == 38 * 1400, per["features"][28]
    crows1 = run_c(extractor, p, ["--emit-periodic", "1",
                                 "--max-snaps-per-flow", "0"])
    last = [r for r in crows1 if r["eval_stage"] == 4][-1]
    # Periodic snapshots fire on client packets only, so the last one is
    # the 45th client packet (the 10 server replies follow).
    assert last["pkt_idx"] == 45, last["pkt_idx"]
    assert last["features"][28] == 63000, last["features"][28]
    # Upload:download ratio clamps at 1e6 (no server bytes yet at pkt 45).
    assert last["features"][29] == 1000000, last["features"][29]


def case_snap_cap(extractor, tmp):
    """--max-snaps-per-flow caps periodic rows but never early stages."""
    recs = []
    ts = 1000000000
    payload = b"y" * 200
    for i in range(400):
        f = frame4("10.1.0.1", "10.1.0.2", 6, tcp(41000, 80, payload, 0x18),
                   41000, 80, flags=0x18, payload=payload)
        recs.append((ts, f))
        ts += 1000000
    p = os.path.join(tmp, "cap.pcap")
    write_pcap(p, LINKTYPE_ETH, recs)
    capped = run_c(extractor, p, ["--max-snaps-per-flow", "8"])
    assert len(capped) == 8, len(capped)
    stages = [r["eval_stage"] for r in capped]
    assert stages[0] == 2 and stages[1] == 3, stages[:2]
    assert all(s in (2, 3, 4) for s in stages), stages
    assert sum(1 for s in stages if s == 4) == 6, stages
    uncapped = run_c(extractor, p, ["--max-snaps-per-flow", "0"])
    assert len(uncapped) > 8, len(uncapped)
    # default is the cap (8)
    assert len(run_c(extractor, p)) == 8


def case_formats(extractor, tmp):
    f = eth(ip4("10.0.0.1", "10.0.0.2", 6, tcp(1, 2, b"hi")),
            vlan=[0x64])
    p = os.path.join(tmp, "vlan.pcap")
    write_pcap(p, LINKTYPE_ETH, [(1000000, f)])
    assert run_c(extractor, p)
    f6 = eth(ip6("fd00::1", "fd00::2", 6, tcp(3, 4, b"v6")), etype=0x86dd)
    p = os.path.join(tmp, "v6.pcap")
    write_pcap(p, LINKTYPE_ETH, [(1000000, f6)])
    assert run_c(extractor, p)
    sll = b"\x00\x00\x00\x01\x00\x06" + b"\x00" * 8 + \
        struct.pack("!H", 0x0800) + ip4("10.0.0.1", "10.0.0.2", 6,
                                       tcp(5, 6, b"x"))
    p = os.path.join(tmp, "sll.pcap")
    write_pcap(p, LINKTYPE_SLL, [(1000000, sll)])
    assert run_c(extractor, p)
    sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, 1, 1, 0, 6, b"\x00" * 8) + \
        ip4("10.0.0.1", "10.0.0.2", 17, udp(7, 8, b"y"))
    p = os.path.join(tmp, "sll2.pcap")
    write_pcap(p, LINKTYPE_SLL2, [(1000000, sll2)])
    assert run_c(extractor, p)
    f = frame4("10.0.0.1", "10.0.0.2", 6, tcp(1, 2, b"ng"), 1, 2)
    p = os.path.join(tmp, "ng.pcapng")
    write_pcapng(p, LINKTYPE_ETH, [(1234567890123, f)], tsresol=9)
    assert run_c(extractor, p)
    trunc = f[:20]
    p = os.path.join(tmp, "trunc.pcap")
    write_pcap(p, LINKTYPE_ETH, [(1000000, trunc)])
    stats = os.path.join(tmp, "trunc.stats.json")
    rows = run_c(extractor, p, ["--stats-json", stats])
    assert not rows
    st = json.load(open(stats))
    assert st["parse_errors"] >= 1, st
    malformed = eth(ip4("10.0.0.1", "10.0.0.2", 6,
                        tcp(1, 2, b"\x16\x03\x01\x00\x50", 0x18)),
                     )
    p = os.path.join(tmp, "mal.pcap")
    write_pcap(p, LINKTYPE_ETH, [(1000000, malformed)])
    assert run_c(extractor, p) is not None
    p = os.path.join(tmp, "stdin.pcap")
    write_pcap(p, LINKTYPE_ETH, [(1000000, f)])
    with open(p, "rb") as fh:
        res = subprocess.run([extractor, "-i", "-", "-o", "-"],
                             stdin=fh, capture_output=True, text=True,
                             timeout=120)
    assert res.returncode == 0 and "flow_id" in res.stdout


def case_fuzz(extractor, tmp, nflows):
    rng = random.Random(1234)
    recs = []
    ts = 1000000000
    meta = []
    for _ in range(nflows):
        src = "10.1.%d.%d" % (rng.randrange(4), rng.randrange(1, 200))
        dst = "10.2.0.%d" % rng.randrange(1, 50)
        proto = rng.choice([6, 17])
        sport = rng.randrange(1024, 65535)
        dport = rng.choice([53, 80, 443, 8443, rng.randrange(1, 65535)])
        npkts = rng.randrange(1, 81)
        client_first = rng.random() < 0.9
        payloads = []
        for k in range(npkts):
            kind = rng.random()
            if kind < 0.15 and proto == 6:
                pl = mk_tls_ch(rng.choice([None, "a.b", "example.org"]),
                               rng.randrange(1, 20))
            elif kind < 0.30 and dport == 53:
                pl = mk_dns(rng.choice(["aaaa.com", "x.y.z",
                                        "a9f4c8e1b2d7evil.com"]))
            else:
                pl = bytes(rng.randrange(256)
                           for _ in range(rng.randrange(0, 300)))
            payloads.append(pl)
        for k in range(npkts):
            if client_first or k > 0:
                s, d, sp, dp = src, dst, sport, dport
                flags = rng.choice([0x02, 0x10, 0x18, 0x01, 0x04])
            else:
                s, d, sp, dp = dst, src, dport, sport
                flags = 0x12
            pl = payloads[k]
            f = frame4(s, d, proto, b"", sp, dp, flags=flags, payload=pl)
            ts_aligned = (ts // 1000) * 1000  # capture stores microseconds
            recs.append((ts_aligned, f))
            meta.append({"frame_len": len(f), "src_ip": s, "dst_ip": d,
                         "sport": sp, "dport": dp, "proto": proto,
                         "tcp_flags": flags if proto == 6 else 0,
                         "payload": pl, "ts_ns": ts_aligned})
            ts += rng.randrange(1000, 5000000)
    p = os.path.join(tmp, "fuzz.pcap")
    write_pcap(p, LINKTYPE_ETH, recs)
    o = Oracle(period=32, idle_timeout=3600)
    for m in meta:
        o.packet(m)
    orows = o.finish()
    crows = run_c(extractor, p, ["--idle-timeout-sec", "3600",
                                "--max-flows", "4096",
                                "--max-srcs", "4096"])
    mism = compare_rows(crows, orows)
    features_compared = len(crows) * 30
    print("PARITY: rows=%d features_compared=%d mismatches=%d"
          % (len(crows), features_compared, len(mism)))
    if mism:
        for m in mism[:8]:
            print("  MISMATCH", m)
    assert not mism


CASES = {
    "dns_exfil": case_dns_exfil,
    "dns_benign": case_dns_benign,
    "tls_sni": case_tls_sni,
    "tls_no_sni": case_tls_no_sni,
    "port_scan": case_port_scan,
    "bulk": case_bulk,
    "snap_cap": case_snap_cap,
    "formats": case_formats,
    "fuzz": case_fuzz,
}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--extractor", default=DEFAULT_EXTRACTOR)
    ap.add_argument("--cases", default=",".join(CASES))
    ap.add_argument("--fuzz-flows", type=int, default=200)
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args(argv)
    if not os.path.isfile(args.extractor):
        print("FAIL: extractor not found: %s (build it first: "
              "make -C tools/og_extract_v2 all)" % args.extractor)
        return 2
    names = [c.strip() for c in args.cases.split(",") if c.strip()]
    passed, failed = [], []
    with tempfile.TemporaryDirectory(prefix="og_v2_parity_") as tmp:
        for name in names:
            fn = CASES[name]
            try:
                if name == "fuzz":
                    fn(args.extractor, tmp, args.fuzz_flows)
                else:
                    fn(args.extractor, tmp)
                print("CASE %-12s PASS" % name)
                passed.append(name)
            except Exception as exc:  # noqa: BLE001 - report and continue
                print("CASE %-12s FAIL  %s: %s"
                      % (name, type(exc).__name__, exc))
                failed.append(name)
    summary = {"cases_passed": passed, "cases_failed": failed,
               "fuzz_seed": 1234}
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(summary, fh, indent=2, sort_keys=True)
            fh.write("\n")
    print("SUMMARY: %d passed, %d failed" % (len(passed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
