#!/usr/bin/env python3
"""Offline pcap -> OrthoGuard-XDP v2 18-feature flow extractor (Phase 7C;
admission-aware windowing added in Phase 7D-1).

Stdlib-only (struct/ipaddress/csv/json/argparse). No scapy/dpkt.

This module replays a pcap/pcapng capture offline and maintains, per
flow, the same v2 window state the kernel maintains in
'og_flow_state' (data_plane/og_common.h, updated by
'og_update_flow_stats' in data_plane/orthoguard_tier1.bpf.c), plus
the server->client reply totals the TC egress program maintains in
'og_egress_reply' (data_plane/orthoguard_egress_tc.bpf.c). The
final per-flow feature vector is 'og_compute_features18' with
'bidir == 1' (offline captures see both directions), reimplemented
with exact kernel gating and integer arithmetic only.

Kernel semantics mirrored exactly (read from the BPF sources):
  * 'pkt_len' is the whole captured frame length (data_end - data),
    including L2: Ethernet (+ up to 2 VLAN tags) or the 16-byte
    Linux-cooked (SLL) header. It is NOT the IP length.
  * Window seed (win_pkts == 0): win_start_ns = now, win_min =
    win_max = pkt_len, ewma_pkt_len = pkt_len. Otherwise
    ewma_pkt_len = (3*ewma + pkt_len) >> 2 via a u32-truncating
    blend (og_ewma_u32) and win_min/win_max update.
  * win_bytes += pkt_len; win_small_pkt_cnt counts pkt_len <= 100.
  * Window IAT (kernel og_update_flow_stats block): applied only
    when a previous admitted packet exists, last_pkt_ns is set,
    and ts >= last_pkt_ns (pre-admission packets never stamp
    last_pkt_ns, so there is no SYN->ACK IAT sample).
    iat_us = (ts - last_pkt_ns) // 1000. ewma_iat_us is seeded
    with iat_us only on the second admitted packet
    (pkt_count_before == 1, where pkt_count counts admitted
    packets only, as the kernel flow entry starts at admission)
    and blended with og_ewma_u32 thereafter (so if that one
    sample is out-of-order, later samples blend from 0, exactly
    as in the kernel).
    win_min/max_iat_us are seeded when win_pkts_before <= 1 and
    updated otherwise. last_pkt_ns is stamped last.
    Offline divergence: "last_pkt_ns set" is an explicit flag, not
    the kernel's != 0 sentinel, so a (pathological) pcap timestamp
    of exactly 0 still yields IAT samples.
  * win_psh_cnt / win_ack_cnt count ingress TCP PSH/ACK flags.
  * Epoch rollover AFTER the update, when win_pkts > 32: epoch_id
    increments, base_srv_pkts/base_srv_bytes snapshot the current
    server totals, and the window reseeds from the current packet
    (win_bytes = pkt_len, win_min = win_max = pkt_len,
    win_small_pkt_cnt = (pkt_len <= 100), win_pkts = 1,
    win_start_ns = now, win_psh/win_ack from the current flags,
    win_min/max_iat_us = 0 to be reseeded by the next packet).
    EWMA values and handshake_rtt_us are retained.
  * Server->client packets never touch window counters. They feed
    srv_pkts += 1 and srv_bytes += IP total length exactly as
    orthoguard_egress_tc does (IPv4 tot_len field; IPv6
    payload_len + 40), and latch first_reply_ns on the first one.
  * Admission-aware windowing (production syn-gate=1 semantics,
    Phase 7D-1): tier1 Layer-0 creates no flow entry for a
    stateless SYN (syn_admission_mode==1 stores it in
    syn_cache_map and PASSes) or for the first packet of a UDP
    tuple (syn_cache_map, no allocation), so the kernel window
    starts counting at admission -- the ACK packet for TCP,
    the second packet for UDP -- not at the SYN/first packet.
    The extractor mirrors that gate: window counters, EWMA
    seeding and the internal admitted-packet count advance only
    for admitted client packets.
      - TCP: a client SYN (SYN set, ACK clear) seen before
        admission is recorded (syn_seen / first_syn_ns; the
        first such segment wins) and not counted. Admission
        occurs at the first subsequent client packet with the
        ACK flag set, and that packet is counted as the first
        window packet. Offline the ACK admits regardless of
        whether any server packet was seen (documented
        divergence below), so client-direction-only replay
        slices whose ACKs exist but replies do not still admit
        at the first ACK. Subsequent client packets without
        ACK before that admission also stay uncounted. If no
        such SYN was seen (mid-flow start), the flow admits at
        its first client packet and counts it.
      - UDP: the first client packet is not counted (stateless
        cache mirror); the second client packet admits and is
        counted as the first window packet.
      - A flow tuple reused after admission is counted
        normally: once admitted, every client packet
        (including later SYNs of a reused tuple) is counted.
  * base_srv_* snapshot at admission (og_admit_flow): the base
    is the server total seen up to the admitting packet, so
    pre-admission replies (e.g. the SYN-ACK) are excluded from
    the window server deltas, exactly as the kernel snapshot
    of the egress entry at creation excludes them. A flow that
    is never admitted keeps base 0, so its win_srv_* features
    are the raw srv totals while all other win_* features are
    0 (the kernel creates no flow entry for it at all).
  * handshake_rtt_us = (first_reply_ns - first_syn_ns) // 1000
    when a pre-admission client SYN and a first server reply
    seen up to admission both exist and reply > SYN, else 0.
    It is stored at admission (the og_admit_flow argument),
    with the kernel eval-time backfill mirrored: while the
    stored value is 0, a later server SYN-ACK latch
    (syn_ack_seen) with a recorded SYN sets it on a subsequent
    admitted packet. Documented broadening vs the kernel:
    the eval backfill additionally requires the egress
    syn_ack_seen latch; at admission any first server packet
    counts as the reply (egress first_reply_ns latches on the
    first reply of any kind), and offline the recorded SYN
    stands in for the syn_cache entry. Never-admitted flows
    keep handshake_rtt_us == 0.

Offline-only divergences from the kernel (documented, deliberate):
  * Orientation: the kernel runs on the victim host NIC and builds
    the client->server key from ingress packets only. A wire
    capture sees both directions, so orientation is resolved in a
    first pass: client = sender of the first SYN&!ACK packet if one
    exists in the capture, otherwise sender of the flow's first
    packet. A second pass then feeds packets in canonical
    client->server orientation. Flows first seen mid-connection
    therefore label their first sender as the client, which can
    differ from the single-NIC kernel view.
  * Remaining admission divergences (beyond the syn-gate=1
    stateless first-packet gating above): no CMS estimate,
    subnet token bucket, syn_cache capacity/eviction,
    unsolicited-ACK egress policy (offline, a post-SYN client
    ACK admits even when no server packet was ever seen, where
    the kernel with unsolicited_ack_policy==1 would filter an
    ACK with no egress_reply entry), victim-IP filter or
    frag_policy drops are simulated, and non-ACK client
    packets after a SYN wait for an ACK admission where the
    kernel Layer-0 fall-through would admit other flag
    combinations (e.g. bare FIN/RST/PSH) immediately. Every
    parsed TCP/UDP packet still feeds a flow row for inventory
    (training-data extraction, not an admission replay):
    inventory counters (n_pkts both directions, n_ingress all
    client packets, first/last timestamps) count pre-admission
    packets too, and n_pre_admission records how many client
    packets were excluded from the window pre-admission.
    IPv4 non-initial fragments (fragment offset != 0) are
    skipped and counted in 'skipped' because they carry no L4
    header; initial fragments (offset 0, MF may be set) are fed,
    matching tier1 frag_policy 0 fall-through. IPv6 extension
    headers are not walked: any next_header other than TCP/UDP
    (including extension-header values) skips the packet.
  * Legacy cumulative counters (pkt_count-derived means, syn/fin/
    rst totals, ...) are not emitted; only the admitted-packet
    count needed as pkt_count_before for the EWMA seed condition
    is tracked internally, plus the inventory counters n_pkts
    (both directions), n_ingress (all client packets, including
    pre-admission), n_pre_admission and first/last timestamps.
  * pcapng is basic: Section Header, Interface Description and
    Enhanced Packet Blocks are parsed (interface linktype and
    tsresol from IDB options; default resolution 10^-6 s). All
    other block types (including Simple Packet Blocks) are
    skipped. Structurally unsupported input raises ValueError.
  * Frame lengths are captured lengths; srv_bytes uses the IP
    header length fields even when capture length differs, mirroring
    the egress program. Truncated records/packets (short reads,
    headers past end of frame) are skipped and counted, never fatal.

Labels: a flow is malware (label 1, family_name == scenario) when
either endpoint IP (canonical client or server) is in the infected
set, else benign (label 0, family_name == "benign_" + scenario).
The CSV 'family' column is the numeric IP family (4 or 6);
'family_name' is the scenario string above. Row dicts use the
CSV column names plus one extra key, 'n_pre_admission', which
is not written to the CSV (the CLI/CSV columns are unchanged).
'n_pkts' == n_pkts_total (both directions); 'n_ingress' counts
all client packets including pre-admission ones.
"""

import argparse
import csv
import ipaddress
import json
import struct
import sys

__all__ = [
    "FEATURE_NAMES",
    "FEATURES18",
    "V2_FEATURE_NAMES",
    "CSV_FIELDNAMES",
    "CSV_HEADER",
    "extract_flows",
    "main",
]

# v2 feature order 0..17 (og_feature_id18 in og_common.h).
FEATURE_NAMES = [
    "win_bytes", "ewma_pkt_len", "win_min_pkt_len", "win_max_pkt_len",
    "win_pkt_len_span", "win_small_pkt_cnt", "win_pkts",
    "win_duration_us", "ewma_iat_us", "win_min_iat_us",
    "win_max_iat_us", "win_iat_span_us", "handshake_rtt_us",
    "win_psh_cnt", "win_ack_cnt", "win_srv_pkts", "win_srv_bytes",
    "win_asym_ratio_x100",
]
FEATURES18 = FEATURE_NAMES
V2_FEATURE_NAMES = FEATURE_NAMES

CSV_FIELDNAMES = [
    "family", "proto", "src_ip", "src_port", "dst_ip", "dst_port",
    "label", "family_name", "n_pkts", "n_ingress",
    "first_ts_us", "last_ts_us",
] + FEATURE_NAMES
CSV_HEADER = CSV_FIELDNAMES

_ETH_P_IP = 0x0800
_ETH_P_IPV6 = 0x86DD
_ETH_P_8021Q = 0x8100
_ETH_P_8021AD = 0x88A8

_IPPROTO_TCP = 6
_IPPROTO_UDP = 17

_TCP_SYN = 0x02
_TCP_PSH = 0x08
_TCP_ACK = 0x10

_LINKTYPE_ETHERNET = 1
_LINKTYPE_LINUX_SLL = 113
_SUPPORTED_LINKTYPES = (_LINKTYPE_ETHERNET, _LINKTYPE_LINUX_SLL)

_SMALL_PKT_MAX = 100          # OG_SMALL_PKT_MAX_BYTES
_WINDOW_PKTS = 32             # OG_WINDOW_PKTS; rollover when > 32
_MAX_RECORD_LEN = 16 * 1024 * 1024  # sanity bound on one record

_PCAPNG_SHB_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BOM_BE = b"\x1a\x2b\x3c\x4d"  # section written big-endian
_PCAPNG_BOM_LE = b"\x4d\x3c\x2b\x1a"  # section written little-endian
_PCAPNG_IDB = 0x00000001
_PCAPNG_EPB = 0x00000006


def _ewma_u32(ewma, cur):
    """og_ewma_u32: ((u64)(u32)ewma * 3 + (u32)cur) >> 2."""
    return (((ewma & 0xFFFFFFFF) * 3) + (cur & 0xFFFFFFFF)) >> 2


def _norm_ip(text):
    """Canonical string form of an IP literal; raw text if unparsable."""
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return text.strip()


def _iter_classic(f, endian, frac_ns_mul, limit):
    header = f.read(24)
    if len(header) < 24:
        raise ValueError("truncated pcap global header")
    linktype = struct.unpack(endian + "I", header[20:24])[0]
    if linktype not in _SUPPORTED_LINKTYPES:
        raise ValueError(
            "unsupported linktype %d (supported: %s)"
            % (linktype, ", ".join(str(x) for x in _SUPPORTED_LINKTYPES)))
    count = 0
    while limit is None or count < limit:
        rec = f.read(16)
        if len(rec) == 0:
            break
        if len(rec) < 16:
            break  # torn trailing record header: stop, not a packet
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(
            endian + "IIII", rec)
        if incl_len > _MAX_RECORD_LEN:
            raise ValueError(
                "implausible pcap record length %d" % incl_len)
        frame = f.read(incl_len) if incl_len else b""
        truncated = len(frame) < incl_len
        count += 1
        yield (ts_sec * 1000000000 + ts_frac * frac_ns_mul,
               frame, linktype, truncated)
        if truncated:
            break


def _pcapng_options(payload, off, endian):
    """Return (ts_num, ts_den) ns-per-unit for an IDB body at off.

    Default resolution is 10^-6 s (usec): num=1000, den=1. Option 9
    (if_tsresol) gives a power-of-ten or power-of-two resolution.
    Integer arithmetic only.
    """
    num, den = 1000, 1
    pos = off
    while pos + 4 <= len(payload):
        code, vlen = struct.unpack_from(endian + "HH", payload, pos)
        pos += 4
        if code == 0:  # opt_endofopt
            break
        if code == 9 and vlen >= 1 and pos < len(payload):
            exp = payload[pos]
            if exp & 0x80:  # resolution 2^-(exp & 0x7f) seconds
                num, den = 1000000000, 1 << (exp & 0x7F)
            elif exp <= 9:  # resolution 10^-exp seconds
                num, den = 10 ** (9 - exp), 1
            else:
                num, den = 1, 10 ** (exp - 9)
        pos += ((vlen + 3) // 4) * 4
    return num, den


def _iter_pcapng(f, limit):
    endian = None
    interfaces = []  # list of (linktype, ts_num, ts_den)
    count = 0
    while limit is None or count < limit:
        head = f.read(8)
        if len(head) == 0:
            break
        if len(head) < 8:
            break  # torn trailing block header: stop
        if head[:4] == _PCAPNG_SHB_MAGIC:
            bom = f.read(4)
            if len(bom) < 4:
                break
            if bom == _PCAPNG_BOM_BE:
                endian = ">"
            elif bom == _PCAPNG_BOM_LE:
                endian = "<"
            else:
                raise ValueError(
                    "pcapng Section Header has bad byte-order magic %s"
                    % bom.hex())
            total = struct.unpack(endian + "I", head[4:8])[0]
            if total < 12 or total % 4 != 0:
                raise ValueError(
                    "pcapng Section Header block length %d is invalid"
                    % total)
            rest = f.read(total - 12)
            if len(rest) < total - 12:
                break
            interfaces = []
            continue
        if endian is None:
            raise ValueError(
                "pcapng block encountered before any Section Header")
        btype = struct.unpack(endian + "I", head[:4])[0]
        total = struct.unpack(endian + "I", head[4:8])[0]
        if total < 12 or total % 4 != 0:
            raise ValueError(
                "pcapng block type %d has invalid length %d"
                % (btype, total))
        body = f.read(total - 8)
        if len(body) < total - 8:
            break  # torn trailing block: stop
        if struct.unpack(endian + "I", body[-4:])[0] != total:
            raise ValueError(
                "pcapng block type %d trailing length mismatch" % btype)
        payload = body[:-4]
        if btype == _PCAPNG_IDB:
            if len(payload) < 8:
                raise ValueError(
                    "pcapng Interface Description Block is too short")
            linktype = struct.unpack_from(endian + "H", payload, 0)[0]
            ts_num, ts_den = _pcapng_options(payload, 8, endian)
            interfaces.append((linktype, ts_num, ts_den))
        elif btype == _PCAPNG_EPB:
            if len(payload) < 20:
                raise ValueError(
                    "pcapng Enhanced Packet Block is too short")
            iface_id, ts_high, ts_low, cap_len, _pkt_len = \
                struct.unpack_from(endian + "IIIII", payload, 0)
            if iface_id >= len(interfaces):
                raise ValueError(
                    "pcapng Enhanced Packet Block references unknown "
                    "interface_id %d" % iface_id)
            linktype, ts_num, ts_den = interfaces[iface_id]
            if linktype not in _SUPPORTED_LINKTYPES:
                raise ValueError(
                    "unsupported linktype %d (supported: %s)"
                    % (linktype,
                       ", ".join(str(x) for x in _SUPPORTED_LINKTYPES)))
            frame = payload[20:20 + cap_len]
            truncated = len(frame) < cap_len
            ts_units = (ts_high << 32) | ts_low
            count += 1
            yield (ts_units * ts_num // ts_den, frame, linktype, truncated)
        # All other block types are ignored (basic pcapng support).


def _iter_records(path, limit):
    with open(path, "rb") as f:
        magic = f.read(4)
        if len(magic) < 4:
            raise ValueError("file too short to be a pcap/pcapng capture")
        if magic == _PCAPNG_SHB_MAGIC:
            f.seek(0)
            yield from _iter_pcapng(f, limit)
            return
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, frac_mul = "<", 1000       # little-endian, usec
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, frac_mul = ">", 1000       # big-endian, usec
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, frac_mul = "<", 1          # little-endian, nsec
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, frac_mul = ">", 1          # big-endian, nsec
        else:
            raise ValueError(
                "unrecognized pcap magic %s (not classic pcap or pcapng)"
                % magic.hex())
        f.seek(0)
        yield from _iter_classic(f, endian, frac_mul, limit)


def _u16be(frame, off):
    return (frame[off] << 8) | frame[off + 1]


def _parse_frame(frame, linktype):
    """Parse one frame -> (family_num, proto, src_ip, src_port,
    dst_ip, dst_port, tcp_flags, ip_len) or None to skip."""
    n = len(frame)
    if linktype == _LINKTYPE_ETHERNET:
        if n < 14:
            return None
        ethertype = _u16be(frame, 12)
        off = 14
        tags = 0
        while ethertype == _ETH_P_8021Q or ethertype == _ETH_P_8021AD:
            tags += 1
            if tags > 2:
                return None
            if n < off + 4:
                return None
            ethertype = _u16be(frame, off + 2)
            off += 4
        l3 = off
        l2_proto = ethertype
    elif linktype == _LINKTYPE_LINUX_SLL:
        if n < 16:
            return None
        l2_proto = _u16be(frame, 14)
        l3 = 16
    else:
        raise ValueError(
            "unsupported linktype %d (supported: %s)"
            % (linktype, ", ".join(str(x) for x in _SUPPORTED_LINKTYPES)))

    if l2_proto == _ETH_P_IP:
        if n < l3 + 20:
            return None
        if (frame[l3] >> 4) != 4:
            return None
        ihl = (frame[l3] & 0x0F) * 4
        if ihl < 20 or ihl > 60 or n < l3 + ihl:
            return None
        frag_off = _u16be(frame, l3 + 6)
        if frag_off & 0x1FFF:
            return None  # non-initial fragment: no L4 header, skip
        proto = frame[l3 + 9]
        ip_len = _u16be(frame, l3 + 2)  # IPv4 tot_len (egress mirror)
        src_ip = str(ipaddress.IPv4Address(frame[l3 + 12:l3 + 16]))
        dst_ip = str(ipaddress.IPv4Address(frame[l3 + 16:l3 + 20]))
        family = 4
        l4 = l3 + ihl
    elif l2_proto == _ETH_P_IPV6:
        if n < l3 + 40:
            return None
        if (frame[l3] >> 4) != 6:
            return None
        proto = frame[l3 + 6]
        if proto != _IPPROTO_TCP and proto != _IPPROTO_UDP:
            return None  # includes IPv6 extension headers: not walked
        ip_len = _u16be(frame, l3 + 4) + 40  # payload_len + fixed hdr
        src_ip = str(ipaddress.IPv6Address(frame[l3 + 8:l3 + 24]))
        dst_ip = str(ipaddress.IPv6Address(frame[l3 + 24:l3 + 40]))
        family = 6
        l4 = l3 + 40
    else:
        return None

    if proto == _IPPROTO_TCP:
        if n < l4 + 20:
            return None
        if (frame[l4 + 12] >> 4) < 5:  # doff words < 5: invalid (egress)
            return None
        tcp_flags = frame[l4 + 13]
    elif proto == _IPPROTO_UDP:
        if n < l4 + 8:
            return None
        tcp_flags = 0
    else:
        return None

    return (family, proto, src_ip, _u16be(frame, l4),
            dst_ip, _u16be(frame, l4 + 2), tcp_flags, ip_len)


class _Flow(object):
    __slots__ = (
        "family", "proto", "client_ip", "client_port",
        "server_ip", "server_port",
        "n_pkts_total", "n_ingress", "n_pre_admission",
        "pkt_count_admitted", "admitted", "syn_seen",
        "first_ts_us", "last_ts_us",
        "win_bytes", "win_min_pkt_len", "win_max_pkt_len",
        "win_small_pkt_cnt", "win_pkts", "win_start_ns",
        "ewma_pkt_len", "ewma_iat_us", "win_min_iat_us",
        "win_max_iat_us", "win_psh_cnt", "win_ack_cnt",
        "last_pkt_ns", "last_pkt_ns_set",
        "base_srv_pkts", "base_srv_bytes", "base_snapshot_done",
        "srv_pkts", "srv_bytes", "first_reply_ns", "last_reply_ns",
        "syn_ack_seen", "first_syn_ns", "handshake_rtt_us", "epoch_id",
    )

    def __init__(self, family, proto, client_ip, client_port,
                 server_ip, server_port):
        self.family = family
        self.proto = proto
        self.client_ip = client_ip
        self.client_port = client_port
        self.server_ip = server_ip
        self.server_port = server_port
        self.n_pkts_total = 0
        self.n_ingress = 0
        self.n_pre_admission = 0
        self.pkt_count_admitted = 0
        self.admitted = False
        self.syn_seen = False
        self.first_ts_us = None
        self.last_ts_us = None
        self.win_bytes = 0
        self.win_min_pkt_len = 0
        self.win_max_pkt_len = 0
        self.win_small_pkt_cnt = 0
        self.win_pkts = 0
        self.win_start_ns = 0
        self.ewma_pkt_len = 0
        self.ewma_iat_us = 0
        self.win_min_iat_us = 0
        self.win_max_iat_us = 0
        self.win_psh_cnt = 0
        self.win_ack_cnt = 0
        self.last_pkt_ns = 0
        self.last_pkt_ns_set = False
        self.base_srv_pkts = 0
        self.base_srv_bytes = 0
        self.base_snapshot_done = False
        self.srv_pkts = 0
        self.srv_bytes = 0
        self.first_reply_ns = None
        self.last_reply_ns = None
        self.syn_ack_seen = False
        self.first_syn_ns = None
        self.handshake_rtt_us = 0
        self.epoch_id = 0

    def _admit(self):
        """og_admit_flow snapshots: base_srv_* from the srv totals
        seen up to now, handshake RTT from the SYN / first reply
        seen up to now (0 when either is missing)."""
        self.admitted = True
        self.base_srv_pkts = self.srv_pkts
        self.base_srv_bytes = self.srv_bytes
        self.base_snapshot_done = True
        if (self.first_syn_ns is not None
                and self.first_reply_ns is not None
                and self.first_reply_ns > self.first_syn_ns):
            self.handshake_rtt_us = \
                (self.first_reply_ns - self.first_syn_ns) // 1000
        else:
            self.handshake_rtt_us = 0

    def _backfill_handshake_rtt(self):
        """Kernel eval-time latch: while handshake_rtt_us is 0, a
        seen server SYN-ACK (syn_ack_seen) plus a recorded SYN
        sets it from first_reply_ns - first_syn_ns."""
        if (self.handshake_rtt_us == 0 and self.syn_ack_seen
                and self.first_syn_ns is not None
                and self.first_reply_ns is not None
                and self.first_reply_ns > self.first_syn_ns):
            self.handshake_rtt_us = \
                (self.first_reply_ns - self.first_syn_ns) // 1000

    def update_ingress(self, pkt_len, ts_ns, tcp_flags):
        """Inventory every client packet; window-update admitted
        ones only (syn-gate=1 admission mirror) + epoch rollover."""
        counted = self.admitted
        if not counted:
            if self.proto == _IPPROTO_TCP:
                is_syn_only = bool(tcp_flags & _TCP_SYN) \
                    and not (tcp_flags & _TCP_ACK)
                if is_syn_only:
                    if not self.syn_seen:
                        self.syn_seen = True
                        self.first_syn_ns = ts_ns
                elif self.syn_seen:
                    counted = bool(tcp_flags & _TCP_ACK)
                else:
                    # No SYN seen (mid-flow start): admit here.
                    counted = True
            elif self.proto == _IPPROTO_UDP:
                # First client packet: stateless cache, uncounted.
                # n_ingress still holds the pre-packet count here.
                counted = self.n_ingress > 0
            else:
                counted = True
        self.n_ingress += 1
        if not counted:
            self.n_pre_admission += 1
            return
        if not self.admitted:
            self._admit()

        pkt_count_before = self.pkt_count_admitted
        win_pkts_before = self.win_pkts

        if win_pkts_before == 0:
            self.win_start_ns = ts_ns
            self.win_min_pkt_len = pkt_len
            self.win_max_pkt_len = pkt_len
            self.ewma_pkt_len = pkt_len
        else:
            self.ewma_pkt_len = _ewma_u32(self.ewma_pkt_len, pkt_len)
            if pkt_len < self.win_min_pkt_len:
                self.win_min_pkt_len = pkt_len
            if pkt_len > self.win_max_pkt_len:
                self.win_max_pkt_len = pkt_len

        self.win_bytes += pkt_len
        if pkt_len <= _SMALL_PKT_MAX:
            self.win_small_pkt_cnt += 1

        if (pkt_count_before > 0 and self.last_pkt_ns_set
                and ts_ns >= self.last_pkt_ns):
            iat_us = (ts_ns - self.last_pkt_ns) // 1000
            if pkt_count_before == 1:
                self.ewma_iat_us = iat_us
            else:
                self.ewma_iat_us = _ewma_u32(self.ewma_iat_us, iat_us)
            if win_pkts_before <= 1:
                self.win_min_iat_us = iat_us
                self.win_max_iat_us = iat_us
            else:
                if iat_us < self.win_min_iat_us:
                    self.win_min_iat_us = iat_us
                if iat_us > self.win_max_iat_us:
                    self.win_max_iat_us = iat_us

        self.win_pkts += 1
        self.pkt_count_admitted += 1
        if tcp_flags & _TCP_PSH:
            self.win_psh_cnt += 1
        if tcp_flags & _TCP_ACK:
            self.win_ack_cnt += 1
        self.last_pkt_ns = ts_ns
        self.last_pkt_ns_set = True

        # Epoch rollover, after the update (tier1 step 5).
        if self.win_pkts > _WINDOW_PKTS:
            self.epoch_id += 1
            self.base_srv_pkts = self.srv_pkts
            self.base_srv_bytes = self.srv_bytes
            self.win_bytes = pkt_len
            self.win_min_pkt_len = pkt_len
            self.win_max_pkt_len = pkt_len
            self.win_small_pkt_cnt = 1 if pkt_len <= _SMALL_PKT_MAX else 0
            self.win_pkts = 1
            self.win_start_ns = ts_ns
            self.win_psh_cnt = 1 if tcp_flags & _TCP_PSH else 0
            self.win_ack_cnt = 1 if tcp_flags & _TCP_ACK else 0
            self.win_min_iat_us = 0
            self.win_max_iat_us = 0
            # ewma_pkt_len / ewma_iat_us / handshake_rtt_us retained.
        self._backfill_handshake_rtt()

    def update_server(self, ip_len, ts_ns, tcp_flags):
        """Egress reply accounting; never touches window counters."""
        self.srv_pkts += 1
        self.srv_bytes += ip_len
        if self.first_reply_ns is None:
            self.first_reply_ns = ts_ns
        self.last_reply_ns = ts_ns
        if self.proto == _IPPROTO_TCP and (tcp_flags & _TCP_SYN) \
                and (tcp_flags & _TCP_ACK):
            self.syn_ack_seen = True


def _compute_features18(flow):
    """og_compute_features18 with bidir == 1, exact gating."""
    feat = [0] * 18
    win_pkts = flow.win_pkts

    feat[0] = flow.win_bytes
    feat[1] = flow.ewma_pkt_len
    feat[2] = flow.win_min_pkt_len
    feat[3] = flow.win_max_pkt_len
    if win_pkts > 0 and flow.win_max_pkt_len >= flow.win_min_pkt_len:
        feat[4] = flow.win_max_pkt_len - flow.win_min_pkt_len
    feat[5] = flow.win_small_pkt_cnt
    feat[6] = win_pkts

    if (win_pkts > 0 and flow.win_start_ns != 0
            and flow.last_pkt_ns >= flow.win_start_ns):
        feat[7] = (flow.last_pkt_ns - flow.win_start_ns) // 1000

    feat[8] = flow.ewma_iat_us
    if win_pkts > 1:
        feat[9] = flow.win_min_iat_us
        feat[10] = flow.win_max_iat_us
        if flow.win_max_iat_us >= flow.win_min_iat_us:
            feat[11] = flow.win_max_iat_us - flow.win_min_iat_us

    feat[12] = flow.handshake_rtt_us
    feat[13] = flow.win_psh_cnt
    feat[14] = flow.win_ack_cnt

    win_srv_pkts = 0
    if flow.srv_pkts >= flow.base_srv_pkts:
        win_srv_pkts = flow.srv_pkts - flow.base_srv_pkts
    win_srv_bytes = 0
    if flow.srv_bytes >= flow.base_srv_bytes:
        win_srv_bytes = flow.srv_bytes - flow.base_srv_bytes
    feat[15] = win_srv_pkts
    feat[16] = win_srv_bytes
    feat[17] = (win_pkts * 100) // (win_srv_pkts + 1)
    return feat


def _unordered_key(parsed):
    family, proto, src_ip, src_port, dst_ip, dst_port = parsed[:6]
    ep_src = (src_ip, src_port)
    ep_dst = (dst_ip, dst_port)
    if ep_src <= ep_dst:
        lo, hi = ep_src, ep_dst
    else:
        lo, hi = ep_dst, ep_src
    return (family, proto, lo, hi)


def _extract(pcap_path, infected_ips, scenario, limit_packets):
    if limit_packets is not None and limit_packets < 0:
        raise ValueError("limit_packets must be >= 0")
    infected = set()
    for item in infected_ips or ():
        text = str(item).strip()
        if text:
            infected.add(_norm_ip(text))

    # Pass 1: orientation. client = sender of first SYN&!ACK if any,
    # else sender of the flow's first packet.
    packets_total = 0
    orient = {}
    for _ts_ns, frame, linktype, truncated in _iter_records(
            pcap_path, limit_packets):
        packets_total += 1
        if truncated:
            continue
        parsed = _parse_frame(frame, linktype)
        if parsed is None:
            continue
        src_ip = parsed[2]
        src_port = parsed[3]
        tcp_flags = parsed[6]
        ukey = _unordered_key(parsed)
        entry = orient.get(ukey)
        is_syn = parsed[1] == _IPPROTO_TCP \
            and (tcp_flags & _TCP_SYN) and not (tcp_flags & _TCP_ACK)
        if entry is None:
            orient[ukey] = [(src_ip, src_port),
                            (src_ip, src_port) if is_syn else None]
        elif entry[1] is None and is_syn:
            entry[1] = (src_ip, src_port)

    # Pass 2: feed flows in canonical client->server orientation.
    flows = {}
    packets_used = 0
    for ts_ns, frame, linktype, truncated in _iter_records(
            pcap_path, limit_packets):
        if truncated:
            continue
        parsed = _parse_frame(frame, linktype)
        if parsed is None:
            continue
        packets_used += 1
        family, proto, src_ip, src_port, dst_ip, dst_port, \
            tcp_flags, ip_len = parsed
        ukey = _unordered_key(parsed)
        entry = orient.get(ukey)
        if entry is None:
            client_ep = (src_ip, src_port)
        else:
            client_ep = entry[1] if entry[1] is not None else entry[0]
        ep_src = (src_ip, src_port)
        ep_dst = (dst_ip, dst_port)
        server_ep = ep_dst if client_ep == ep_src else ep_src

        ckey = (family, proto, client_ep[0], client_ep[1],
                server_ep[0], server_ep[1])
        flow = flows.get(ckey)
        if flow is None:
            flow = _Flow(family, proto, client_ep[0], client_ep[1],
                         server_ep[0], server_ep[1])
            flows[ckey] = flow

        ts_us = ts_ns // 1000
        if flow.first_ts_us is None:
            flow.first_ts_us = ts_us
        flow.last_ts_us = ts_us
        flow.n_pkts_total += 1

        if ep_src == client_ep and ep_dst == server_ep:
            flow.update_ingress(len(frame), ts_ns, tcp_flags)
        elif ep_src == server_ep and ep_dst == client_ep:
            flow.update_server(ip_len, ts_ns, tcp_flags)
        else:
            continue

    rows = []
    for flow in flows.values():
        label = 1 if (flow.client_ip in infected
                      or flow.server_ip in infected) else 0
        row = {
            "family": flow.family,
            "proto": flow.proto,
            "src_ip": flow.client_ip,
            "src_port": flow.client_port,
            "dst_ip": flow.server_ip,
            "dst_port": flow.server_port,
            "label": label,
            "family_name": scenario if label else "benign_" + scenario,
            "n_pkts": flow.n_pkts_total,
            "n_ingress": flow.n_ingress,
            "n_pre_admission": flow.n_pre_admission,
            "first_ts_us": flow.first_ts_us,
            "last_ts_us": flow.last_ts_us,
        }
        for name, value in zip(FEATURE_NAMES, _compute_features18(flow)):
            row[name] = value
        rows.append(row)

    rows.sort(key=lambda r: (r["first_ts_us"], r["src_ip"],
                             r["src_port"], r["dst_ip"], r["dst_port"],
                             r["proto"], r["family"]))

    malware = 0
    for row in rows:
        malware += row["label"]
    stats = {
        "packets_total": packets_total,
        "packets_used": packets_used,
        "skipped": packets_total - packets_used,
        "flows": len(rows),
        "malware_flows": malware,
        "benign_flows": len(rows) - malware,
    }
    return rows, stats


def extract_flows(pcap_path, infected_ips, scenario, limit_packets=None):
    """Extract v2 18-feature flow rows from a pcap/pcapng file.

    infected_ips: iterable of IP-literal strings; a flow is label 1
    (family_name == scenario) when either endpoint is in the set,
    else label 0 (family_name == "benign_" + scenario). Rows are
    dicts keyed by the CSV column names plus 'n_pre_admission'
    (family is the numeric IP family 4/6), sorted by
    (first_ts_us, src_ip, src_port, dst_ip, dst_port).
    Raises ValueError/OSError on unreadable or
    unsupported captures.
    """
    rows, _stats = _extract(pcap_path, infected_ips, scenario,
                            limit_packets)
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Extract OrthoGuard-XDP v2 18-feature flows "
                    "from a pcap/pcapng capture (stdlib only).")
    parser.add_argument("pcap", help="input pcap/pcapng path")
    parser.add_argument("out", help="output CSV path")
    parser.add_argument("--infected", required=True, action="append",
                        help="comma-separated infected IP(s); may be "
                             "repeated")
    parser.add_argument("--scenario", required=True,
                        help="scenario name for malware flows "
                             "(benign flows get benign_<scenario>)")
    parser.add_argument("--limit-packets", type=int, default=None,
                        help="only read the first N packet records")
    args = parser.parse_args(argv)
    if args.limit_packets is not None and args.limit_packets < 0:
        parser.error("--limit-packets must be >= 0")

    infected = set()
    for chunk in args.infected:
        for item in chunk.split(","):
            item = item.strip()
            if item:
                infected.add(item)

    try:
        rows, stats = _extract(args.pcap, infected, args.scenario,
                               args.limit_packets)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1

    try:
        with open(args.out, "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=CSV_FIELDNAMES,
                                    lineterminator="\n",
                                    extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1

    summary = {
        "packets_total": stats["packets_total"],
        "packets_used": stats["packets_used"],
        "skipped": stats["skipped"],
        "flows": stats["flows"],
        "malware_flows": stats["malware_flows"],
        "benign_flows": stats["benign_flows"],
        "out": args.out,
    }
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
