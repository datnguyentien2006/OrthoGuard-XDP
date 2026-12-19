#!/usr/bin/env python3
"""3-way kernel-vs-C11-vs-Python parity for the Phase 0 v2 ABI gate.

Builds three real Ethernet+IPv4 packets (DNS exfil query, TLS 1.3
ClientHello with SNI, normal TCP data), replays them through

  * the real kernel verifier path (bpf_prog_test_run via
    tests/v2/verifier_parity_harness, features read from out_map),
  * the userspace C11 extractor (tools/og_extract_v2/og-extract-v2),
  * the independent Python oracle (tests/v2/test_phase0_parity.py),

and asserts 0 mismatches across all 30 features for all 3 packets.
Must run as root (BPF load). Prints one compact JSON object.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import test_phase0_parity as T  # noqa: E402

DEFAULT_EXTRACTOR = os.path.join(REPO, "tools", "og_extract_v2",
                                "og-extract-v2")
DEFAULT_HARNESS = os.path.join(HERE, "verifier_parity_harness")
DEFAULT_OBJECT = os.path.join(REPO, "tests", "v2",
                             "bpf_abi_compile_check.bpf.o")


def build_packets():
    """(frame, meta) for DNS exfil, TLS CH with SNI, TCP data."""
    q = "a9f4c8e1b2d7evil.com"
    dns_payload = T.mk_dns(q)
    dns = T.frame4("10.0.0.1", "8.8.8.8", 17, b"", 40000, 53,
                   payload=dns_payload)
    ch = T.mk_tls_ch("api.example.com", 18)
    tls = T.frame4("10.0.0.2", "10.0.0.3", 6, T.tcp(41000, 8443, ch, 0x18),
                   41000, 8443, flags=0x18, payload=ch)
    tcp = T.frame4("10.0.0.4", "10.0.0.5", 6, T.tcp(42000, 80, b"hello", 0x18),
                   42000, 80, flags=0x18, payload=b"hello")
    ts = 1000000
    specs = [(dns, dns_payload, 17, 53, 40000, "10.0.0.1", "8.8.8.8"),
             (tls, ch, 6, 8443, 41000, "10.0.0.2", "10.0.0.3"),
             (tcp, b"hello", 6, 80, 42000, "10.0.0.4", "10.0.0.5")]
    recs, meta = [], []
    for frame, payload, proto, dport, sport, src, dst in specs:
        recs.append((ts, frame))
        meta.append({"frame_len": len(frame), "src_ip": src,
                     "dst_ip": dst, "sport": sport, "dport": dport,
                     "proto": proto,
                     "tcp_flags": 0x18 if proto == 6 else 0,
                     "payload": payload, "ts_ns": ts})
        ts += 1000000
    return recs, meta


def by_flow(rows):
    out = {}
    order = []
    for r in rows:
        k = (r["src_ip"], r["dst_ip"], r["src_port"], r["dst_port"])
        if k not in out:
            order.append(k)
            out[k] = r["features"]
        else:
            if out[k] != r["features"]:
                raise AssertionError(
                    "within-flow snapshot features differ for %s" % (k,))
    return out, order


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--extractor", default=DEFAULT_EXTRACTOR)
    ap.add_argument("--harness", default=DEFAULT_HARNESS)
    ap.add_argument("--object", default=DEFAULT_OBJECT)
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args(argv)
    if os.geteuid() != 0:
        print("FAIL: must run as root (BPF program load)")
        return 2
    for path in (args.extractor, args.harness, args.object):
        if not os.path.isfile(path):
            print("FAIL: missing %s" % path)
            return 2

    recs, meta = build_packets()
    with tempfile.TemporaryDirectory(prefix="og_v2_kpar_") as tmp:
        pcap = os.path.join(tmp, "three.pcap")
        T.write_pcap(pcap, T.LINKTYPE_ETH, recs)
        crows = T.run_c(args.extractor, pcap)
        o = T.Oracle(period=32, idle_timeout=3600)
        for m in meta:
            o.packet(m)
        orows = o.finish()
        res = subprocess.run([args.harness, pcap, args.object],
                             capture_output=True, text=True, timeout=120)
        if res.returncode != 0:
            print("FAIL: harness rc=%d %s" % (res.returncode,
                                             res.stderr[-600:]))
            return 1
        krecs = [json.loads(ln) for ln in res.stdout.splitlines() if ln]

    c_map, order = by_flow(crows)
    o_map, o_order = by_flow(orows)
    assert order == o_order, (order, o_order)
    assert len(krecs) == len(order) == 3, (len(krecs), len(order))
    mismatches = []
    per = []
    for idx, key in enumerate(order):
        kf = krecs[idx]["f"]
        for i in range(30):
            if kf[i] != c_map[key][i] or kf[i] != o_map[key][i]:
                mismatches.append({"packet": idx, "feature": i,
                                   "kernel": kf[i], "c11": c_map[key][i],
                                   "python": o_map[key][i]})
        per.append({"packet": idx, "flow": list(key),
                    "kernel_ns_per_pkt": krecs[idx]["duration_ns"],
                    "dns_len": krecs[idx]["dns_len"],
                    "dns_ent": krecs[idx]["dns_ent"],
                    "tls_sni": krecs[idx]["tls_sni"],
                    "tls_cs": krecs[idx]["tls_cs"]})
    out = {"packets": len(order), "features_per_packet": 30,
           "features_compared": len(order) * 30,
           "mismatches": len(mismatches),
           "mismatch_details": mismatches, "per_packet": per}
    print(json.dumps(out, indent=2, sort_keys=True))
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(out, fh, indent=2, sort_keys=True)
            fh.write("\n")
    return 0 if not mismatches else 1


if __name__ == "__main__":
    sys.exit(main())
