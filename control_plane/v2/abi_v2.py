#!/usr/bin/env python3
"""ABI v2 Python view (generated hash kept in sync by scripts/v2_gen_abi_hash.py).

Exposes the frozen ABI constants used by training / extractor tooling and a
--check mode that fails loudly when common/og_abi_v2.h or
common/og_features_v2.h was edited without regenerating the hash.
"""
import argparse
import hashlib
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

ABI_VERSION = 2
NUM_FEATURES = 30
ABI_SHA256 = "47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c"

FEATURE_NAMES = [
    "win_bytes", "ewma_pkt_len", "win_min_pkt_len", "win_max_pkt_len",
    "win_pkt_len_span", "win_small_pkt_cnt", "win_pkts",
    "win_duration_us", "ewma_iat_us", "win_min_iat_us",
    "win_max_iat_us", "win_iat_span_us", "handshake_rtt_us",
    "win_psh_cnt", "win_ack_cnt", "win_srv_pkts", "win_srv_bytes",
    "win_asym_ratio_x100", "early_pkt1_payload", "early_pkt2_payload",
    "early_pkt3_payload", "tls_ch_sni_len", "tls_ch_cipher_cnt",
    "dns_qname_len", "dns_qname_entropy_x100", "win_ctrl_flag_cnt",
    "src_flow_rate_1s", "src_dport_fanout_1s",
    "flow_cum_client_bytes", "flow_cum_up_down_x100",
]

TIER05_INDICES = [18, 19, 20, 21, 22, 23, 24, 25, 26, 27]

HEADERS = ["common/og_abi_v2.h", "common/og_features_v2.h"]


def feature_name(i):
    return FEATURE_NAMES[i]


def canonical_sha256():
    # Same algorithm as scripts/v2_gen_abi_hash.py (canonical source).
    h = hashlib.sha256()
    for name in HEADERS:
        raw = (REPO / name).read_bytes()
        norm = raw.replace(b"\r\n", b"\n").rstrip(b"\r\n") + b"\n"
        h.update(name.encode("ascii") + b"\0" + norm + b"\0")
    return h.hexdigest()


def read_header_hash():
    text = (REPO / "common" / "og_abi_v2_hash.h").read_text(encoding="utf-8")
    m = re.search(r'#define OG_ABI_V2_SHA256 "([0-9a-f]{64})"', text)
    return m.group(1) if m else None


def check():
    sha = canonical_sha256()
    hh = read_header_hash()
    ok_py = sha == ABI_SHA256
    ok_hdr = sha == hh
    ok_names = len(FEATURE_NAMES) == NUM_FEATURES
    ok_tier = TIER05_INDICES == list(range(18, 28))
    print("canonical_sha256 = %s" % sha)
    print("ABI_SHA256       = %s %s" % (ABI_SHA256, "OK" if ok_py else "MISMATCH"))
    print("header hash      = %s %s" % (hh, "OK" if ok_hdr else "MISMATCH"))
    print("FEATURE_NAMES    = %d %s" % (len(FEATURE_NAMES),
                                       "OK" if ok_names else "MISMATCH"))
    print("TIER05_INDICES   = %s" % ("OK" if ok_tier else "MISMATCH"))
    ok = ok_py and ok_hdr and ok_names and ok_tier
    print("ABI_V2_CHECK: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if args.check:
        return check()
    print("abi_version=%d num_features=%d sha256=%s"
          % (ABI_VERSION, NUM_FEATURES, ABI_SHA256))
    for i, name in enumerate(FEATURE_NAMES):
        print("%2d %s%s" % (i, name,
                           " (tier0.5)" if i in TIER05_INDICES else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
