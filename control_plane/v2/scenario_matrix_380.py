#!/usr/bin/env python3
"""Four-axis operational scenario matrix (>= 360 named scenarios).

The 300-500 scenario ambition, formalized WITHOUT inflating training
data: every scenario has an explicit partition. A small diverse
`modern_train_pool` may supplement Phase 2 training; the rest is an
immutable `stress_holdout_offline_and_live` set with disjoint seeds,
reserved for Phase 2 generalization testing and Phase 6 live XDP
evaluation.

Axes
  A1 families : public LODO attack families + modern real-stack attack
                templates
  A2 regimes  : standard_high / low_and_slow_stealth /
                mimicry_benign_warmup / adversarial_padding_jitter
  A3 channels : clean_modern_h2_ka / mobile_netem_lossy_jitter /
                hard_negative_cdn_upload_flash
  A4 compound : cross-pillar simultaneous multi-vector pairs

CLI: --validate (fast invariants) / --export-summary [--json-out FILE]
"""
import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

PUBLIC_FAMILIES = [
    "ctu13_neris", "ctu13_rbot", "ctu13_rbotdos", "iot23_ddos",
    "iot23_c2", "iot23_okiru", "iot23_torii", "iot23_portscan",
    "iot23_benign_honeypot", "mawi_benign", "kitsune_mirai",
    "kitsune_ssdp_flood", "kitsune_ssl_renegotiation", "kitsune_syn_dos",
    "kitsune_fuzzing", "kitsune_os_scan", "kitsune_arp_mitm",
    "kitsune_active_wiretap", "kitsune_video_injection", "kitsune_benign",
    "tii_dos", "tii_ddos", "tii_bruteforce", "tii_info_gathering",
    "tii_benign", "bot_iot_ddos", "bot_iot_dos", "bot_iot_recon",
    "bot_iot_theft", "dns_tunnel", "dns_benign", "apaddos_ack_flood",
    "goldeneye_hulk", "dos_benign", "attack_blackenergy",
    "attack_backdoor", "attack_mirai", "attack_bruteforce", "attack_0day",
]

MODERN_ATTACKS = [
    "slowloris", "rudy", "slowread", "http2_rapid_reset",
    "syn_ack_udp_flood", "bulk_tls_exfil_sni", "bulk_tls_exfil_nosni",
    "dns_tunnel_exfil", "https_c2_beacon", "reverse_shell_dump",
    "fast_portscan", "stealth_portscan", "cred_stuffing_api",
    "http_sqli_abuse", "keepalive_mimicry",
]

BENIGN_PROFILES = [
    "http2_tls", "keepalive_burst", "chunked_upload", "dns_normal",
    "dns_cdn_high_entropy", "lossy_mobile",
]

REGIMES = ["standard_high", "low_and_slow_stealth", "mimicry_benign_warmup",
           "adversarial_padding_jitter"]

CHANNELS = {
    "clean_modern_h2_ka": {"netem": None, "jitter_scale": 1.0,
                           "padding_scale": 1.0},
    "mobile_netem_lossy_jitter": {"netem": "delay 10ms 5ms loss 1%",
                                  "jitter_scale": 3.0, "padding_scale": 1.0},
    "hard_negative_cdn_upload_flash": {"netem": None, "jitter_scale": 1.5,
                                       "padding_scale": 2.0},
}

COMPOUND_PAIRS = [
    ("syn_ack_udp_flood", "bulk_tls_exfil_sni"),      # A x C
    ("http2_rapid_reset", "dns_tunnel_exfil"),        # A x C
    ("slowread", "https_c2_beacon"),                  # A x C
    ("syn_ack_udp_flood", "fast_portscan"),           # A x I
    ("slowloris", "stealth_portscan"),                # A x I
    ("http2_rapid_reset", "cred_stuffing_api"),       # A x I
    ("bulk_tls_exfil_sni", "http_sqli_abuse"),        # C x I
    ("dns_tunnel_exfil", "fast_portscan"),            # C x I
    ("reverse_shell_dump", "stealth_portscan"),       # C x I
    ("keepalive_mimicry", "bulk_tls_exfil_nosni"),    # C x I (mimic)
    ("rudy", "dns_tunnel_exfil"),                     # A x C
    ("syn_ack_udp_flood", "http_sqli_abuse"),         # A x I
    ("slowloris", "https_c2_beacon"),                 # A x C
    ("rudy", "bulk_tls_exfil_nosni"),                 # A x C
    ("slowread", "dns_tunnel_exfil"),                 # A x C
    ("http2_rapid_reset", "https_c2_beacon"),         # A x C
    ("syn_ack_udp_flood", "stealth_portscan"),        # A x I
    ("slowloris", "fast_portscan"),                   # A x I
    ("rudy", "cred_stuffing_api"),                    # A x I
    ("slowread", "http_sqli_abuse"),                  # A x I
    ("http2_rapid_reset", "fast_portscan"),           # A x I
    ("syn_ack_udp_flood", "reverse_shell_dump"),      # A x C
    ("bulk_tls_exfil_sni", "fast_portscan"),          # C x I
    ("bulk_tls_exfil_nosni", "cred_stuffing_api"),    # C x I
    ("dns_tunnel_exfil", "http_sqli_abuse"),          # C x I
    ("https_c2_beacon", "stealth_portscan"),          # C x I
    ("reverse_shell_dump", "fast_portscan"),          # C x I
    ("dns_tunnel_exfil", "cred_stuffing_api"),        # C x I
    ("bulk_tls_exfil_sni", "stealth_portscan"),       # C x I
    ("https_c2_beacon", "http_sqli_abuse"),           # C x I
    ("keepalive_mimicry", "dns_tunnel_exfil"),        # C x C (mimic)
    ("keepalive_mimicry", "fast_portscan"),           # C x I (mimic)
    ("slowloris", "dns_tunnel_exfil"),                # A x C
    ("http2_rapid_reset", "bulk_tls_exfil_sni"),      # A x C
    ("syn_ack_udp_flood", "dns_tunnel_exfil"),        # A x C
    ("rudy", "fast_portscan"),                       # A x I
]

TRAIN_SEEDS = list(range(101, 140))
HOLDOUT_SEEDS = list(range(201, 260))


def _seeds(pool):
    return list(TRAIN_SEEDS if pool else HOLDOUT_SEEDS)


def build_matrix(catalog_entries=None):
    """All named scenarios as dicts (deterministic order)."""
    rows = []
    n = 0

    def add(kind, name, partition, y_bin, y_family, runner, **extra):
        nonlocal n
        row = {"id": "S%04d_%s" % (n, name), "kind": kind, "partition": partition,
               "y_bin": y_bin, "y_family": y_family,
               "seeds": _seeds(partition == "modern_train_pool"),
               "runner_params": runner}
        row.update(extra)
        rows.append(row)
        n += 1

    for atk in MODERN_ATTACKS:
        for reg in REGIMES:
            for ch, chcfg in CHANNELS.items():
                train = reg == "standard_high" and ch == "clean_modern_h2_ka"
                add("modern_attack", "%s__%s__%s" % (atk, reg, ch),
                    "modern_train_pool" if train else
                    "stress_holdout_offline_and_live",
                    1, _fam_of_modern(atk),
                    {"capture_scenario": atk, "regime": reg, "channel": ch,
                     "netem": chcfg["netem"],
                     "jitter_scale": chcfg["jitter_scale"],
                     "padding_scale": chcfg["padding_scale"]})
    for ben in BENIGN_PROFILES:
        for ch, chcfg in CHANNELS.items():
            train = ch == "clean_modern_h2_ka"
            add("modern_benign", "%s__%s" % (ben, ch),
                "modern_train_pool" if train else
                "stress_holdout_offline_and_live",
                0, 0, {"capture_scenario": ben, "channel": ch,
                       "netem": chcfg["netem"]})
    for a, b in COMPOUND_PAIRS:
        for ch in CHANNELS:
            train = ch == "clean_modern_h2_ka" and (a, b) == COMPOUND_PAIRS[0]
            add("compound", "%s__%s__%s" % (a, b, ch),
                "modern_train_pool" if train else
                "stress_holdout_offline_and_live",
                1, 0, {"capture_scenarios": [a, b], "channel": ch,
                       "simultaneous": True})
    for e in (catalog_entries or []):
        if not str(e.get("verified_status", "")).startswith("verified"):
            continue
        cfg = e.get("adapter_config") or {}
        rules = cfg.get("rules") or [cfg.get("label") or {}]
        for j, rule in enumerate(rules):
            if not rule:
                continue
            add("public_lodo", "%s__slice%d" % (e["name"], j),
                "stress_holdout_offline_and_live",
                int(rule.get("y_bin", 1)), int(rule.get("y_family", 0)),
                {"catalog_entry": e["name"], "adapter": e.get("adapter"),
                 "rule_index": j})
        if e.get("adapter") == "kitsune":
            from control_plane.v2.adapters.kitsune_adapter import (
                KITSUNE_FOLDERS)
            for folder, (yb, yf, sub) in sorted(KITSUNE_FOLDERS.items()):
                add("public_lodo", "%s__%s" % (e["name"], sub),
                    "stress_holdout_offline_and_live", yb, yf,
                    {"catalog_entry": e["name"], "adapter": "kitsune",
                     "kitsune_folder": folder})
        add("public_lodo", "%s__dataset_fold" % e["name"],
            "stress_holdout_offline_and_live", 1, 0,
            {"catalog_entry": e["name"], "lodo": True})
    return rows


def _fam_of_modern(atk):
    if atk in ("slowloris", "rudy", "slowread", "http2_rapid_reset",
               "syn_ack_udp_flood"):
        return 1
    if atk in ("bulk_tls_exfil_sni", "bulk_tls_exfil_nosni",
               "dns_tunnel_exfil", "https_c2_beacon", "reverse_shell_dump"):
        return 2
    return 3


def validate(rows):
    ids = [r["id"] for r in rows]
    train = {r["id"]: set(r["seeds"]) for r in rows
             if r["partition"] == "modern_train_pool"}
    hold = {r["id"]: set(r["seeds"]) for r in rows
            if r["partition"] == "stress_holdout_offline_and_live"}
    train_seeds = set().union(*train.values()) if train else set()
    hold_seeds = set().union(*hold.values()) if hold else set()
    required = {"modern_attack": ("capture_scenario", "regime", "channel"),
                "modern_benign": ("capture_scenario", "channel"),
                "compound": ("capture_scenarios", "channel"),
                "public_lodo": ("catalog_entry",)}
    bad_runner = []
    for r in rows:
        keys = required.get(r["kind"], ())
        if not all(k in r["runner_params"] for k in keys):
            bad_runner.append(r["id"])
    out = {
        "total_scenarios": len(rows),
        "id_collisions": len(ids) - len(set(ids)),
        "train_pool": len(train),
        "stress_holdout": len(hold),
        "train_seed_overlap_with_holdout": len(train_seeds & hold_seeds),
        "families_covered": sorted({r["y_family"] for r in rows
                                    if r["kind"] != "public_lodo"}),
        "scenarios_with_bad_runner_params": bad_runner,
        "kind_counts": {k: sum(1 for r in rows if r["kind"] == k)
                        for k in sorted({r["kind"] for r in rows})},
    }
    out["checks"] = {
        "total_ge_360": out["total_scenarios"] >= 360,
        "zero_id_collisions": out["id_collisions"] == 0,
        "zero_seed_overlap": out["train_seed_overlap_with_holdout"] == 0,
        "holdout_ge_315": out["stress_holdout"] >= 315,
        "all_families": out["families_covered"] == [0, 1, 2, 3],
        "runner_params_complete": not bad_runner,
    }
    out["ok"] = all(out["checks"].values())
    return out


def load_catalog():
    p = REPO / "control_plane/v2/catalog_v2.json"
    return json.loads(p.read_text(encoding="utf-8"))["entries"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--export-summary", action="store_true")
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args(argv)
    rows = build_matrix(load_catalog())
    if a.validate:
        v = validate(rows)
        print(json.dumps(v, indent=2, sort_keys=True))
        return 0 if v["ok"] else 1
    if a.export_summary:
        v = validate(rows)
        summary = {"matrix": v,
                   "scenarios": [{k: r[k] for k in ("id", "kind", "partition",
                                                   "y_bin", "y_family")}
                                 for r in rows]}
        if a.json_out:
            Path(a.json_out).write_text(
                json.dumps(summary, indent=2, sort_keys=True) + "\n",
                encoding="utf-8")
        print(json.dumps(v, indent=2, sort_keys=True))
        return 0 if v["ok"] else 1
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
