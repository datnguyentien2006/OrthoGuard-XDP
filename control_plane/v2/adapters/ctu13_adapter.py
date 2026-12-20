#!/usr/bin/env python3
"""CTU-13 / Stratosphere IPS / Malware-Traffic-Analysis label adapter.

Two labeling modes:

  * per-file rules (default) - reproduces v1 provenance for the six local
    CTU-13 / benign captures so v1 and v2 short-flow cohorts compare
    exactly;
  * infected-host mode (--binetflow / --infected-ips) - full mixed
    scenarios: flows touching an infected host become attack
    (CONFIDENTIALITY_EXFIL_C2 by default), all background flows in the
    same capture become BENIGN (removing the v1 zero-benign-in-malware
    bias when full scenarios are used).

Labels only: f0..f29 always come from og-extract-v2.
"""
import argparse
import csv
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import schema_v2  # noqa: E402
from control_plane.v2.adapters import common  # noqa: E402

# All six local CTU-13 / benign captures are ONE logical dataset.
# Per-file dataset_ids made every LODO fold single-class; grouping them keeps
# folds two-class while capture_file and y_subtype preserve v1 provenance.
LOCAL_DATASET_ID = "ctu13_local"

# (filename substring, (y_bin, y_family, y_subtype)) - v1 scenario names
# from docs/receipts/phase7d1-pcap-rq1.json inventory.
PER_FILE_RULES = [
    ("ctu13_scen2_neris", (1, schema_v2.CONFIDENTIALITY_EXFIL_C2,
                           "ctu43_neris")),
    ("ctu13_scen3_rbot", (1, schema_v2.CONFIDENTIALITY_EXFIL_C2,
                          "ctu13_rbot")),
    ("real_malware_ctu_botnet", (1, schema_v2.AVAILABILITY_DOS,
                                 "ctu45_rbotdos")),
    ("real_malware_ctu_tcp", (1, schema_v2.CONFIDENTIALITY_EXFIL_C2,
                              "ctu42_neris")),
    ("real_benign_ctu_normal", (0, schema_v2.BENIGN, "ctu_normal")),
    ("real_benign_smallflows", (0, schema_v2.BENIGN, "smallflows")),
]


def rule_for(capture_name):
    name = str(capture_name).lower()
    for pat, label in PER_FILE_RULES:
        if pat in name:
            return label
    raise KeyError("no CTU-13 per-file rule for %r (add one explicitly)"
                   % capture_name)


def infected_ips_from_binetflow(path):
    """IPs seen as a source of Botnet-labeled binetflow rows."""
    ips = set()
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        rd = csv.DictReader(f)
        for row in rd:
            label = str(row.get("Label", "")).lower()
            if "botnet" not in label or "background" in label:
                continue
            src = row.get("SrcAddr")
            if src:
                ips.add(src.strip())
    return ips


def load_ips_file(path):
    return {ln.strip() for ln in Path(path).read_text(encoding="utf-8").split()
            if ln.strip() and not ln.strip().startswith("#")}


def make_label_fn(capture_name, binetflow=None, ips_file=None,
                  infected_family=schema_v2.CONFIDENTIALITY_EXFIL_C2,
                  infected_subtype="ctu13_infected"):
    if not binetflow and not ips_file:
        label = rule_for(capture_name)

        return lambda r: label
    infected = set()
    if binetflow:
        infected |= infected_ips_from_binetflow(binetflow)
    if ips_file:
        infected |= load_ips_file(ips_file)
    if not infected:
        raise SystemExit("infected-host mode requested but no infected IPs found")

    def fn(r):
        if r["src_ip"] in infected or r["dst_ip"] in infected:
            return 1, infected_family, infected_subtype
        return 0, schema_v2.BENIGN, "ctu13_background"
    fn.infected = sorted(infected)
    return fn


def build(pcap, dataset_id, out_dir, extractor=None, max_snaps=8,
          binetflow=None, ips_file=None, infected_family=None,
          max_rows_per_file=0):
    cap = Path(pcap).name
    fam = infected_family
    if fam is None:
        fam = schema_v2.CONFIDENTIALITY_EXFIL_C2
    fn = make_label_fn(cap, binetflow, ips_file, fam)
    extra = ["--max-snaps-per-flow", str(max_snaps)] if max_snaps else []
    stats = common.build_shard(
        pcap, dataset_id, out_dir, fn, extractor=extractor,
        extra_args=extra, max_rows_per_file=max_rows_per_file)
    if hasattr(fn, "infected"):
        stats["infected_ips"] = fn.infected
    stats["mode"] = "infected-host" if (binetflow or ips_file) else "per-file"
    return stats


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    common.add_common_args(ap, dataset_id_default=LOCAL_DATASET_ID)
    ap.add_argument("--binetflow", default=None)
    ap.add_argument("--infected-ips", default=None)
    ap.add_argument("--infected-family", type=int, default=None)
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args(argv)
    st = build(a.pcap, a.dataset_id, a.out_dir, extractor=a.extractor,
               max_snaps=a.max_snaps_per_flow, binetflow=a.binetflow,
               ips_file=a.infected_ips, infected_family=a.infected_family,
               max_rows_per_file=a.max_rows_per_file)
    text = json.dumps(st, indent=2, sort_keys=True)
    print(text)
    if a.json_out:
        Path(a.json_out).write_text(text + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
