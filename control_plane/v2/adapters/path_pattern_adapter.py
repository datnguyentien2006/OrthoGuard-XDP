#!/usr/bin/env python3
"""Rule-driven path/filename label adapter for raw-PCAP archives.

For datasets whose class or subtype is encoded in directory or file
names (DNS-tunneling, GoldenEye/Hulk, APADDoS, TII-SSRC-23,
attack-scenarios, BoT-IoT, ...). Rules are declarative and live in
catalog_v2.json:

  {"rules": [{"pattern": "regex", "y_bin": 1, "y_family": 2,
              "y_subtype": "name"}]}

Rules are tried in order against the posix relative path; an unmatched
capture is a loud error (never a silent default label).

CLI:
  python3 path_pattern_adapter.py --root DIR --dataset-id D \
      --rules-json FILE_OR_INLINE_JSON --out-dir O [--extractor X]
  python3 path_pattern_adapter.py --pcap FILE --dataset-id D \
      --rules-json ... --out-dir O
"""
import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import parquet_io  # noqa: E402
from control_plane.v2.adapters import common  # noqa: E402

CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap")


def load_rules(spec):
    """Rules from an inline JSON list, a catalog entry dict, or a file."""
    if isinstance(spec, list):
        return spec
    if isinstance(spec, dict):
        return spec.get("rules", [])
    p = Path(spec)
    if p.exists():
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else data.get("rules", [])
    data = json.loads(spec)
    return data if isinstance(data, list) else data.get("rules", [])


def label_for(relpath, rules):
    """(y_bin, y_family, y_subtype) for a relative posix path, or raise."""
    rel = str(relpath).replace("\\", "/")
    for rule in rules:
        if re.search(rule["pattern"], rel):
            return (int(rule["y_bin"]), int(rule["y_family"]),
                    str(rule["y_subtype"]))
    raise KeyError("no path rule matches %r (rules: %s)"
                   % (rel, [r["pattern"] for r in rules]))


def iter_captures(root):
    root = Path(root)
    if root.is_file():
        yield root
        return
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.name.lower().endswith(CAPTURE_SUFFIXES):
            yield p


def build_tree(root, dataset_id, out_dir, rules, extractor=None,
               max_snaps=8, max_rows_per_file=0):
    """Label every capture under root; one shard group per capture."""
    root = Path(root)
    results = []
    for cap in iter_captures(root):
        rel = cap.relative_to(root) if root.is_dir() else Path(cap.name)
        label = label_for(rel.as_posix(), rules)
        extra = ["--max-snaps-per-flow", str(max_snaps)] if max_snaps else []
        st = common.build_shard(
            str(cap), dataset_id, out_dir, lambda r, lab=label: lab,
            extractor=extractor, extra_args=extra,
            max_rows_per_file=max_rows_per_file, capture_file=cap.name)
        st["path_label"] = {"relpath": rel.as_posix(), "y_bin": label[0],
                            "y_family": label[1], "y_subtype": label[2]}
        results.append(st)
    return results


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=None)
    ap.add_argument("--pcap", default=None)
    ap.add_argument("--dataset-id", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--rules-json", required=True)
    ap.add_argument("--extractor", default=common.DEFAULT_EXTRACTOR)
    ap.add_argument("--max-snaps-per-flow", type=int, default=8)
    ap.add_argument("--max-rows-per-file", type=int, default=0)
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args(argv)
    if not a.root and not a.pcap:
        raise SystemExit("pass --root DIR or --pcap FILE")
    rules = load_rules(a.rules_json)
    root = Path(a.root) if a.root else Path(a.pcap)
    results = build_tree(root, a.dataset_id, a.out_dir, rules,
                         extractor=a.extractor, max_snaps=a.max_snaps_per_flow,
                         max_rows_per_file=a.max_rows_per_file)
    out = {"captures": len(results),
           "rows": sum(r["rows_written"] for r in results),
           "flows": sum(r["flows"] for r in results),
           "results": results}
    text = json.dumps(out, indent=2, sort_keys=True)
    print(text)
    if a.json_out:
        parquet_io.write_json(a.json_out, out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
