#!/usr/bin/env python3
"""OrthoGuard-XDP v2 Phase 1 batch ingest - private Kaggle kernel.

Reads the attached raw-PCAP datasets straight from /kaggle/input (local
NVMe, zero download time), streams them through og-extract-v2 into ZSTD
Parquet shards under /kaggle/working/shards, then builds the signed
manifest. Keeps total output well under 3 GB.

Attach ONLY the verified labeled raw-PCAP slugs listed in
kernel-metadata.json. Pre-computed feature CSVs are rejected.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_URL = "https://github.com/datnguyentien2006/OrthoGuard-XDP.git"
BRANCH = "v2-next"
INPUT = Path("/kaggle/input")
WORK = Path("/kaggle/working")
REPO = WORK / "OrthoGuard-XDP"
SHARDS = WORK / "shards"
OUT_MAX_BYTES = 3 * 1024**3


def log(*a):
    print(*a, flush=True)


def bootstrap():
    if not REPO.exists():
        subprocess.run(["git", "clone", "--depth", "1", "--branch", BRANCH,
                        REPO_URL, str(REPO)], check=True)
    subprocess.run(["bash", str(REPO / "tools/og_extract_v2/build_colab.sh")],
                   check=True, cwd=str(REPO))
    sys.path.insert(0, str(REPO))
    sys.path.insert(0, str(REPO / "scripts"))


def catalog():
    return json.loads((REPO / "control_plane/v2/catalog_v2.json").read_text())


def match_entry(entry_dir_name, entries):
    """Kaggle mounts /kaggle/input/<dataset-name>; match slug tail."""
    for e in entries:
        slug = e.get("kaggle_slug")
        if slug and slug.split("/")[-1].lower() == entry_dir_name.lower():
            return e
    return None


def captures_under(root):
    for p in sorted(Path(root).rglob("*")):
        if p.is_file() and p.name.lower().endswith((".pcap", ".pcapng")):
            yield p


def labels_under(root, suffix):
    for p in sorted(Path(root).rglob("*")):
        if p.is_file() and p.as_posix().endswith(suffix):
            yield p


def ingest_entry(entry, root, summary):
    from control_plane.v2.adapters import (
        ctu13_adapter, kitsune_adapter, path_pattern_adapter,
        zeek_labeled_adapter)
    from control_plane.v2.adapters import common

    ad = entry.get("adapter")
    cfg = entry.get("adapter_config") or {}
    did = entry["dataset_id"]
    out = SHARDS / did
    caps = list(captures_under(root))
    summary.setdefault(did, {"captures": 0, "flows": 0, "rows": 0,
                             "parquet_bytes": 0, "skipped": []})
    for cap in caps:
        if sum(p.stat().st_size for p in SHARDS.rglob("*.parquet")) > OUT_MAX_BYTES:
            summary[did]["skipped"].append("output_cap_reached")
            return
        rel = cap.relative_to(root).as_posix()
        try:
            if ad == "path_pattern":
                label = path_pattern_adapter.label_for(rel, cfg["rules"])
                st = common.build_shard(str(cap), did, str(out),
                                        lambda r, lab=label: lab,
                                        capture_file=cap.name)
            elif ad == "kitsune":
                lc = next((x for x in labels_under(cap.parent,
                                                  cfg.get("labels_suffix",
                                                          "_labels.csv"))), None)
                st = kitsune_adapter.build(str(cap), did, str(out),
                                           labels_csv=str(lc) if lc else None)
            elif ad == "zeek":
                zl = next(labels_under(cap.parent,
                                       cfg.get("labels", "conn.log.labeled")),
                          None)
                if zl is None:
                    summary[did]["skipped"].append("no_labels:" + rel)
                    continue
                st = zeek_labeled_adapter.build(str(cap), did, str(out), str(zl))
            elif ad == "ctu13":
                bf = next(iter(sorted(cap.parent.glob("*.binetflow"))), None)
                st = ctu13_adapter.build(str(cap), did, str(out),
                                         binetflow=str(bf) if bf else None)
            else:
                summary[did]["skipped"].append("adapter_manual_gt:" + rel)
                continue
        except Exception as exc:  # noqa: BLE001 - one capture must not kill the run
            summary[did]["skipped"].append("%s:%s" % (rel, exc))
            continue
        summary[did]["captures"] += 1
        summary[did]["flows"] += st.get("flows", 0)
        summary[did]["rows"] += st.get("rows_written", 0)
        summary[did]["parquet_bytes"] += st.get("parquet_bytes", 0)
        log(did, rel, "flows", st.get("flows"), "rows", st.get("rows_written"))


def main():
    bootstrap()
    entries = catalog()["entries"]
    SHARDS.mkdir(parents=True, exist_ok=True)
    summary = {}
    for d in sorted(INPUT.iterdir()):
        if not d.is_dir():
            continue
        e = match_entry(d.name, entries)
        if e is None:
            log("skip unmapped input dir:", d.name)
            continue
        log("ingest:", e["name"], "from", d)
        ingest_entry(e, d, summary)
    manifest = WORK / "v2-phase1-kaggle-manifest.json"
    subprocess.run([sys.executable, "-B",
                    str(REPO / "scripts/v2_build_dataset.py"), str(SHARDS),
                    "--manifest", str(manifest)], check=True)
    out_bytes = sum(p.stat().st_size for p in SHARDS.rglob("*.parquet"))
    report = {"abi_sha256": __import__("control_plane.v2.schema_v2",
                                      fromlist=["ABI_SHA256"]).ABI_SHA256,
              "datasets": summary,
              "parquet_mb": round(out_bytes / 1e6, 2),
              "output_under_3gb": out_bytes < OUT_MAX_BYTES,
              "manifest": str(manifest)}
    (WORK / "v2-phase1-kaggle-ingest-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    log(json.dumps({"parquet_mb": report["parquet_mb"],
                    "output_under_3gb": report["output_under_3gb"]}))


if __name__ == "__main__":
    main()
