#!/usr/bin/env python3
"""OrthoGuard-XDP v2 Phase 1 batch ingest - private Kaggle CPU kernel.

Reads the attached raw-PCAP datasets straight from /kaggle/input (local
NVMe, zero download time), streams them through og-extract-v2 into ZSTD
Parquet shards under /kaggle/working/shards, then builds the signed
manifest. CPU only (enable_gpu: false) - zero GPU quota is spent.

Guards: per-source balanced flow caps, 120-minute runtime cap (well
before Kaggle's 12 h), 6 GB output cap (Kaggle allows 20 GB), per-source
try/except resilience, and a hard ABI assert before any extraction.

Local dry-run: python3 phase1_kaggle_ingest.py --local-dry-run \
    --input-dir /tmp/og_v2_phase2a_kernel_dry --work-dir /tmp/og_v2_phase2a_kernel_work
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO_URL = "https://github.com/datnguyentien2006/OrthoGuard-XDP.git"
BRANCH = "v2-next"
ABI = "47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c"
INPUT = Path("/kaggle/input")
WORK = Path("/kaggle/working")
REPO = WORK / "OrthoGuard-XDP"
SHARDS = WORK / "shards"

MAX_INGEST_MINUTES = 60
MAX_OUTPUT_GB = 6.0
FLOW_CAP_DEFAULT = 800_000
FLOW_CAP_BY_DATASET = {
    "mawi_benign": 1_500_000,
    "og_modern_cia": 0,        # unlimited: small critical cohort
    # fair-share caps: one huge source must never starve the others
    "kaggle_dns_tunneling": 800_000,
    "kaggle_kitsune": 800_000,
    "kaggle_dos_pcaps": 800_000,
}


def log(*a):
    print(*a, flush=True)


def bootstrap(work=WORK, local_repo=None):
    repo = Path(local_repo) if local_repo else work / "OrthoGuard-XDP"
    if not repo.exists():
        subprocess.run(["git", "clone", "--depth", "1", "--branch", BRANCH,
                        REPO_URL, str(repo)], check=True)
    subprocess.run(["bash", str(repo / "tools/og_extract_v2/build_colab.sh")],
                   check=True, cwd=str(repo))
    sys.path.insert(0, str(repo))
    sys.path.insert(0, str(repo / "scripts"))
    from control_plane.v2 import schema_v2

    assert schema_v2.ABI_SHA256 == ABI, (
        "ABI mismatch %s != %s - refusing to extract" %
        (schema_v2.ABI_SHA256, ABI))
    log("ABI OK:", ABI)
    return repo


def catalog(repo):
    return json.loads((repo / "control_plane/v2/catalog_v2.json").read_text())


def match_entry(entry_dir_name, entries):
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


def output_bytes(shards):
    return sum(p.stat().st_size for p in shards.rglob("*.parquet"))


def flow_cap(dataset_id):
    return FLOW_CAP_BY_DATASET.get(dataset_id, FLOW_CAP_DEFAULT)


def ingest_entry(entry, root, shards, summary, deadline):
    from control_plane.v2.adapters import (
        ctu13_adapter, kitsune_adapter, path_pattern_adapter,
        zeek_labeled_adapter)
    from control_plane.v2.adapters import common

    ad = entry.get("adapter")
    cfg = entry.get("adapter_config") or {}
    did = entry["dataset_id"]
    out = shards / did
    cap = flow_cap(did)
    s = summary.setdefault(did, {"captures": 0, "flows": 0, "rows": 0,
                                 "parquet_bytes": 0, "skipped": [],
                                 "flow_cap": cap})
    for cap_file in captures_under(root):
        if time.time() > deadline:
            s["skipped"].append("runtime_cap_reached")
            return
        if output_bytes(shards) > MAX_OUTPUT_GB * 1e9:
            s["skipped"].append("output_cap_reached")
            return
        if cap and s["flows"] >= cap:
            s["skipped"].append("flow_cap_reached")
            return
        rel = cap_file.relative_to(root).as_posix()
        try:
            if ad == "path_pattern":
                label = path_pattern_adapter.label_for(rel, cfg["rules"])
                st = common.build_shard(str(cap_file), did, str(out),
                                        lambda r, lab=label: lab,
                                        capture_file=cap_file.name)
            elif ad == "kitsune":
                lc = next(iter(labels_under(
                    cap_file.parent, cfg.get("labels_suffix", "_labels.csv"))),
                    None)
                st = kitsune_adapter.build(str(cap_file), did, str(out),
                                           labels_csv=str(lc) if lc else None)
            elif ad == "zeek":
                zl = next(labels_under(cap_file.parent,
                                       cfg.get("labels", "conn.log.labeled")),
                          None)
                if zl is None:
                    s["skipped"].append("no_labels:" + rel)
                    continue
                st = zeek_labeled_adapter.build(str(cap_file), did, str(out),
                                                str(zl))
            elif ad == "ctu13":
                bf = next(iter(sorted(cap_file.parent.glob("*.binetflow"))),
                          None)
                st = ctu13_adapter.build(str(cap_file), did, str(out),
                                         binetflow=str(bf) if bf else None)
            else:
                s["skipped"].append("adapter_needs_gt:" + rel)
                continue
        except Exception as exc:  # noqa: BLE001 - one capture must not kill the run
            s["skipped"].append("%s:%s" % (rel, str(exc)[:200]))
            continue
        s["captures"] += 1
        s["flows"] += st.get("flows", 0)
        s["rows"] += st.get("rows_written", 0)
        s["parquet_bytes"] += st.get("parquet_bytes", 0)
        log(did, rel, "flows", st.get("flows"), "rows", st.get("rows_written"))


def discover_roots(inp, entries):
    """(entry, root) pairs - Kaggle may nest inputs under datasets/."""
    found = {}
    for d in sorted(p for p in Path(inp).rglob("*") if p.is_dir()):
        e = match_entry(d.name, entries)
        if e is not None and e["name"] not in found:
            found[e["name"]] = (e, d)
    return list(found.values())


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--local-dry-run", action="store_true")
    ap.add_argument("--input-dir", default=None)
    ap.add_argument("--work-dir", default=None)
    a = ap.parse_args(argv)
    work = Path(a.work_dir) if a.work_dir else WORK
    inp = Path(a.input_dir) if a.input_dir else INPUT
    work.mkdir(parents=True, exist_ok=True)
    shards = work / "shards"
    if shards.exists() and not a.local_dry_run:
        shutil.rmtree(shards)
    shards.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    deadline = t0 + MAX_INGEST_MINUTES * 60
    local_repo = (Path(__file__).resolve().parents[2]
                  if a.local_dry_run else None)
    repo = bootstrap(work, local_repo=local_repo)
    entries = catalog(repo)["entries"]
    summary = {}
    for e, d in discover_roots(inp, entries):
        log("ingest:", e["name"], "from", d)
        try:
            ingest_entry(e, d, shards, summary, deadline)
        except Exception as exc:  # noqa: BLE001 - per-source resilience
            summary.setdefault(e["dataset_id"], {}).setdefault(
                "skipped", []).append("source_error:%s" % str(exc)[:200])
            continue
    manifest = work / "v2-phase1-kaggle-manifest.json"
    manifest_error = None
    if any(shards.rglob("*.parquet")):
        try:
            subprocess.run([sys.executable, "-B",
                            str(repo / "scripts/v2_build_dataset.py"),
                            str(shards), "--manifest", str(manifest)],
                           check=True)
        except subprocess.CalledProcessError as exc:
            # Shards are the valuable output; never lose them to a
            # manifest-step failure.
            manifest_error = str(exc)
            log("MANIFEST STEP FAILED (shards kept):", manifest_error)
    out_bytes = output_bytes(shards)
    from control_plane.v2 import schema_v2

    report = {"abi_sha256": schema_v2.ABI_SHA256,
              "datasets": summary,
              "parquet_mb": round(out_bytes / 1e6, 2),
              "output_under_max_gb": out_bytes < MAX_OUTPUT_GB * 1e9,
              "runtime_min": round((time.time() - t0) / 60.0, 2),
              "manifest": str(manifest) if manifest.exists() else None,
              "manifest_error": manifest_error}
    (work / "v2-phase1-kaggle-ingest-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    log(json.dumps({"parquet_mb": report["parquet_mb"],
                    "runtime_min": report["runtime_min"],
                    "output_under_max_gb": report["output_under_max_gb"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
