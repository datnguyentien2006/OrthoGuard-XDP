#!/usr/bin/env python3
"""OrthoGuard-XDP v2 Phase 2B - GPU T4 Teacher-Student distillation kernel.

Consumes the Phase 1 ingest kernel's output (kernel_sources mount) plus
the private code-bundle dataset, runs the full 6-pillar evaluation and
writes the exported model bundle. Private, GPU on, internet off.
"""
import json
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

MAX_GPU_MINUTES = 60
WORK = Path("/kaggle/working")
INPUT = Path("/kaggle/input")
T0 = time.time()


def log(*a):
    print(*a, flush=True)


def find(pattern):
    hits = sorted(INPUT.glob(pattern))
    if not hits:
        raise SystemExit("missing input: %s" % pattern)
    return hits[0]


def main():
    bundle = find("orthoguard-v2-code/*.tar.gz")
    repo = WORK / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    with tarfile.open(bundle) as tf:
        tf.extractall(repo, filter="data")
    subprocess.run(["bash", str(repo / "tools/og_extract_v2/build_colab.sh")],
                   check=True, cwd=str(repo))
    subprocess.run(["make", "-C", str(repo / "tools/og_eval_v2"), "all"],
                   check=True)
    sys.path.insert(0, str(repo))
    from control_plane.v2 import schema_v2

    assert schema_v2.ABI_SHA256 == (
        "47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c")
    log("ABI OK")

    ingest_out = find("orthoguard-v2-phase-1-ingest")
    shard_dirs = sorted(p for p in (ingest_out / "shards").iterdir()
                        if p.is_dir()) if (ingest_out / "shards").exists() \
        else [ingest_out]
    eval_json = WORK / "v2-phase2-distillation-eval.json"
    args = [sys.executable, "-B",
            str(repo / "control_plane/v2/distill/evaluator.py")]
    for d in shard_dirs:
        args += ["--shards", str(d)]
    args += ["--out", str(eval_json), "--row-cap", "400000",
             "--parity-rows", "20000"]
    subprocess.run(args, check=True)

    models_dir = WORK / "models_v2"
    models_dir.mkdir(exist_ok=True)
    eval_data = json.loads(eval_json.read_text())
    (models_dir / "eval_summary.json").write_text(
        json.dumps({k: eval_data[k] for k in
                    ("abi_sha256", "rows_total", "signature")},
                   indent=2) + "\n")
    subprocess.run(["tar", "-czf", str(WORK / "models_v2_bundle.tar.gz"),
                    "-C", str(WORK), "models_v2"], check=True)
    bundle_mb = (WORK / "models_v2_bundle.tar.gz").stat().st_size / 1e6
    minutes = (time.time() - T0) / 60.0
    report = {"gpu_minutes_used": round(minutes, 2),
              "max_gpu_minutes": MAX_GPU_MINUTES,
              "within_budget": minutes <= MAX_GPU_MINUTES,
              "models_bundle_mb": round(bundle_mb, 2),
              "bundle_under_20mb": bundle_mb < 20,
              "eval": str(eval_json)}
    (WORK / "phase2_kernel_report.json").write_text(
        json.dumps(report, indent=2) + "\n")
    log(json.dumps(report))
    if minutes > MAX_GPU_MINUTES:
        raise SystemExit("GPU minute budget exceeded")


if __name__ == "__main__":
    main()
