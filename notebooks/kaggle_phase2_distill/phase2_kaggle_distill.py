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
    hits = sorted(INPUT.rglob(pattern))
    if not hits:
        raise SystemExit("missing input: %s" % pattern)
    return hits[0]


def find_all(pattern):
    return sorted(INPUT.rglob(pattern))


def main():
    bundle = find("og_v2_code_bundle.tar.gz")
    repo = WORK / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    with tarfile.open(bundle) as tf:
        tf.extractall(repo, filter="data")
    code_ver = find("CODE_VERSION.txt")
    ver = code_ver.read_text(encoding="utf-8").strip()
    print("CODE_VERSION:", ver)
    if not ver.startswith("phase2"):
        raise SystemExit("stale code bundle: %s" % ver)
    subprocess.run(["bash", str(repo / "tools/og_extract_v2/build_colab.sh")],
                   check=True, cwd=str(repo))
    subprocess.run(["make", "-C", str(repo / "tools/og_eval_v2"), "all"],
                   check=True)
    sys.path.insert(0, str(repo))
    from control_plane.v2 import schema_v2

    assert schema_v2.ABI_SHA256 == (
        "47c3eec29ecf32e36e4ac1f5e203c55162b528dd3907a0e600120c49df93390c")
    log("ABI OK")
    subprocess.run(["sh", "-c", "nvidia-smi || true"], check=False)

    manifests = find_all("v2-phase1-kaggle-manifest.json")
    shard_dirs = sorted({p.parent / "shards" for p in manifests
                         if (p.parent / "shards").is_dir()})
    if not shard_dirs:
        shard_dirs = sorted({p.parent for p in find_all("*.parquet")})
    if not shard_dirs:
        raise SystemExit("no shard dirs found")
    seen_ids = set()
    if manifests:
        m0 = json.loads(manifests[0].read_text())
        seen_ids = set(m0.get("datasets", {}))
        log("manifest datasets:", len(seen_ids))
    modern = [d for d in shard_dirs if "og_modern_cia" in str(d)
              and "og_modern_cia" not in seen_ids]
    dirs = [d for d in shard_dirs if "og_modern_cia" not in str(d)] + modern
    log("shard dirs:", [str(d) for d in dirs])
    eval_json = WORK / "v2-phase2-distillation-eval.json"
    args = [sys.executable, "-B",
            str(repo / "control_plane/v2/distill/evaluator.py")]
    for d in dirs:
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
