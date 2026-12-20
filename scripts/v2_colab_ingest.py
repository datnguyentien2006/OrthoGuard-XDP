#!/usr/bin/env python3
"""Colab ingest runner: catalog entry -> streamed Parquet shard.

Zero-disk streaming for .pcap.gz: curl | gzip -dc | og-extract-v2 -i -
(optionally capped to N packets for smoke runs) -> adapter -> ZSTD
Parquet on Drive. Resumable via a checkpoint file, disk- and time-
guarded for the Google Colab free tier. Reused verbatim by the
notebook, so the local smoke test proves the exact Colab commands.
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import parquet_io, schema_v2  # noqa: E402
from control_plane.v2.adapters import common  # noqa: E402

EXTRACTOR = str(REPO / "tools" / "og_extract_v2" / "og-extract-v2")
PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
               b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}


def compression_of(path_or_url):
    p = str(path_or_url).lower()
    if p.endswith(".gz"):
        return "gzip"
    if p.endswith(".zst") or p.endswith(".zstd"):
        return "zstd"
    if p.endswith(".bz2"):
        return "bzip2"
    return None


def source_cmd(entry):
    if entry.get("local_path"):
        return ["cat", str(entry["local_path"])]
    return ["curl", "-fsSL", "--retry", "3", "--max-time", "3600",
            entry["url"]]


def limit_pcap_stream(fin, fout, max_packets):
    """Copy a classic pcap stream to fout, stopping after max_packets.

    Non-pcap streams are forwarded with a documented byte budget.
    Returns packets forwarded (-1 when the stream was not classic pcap).
    """
    gh = fin.read(24)
    if len(gh) < 24:
        return 0
    try:
        if gh[:4] not in PCAP_MAGICS:
            fout.write(gh)
            budget = max_packets * 1500
            n = len(gh)
            while n < budget:
                chunk = fin.read(min(1 << 20, budget - n))
                if not chunk:
                    break
                fout.write(chunk)
                n += len(chunk)
            return -1
        fout.write(gh)
        endian = ">" if gh[:4] in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d") else "<"
        n = 0
        while n < max_packets:
            rh = fin.read(16)
            if len(rh) < 16:
                break
            incl = struct.unpack(endian + "I", rh[8:12])[0]
            body = fin.read(incl)
            if len(body) < incl:
                break
            fout.write(rh)
            fout.write(body)
            n += 1
        return n
    finally:
        try:
            fout.close()
        except OSError:
            pass


def run_stream(entry, csv_out, max_packets=0, max_snaps=8,
               extractor=EXTRACTOR, deadline=None):
    """Stream one catalog entry through the extractor into csv_out."""
    src_cmd = source_cmd(entry)
    comp = compression_of(entry.get("url") or entry.get("local_path") or "")
    procs = []
    errs = []
    src = subprocess.Popen(src_cmd, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL)
    procs.append(src)
    stream = src.stdout
    if comp:
        dec = subprocess.Popen([comp, "-dc"], stdin=stream,
                               stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
        src.stdout.close()
        procs.append(dec)
        stream = dec.stdout
    err_path = csv_out + ".ext.err"
    with open(csv_out, "wb") as outf, open(err_path, "wb") as errf:
        ext = subprocess.Popen(
            [extractor, "-i", "-", "--max-snaps-per-flow", str(max_snaps)],
            stdin=subprocess.PIPE, stdout=outf, stderr=errf)
        feeder = None
        if max_packets:
            feeder = threading.Thread(
                target=_feed_limited, args=(stream, ext.stdin, max_packets,
                                            errs), daemon=True)
            feeder.start()
        else:
            feeder = threading.Thread(
                target=_feed_all, args=(stream, ext.stdin, errs,
                                        deadline), daemon=True)
            feeder.start()
        rc = ext.wait()
        feeder.join(timeout=30)
        if feeder.is_alive():
            ext.kill()
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
    if rc != 0:
        err = Path(err_path).read_text(errors="replace")[-800:]
        raise RuntimeError("extractor rc=%d: %s" % (rc, err))
    os.unlink(err_path)
    if errs:
        raise RuntimeError("stream feeder error: %r" % errs[0])


def _feed_limited(stream, out, max_packets, errs):
    try:
        limit_pcap_stream(stream, out, max_packets)
    except Exception as exc:  # noqa: BLE001 - reported by the caller
        errs.append(exc)
    finally:
        try:
            out.close()
        except OSError:
            pass


def _feed_all(stream, out, errs, deadline):
    try:
        while True:
            if deadline is not None and time.time() > deadline:
                errs.append(RuntimeError("time budget exceeded"))
                break
            chunk = stream.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
    except Exception as exc:  # noqa: BLE001
        errs.append(exc)
    finally:
        try:
            out.close()
        except OSError:
            pass


def fetch_labels(entry, tmpdir, range_mb=None):
    """Download the ground-truth label file an adapter needs (small)."""
    if entry.get("labels_local"):
        return str(entry["labels_local"])
    url = entry.get("labels_url")
    if not url:
        return None
    dest = Path(tmpdir) / Path(url).name
    cmd = ["curl", "-fsSL", "--retry", "3", "--max-time", "300"]
    limit_mb = range_mb or entry.get("labels_range_mb")
    if limit_mb:
        cmd += ["--range", "0-%d" % (int(limit_mb * 1e6) - 1)]
    subprocess.run(cmd + ["-o", str(dest), url], check=True)
    return str(dest)


def verify_shard(files, expect_rows_min=1):
    """Read back a written shard: ABI lock, rows, non-null int32 features."""
    rows = 0
    for p in files:
        t = parquet_io.read_shard_table(p)
        schema_v2.validate_table(t, source=p)
        rows += t.num_rows
    if rows < expect_rows_min:
        raise RuntimeError("shard has %d rows (< %d)" % (rows, expect_rows_min))
    return rows


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_checkpoint(path):
    done = {}
    p = Path(path)
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                done[rec["shard_key"]] = rec
    return done


def append_checkpoint(path, rec):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")


def disk_guard(path, min_free_gb):
    free = shutil.disk_usage(path).free
    if free < min_free_gb * 1e9:
        raise SystemExit("free disk %.1f GB < %.1f GB guard"
                         % (free / 1e9, min_free_gb))
    return free


def label_fn_for_entry(entry, labels_path):
    """Adapter dispatch - labels only, features always from the extractor."""
    from control_plane.v2.adapters import (
        cic_adapter, ctu13_adapter, kitsune_adapter, path_pattern_adapter,
        ton_iot_adapter, unsw_nb15_adapter, zeek_labeled_adapter)

    ad = entry["adapter"]
    if ad == "tagged":
        lab = entry["label"]
        return lambda r: (lab["y_bin"], lab["y_family"], lab["y_subtype"])
    if ad == "kitsune":
        folder = Path(entry.get("local_path") or entry["url"]).parent.name
        return kitsune_adapter.make_label_fn(folder,
                                             entry.get("onset_ts_us"))
    if ad == "path_pattern":
        rel = entry.get("_relpath") or Path(
            entry.get("local_path") or entry["url"]).name
        rules = (entry.get("adapter_config") or {}).get("rules", [])
        return lambda r: path_pattern_adapter.label_for(rel, rules)
    if ad == "zeek":
        return zeek_labeled_adapter.ZeekLabeler(
            labels_path, tol_sec=entry.get("ts_tolerance_sec", 5.0))
    if ad == "cic":
        return cic_adapter.CicLabeler(
            labels_path, tz_offset_sec=entry.get("tz_offset_sec", 0),
            tol_sec=entry.get("ts_tolerance_sec", 120.0))
    if ad == "unsw_nb15":
        return unsw_nb15_adapter.UnswLabeler(
            labels_path, tol_sec=entry.get("ts_tolerance_sec", 5.0))
    if ad == "ton_iot":
        return ton_iot_adapter.TonLabeler(
            labels_path, tol_sec=entry.get("ts_tolerance_sec", 120.0))
    if ad == "ctu13":
        cap = entry.get("capture_file") or Path(
            entry.get("local_path") or entry["url"]).name
        return ctu13_adapter.make_label_fn(
            cap, binetflow=labels_path,
            infected_family=entry.get("infected_family"))
    raise SystemExit("unknown adapter: %s" % ad)


def capture_name(entry):
    if entry.get("capture_file"):
        return entry["capture_file"]
    src = entry.get("local_path") or entry["url"]
    name = Path(src).name
    for suf in (".gz", ".zst", ".zstd", ".bz2"):
        if name.endswith(suf):
            name = name[: -len(suf)]
    return name


def process_entry(entry, args, done, totals, deadline):
    key = entry["name"]
    if key in done:
        print("skip (checkpointed): %s" % key)
        return {"entry": key, "status": "skipped"}
    disk_guard(args.out_dir, args.min_free_disk_gb)
    out_dir = Path(args.out_dir) / entry["dataset_id"]
    tmpdir = tempfile.mkdtemp(prefix="og_ingest_",
                             dir=args.tmp_dir or None)
    csv_path = str(Path(tmpdir) / "extract.csv")
    t0 = time.time()
    try:
        labels = fetch_labels(entry, tmpdir, range_mb=args.labels_range_mb)
        run_stream(entry, csv_path, max_packets=args.max_packets,
                   max_snaps=args.max_snaps_per_flow,
                   extractor=args.extractor, deadline=deadline)
        fn = label_fn_for_entry(entry, labels)
        st = common.shard_from_csv(csv_path, entry["dataset_id"],
                                   capture_name(entry), str(out_dir), fn)
        rows = verify_shard(st["parquet_files"])
        elapsed = round(time.time() - t0, 2)
        rec = {"shard_key": key, "dataset_id": entry["dataset_id"],
               "capture": capture_name(entry),
               "parquet_files": st["parquet_files"],
               "rows": rows, "flows": st["flows"],
               "stages": st["stages"],
               "parquet_sha256": [sha256_file(p) for p in st["parquet_files"]],
               "elapsed_s": elapsed,
               "smoke_max_packets": args.max_packets}
        append_checkpoint(args.checkpoint, rec)
        done[key] = rec
        totals["flows"] += st["flows"]
        totals["snapshots"] += rows
        totals["parquet_bytes"] += st["parquet_bytes"]
        totals["elapsed_min"] = round((time.time() - totals["t0"]) / 60.0, 2)
        print("done: %-28s rows=%-7d flows=%-6d drive_mb=%.2f elapsed_min=%.2f"
              % (key, rows, st["flows"], totals["parquet_bytes"] / 1e6,
                 totals["elapsed_min"]))
        return {"entry": key, "status": "done", "rows": rows,
                "flows": st["flows"], "elapsed_s": elapsed}
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--catalog", default=str(
        REPO / "control_plane" / "v2" / "catalog_v2.json"))
    ap.add_argument("--entry", action="append", default=[])
    ap.add_argument("--all-verified", action="store_true")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--checkpoint", default=None)
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--max-packets", type=int, default=0)
    ap.add_argument("--max-runtime-min", type=float, default=40.0)
    ap.add_argument("--min-free-disk-gb", type=float, default=10.0)
    ap.add_argument("--max-snaps-per-flow", type=int, default=8)
    ap.add_argument("--labels-range-mb", type=float, default=0,
                    help="smoke only: fetch just the head of label files")
    ap.add_argument("--extractor", default=EXTRACTOR)
    ap.add_argument("--tmp-dir", default=None)
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args(argv)
    if args.smoke and not args.max_packets:
        args.max_packets = 100000
    if not os.path.isfile(args.extractor):
        raise SystemExit("extractor not built: %s" % args.extractor)
    Path(args.out_dir).mkdir(parents=True, exist_ok=True)
    if args.checkpoint is None:
        args.checkpoint = str(Path(args.out_dir).parent /
                              "completed_shards.jsonl")
    catalog = json.loads(Path(args.catalog).read_text(encoding="utf-8"))
    entries = catalog["entries"]
    if args.entry:
        wanted = set(args.entry)
        entries = [e for e in entries if e["name"] in wanted]
        missing = wanted - {e["name"] for e in entries}
        if missing:
            raise SystemExit("unknown catalog entries: %s" % sorted(missing))
    elif args.all_verified:
        entries = [e for e in entries
                   if str(e.get("verified_status", "")).startswith("verified")]
    else:
        raise SystemExit("pass --entry NAME (repeatable) or --all-verified")
    done = load_checkpoint(args.checkpoint)
    totals = {"flows": 0, "snapshots": 0, "parquet_bytes": 0,
              "elapsed_min": 0.0, "t0": time.time()}
    deadline = totals["t0"] + args.max_runtime_min * 60.0
    results = []
    stopped = None
    for entry in entries:
        if time.time() > deadline:
            stopped = "time_budget_reached"
            break
        results.append(process_entry(entry, args, done, totals, deadline))
    out = {"smoke": args.smoke, "max_packets": args.max_packets,
           "entries": results, "stopped": stopped,
           "totals": {"flows": totals["flows"],
                      "snapshots": totals["snapshots"],
                      "parquet_mb": round(totals["parquet_bytes"] / 1e6, 2),
                      "elapsed_min": round(
                          (time.time() - totals["t0"]) / 60.0, 2)},
           "checkpoint": args.checkpoint,
           "abi_sha256": schema_v2.ABI_SHA256}
    text = json.dumps(out, indent=2, sort_keys=True)
    print(text)
    if args.json_out:
        parquet_io.write_json(args.json_out, out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

