#!/usr/bin/env python3
"""Phase 1 dataset-factory tests: 6 adapters, Parquet hygiene, notebook.

Run: python3 -B tests/v2/test_phase1_pipeline.py
Requires the built extractor (make -C tools/og_extract_v2 all) and
pyarrow. Every feature vector in these tests is produced by the real
extractor from a real (synthetic) PCAP; adapters only add labels.
"""
import ast
import gzip
import json
import os
import sys
import tempfile
import tracemalloc
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for _p in (str(REPO), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import test_phase0_parity as T  # noqa: E402
from control_plane.v2 import dataset_hygiene as H  # noqa: E402
from control_plane.v2 import parquet_io, schema_v2  # noqa: E402
from control_plane.v2.adapters import (  # noqa: E402
    cic_adapter, ctu13_adapter, tagged_pcap_adapter, ton_iot_adapter,
    unsw_nb15_adapter)

EXTRACTOR = str(REPO / "tools" / "og_extract_v2" / "og-extract-v2")


def need_extractor():
    if not os.path.isfile(EXTRACTOR):
        raise RuntimeError("build the extractor first: "
                           "make -C tools/og_extract_v2 all")


def read_shard_rows(out_dir):
    rows = []
    for p in sorted(Path(out_dir).glob("*.parquet")):
        rows.extend(parquet_io.read_shard_table(p).to_pylist())
    return rows


def tcp_frame(src, dst, sport, dport, payload=b"x", flags=0x18):
    return T.frame4(src, dst, 6, T.tcp(sport, dport, payload, flags),
                    sport, dport, flags=flags, payload=payload)


def udp_frame(src, dst, sport, dport, payload=b""):
    return T.frame4(src, dst, 17, b"", sport, dport, payload=payload)


def ts_iso(epoch):
    from datetime import datetime, timezone

    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
        "%d/%m/%Y %H:%M:%S")


def check_common(rows):
    assert rows, "no rows written"
    for r in rows:
        assert r["abi_sha256"] == schema_v2.ABI_SHA256
        assert 0 <= r["y_bin"] <= 1
        assert 0 <= r["y_family"] <= 3
        assert r["is_short_flow"] == (
            1 if r["eval_stage"] in (1, 2) else 0)
        for c in schema_v2.FEATURE_COLUMNS:
            assert 0 <= r[c] <= 2147483647, (c, r[c])
    by_flow = {}
    for r in rows:
        by_flow.setdefault(r["flow_uid"], []).append(r["flow_snap_weight"])
    for uid, ws in by_flow.items():
        assert abs(sum(ws) - 1.0) < 1e-4, (uid, sum(ws))
        assert len({round(w * len(ws), 6) for w in ws}) == 1


# ---------------------------------------------------------------------------
# Adapter cases
# ---------------------------------------------------------------------------

def case_tagged_pcap(tmp):
    need_extractor()
    pkts = [(i * 100000, tcp_frame("10.0.0.1", "10.0.0.2", 1111, 80,
                                  b"z" * 60)) for i in range(5)]
    pkts.append((500000, udp_frame("10.0.0.3", "8.8.8.8", 5300, 53,
                                  T.mk_dns("a.example.com"))))
    plain = Path(tmp) / "mix.pcap"
    T.write_pcap(str(plain), T.LINKTYPE_ETH, pkts)
    st1 = tagged_pcap_adapter.build(
        str(plain), "tagged_ds", str(Path(tmp) / "s1"), 1, "CONFIDENTIALITY_EXFIL_C2",
        "unit_tagged", extractor=EXTRACTOR, max_snaps=0)
    rows1 = read_shard_rows(Path(tmp) / "s1")
    check_common(rows1)
    assert st1["flows"] == 2, st1
    assert {r["y_subtype"] for r in rows1} == {"unit_tagged"}
    assert {r["y_family"] for r in rows1} == {schema_v2.CONFIDENTIALITY_EXFIL_C2}
    # streaming .pcap.gz path must yield identical features
    gz = Path(tmp) / "mix.pcap.gz"
    with open(plain, "rb") as f, gzip.open(gz, "wb") as g:
        g.write(f.read())
    tagged_pcap_adapter.build(
        str(gz), "tagged_gz", str(Path(tmp) / "s2"), 0, 0, "unit_gz",
        extractor=EXTRACTOR, max_snaps=0)
    rows2 = read_shard_rows(Path(tmp) / "s2")
    check_common(rows2)
    key = lambda r: (r["flow_uid"].rsplit(":", 1)[1], r["pkt_idx"],
                     r["eval_stage"])
    m1 = {key(r): [r["f%d" % i] for i in range(30)] for r in rows1}
    m2 = {key(r): [r["f%d" % i] for i in range(30)] for r in rows2}
    assert m1 == m2, "pcap.gz streaming changed features"
    # metadata guard
    try:
        schema_v2.assert_ml_inputs(["f0", "dataset_id"])
    except schema_v2.SchemaError:
        pass
    else:
        raise AssertionError("metadata column accepted as ML input")


def case_ctu13(tmp):
    need_extractor()
    pkts = [(i * 100000, tcp_frame("10.1.0.1", "10.1.0.2", 2222, 80))
            for i in range(4)]
    benign = Path(tmp) / "real_benign_ctu_normal.pcap"
    malware = Path(tmp) / "real_malware_ctu_tcp.pcap"
    for p in (benign, malware):
        T.write_pcap(str(p), T.LINKTYPE_ETH, pkts)
    st_b = ctu13_adapter.build(str(benign), "ctu_normal_ds",
                               str(Path(tmp) / "b"), extractor=EXTRACTOR)
    st_m = ctu13_adapter.build(str(malware), "ctu_mal_ds",
                               str(Path(tmp) / "m"), extractor=EXTRACTOR)
    rb = read_shard_rows(Path(tmp) / "b")
    rm = read_shard_rows(Path(tmp) / "m")
    check_common(rb)
    check_common(rm)
    assert {r["y_bin"] for r in rb} == {0} and st_b["mode"] == "per-file"
    assert {r["y_subtype"] for r in rb} == {"ctu_normal"}
    assert {r["y_bin"] for r in rm} == {1}
    assert {r["y_subtype"] for r in rm} == {"ctu42_neris"}
    # infected-host mode: botnet binetflow marks one host, background benign
    bf = Path(tmp) / "scenario.binetflow"
    bf.write_text(
        "StartTime,Dur,Proto,SrcAddr,Sport,DstAddr,Dport,State,TotPkts,Label\n"
        "2011-08-10 10:00:00.000000,1.0,tcp,10.9.9.9,4444,10.1.0.2,80,S,4,"
        "flow=From-Botnet-V42-TCP\n", encoding="utf-8")
    mixed = Path(tmp) / "mixed.pcap"
    T.write_pcap(str(mixed), T.LINKTYPE_ETH, [
        (0, tcp_frame("10.9.9.9", "10.1.0.2", 4444, 80)),
        (100000, tcp_frame("10.7.7.7", "10.1.0.2", 5555, 80)),
    ])
    ctu13_adapter.build(str(mixed), "ctu_mixed", str(Path(tmp) / "x"),
                        extractor=EXTRACTOR, binetflow=str(bf))
    rx = read_shard_rows(Path(tmp) / "x")
    check_common(rx)
    subs = {r["y_subtype"] for r in rx}
    assert subs == {"ctu13_infected", "ctu13_background"}, subs
    assert ({r["y_bin"] for r in rx if r["y_subtype"] == "ctu13_infected"}
            == {1})


def case_cic(tmp):
    need_extractor()
    base = 1700000000
    pkts = [(base * 10**9 + 10 * 10**9,
             tcp_frame("10.0.0.1", "10.0.0.2", 1234, 80)),
            (base * 10**9 + 20 * 10**9,
             udp_frame("10.0.0.3", "10.0.0.4", 5555, 53)),
            (base * 10**9 + 30 * 10**9,
             tcp_frame("10.0.0.8", "10.0.0.9", 7777, 22))]
    p = Path(tmp) / "cic.pcap"
    T.write_pcap(str(p), T.LINKTYPE_ETH, pkts)
    gt = Path(tmp) / "gt.csv"
    # leading spaces in headers (CIC convention), reversed tuple on row 1,
    # ADT (UTC-3) timestamps, one unrelated row.
    gt.write_text(
        " Destination IP, Source IP, Destination Port, Source Port, Protocol,"
        " Timestamp, Flow Duration, Label\n"
        "10.0.0.1,10.0.0.2,1234,80,6,%s,1000000,DoS Hulk\n"
        "10.0.0.3,10.0.0.4,5555,53,17,%s,0,BENIGN\n"
        "10.9.9.9,10.9.9.8,1,2,6,%s,0,BENIGN\n"
        % (ts_iso(base + 10 + 65 - 3600), ts_iso(base + 20 - 3600),
           ts_iso(base + 25 - 3600)), encoding="utf-8")
    st = cic_adapter.build(str(p), "cic_ds", str(Path(tmp) / "s"),
                           str(gt), extractor=EXTRACTOR, tz_offset_sec=3600,
                           tol_sec=120.0)
    rows = read_shard_rows(Path(tmp) / "s")
    check_common(rows)
    j = st["join"]
    assert j["flow_rows_joined"] == 2, j
    assert j["flow_rows_unjoined_dropped"] == 1, j
    assert j["join_coverage_pct"] == round(200.0 / 3, 3), j
    fam = {r["y_family"] for r in rows}
    assert fam == {schema_v2.BENIGN, schema_v2.AVAILABILITY_DOS}, fam
    assert any(r["y_subtype"] == "cic_dos_hulk" for r in rows)
    assert any(r["y_subtype"] == "cic_benign" for r in rows)


def case_unsw(tmp):
    need_extractor()
    base = 1421927400  # 2015-01-22 (UNSW capture era)
    pkts = [(base * 10**9 + 5 * 10**9,
             tcp_frame("10.2.0.1", "10.2.0.2", 3333, 80)),
            (base * 10**9 + 500 * 10**9,
             tcp_frame("10.2.0.3", "10.2.0.4", 4444, 80))]
    p = Path(tmp) / "unsw.pcap"
    T.write_pcap(str(p), T.LINKTYPE_ETH, pkts)
    gt = Path(tmp) / "NUSW-NB15_GT.csv"
    gt.write_text(
        "Attack,Start time,Last time,Source IP,Source Port,Destination IP,"
        "Destination Port,Protocol\n"
        "DoS,%s,%s,10.2.0.1,3333,10.2.0.2,80,6\n"
        % (ts_iso(base), ts_iso(base + 10)), encoding="utf-8")
    st = unsw_nb15_adapter.build(str(p), "unsw_ds", str(Path(tmp) / "s"),
                                str(gt), extractor=EXTRACTOR, tol_sec=5.0)
    rows = read_shard_rows(Path(tmp) / "s")
    check_common(rows)
    j = st["join"]
    assert j["flow_rows_matched"] == 1, j
    assert j["flow_rows_unmatched_benign"] == 1, j
    dos = [r for r in rows if r["y_subtype"] == "unsw_dos"]
    ben = [r for r in rows if r["y_subtype"] == "unsw_benign"]
    assert dos and {r["y_family"] for r in dos} == {schema_v2.AVAILABILITY_DOS}
    assert ben and {r["y_family"] for r in ben} == {schema_v2.BENIGN}


def case_ton_iot(tmp):
    need_extractor()
    base = 1554076800  # 2019-04-01
    pkts = [(base * 10**9 + 5 * 10**9,
             tcp_frame("10.3.0.1", "10.3.0.2", 5555, 80)),
            (base * 10**9 + 50 * 10**9,
             tcp_frame("10.3.0.3", "10.3.0.4", 6666, 80))]
    p = Path(tmp) / "ton.pcap"
    T.write_pcap(str(p), T.LINKTYPE_ETH, pkts)
    gt = Path(tmp) / "ton_gt.csv"
    gt.write_text(
        "src_ip,src_port,dst_ip,dst_port,proto,ts,label,type\n"
        "10.3.0.1,5555,10.3.0.2,80,6,%d,backdoor,backdoor\n" % (base + 5),
        encoding="utf-8")
    st = ton_iot_adapter.build(str(p), "ton_ds", str(Path(tmp) / "s"),
                               str(gt), extractor=EXTRACTOR, tol_sec=120.0)
    rows = read_shard_rows(Path(tmp) / "s")
    check_common(rows)
    j = st["join"]
    assert j["flow_rows_joined"] == 1, j
    assert j["flow_rows_unjoined_dropped"] == 1, j
    assert j["join_coverage_pct"] == 50.0, j
    assert {r["y_family"] for r in rows} == {schema_v2.CONFIDENTIALITY_EXFIL_C2}
    assert {r["y_subtype"] for r in rows} == {"ton_backdoor"}


# ---------------------------------------------------------------------------
# Parquet hygiene / split / shortcut cases
# ---------------------------------------------------------------------------

def _fake_row(dataset_id, flow_idx, snap, y_bin, f0, f1, host):
    row = {
        "abi_sha256": schema_v2.ABI_SHA256,
        "dataset_id": dataset_id,
        "capture_file": "cap.pcap",
        "flow_uid": "%s:cap.pcap:%d" % (dataset_id, flow_idx),
        "host_pair_hash": host,
        "proto": 6,
        "first_ts_us": flow_idx * 1000,
        "snap_ts_us": flow_idx * 1000 + snap,
        "pkt_idx": snap + 1,
        "eval_stage": 1 if snap == 0 else 3,
        "is_short_flow": 1 if snap == 0 else 0,
        "flow_snap_weight": 0.5,
        "y_bin": y_bin,
        "y_family": schema_v2.CONFIDENTIALITY_EXFIL_C2 if y_bin else 0,
        "y_subtype": "attack_x" if y_bin else "benign_x",
    }
    for i in range(30):
        row["f%d" % i] = 0
    row["f0"] = f0
    row["f1"] = f1
    return row


def _write_fake_shard(out_dir, dataset_id, n_flows, shortcut=True,
                      only_class=None):
    w = parquet_io.ShardWriter(out_dir, dataset_id, "cap.pcap",
                               chunk_rows=7, row_group_rows=20)
    for i in range(n_flows):
        y = only_class if only_class is not None else (
            1 if i % 2 == 0 else 0)
        host = "h%d" % (i % 5) if dataset_id == "ds_a" else "u%d" % i
        for snap in range(2):
            f0 = (1000 + i if y else i) if shortcut else 0
            w.write(_fake_row(dataset_id, i, snap, y, f0, i % 7, host))
    return w.close()


def case_hygiene(tmp):
    a = _write_fake_shard(Path(tmp) / "a", "ds_a", 40)
    b = _write_fake_shard(Path(tmp) / "b", "ds_b", 10, shortcut=False,
                          only_class=0)
    # all-benign dataset B (source balance warning)
    m = H.build_manifest([a["files"][0], b["files"][0]], auc_cap=10000)
    assert m["num_datasets"] == 2, m["num_datasets"]
    assert m["abi_sha256"] == schema_v2.ABI_SHA256
    # only ds_a is two-class -> exactly one native fold; the pure-benign
    # ds_b is marked single-class instead of emitting a broken fold.
    assert len(m["lodo_folds"]) == 1, m["lodo_folds"]
    fold = m["lodo_folds"][0]
    assert fold["lodo_test"] == ["ds_a"], fold
    assert fold["eval_mode"] == "native_two_class", fold
    assert fold["n_benign"] > 0 and fold["n_attack"] > 0, fold
    da, db = m["datasets"]["ds_a"], m["datasets"]["ds_b"]
    assert db["single_class_cohort"] and not da["single_class_cohort"]
    for d in (da, db):
        assert set(d["flow_overlap"]) == {
            "train__cal", "train__golden_benign", "train__test",
            "cal__golden_benign", "cal__test", "golden_benign__test"}
        assert all(v == 0 for v in d["flow_overlap"].values())
        assert d["splits"]["train"]["flows"] > 0
        assert d["splits"]["test"]["flows"] > 0
    assert da["host_pair_overlap_train_test"]["overlap_rate"] == 1.0
    assert db["host_pair_overlap_train_test"]["overlap_rate"] == 0.0
    assert not da["source_balance_warning"]
    assert db["source_balance_warning"]
    warned = {w["feature"] for w in
              m["shortcut_audit"]["shortcut_warnings"]}
    assert "f0" in warned, warned
    assert "f1" not in warned, warned
    assert H.verify_manifest(m)
    m2 = json.loads(json.dumps(m))
    m2["datasets"]["ds_a"]["flows"] += 1
    assert not H.verify_manifest(m2)


def case_lodo_paired(tmp):
    """Pure-attack cohort pairs with held-out mawi; mawi never in train."""
    _write_fake_shard(Path(tmp) / "atk", "mta_malware", 8, only_class=1)
    _write_fake_shard(Path(tmp) / "mawi", "mawi_benign", 10, only_class=0)
    _write_fake_shard(Path(tmp) / "mix", "ds_mix", 20)
    paths = [str(p) for p in Path(tmp).rglob("*.parquet")]
    m = H.build_manifest(paths, auc_cap=5000)
    folds = m["lodo_folds"]
    assert len(folds) == 2, folds  # ds_mix native + mta_malware paired
    for f in folds:  # no single-class fold may ever be emitted
        assert f["n_benign"] > 0 and f["n_attack"] > 0, f
    paired = [f for f in folds
              if f["eval_mode"] == "paired_with_heldout_mawi"]
    assert len(paired) == 1, folds
    pf = paired[0]
    assert pf["lodo_test"] == ["mta_malware", "mawi_benign"], pf
    assert "mawi_benign" not in pf["lodo_train"], pf
    assert pf["heldout_mawi"]["excluded_from_lodo_train"], pf
    assert m["datasets"]["mawi_benign"]["single_class_cohort"]
    native = [f for f in folds if f["eval_mode"] == "native_two_class"]
    assert [f["lodo_test"] for f in native] == [["ds_mix"]], native


def case_zeek(tmp):
    need_extractor()
    base = 1525878000
    pkts = [(base * 10**9 + 5 * 10**9,
             tcp_frame("192.168.100.103", "65.127.233.163", 51524, 23)),
            (base * 10**9 + 10 * 10**9,
             udp_frame("192.168.100.103", "8.8.8.8", 5353, 53))]
    p = Path(tmp) / "z.pcap"
    T.write_pcap(str(p), T.LINKTYPE_ETH, pkts)
    log = Path(tmp) / "conn.log.labeled"
    log.write_text(
        "#separator \\t\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p"
        "\tproto\tservice\tduration\tlabel\tdetailed-label\n"
        "1525878005.0\tC1\t192.168.100.103\t51524\t65.127.233.163\t23"
        "\ttcp\t-\t1.0\tMalicious\tPartOfAHorizontalPortScan\n"
        "1525878010.0\tC2\t192.168.100.103\t5353\t8.8.8.8\t53"
        "\tudp\t-\t0.5\tBenign\t-\n", encoding="utf-8")
    from control_plane.v2.adapters import zeek_labeled_adapter

    st = zeek_labeled_adapter.build(str(p), "iot23_t", str(Path(tmp) / "s"),
                                    str(log), extractor=EXTRACTOR, tol_sec=5.0)
    rows = read_shard_rows(Path(tmp) / "s")
    check_common(rows)
    assert st["join"]["flow_rows_joined"] == 2, st["join"]
    subs = {r["y_subtype"] for r in rows}
    assert "zeek_partofahorizontalportscan" in subs, subs
    fams = {r["y_family"] for r in rows}
    assert fams == {schema_v2.INTEGRITY_SCAN_ABUSE, schema_v2.BENIGN}, fams


def case_ingest_limiter(tmp):
    sys.path.insert(0, str(REPO / "scripts"))
    import v2_colab_ingest as ing

    recs = [(i * 1000, tcp_frame("10.9.0.1", "10.9.0.2", 1111, 80))
            for i in range(50)]
    p = Path(tmp) / "lim.pcap"
    T.write_pcap(str(p), T.LINKTYPE_ETH, recs)
    dst = Path(tmp) / "lim10.pcap"
    with open(p, "rb") as src, open(dst, "wb") as out:
        n = ing.limit_pcap_stream(src, out, 10)
    assert n == 10, n
    data = dst.read_bytes()
    assert data[:4] == b"\xd4\xc3\xb2\xa1"
    pos, cnt = 24, 0
    while pos + 16 <= len(data):
        incl = int.from_bytes(data[pos + 8:pos + 12], "little")
        pos += 16 + incl
        cnt += 1
    assert cnt == 10, cnt


def case_catalog(tmp):
    cat = json.loads((REPO / "control_plane/v2/catalog_v2.json").read_text(
        encoding="utf-8"))
    assert cat["abi_sha256"] == schema_v2.ABI_SHA256
    allowed = {"verified_direct", "verified_kaggle_raw_pcap",
               "manual_drive_staging", "local_generator"}
    for e in cat["entries"]:
        assert e["verified_status"] in allowed, e
        assert e["dataset_id"] and e["adapter"], e
        if e["verified_status"].startswith("verified"):
            assert e.get("adapter_config"), "unmapped adapter: %s" % e["name"]
        if e["verified_status"] == "verified_direct":
            assert e.get("url") or e.get("kaggle_slug"), e
        if e.get("kaggle_slug"):
            assert ".csv" not in e["kaggle_slug"]


def case_abi_tamper(tmp):
    good = _write_fake_shard(Path(tmp) / "g", "ds_t", 4)
    import pyarrow as pa
    import pyarrow.parquet as pq

    t = parquet_io.read_shard_table(good["files"][0])
    idx = t.schema.get_field_index("abi_sha256")
    bad = t.set_column(idx, "abi_sha256",
                       pa.array(["0" * 64] * t.num_rows, type=pa.string()))
    bad_path = Path(tmp) / "tampered.parquet"
    pq.write_table(bad, bad_path)
    try:
        H.collect_flows([str(bad_path)])
    except schema_v2.SchemaError:
        pass
    else:
        raise AssertionError("tampered ABI shard was accepted")


def case_writer_memory(tmp):
    out = Path(tmp) / "m"
    tracemalloc.start()
    w = parquet_io.ShardWriter(out, "mem_ds", "cap.pcap", chunk_rows=5000)
    for i in range(30000):
        w.write(_fake_row("mem_ds", i // 2, i % 2, i % 2, i, i % 7, "h"))
    stats = w.close()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert stats["rows"] == 30000, stats["rows"]
    assert peak < 64 * 1024 * 1024, "peak %.1f MB" % (peak / 1e6)
    rows = read_shard_rows(out)
    assert len(rows) == 30000


def case_cohort_quarantine(tmp):
    """og_modern_cia is quarantined from public LODO folds."""
    _write_fake_shard(Path(tmp) / "m", "og_modern_cia", 10, shortcut=False)
    _write_fake_shard(Path(tmp) / "a", "ds_pub_a", 20)
    _write_fake_shard(Path(tmp) / "b", "ds_pub_b", 20)
    paths = [str(p) for p in Path(tmp).rglob("*.parquet")]
    m = H.build_manifest(paths, auc_cap=5000)
    assert m["cohort_groups"][H.MODERN_COHORT] == ["og_modern_cia"], \
        m["cohort_groups"]
    assert m["cohort_groups"][H.PUBLIC_COHORT] == ["ds_pub_a", "ds_pub_b"]
    for f in m["lodo_folds"]:
        members = f["lodo_test"] + f["lodo_train"]
        assert "og_modern_cia" not in members, f
        assert f["n_benign"] > 0 and f["n_attack"] > 0, f
    assert m["datasets"]["og_modern_cia"]["cohort_group"] == H.MODERN_COHORT
    assert m["modern_cia_track"]["datasets"] == ["og_modern_cia"]


def case_capture_factory(tmp):
    sys.path.insert(0, str(REPO / "scripts"))
    import v2_capture_modern_cia as F
    import v2_feature_signal_audit as A

    ast.parse(F.SERVER_PY)
    ast.parse(F.CLIENT_PY)
    fams = {s[2] for s in F.SCENARIOS}
    assert fams == {0, 1, 2, 3}, fams  # all C-I-A pillars covered
    assert sum(1 for s in F.SCENARIOS if s[1] == 0) >= 5
    assert sum(1 for s in F.SCENARIOS if s[1] == 1) >= 12
    ids = [s[0] for s in F.SCENARIOS]
    assert len(ids) == len(set(ids)), "duplicate scenario ids"
    for sid in ids:
        assert ('"%s"' % sid) in F.CLIENT_PY, sid
    assert {"modern_" + s for s in ids} == set(A.MODERN_SCENARIOS)


def case_kitsune(tmp):
    need_extractor()
    from control_plane.v2.adapters import kitsune_adapter

    base = 1700000000
    pkts = [(base * 10**9 + i * 10**9,
             tcp_frame("10.4.0.1", "10.4.0.2", 3333, 80))
            for i in range(6)]
    d = Path(tmp) / "Mirai Botnet"
    d.mkdir()
    p = d / "Mirai_pcap.pcap"
    T.write_pcap(str(p), T.LINKTYPE_ETH, pkts)
    labels = d / "Mirai_labels.csv"
    labels.write_text("ts,label\n%d,0\n%d,0\n%d,1\n"
                      % (base + 1, base + 2, base + 3), encoding="utf-8")
    st = kitsune_adapter.build(str(p), "kitsune_ds", str(Path(tmp) / "s"),
                               labels_csv=str(labels), extractor=EXTRACTOR)
    rows = read_shard_rows(Path(tmp) / "s")
    check_common(rows)
    assert st["attack_onset_us"] == (base + 3) * 10**6, st["attack_onset_us"]
    assert st["packet_labels"]["attack_rows"] == 1
    pre = [r for r in rows if r["snap_ts_us"] < st["attack_onset_us"]]
    post = [r for r in rows if r["snap_ts_us"] >= st["attack_onset_us"]]
    assert pre and post, (len(pre), len(post))
    assert {r["y_family"] for r in pre} == {schema_v2.BENIGN}
    assert {r["y_family"] for r in post} == {schema_v2.CONFIDENTIALITY_EXFIL_C2}
    try:
        kitsune_adapter.map_kitsune("Not A Real Attack")
    except KeyError:
        pass
    else:
        raise AssertionError("unknown Kitsune folder accepted")


def case_path_pattern(tmp):
    need_extractor()
    from control_plane.v2.adapters import path_pattern_adapter

    rules = [{"pattern": "benign", "y_bin": 0, "y_family": 0,
              "y_subtype": "unit_benign"},
             {"pattern": "\\.pcap$", "y_bin": 1, "y_family": 2,
              "y_subtype": "unit_tunnel"}]
    assert path_pattern_adapter.label_for("x/benign/a.pcap", rules) == (
        0, 0, "unit_benign")
    assert path_pattern_adapter.label_for("x/malicious/a.pcap", rules) == (
        1, 2, "unit_tunnel")
    try:
        path_pattern_adapter.label_for("x/readme.txt", rules)
    except KeyError:
        pass
    else:
        raise AssertionError("unmatched path was labeled silently")
    root = Path(tmp) / "tree"
    (root / "benign").mkdir(parents=True)
    p = root / "benign" / "b.pcap"
    T.write_pcap(str(p), T.LINKTYPE_ETH,
                 [(1000000, tcp_frame("10.5.0.1", "10.5.0.2", 1234, 80))])
    res = path_pattern_adapter.build_tree(str(root), "pp_ds",
                                          str(Path(tmp) / "s"), rules,
                                          extractor=EXTRACTOR)
    assert len(res) == 1 and res[0]["flows"] == 1, res
    assert res[0]["path_label"]["y_subtype"] == "unit_benign"


def case_scenario_matrix(tmp):
    from control_plane.v2 import scenario_matrix_380 as M

    rows = M.build_matrix(M.load_catalog())
    v = M.validate(rows)
    assert v["ok"], v
    assert v["total_scenarios"] >= 360, v["total_scenarios"]
    assert v["id_collisions"] == 0
    assert v["train_seed_overlap_with_holdout"] == 0
    assert v["stress_holdout"] >= 315, v["stress_holdout"]
    assert v["families_covered"] == [0, 1, 2, 3]
    parts = {r["partition"] for r in rows}
    assert parts == {"modern_train_pool",
                     "stress_holdout_offline_and_live"}, parts


def case_kaggle_kernel(tmp):
    d = REPO / "notebooks" / "kaggle_phase1_ingest"
    meta = json.loads((d / "kernel-metadata.json").read_text(encoding="utf-8"))
    assert meta["is_private"] is True
    assert meta["enable_gpu"] is False
    assert meta["enable_internet"] is True
    assert meta["kernel_type"] == "script"
    assert (d / meta["code_file"]).is_file()
    cat = json.loads((REPO / "control_plane/v2/catalog_v2.json").read_text(
        encoding="utf-8"))
    known = {e.get("kaggle_slug") for e in cat["entries"]
             if e.get("verified_status") == "verified_kaggle_raw_pcap"}
    for s in meta["dataset_sources"]:
        assert s in known or s.startswith("mytham/"), \
            "kernel dataset source not verified: %s" % s
    assert known <= set(meta["dataset_sources"]), "missing verified source"
    ast.parse((d / meta["code_file"]).read_text(encoding="utf-8"))


def case_notebook(tmp):
    p = REPO / "notebooks" / "phase1_dataset_factory_colab.ipynb"
    nb = json.loads(p.read_text(encoding="utf-8"))
    assert nb["nbformat"] == 4
    code = [c for c in nb["cells"] if c["cell_type"] == "code"]
    assert len(code) >= 4, len(code)
    for c in code:
        ast.parse("".join(c["source"]))
    sources = "\n".join("".join(c["source"]) for c in nb["cells"])
    for needle in ("og_extract_v2", "OrthoGuard", "parquet",
                   "v2_build_dataset.py", "completed_shards"):
        assert needle in sources, needle


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

CASES = {
    "tagged_pcap": case_tagged_pcap,
    "ctu13": case_ctu13,
    "cic": case_cic,
    "unsw_nb15": case_unsw,
    "ton_iot": case_ton_iot,
    "hygiene": case_hygiene,
    "lodo_paired": case_lodo_paired,
    "zeek": case_zeek,
    "ingest_limiter": case_ingest_limiter,
    "catalog": case_catalog,
    "cohort_quarantine": case_cohort_quarantine,
    "capture_factory": case_capture_factory,
    "kitsune": case_kitsune,
    "path_pattern": case_path_pattern,
    "scenario_matrix": case_scenario_matrix,
    "kaggle_kernel": case_kaggle_kernel,
    "abi_tamper": case_abi_tamper,
    "writer_memory": case_writer_memory,
    "notebook": case_notebook,
}


def main():
    passed, failed = [], []
    for name, fn in CASES.items():
        with tempfile.TemporaryDirectory(prefix="og_p1_%s_" % name) as tmp:
            try:
                fn(tmp)
                print("CASE %-14s PASS" % name)
                passed.append(name)
            except Exception as exc:  # noqa: BLE001 - report and continue
                print("CASE %-14s FAIL  %s: %s"
                      % (name, type(exc).__name__, exc))
                failed.append(name)
    print("SUMMARY: %d passed, %d failed" % (len(passed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
