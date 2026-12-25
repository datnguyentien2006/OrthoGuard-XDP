#!/usr/bin/env python3
"""Phase 2B distillation tests: teacher, 6 students, int parity, kernel.

Run: python3 -B tests/v2/test_phase2_distill.py
Requires pyarrow/numpy/sklearn/lightgbm (see tools/og_extract_v2 notes).
"""
import ast
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for _p in (str(REPO), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from control_plane.v2 import parquet_io, schema_v2  # noqa: E402
from control_plane.v2.distill import evaluator as EV  # noqa: E402
from control_plane.v2.distill import export as E  # noqa: E402
from control_plane.v2.distill import students as S  # noqa: E402
from control_plane.v2.distill import teacher as TT  # noqa: E402

OG_EVAL = REPO / "tools" / "og_eval_v2" / "og_eval_v2"


def _data(n=600, seed=0):
    rng = np.random.RandomState(seed)
    X = rng.randint(0, 5000, size=(n, 30)).astype(np.int64)
    z = (X[:, 0] / 5000.0) * 3 - 1.5 + (X[:, 23] / 5000.0) * 2
    p = 1 / (1 + np.exp(-z))
    y = (z > 0).astype(np.int64)
    flip = rng.rand(n) < 0.12
    y[flip] = 1 - y[flip]
    return X, y, p


def case_teacher(tmp):
    X, y, _ = _data()
    t = TT.Teacher().fit(X[:400], y[:400], np.ones(400))
    assert t.models, "no teacher backend"
    t.calibrate(X[400:], y[400:])
    pr = t.predict_proba(X[400:])
    assert pr.shape == (200,) and pr.min() >= 0 and pr.max() <= 1
    imp = t.importance_audit()
    assert imp["top"] and len(imp["top"]) <= 10
    t2 = TT.Teacher().fit(X[:400], y[:400], np.ones(400))
    t2.calibrate(X[400:], np.ones(200, dtype=np.int64))  # single-class guard
    assert t2.cal_a == 1.0 and t2.cal_b == 0.0


def case_tier05(tmp):
    X, y, p = _data()
    m = S.tier05_model(X[:400], p[:400], X[400:], y[400:])
    assert len(m.trees) == 8
    assert all(len(t) <= 15 for t in m.trees)
    ben_cal = S.predict_many(m, X[400:][y[400:] == 0])
    # contract: ~(1 - 1.5%) quantile threshold -> benign FPR <= 1.5%
    assert m.threshold >= int(np.median(ben_cal)), m.threshold
    assert float(np.mean(ben_cal > m.threshold)) <= 0.015
    assert m.views["tau_05"] == m.threshold
    assert m.views["target_fpr"] == 0.015
    s = S.predict_many(m, X[400:])
    assert np.isfinite(s).all()


def case_tier1_multileaf(tmp):
    # separable data: proves the demotion logic CAN find clear-benign leaves
    rng = np.random.RandomState(0)
    Xs = rng.randint(0, 5000, size=(1500, 30)).astype(np.int64)
    ys = (Xs[:, 0] > 3000).astype(np.int64)
    ps = np.clip(0.9 * ys + 0.05, 0.01, 0.99)
    cut = 1000
    m = S.tier1_model(Xs[:cut], ps[:cut], ys[:cut], Xs[cut:], ys[cut:],
                      eps_frac=0.05)
    v = m.views
    # >= 4 clear-benign leaves is the corpus-scale target (reported in the
    # receipt); on toy data we assert the real safety guarantees.
    assert v["n_clear_benign_leaves"] >= 1, v
    assert 0.0 <= v["offload_benign"] <= 1.0
    assert v["offload_benign"] >= 0.55, v
    assert v["attack_escape"] <= 0.015, v
    assert v["clear_attack_benign_fpr"] <= 0.005, v
    # noisy data: safety invariant still holds (one-sided Wilson gate)
    X, y, p = _data(1200)
    m0 = S.tier1_model(X[:900], p[:900], y[:900], X[900:], y[900:],
                       eps_frac=0.0)
    assert m0.views["attack_escape"] <= 0.015, m0.views
    assert set(m0.views["leaf_class"].values()) <= {
        "CLEAR_BENIGN", "CLEAR_ATTACK", "ESCALATE"}
    for s in m.views["leaf_stats"].values():
        assert s["balanced_prior_attack"] >= 0.0
        assert "eps_perturbed_attack_rate" in s


def case_ilog2_q4(tmp):
    from control_plane.v2.distill.export import ilog2_q4

    assert ilog2_q4(0) == 0
    assert ilog2_q4(1) == 0
    assert ilog2_q4(2) == 16
    assert ilog2_q4(4) == 32
    assert ilog2_q4(1 << 31) == (31 << 4)
    vals = [ilog2_q4(x) for x in range(1, 4096)]
    assert all(a <= b for a, b in zip(vals, vals[1:])), "not monotonic"
    assert max(vals) <= 511
    for x in (123456, 987654321, 2147483647):
        v = ilog2_q4(x)
        approx = 16 * (x.bit_length() - 1)
        assert abs(v - approx) < 16, (x, v, approx)


def case_candidate_a(tmp):
    X, y, p = _data()
    experts, w = S.candidate_a(X[:400], p[:400])
    assert len(experts) == 3 and w == [24, 13, 13]
    assert all(len(e.trees) == 6 for e in experts)
    assert all(len(t) <= 31 for e in experts for t in e.trees)
    flat = sorted(sum((S.VIEWS[k] for k in S.VIEWS), []))
    assert flat == list(range(30)), "views must partition f0..f29 disjointly"
    assert all(len(S.VIEWS[k]) == 10 for k in S.VIEWS), "10+10+10 required"
    assert not (set(S.VIEWS[0]) & set(S.VIEWS[1]))
    assert not (set(S.VIEWS[1]) & set(S.VIEWS[2]))
    sc = S.combine_experts(experts, w, X[400:])
    sc_eq = S.combine_experts(experts, [1, 1, 1], X[400:])
    assert not np.array_equal(sc, sc_eq)


def case_mlp_int8(tmp):
    X, y, p = _data()
    mlp = S.TinyMLP().fit(X[:400], p[:400])
    q = mlp.quantize()
    s = q.predict_int_many(X[400:])
    assert s.shape == (200,)
    for ly in q.layers:
        assert all(-127 <= w <= 127 for row in ly["weights"] for w in row)
    # std floor 1.0 (<= 256), int8 input clamp identical to the C evaluator
    assert max(q.inv_std_q8) <= 256 and min(q.inv_std_q8) >= 1
    qs = np.array([q.quantize_input(x) for x in X[400:]])
    assert qs.min() >= -127 and qs.max() <= 127
    bounds = mlp.activation_bounds(X[400:])
    assert all(b["acc_min"] >= -2 ** 31 and b["acc_max"] < 2 ** 31
               for b in bounds)


def case_parity_c(tmp):
    if not OG_EVAL.exists():
        raise RuntimeError("build tools/og_eval_v2 first (make -C tools/og_eval_v2)")
    X, y, p = _data(300)
    m = S.vanilla_model(X[:200], p[:200])
    d = {"X": X, "stage": np.ones(300, dtype=np.int64)}
    csv = Path(tmp) / "rows.csv"
    EV.write_eval_csv(str(csv), d, 300)
    bp = Path(tmp) / "vanilla.bin"
    E.write_bin(bp, m)
    with open(csv, "rb") as fh:
        res = subprocess.run([str(OG_EVAL), str(bp)], stdin=fh,
                             capture_output=True, text=True, timeout=120)
    c_scores = [int(ln.split(",")[2]) for ln in res.stdout.splitlines()]
    py_scores = [int(m.predict_int(X[i])) for i in range(300)]
    assert c_scores == py_scores, "C/Python integer mismatch"


def case_eot(tmp):
    X, y, _ = _data()
    Xp = EV.eot_perturb(X, y, 4, seed=1)
    assert Xp.shape == X.shape and (Xp >= 0).all()
    assert np.array_equal(Xp[y == 0], X[y == 0])
    assert not np.array_equal(Xp[y == 1], X[y == 1])


def case_kernel_metadata(tmp):
    d = REPO / "notebooks" / "kaggle_phase2_distill"
    meta = json.loads((d / "kernel-metadata.json").read_text(encoding="utf-8"))
    assert meta["is_private"] is True
    assert meta["enable_gpu"] is True
    assert meta["enable_internet"] is False
    assert meta["kernel_sources"] == ["mytham/orthoguard-v2-phase-1-ingest"]
    assert meta["dataset_sources"] == ["mytham/orthoguard-v2-code"]
    ast.parse((d / meta["code_file"]).read_text(encoding="utf-8"))


def _row(dataset_id, i):
    row = {"abi_sha256": schema_v2.ABI_SHA256, "dataset_id": dataset_id,
           "capture_file": "cap.pcap",
           "flow_uid": "%s:cap:%d" % (dataset_id, i // 2),
           "host_pair_hash": "h%d" % (i % 9), "proto": 6,
           "first_ts_us": i * 1000, "snap_ts_us": i * 1000 + i % 2,
           "pkt_idx": i % 2 + 1, "eval_stage": 1 if i % 2 == 0 else 3,
           "is_short_flow": 1 if i % 2 == 0 else 0,
           "flow_snap_weight": 0.5, "y_bin": i % 2,
           "y_family": 2 if i % 2 else 0, "y_subtype": "s"}
    for c in schema_v2.FEATURE_COLUMNS:
        row[c] = i
    return row


def case_data_loader(tmp):
    from control_plane.v2.distill import data_loader as DL

    out = Path(tmp) / "d"
    w = parquet_io.ShardWriter(out, "dl_ds", "cap.pcap", chunk_rows=50)
    for i in range(300):
        w.write(_row("dl_ds", i))
    stats = w.close()
    c = DL.load_shards(stats["files"])
    assert c.X.dtype == np.int32 and c.X.shape[1] == 30
    assert c.y_bin.dtype == np.int8 and c.flow_uid_hash.dtype == np.uint64
    assert c.flow_snap_weight.dtype == np.float32
    assert c.bytes_per_row <= 160, c.bytes_per_row
    assert len(c) == 300
    assert c.datasets == ["dl_ds"]
    c2 = DL.load_shards(stats["files"], max_rows=100)
    assert len(c2) <= 300
    import pyarrow as pa
    import pyarrow.parquet as pq

    t = parquet_io.read_shard_table(stats["files"][0])
    idx = t.schema.get_field_index("abi_sha256")
    bad = t.set_column(idx, "abi_sha256",
                       pa.array(["0" * 64] * t.num_rows, type=pa.string()))
    bp = Path(tmp) / "bad.parquet"
    pq.write_table(bad, bp)
    try:
        DL.load_shards([str(bp)])
    except schema_v2.SchemaError:
        pass
    else:
        raise AssertionError("tampered ABI accepted by the loader")


def case_vectorized_cascade(tmp):
    import resource
    import time as _time

    from control_plane.v2.distill import eval_blocks as EB

    rng = np.random.RandomState(0)
    n_flows, rows_per = 500000, 4
    n = n_flows * rows_per
    flow_hash = np.repeat(np.arange(n_flows, dtype=np.uint64), rows_per)
    y_flow = (rng.rand(n_flows) < 0.3).astype(np.int8)
    y_rows = np.repeat(y_flow, rows_per)
    fam = np.repeat(rng.randint(0, 4, n_flows).astype(np.int8), rows_per)
    stage = np.tile(np.array([1, 2, 3, 4], dtype=np.int8), n_flows)
    t05 = rng.randint(-2000, 2000, n).astype(np.int64)
    t1 = rng.choice([0, 1, 2], n).astype(np.int8)
    mtd = rng.randint(-100, 100, n).astype(np.int64)
    assert len(flow_hash) == 2000000
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    t0 = _time.perf_counter()
    c = EB.flow_cascade_vec(flow_hash, y_rows, fam, stage, t05, 0, t1, mtd)
    dt = _time.perf_counter() - t0
    rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    met = EB.cascade_metrics_vec(c)
    delta_mb = max(0, rss1 - rss0) / 1024.0
    assert c["n_flows"] == n_flows, c["n_flows"]
    assert dt < 5.0, "2M-row cascade took %.2f s" % dt
    assert delta_mb < 800, "delta RSS %.1f MB" % delta_mb
    assert 0.0 <= met["f1"] <= 1.0 and 0.0 <= met["fpr"] <= 1.0
    print("  [vectorized] 2M rows / 500k flows: %.3f s, delta RSS %.1f MB"
          % (dt, delta_mb))


def case_typed_pipeline_static(tmp):
    """No legacy row-dict loader remains in the GPU distillation path."""
    files = [REPO / "control_plane/v2/distill/evaluator.py",
             REPO / "control_plane/v2/distill/eval_blocks.py",
             REPO / "notebooks/kaggle_phase2_distill/phase2_kaggle_distill.py"]
    for f in files:
        src = f.read_text(encoding="utf-8")
        assert "to_pydict(" not in src, f
        assert "iter_batches(" not in src, f
    ev = (REPO / "control_plane/v2/distill/evaluator.py").read_text(
        encoding="utf-8")
    assert "load_shards(" in ev
    ker = (REPO / "notebooks/kaggle_phase2_distill/phase2_kaggle_distill.py"
           ).read_text(encoding="utf-8")
    assert "load_rows(" not in ker


def case_full_pipeline_500k(tmp):
    """500k-row multi-dataset TypedCorpus through every runnable block."""
    import resource
    import time as _time

    from control_plane.v2 import dataset_hygiene as HH
    from control_plane.v2.distill import data_loader as DL
    from control_plane.v2.distill import eval_blocks as EB
    from control_plane.v2.distill import evaluator as EV

    rng = np.random.RandomState(3)
    n, nflow = 500000, 100000
    y = (rng.rand(n) < 0.4).astype(np.int8)
    corpus = DL.TypedCorpus(
        X=rng.randint(0, 100000, (n, 30)).astype(np.int32),
        y_bin=y, y_family=rng.randint(0, 4, n).astype(np.int8),
        eval_stage=rng.choice([1, 2, 3, 4], n).astype(np.int8),
        is_short_flow=rng.randint(0, 2, n).astype(np.int8),
        split_code=np.zeros(n, np.int8),
        dataset_code=rng.randint(0, 4, n).astype(np.int16),
        subtype_code=rng.randint(0, 6, n).astype(np.int16),
        flow_snap_weight=np.full(n, 0.25, np.float32),
        flow_uid_hash=np.repeat(np.arange(nflow), 5).astype(np.uint64),
        datasets=["ds_a", "ds_b", "og_modern_cia", "ds_d"],
        subtypes=["modern_atk_dns_tunnel_exfil", "modern_benign_dns_cdn",
                  "modern_atk_bulk_tls_exfil", "modern_benign_chunked",
                  "modern_atk_fast_portscan", "modern_atk_stealth_portscan"],
        splits=["train", "cal", "golden_benign", "test"])
    view = EV.typed_view(corpus)
    t05 = rng.randint(-2000, 2000, n)
    mtd = rng.randint(-100, 100, n)
    t1c = rng.choice([0, 1, 2], n).astype(np.int8)
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    t0 = _time.perf_counter()
    # end-to-end cascade (vectorized) + metrics
    c = EB.flow_cascade_vec(view["uid"], view["y"], view["fam"],
                            view["stage"], t05, 0, t1c, mtd)
    met = EB.cascade_metrics_vec(c)
    # stage scorecards (2 representative models)
    for lo, hi in ((1, 2), (3, 4)):
        mask = (view["stage"] >= lo) & (view["stage"] <= hi)
        EV.metrics(view["y"][mask], t05[mask])
        EV.metrics(view["y"][mask], mtd[mask])
    # within-dataset masks
    assert EV.dataset_mask(view, "og_modern_cia").sum() > 0
    assert EV.sub_mask_prefix(view, "modern_atk_dns").sum() > 0
    # train a compact model set on a 5k subsample and run hard negatives + EoT
    idx = rng.choice(n, 5000, replace=False)
    xs, ys = view["X"][idx], view["y"][idx]
    ps = rng.rand(len(idx))
    m05 = S.tier05_model(xs, ps, xs[:2000], ys[:2000])
    m1 = S.tier1_model(xs, ps, ys, xs[:2000], ys[:2000], eps_frac=0.05)
    experts, w = S.candidate_a(xs, ps, adv_distill=True, adv_max_rows=500)
    models = {"tier0_5": m05, "tier1_eps05": m1,
              "expert_0": experts[0], "expert_1": experts[1],
              "expert_2": experts[2],
              "tiny_mlp_int8": S.TinyMLP(epochs=30).fit(xs, ps).quantize(),
              "vanilla": S.vanilla_model(xs, ps),
              "advtrain": S.advtrain_model(xs, ps, EV.augment),
              "static_gbdt": S.static_gbdt(xs, ps)}
    scores = {"og_v2_gbdt_mtd": mtd, "tier0_5": t05}
    sc = EB.modern_scorecard(view, scores, models)
    assert "populated_scenarios" in sc
    salt = EB.eot_salt_aware(models, view, view, n_ben=100, n_atk=100)
    for b in ("B2", "B4"):
        mt = salt[b]["models"]["og_v2_gbdt_mtd"]
        for k in ("salt_unaware", "salt_known"):
            assert mt[k]["roc_auc_adv"] is not None
            assert mt[k]["det_rate_adv_at_thr"] is not None
            assert mt[k]["threshold_cal_1p5"] is not None
        assert salt[b]["models"]["og_v2_nomtd"]["roc_auc_adv"] is not None
    # public LODO fold structure with quarantine (training skipped for speed)
    yb = {}
    for code in np.unique(view["did"]):
        name = view["dataset_names"][int(code)]
        if name == HH.MODERN_DATASET_ID:
            continue
        mask = view["did"] == code
        yb[name] = {"y_bin": {str(int(k)): int(v) for k, v in
                             zip(*np.unique(view["y"][mask], return_counts=True))}}
    folds = HH.lodo_folds(yb)
    assert all("og_modern_cia" not in f["lodo_test"] + f["lodo_train"]
               for f in folds)
    dt = _time.perf_counter() - t0
    rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    delta_mb = max(0, rss1 - rss0) / 1024.0
    assert met["flows"] == nflow
    assert dt < 25.0, "full pipeline on 500k rows took %.2f s" % dt
    assert delta_mb < 1500, "delta RSS %.1f MB" % delta_mb
    print("  [typed pipeline] 500k rows: %.2f s, delta RSS %.1f MB"
          % (dt, delta_mb))


def case_calibrate_tau(tmp):
    rng = np.random.RandomState(0)
    ben = rng.randint(-100, 100, 2000)
    ones = np.ones(2000, dtype=bool)
    thr, fpr = S.calibrate_tau(ben, ones, 0.015)
    assert fpr is not None and fpr <= 0.015
    assert float(np.mean(ben > thr)) <= 0.015
    thr2, _ = S.calibrate_tau(ben, ones, 0.05)
    assert thr2 <= thr
    # float scores keep the float grid: threshold stays inside the score
    # range and realizes an FPR near (not degenerate far below) the target
    fl = np.array([1.2, 1.5, 1.7])
    thr_f, fpr_f = S.calibrate_tau(fl, np.ones(3, dtype=bool), 0.5)
    assert fpr_f is not None and fpr_f <= 0.5, fpr_f
    assert fpr_f == round(float(np.mean(fl > thr_f)), 6), (thr_f, fpr_f)
    assert 1.2 <= thr_f <= 1.7, thr_f
    assert 0.2 <= fpr_f <= 0.5, (thr_f, fpr_f)
    # float scores in (0, 1) must not be forced onto the integer grid
    fl2 = np.array([0.2, 0.4, 0.6, 0.8])
    thr2_f, fpr2_f = S.calibrate_tau(fl2, np.ones(4, dtype=bool), 0.5)
    assert 0.2 <= thr2_f <= 0.8, thr2_f
    assert fpr2_f == round(float(np.mean(fl2 > thr2_f)), 6), (thr2_f, fpr2_f)
    assert 0 < fpr2_f <= 0.5, (thr2_f, fpr2_f)


def case_smooth_quantile(tmp):
    """smooth_quantile: linear interpolation, int floor, float preserved."""
    fl = np.array([30.0, 0.0, 20.0, 10.0])  # unsorted: sorted internally
    assert abs(S.smooth_quantile(fl, 0.5) - 15.0) < 1e-12
    assert abs(S.smooth_quantile(fl, 0.25) - 7.5) < 1e-12
    # no tie snap: neighbours straddling a tie block land in the gap
    # below it (pos 1.5 between 0 and 50), both inside it give its value
    assert S.smooth_quantile(np.array([0, 0, 50, 50]), 0.5) == 25
    assert S.smooth_quantile(np.array([0, 0, 50, 50]), 0.75) == 50
    # integer grids floor the interpolated value (not truncation/ceil):
    # pos 2.4 -> 2.4 -> 2; negative pos 0.5 -> -2.5 -> -3
    v = S.smooth_quantile(np.array([0, 1, 2, 3]), 0.8)
    assert v == 2 and isinstance(v, int), v
    neg = S.smooth_quantile(np.array([-3, -2]), 0.5)
    assert neg == -3 and isinstance(neg, int), neg
    # float grids preserve the interpolated value unchanged
    fv = S.smooth_quantile(np.array([0.0, 1.0, 2.0, 3.0]), 0.8)
    assert abs(fv - 2.4) < 1e-12 and isinstance(fv, float), fv
    # endpoints and the empty cohort
    assert S.smooth_quantile(np.array([5, 9]), 0.0) == 5
    assert S.smooth_quantile(np.array([5, 9]), 1.0) == 9
    assert S.smooth_quantile(np.array([]), 0.5) is None


def case_calibrate_guarded(tmp):
    """Branch semantics: max-rule (Tier-2) floors, min_smooth (Tier-0.5) caps."""
    from scripts.v2_rescore_frozen_phase2 import calibrate_guarded

    clean = np.arange(0, 10000, dtype=np.int64)
    clean_mask = np.ones(len(clean), dtype=bool)
    # modern benign tie block: 30 rows at 50, rest at 0 -> a raw np.quantile
    # (interpolating inside the 50 block or below it) is unsafe; the
    # tie-safe guard must keep its own realized FPR <= 1 - guard_q.
    modern = np.zeros(1000, dtype=np.int64)
    modern[:30] = 50
    modern_mask = np.ones(len(modern), dtype=bool)
    s = np.concatenate([clean, modern])
    cm = np.concatenate([clean_mask, np.zeros(len(modern), bool)])
    mm = np.concatenate([np.zeros(len(clean), bool), modern_mask])
    # Guard floor 50 is far below tau_clean 9849 (tie-safe index fallback:
    # 150 of 10000 clean rows above tau). The max rule keeps the clean
    # threshold and never lowers it to the guard (no min rule).
    g = calibrate_guarded(s, cm, mm, target=0.015, guard_q=0.985)
    assert g["guard_active"] is False, g
    assert g["tau"] == g["tau_clean"] == 9849, g
    assert g["guard_floor"] == 50, g
    assert g["guard_fpr_at_guard"] <= 1.0 - 0.985 + 1e-12, g
    real_modern = float(np.mean(s[mm] > g["tau"]))
    real_clean = float(np.mean(s[cm] > g["tau"]))
    assert g["modern_fpr_at_tau"] == round(real_modern, 6), g
    assert g["clean_fpr_at_tau"] == round(real_clean, 6), g
    assert g["clean_fpr_at_tau"] <= 0.015, g
    assert "target_fpr_scope" in g and "guard_floor" in g["target_fpr_scope"]
    assert "unguarded" not in g["target_fpr_scope"]
    assert g["n_clean_benign"] == len(clean) and g["n_modern_benign"] == 1000
    # Active guard: a modern cohort above the clean threshold raises tau,
    # keeping the clean FPR below target and the modern FPR <= 1-guard_q.
    modern_hi = np.full(len(modern), 50000, dtype=np.int64)
    s_hi = np.concatenate([clean, modern_hi])
    g_hi = calibrate_guarded(s_hi, cm, mm, target=0.015, guard_q=0.985)
    assert g_hi["guard_active"] is True, g_hi
    assert g_hi["tau"] == g_hi["guard_floor"], g_hi
    assert g_hi["tau"] > g_hi["tau_clean"], g_hi
    assert g_hi["clean_fpr_at_tau"] <= 0.015, g_hi
    assert g_hi["guard_fpr_at_guard"] <= 1.0 - 0.985 + 1e-12, g_hi
    # no modern cohort: the guard is off and tau is the clean component
    g2 = calibrate_guarded(s, cm, np.zeros(len(s), bool), target=0.015)
    assert g2["guard_active"] is False and g2["guard_floor"] is None, g2
    assert g2["tau"] == g2["tau_clean"], g2
    # float scores keep their own grid (both inactive and active guard)
    fs = np.array([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8,
                   0.9, 1.0, 0.1, 0.2, 0.3, 0.4])
    fcm = np.array([1] * 10 + [0] * 4, dtype=bool)
    fmm = ~fcm
    fg = calibrate_guarded(fs, fcm, fmm, target=0.25, guard_q=0.75)
    assert fg["guard_active"] is False, fg
    assert fg["tau"] == 0.8, fg
    assert isinstance(fg["tau"], (float, np.floating)), fg
    assert fg["clean_fpr_at_tau"] <= 0.25, fg
    fs_hi = np.array([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8,
                      0.9, 1.0, 10.0, 11.0, 12.0, 13.0])
    fg_hi = calibrate_guarded(fs_hi, fcm, fmm, target=0.25, guard_q=0.75)
    assert fg_hi["guard_active"] is True, fg_hi
    assert fg_hi["tau"] == 12.25, fg_hi
    assert isinstance(fg_hi["tau"], (float, np.floating)), fg_hi
    assert fg_hi["clean_fpr_at_tau"] <= 0.25, fg_hi
    # --- min_smooth branch (Tier-0.5 only): tau = min(tau_clean_tie_safe,
    # guard_floor_smooth); the smooth guard can only LOWER tau, so the
    # realized clean FPR at tau may exceed target when it is active.
    assert fg["guard_rule"] == "max" and fg_hi["guard_rule"] == "max", fg
    # int/tie: the same modern tie block that floors at 50 under the max
    # rule caps tau_05 at the smooth 50 under min_smooth (both neighbours
    # inside the block), far below the tie-safe tau_clean 9849
    gi = calibrate_guarded(s, cm, mm, target=0.015, guard_q=0.985,
                           guard_rule="min_smooth")
    assert gi["guard_rule"] == "min_smooth", gi
    assert gi["guard_method"] == "smooth_quantile (min_smooth, Tier-0.5 only)", gi
    assert gi["tau_clean"] == 9849 and gi["guard_floor"] == 50, gi
    assert gi["tau"] == min(gi["tau_clean"], gi["guard_floor"]) == 50, gi
    assert isinstance(gi["tau"], int), gi
    assert gi["guard_active"] is True, gi
    assert gi["clean_fpr_at_tau"] == round(float(np.mean(s[cm] > gi["tau"])),
                                           6) == 0.9949, gi
    assert gi["clean_fpr_at_tau"] > 0.015, gi  # recorded verbatim, not bounded
    assert gi["modern_fpr_at_tau"] == 0.0 and gi["guard_fpr_at_guard"] == 0.0, gi
    # int, guard above tau_clean: min keeps tau_clean, guard inactive
    gi_hi = calibrate_guarded(s_hi, cm, mm, target=0.015, guard_q=0.985,
                              guard_rule="min_smooth")
    assert gi_hi["guard_floor"] == 50000 and gi_hi["tau"] == 9849, gi_hi
    assert gi_hi["guard_active"] is False, gi_hi
    assert gi_hi["clean_fpr_at_tau"] <= 0.015, gi_hi
    assert gi_hi["modern_fpr_at_tau"] == 1.0, gi_hi
    assert gi_hi["guard_fpr_at_guard"] == 0.0, gi_hi
    # no modern cohort under min_smooth: guard off, tau is tau_clean
    g2_min = calibrate_guarded(s, cm, np.zeros(len(s), bool), target=0.015,
                               guard_rule="min_smooth")
    assert g2_min["guard_active"] is False and g2_min["guard_floor"] is None, g2_min
    assert g2_min["tau"] == g2_min["tau_clean"] == 9849, g2_min
    # float, guard below tau_clean: smooth interpolation lowers tau and
    # the float grid is preserved (0.325, not floored/snapped)
    fg_min = calibrate_guarded(fs, fcm, fmm, target=0.25, guard_q=0.75,
                               guard_rule="min_smooth")
    assert fg_min["tau_clean"] == 0.8, fg_min
    assert abs(fg_min["guard_floor"] - 0.325) < 1e-12, fg_min
    assert abs(fg_min["tau"] - 0.325) < 1e-12, fg_min
    assert isinstance(fg_min["tau"], (float, np.floating)), fg_min
    assert fg_min["guard_active"] is True, fg_min
    assert fg_min["clean_fpr_at_tau"] == 0.7 > 0.25, fg_min
    assert fg_min["modern_fpr_at_tau"] == 0.25, fg_min
    assert fg_min["guard_fpr_at_guard"] == 0.25, fg_min
    # float, guard above tau_clean: min keeps the float tau_clean 0.8
    fg_min_hi = calibrate_guarded(fs_hi, fcm, fmm, target=0.25, guard_q=0.75,
                                  guard_rule="min_smooth")
    assert fg_min_hi["guard_floor"] == 12.25, fg_min_hi
    assert fg_min_hi["tau"] == 0.8, fg_min_hi
    assert isinstance(fg_min_hi["tau"], (float, np.floating)), fg_min_hi
    assert fg_min_hi["guard_active"] is False, fg_min_hi
    assert fg_min_hi["clean_fpr_at_tau"] <= 0.25, fg_min_hi
    assert fg_min_hi["modern_fpr_at_tau"] == 1.0, fg_min_hi
    assert fg_min_hi["guard_fpr_at_guard"] == 0.25, fg_min_hi
    # unknown rules are rejected, never silently treated as a branch
    try:
        calibrate_guarded(s, cm, mm, guard_rule="bogus")
    except ValueError:
        pass
    else:
        raise AssertionError("guard_rule='bogus' not rejected")


def case_tier1_holdout_metrics(tmp):
    """Test-split Tier-1 rates are measured, not the spec echo."""
    from scripts.v2_rescore_frozen_phase2 import (
        legacy_placeholders, tier1_holdout_metrics)

    y = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    stage = np.array([3, 3, 3, 4, 3, 3, 4, 4])
    code = np.array([1, 0, 2, 0, 1, 0, 2, 0])
    m = tier1_holdout_metrics({"y": y, "stage": stage}, code)
    assert m["n_rows"] == 8 and m["n_benign"] == 4 and m["n_attack"] == 4
    assert m["n_clear_benign_benign"] == 1
    assert m["n_clear_benign_attack"] == 1
    assert m["n_clear_attack_benign"] == 1
    assert m["offload_benign"] == 0.25, m
    assert m["attack_escape"] == 0.25, m
    assert m["clear_attack_benign_fpr"] == 0.25, m
    assert m["clear_attack_tpr"] == 0.25, m
    s3 = m["by_stage"]["3"]
    assert s3["n_rows"] == 5 and s3["n_benign"] == 3 and s3["n_attack"] == 2
    assert s3["offload_benign"] == round(1 / 3, 6), s3
    assert s3["attack_escape"] == 0.5, s3
    assert m["gate1_criteria_on_test_split"] == {
        "offload_gt_0.15": True, "attack_escape_le_0.025": False}, m
    # Gate-1 eligible stage-3/4 cohort + explicit all-stage honesty block
    assert m["gate1_eligible_stage34"]["n_rows"] == 8, m
    assert m["gate1_criteria_eligible_stage34"] == {
        "offload_gt_0.15": True, "attack_escape_le_0.025": False}, m
    assert m["all_stage_benign_share"]["offload_benign_all_stage"] == 0.25
    assert m["all_stage_benign_share"]["all_stage_benign_share_pct"] == 25.0
    # With stage-1/2 rows present the all-stage share is diluted while the
    # eligible stage-3/4 share is unchanged (Gate 1 reads the latter).
    y2 = np.array([0, 0, 0, 0, 0, 0, 1, 1, 1, 1])
    st2 = np.array([1, 1, 3, 3, 4, 4, 1, 3, 3, 4])
    c2 = np.array([0, 0, 1, 0, 2, 0, 0, 1, 0, 2])
    m2 = tier1_holdout_metrics({"y": y2, "stage": st2}, c2)
    assert m2["n_benign"] == 6 and m2["offload_benign"] == round(1 / 6, 6)
    assert m2["gate1_eligible_stage34"]["n_benign"] == 4
    assert m2["gate1_eligible_stage34"]["offload_benign"] == 0.25
    assert m2["gate1_eligible_stage34"]["clear_attack_benign_fpr"] == 0.25
    assert m2["all_stage_benign_share"]["n_benign"] == 6
    assert m2["gate1_eligible_stage34"]["n_attack"] == 3
    assert m2["gate1_eligible_stage34"]["attack_escape"] == round(1 / 3, 6)
    assert m2["gate1_criteria_eligible_stage34"] == {
        "offload_gt_0.15": True, "attack_escape_le_0.025": False}, m2
    assert m2["gate1_criteria_on_test_split"] == {
        "offload_gt_0.15": True, "attack_escape_le_0.025": False}, m2
    leg = legacy_placeholders()
    assert leg["tau_05"] == 512 and leg["tau_2"] == 256
    assert leg["tau_2_mlp"] == 64, leg
    assert leg["og_v2_ctl_uses_legacy_default_tau"] is False, leg
    assert leg["og_v2_ctl_uses_exported_tau"] is True, leg
    # honesty bullets are generated per model source (no-spec branch too)
    from scripts.v2_rescore_frozen_phase2 import honesty_spec_sources
    h00 = honesty_spec_sources(False, False, "specs.json")
    assert h00["tier05_threshold_source"] == "recalibrated"
    assert h00["tier1_views_source"] == "recalibrated"
    assert len(h00["unverified_bullets"]) == 2
    assert all("is the exported spec value" not in b and
               "are the exported spec values" not in b
               for b in h00["unverified_bullets"])
    assert all("recalibrated" in b or "replayed" in b
               for b in h00["unverified_bullets"])
    h11 = honesty_spec_sources(True, True, "specs.json")
    assert h11["tier05_threshold_source"] == "spec"
    assert h11["tier1_views_source"] == "spec"
    assert all("exported spec value" in b
               for b in h11["unverified_bullets"])
    h10 = honesty_spec_sources(True, False, "specs.json")
    assert h10["tier05_threshold_source"] == "spec"
    assert h10["tier1_views_source"] == "recalibrated"
    assert "exported spec value" in h10["unverified_bullets"][0]
    assert "replayed" in h10["unverified_bullets"][1]


def case_tier1_zero_benign_collision(tmp):
    """CLEAR_ATTACK leaf colliding with either benign cohort -> ESCALATE."""
    class _LeafDT:
        def apply(self, X):
            return np.asarray(X)[:, 0].astype(np.int64)

    dt = _LeafDT()
    Xtr = np.zeros((900, 30), dtype=np.int64)
    Xtr[100:, 0] = 1
    ytr = np.zeros(900, dtype=np.int64)
    ytr[100:] = 1  # leaf 1: 800 attacks, 0 benign -> CLEAR_ATTACK candidate

    def _cal(extra_leaf1=()):
        rows = [[0] * 30 for _ in range(100)]  # clean benign in leaf 0
        ys = [0] * 100
        for lf, yv in extra_leaf1:
            r = [0] * 30
            r[0] = lf
            rows.append(r)
            ys.append(yv)
        # clean attack rows in leaf 1 (escape budget still applies)
        for _ in range(10):
            r = [0] * 30
            r[0] = 1
            rows.append(r)
            ys.append(1)
        return np.asarray(rows, dtype=np.int64), np.asarray(ys, np.int64)

    Xc, yc = _cal()
    # baseline: no benign collision in either cohort -> CLEAR_ATTACK kept
    ev = S._tier1_eval(dt, Xtr, ytr, Xc, yc, 0.05, 0)
    assert ev["leaf_class"][1] == "CLEAR_ATTACK", ev
    assert ev["n_clear_attack_leaves_before"] == 1
    assert ev["n_clear_attack_leaves_after"] == 1
    assert ev["n_clear_attack_leaves_demoted"] == 0
    assert ev["ca_fpr"] == 0.0 and ev["ca_fpr_modern_benign"] is None
    assert ev["n_clean_public_cal_benign"] == 100
    assert ev["n_modern_cal_benign"] == 0

    # modern benign collision: one modern cal benign row lands in leaf 1
    Xc_m, yc_m = _cal(extra_leaf1=[(1, 0)])
    mod_m = np.zeros(len(yc_m), dtype=bool)
    mod_m[-11] = True  # the extra leaf-1 benign row
    ev_m = S._tier1_eval(dt, Xtr, ytr, Xc_m, yc_m, 0.05, 0,
                         modern_cal_benign=mod_m)
    assert ev_m["leaf_class"][1] == "ESCALATE", ev_m
    assert ev_m["n_clear_attack_leaves_before"] == 1
    assert ev_m["n_clear_attack_leaves_after"] == 0
    assert ev_m["n_clear_attack_leaves_demoted"] == 1
    assert ev_m["clear_attack_modern_benign_collision_rows"] == 1
    assert ev_m["clear_attack_clean_benign_collision_rows"] == 0
    assert ev_m["clear_attack_benign_collision_rows"] == 1
    assert ev_m["ca_fpr_modern_benign"] == 0.0
    assert ev_m["n_modern_cal_benign"] == 1
    assert ev_m["n_clean_public_cal_benign"] == 100

    # clean benign collision alone also demotes leaf 1
    Xc_c, yc_c = _cal(extra_leaf1=[(1, 0)])
    ev_c = S._tier1_eval(dt, Xtr, ytr, Xc_c, yc_c, 0.05, 0)
    assert ev_c["leaf_class"][1] == "ESCALATE", ev_c
    assert ev_c["n_clear_attack_leaves_demoted"] == 1
    assert ev_c["clear_attack_clean_benign_collision_rows"] == 1
    assert ev_c["clear_attack_modern_benign_collision_rows"] == 0

    # extra clean-public benign rows (e.g. stage-1/2 snapshots) count as
    # collision evidence only: they demote CLEAR_ATTACK without entering the
    # admission cohort (n_clean_public_cal_benign, offload, escape).
    extra = np.zeros((3, 30), dtype=np.int64)
    extra[:, 0] = 1  # three clean-public benign rows land in leaf 1
    ev_x = S._tier1_eval(dt, Xtr, ytr, Xc, yc, 0.05, 0,
                         extra_clean_benign_X=extra)
    assert ev_x["leaf_class"][1] == "ESCALATE", ev_x
    assert ev_x["n_clear_attack_leaves_demoted"] == 1
    assert ev_x["clear_attack_clean_benign_collision_rows"] == 3
    assert ev_x["clear_attack_modern_benign_collision_rows"] == 0
    assert ev_x["n_clean_public_cal_benign"] == 100
    assert ev_x["n_extra_clean_public_benign_collision_rows"] == 3
    assert ev_x["n_clean_public_benign_collision_cal"] == 103
    assert ev_x["offload"] == ev["offload"] and ev_x["escape"] == ev["escape"]
    assert ev_x["leaf_stats"][1]["n_benign_cal"] == 0
    assert ev_x["leaf_stats"][1]["n_extra_clean_benign_collision_cal"] == 3
    assert ev_x["leaf_stats"][1]["n_clean_benign_collision_cal"] == 3
    assert ev_x["leaf_stats"][1]["clean_benign_collision"] is True

    # mask length mismatch is rejected, not silently broadcast
    bad = np.zeros(len(yc_m) - 1, dtype=bool)
    try:
        S._tier1_eval(dt, Xtr, ytr, Xc_m, yc_m, 0.05, 0,
                      modern_cal_benign=bad)
    except ValueError:
        pass
    else:
        raise AssertionError("mask length mismatch not rejected")


def case_export_threshold_agreement(tmp):
    """export_models emits one operating point for header and specs."""
    class _StubModel:
        def __init__(self, threshold, kind="gbdt", n_trees=1, n_layers=0):
            self.threshold = threshold
            self.kind = kind
            self.trees = [None] * n_trees
            self.layers = [None] * n_layers

        def bin_bytes(self):
            return b"\x01\x02\x03"

        def spec(self):
            return {"name": "stub_%s" % self.kind, "kind": self.kind,
                    "threshold": self.threshold, "n_layers": len(self.layers),
                    "n_trees": len(self.trees)}

    names = ("tier0_5", "tier1_eps0", "tier1_eps05", "expert_0",
             "expert_1", "expert_2", "tiny_mlp_int8", "vanilla",
             "advtrain", "static_gbdt")
    th = {"tau_05": -2965, "tau_2_gbdt": -5971, "tau_2_mlp": 117}

    def make_models():
        return {n: _StubModel(th["tau_2_mlp"] if n == "tiny_mlp_int8"
                              else th["tau_05"], kind=("mlp" if n ==
                                                       "tiny_mlp_int8"
                                                       else "gbdt"),
                              n_layers=(2 if n == "tiny_mlp_int8" else 0))
                for n in names}

    out = Path(tmp) / "exp"
    hp = Path(tmp) / "hdr" / "og_models_v2_exported.h"
    exported = EV.export_models(make_models(), str(out), th,
                                header_path=str(hp))
    assert exported["header"] == str(hp) and hp.is_file()
    assert not (out / "og_models_v2_exported.h").exists()
    text = hp.read_text(encoding="utf-8")
    import re
    macros = {k: int(v) for k, v in re.findall(
        r"#define\s+(OG_EXPORTED_TAU_\w+)\s+(-?\d+)", text)}
    assert macros == {"OG_EXPORTED_TAU_05": th["tau_05"],
                      "OG_EXPORTED_TAU_2_GBDT": th["tau_2_gbdt"],
                      "OG_EXPORTED_TAU_2_MLP": th["tau_2_mlp"]}, macros
    specs = json.loads((out / "og_models_v2_specs.json").read_text(
        encoding="utf-8"))
    by_kind = {s["kind"]: s for s in specs["models"]}
    assert by_kind["mlp"]["threshold"] == th["tau_2_mlp"], by_kind["mlp"]
    # default header path = inside export dir
    out2 = Path(tmp) / "exp2"
    ev2 = EV.export_models(make_models(), str(out2), th)
    assert ev2["header"] == str(out2 / "og_models_v2_exported.h")
    assert (out2 / "og_models_v2_exported.h").is_file()
    # a model threshold that contradicts the header macros must not export
    for bad, tag in ((("tau_05", 123), "tier0_5"),
                     (("tau_2_mlp", -5), "tiny_mlp_int8")):
        m = make_models()
        m[tag].threshold = bad[1]
        try:
            EV.export_models(m, str(Path(tmp) / ("bad_" + tag)), th)
        except AssertionError:
            pass
        else:
            raise AssertionError("export_models accepted mismatched %s" % tag)


def case_phase2_parity_skip_exit(tmp):
    """No C parity maps to exit 2 unless --allow-no-parity (then 0)."""
    import scripts.v2_run_phase2_local as R2

    shards = Path(tmp) / "shards"
    shards.mkdir()
    (shards / "dummy.parquet").write_bytes(b"")
    out = Path(tmp) / "out"

    def fake_run(*args, **kwargs):
        return {"pillar6_eot_and_parity": {"parity": {"skipped": "not built"}},
                "rows_total": 0}

    real = R2.EV.run
    R2.EV.run = fake_run
    try:
        rc_skip = R2.main(["--shards-dir", str(shards),
                           "--out-dir", str(out)])
        rc_ok = R2.main(["--shards-dir", str(shards),
                         "--out-dir", str(out), "--allow-no-parity"])
    finally:
        R2.EV.run = real
    assert rc_skip == 2, rc_skip
    assert rc_ok == 0, rc_ok


def _cohort_view(seed=0):
    """Cal view mixing clean public rows with a benign modern cohort."""
    from control_plane.v2 import dataset_hygiene as HH
    from control_plane.v2.distill import data_loader as DL

    rng = np.random.RandomState(seed)
    n_clean, n_modern = 240, 60
    n = n_clean + n_modern
    did = np.zeros(n, dtype=np.int16)
    did[n_clean:] = 1
    stage = np.tile(np.array([1, 2, 3, 4], dtype=np.int8), n // 4 + 1)[:n]
    y = np.zeros(n, dtype=np.int8)
    y[:n_clean] = (rng.rand(n_clean) < 0.4).astype(np.int8)
    fam = np.where(y == 1, rng.randint(1, 4, n), 0).astype(np.int8)
    X = rng.randint(0, 5000, (n, 30)).astype(np.int32)
    return EV.typed_view(DL.TypedCorpus(
        X=X, y_bin=y, y_family=fam, eval_stage=stage,
        is_short_flow=np.ones(n, np.int8), split_code=np.zeros(n, np.int8),
        dataset_code=did, subtype_code=np.zeros(n, np.int16),
        flow_snap_weight=np.ones(n, np.float32),
        flow_uid_hash=np.repeat(np.arange(n // 2), 2).astype(np.uint64),
        datasets=["public_cal", HH.MODERN_DATASET_ID],
        subtypes=["s"], splits=["train"],
        pkt_idx=np.tile(np.array([1, 6], dtype=np.int32), n // 2)))


def case_rescore_modern_exclusion(tmp):
    """Modern cal rows never enter the ben12/ben34 tau cohorts."""
    from control_plane.v2 import dataset_hygiene as HH
    from scripts.v2_rescore_frozen_phase2 import (
        calibrate_frozen, compute_table4)

    view = _cohort_view()
    X, y, stage = view["X"], view["y"], view["stage"]
    modern = EV.dataset_mask(view, HH.MODERN_DATASET_ID)
    assert modern.any() and (y[modern] == 0).all()
    clean = ~modern
    p = 0.1 + 0.8 * y.astype(np.float64)
    m05 = S.tier05_model(X[clean], p[clean], X, y)
    m1 = S.tier1_model(X[clean], p[clean], y[clean], X[clean], y[clean],
                       eps_frac=0.05, sweep=False)
    rng = np.random.RandomState(1)
    scores = {"tier0_5": S.predict_many(m05, X),
              "og_v2_gbdt_mtd": rng.randint(-100, 100, len(X)),
              "og_v2_nomtd": rng.randint(-100, 100, len(X)),
              "tiny_mlp_int8": rng.randint(-50, 50, len(X))}
    models = {"tier0_5": m05, "tier1_eps05": m1}
    table4 = compute_table4(view, view, scores, scores, models,
                            modern_cal=modern)
    cal = table4["headline_cascade"]["tau_2_calibration"]
    ben12 = (y == 0) & ~modern & np.isin(stage, (1, 2))
    ben34 = (y == 0) & ~modern & np.isin(stage, (3, 4))
    assert int(ben12.sum()) >= 20 and int(ben34.sum()) >= 20
    assert cal["n_cal_benign_stage12"] == int(ben12.sum()), cal
    assert cal["n_cal_benign_stage34"] == int(ben34.sum()), cal
    assert cal["n_cal_benign_excluded_modern"] == int((modern & (y == 0)).sum())
    assert cal["tau_2_guarded"]["og_v2_gbdt_mtd"]["n_clean_benign"] == \
        int(ben34.sum())
    # non-vacuous: the modern benign rows would land in both cohorts
    assert int(((y == 0) & np.isin(stage, (1, 2))).sum()) > int(ben12.sum())
    assert int(((y == 0) & np.isin(stage, (3, 4))).sum()) > int(ben34.sum())

    # calibrate_frozen: the same exclusion on the Tier-0.5 tau cohort
    tr = np.zeros(len(y), dtype=bool)
    tr[:len(y) // 2] = True
    ca = ~tr
    d = {"X": X, "y": y, "stage": stage, "fam": view["fam"]}
    cal_y, cal_stage = y[ca], stage[ca]
    mod_ca = modern[ca]
    exp12 = (cal_y == 0) & ~mod_ca & np.isin(cal_stage, (1, 2))
    assert int(exp12.sum()) >= 20, int(exp12.sum())
    assert int(((cal_y == 0) & np.isin(cal_stage, (1, 2))).sum()) > \
        int(exp12.sum())
    thr = calibrate_frozen(m05, m1, d, tr, ca, modern_cal=mod_ca)
    assert thr["threshold_source"] == "recalibrated", thr
    assert thr["n_cal_benign_stage12"] == int(exp12.sum()), thr
    assert m05.views["n_cal_benign"] == int(exp12.sum()), m05.views
    scores_ca = S.predict_many(m05, X[ca])
    exp_thr, _ = S.calibrate_tau(scores_ca, exp12, S.TARGET_FPR)
    # Phase 4B-3: the no-specs fallback routes tau_05 (Tier-0.5 recall
    # gate only) through the guarded min_smooth rule, so tau_05 = min(
    # tau_clean_tie_safe, smooth_quantile(modern cal benign, guard_q)) -
    # the smooth modern guard can only LOWER tau below tau_clean, never
    # raise it. Tier-2 heads keep the max-rule (see compute_table4).
    from scripts.v2_rescore_frozen_phase2 import (
        SHIPPED_GUARD_Q, SHIPPED_TARGET_FPR, calibrate_guarded)
    modern_ben_ca = (cal_y == 0) & mod_ca
    assert int(modern_ben_ca.sum()) > 0
    exp_g = calibrate_guarded(scores_ca, exp12, modern_ben_ca,
                              target=SHIPPED_TARGET_FPR,
                              guard_q=SHIPPED_GUARD_Q,
                              guard_rule="min_smooth")
    exp_smooth = S.smooth_quantile(scores_ca[modern_ben_ca],
                                   SHIPPED_GUARD_Q)
    exp_tau05 = min(exp_thr, exp_smooth)
    assert exp_g["tau_clean"] == exp_thr, exp_g
    assert exp_g["guard_floor"] == exp_smooth, exp_g
    assert thr["tau_05"] == exp_tau05 == exp_g["tau"], (thr, exp_g, exp_tau05)
    assert thr["tau_05"] <= exp_thr, (thr, exp_thr)
    assert m05.views["guard_floor"] == exp_smooth, m05.views
    assert m05.views["tau_clean"] == exp_thr, m05.views
    assert m05.views["guard_rule"] == "min_smooth", m05.views
    assert m05.views["guard_floor_method"] == exp_g["guard_method"], m05.views
    assert m05.views["guard_active"] == exp_g["guard_active"], m05.views


def case_problem_space_operator(tmp):
    from control_plane.v2.distill import eval_blocks as EB

    rng = np.random.RandomState(0)
    x = rng.randint(0, 1000, 30).astype(np.int64)
    x[2], x[3] = 10, 500
    a = S.problem_space_perturb(x, 0.15, 2, np.random.RandomState(1))
    b = EB.perturb(x, 0.15, 2, np.random.RandomState(1))
    assert np.array_equal(a, b), "AdvTrain and EoT must share one operator"
    assert a[2] <= a[1] <= a[3] and a[4] == a[3] - a[2]
    assert (a >= 0).all() and len(a) == 30


def case_modern_hn_mask_heldout(tmp):
    """The hard-negative mask never touches heldout_eval rows."""
    from control_plane.v2.distill import data_loader as DL

    n = 120
    split = np.zeros(n, dtype=np.int8)
    split[:20] = DL.SPLIT_TEST
    split[20:60] = DL.SPLIT_CAL
    y = np.zeros(n, dtype=np.int8)
    y[5:8] = 1     # heldout attack rows
    y[30:33] = 1   # cal attack rows
    sub_code = np.zeros(n, dtype=np.int16)
    sub_code[::3] = 0   # chunked upload (hard negative)
    sub_code[1::3] = 1  # CDN DNS (hard negative)
    sub_code[2::3] = 2  # http2 TLS (not a hard negative)
    view = EV.typed_view(DL.TypedCorpus(
        X=np.zeros((n, 30), dtype=np.int32), y_bin=y,
        y_family=np.zeros(n, dtype=np.int8), eval_stage=np.ones(n, np.int8),
        is_short_flow=np.ones(n, np.int8), split_code=split,
        dataset_code=np.zeros(n, np.int16), subtype_code=sub_code,
        flow_snap_weight=np.ones(n, np.float32),
        flow_uid_hash=np.arange(n, dtype=np.uint64),
        datasets=["og_modern_cia"],
        subtypes=["modern_benign_chunked_upload",
                  "modern_benign_dns_cdn_high_entropy",
                  "modern_benign_http2_tls"],
        splits=["train", "cal", "golden_benign", "test"]))
    hn = EV.modern_hard_negative_mask(view)
    ho = EV.modern_hard_negative_mask(view, heldout=True)
    is_hn_sub = np.isin(sub_code, (0, 1))
    assert hn.any() and ho.any()
    assert (hn == ((split != DL.SPLIT_TEST) & (y == 0) & is_hn_sub)).all()
    assert (ho == ((split == DL.SPLIT_TEST) & (y == 0) & is_hn_sub)).all()
    assert not (hn & ho).any(), "train_pool and heldout_eval masks overlap"
    assert not (hn & (split == DL.SPLIT_TEST)).any(), "heldout leaked into HN"


def case_tier05_hard_neg_cal(tmp):
    """hard_neg_cal widens ONLY the tau calibration set."""
    rng = np.random.RandomState(0)
    n_tr, n_ca = 300, 400
    Xtr = rng.randint(0, 5000, (n_tr, 30)).astype(np.int64)
    Xca = rng.randint(0, 5000, (n_ca, 30)).astype(np.int64)
    p_tr = rng.rand(n_tr)
    yca = (rng.rand(n_ca) < 0.4).astype(np.int64)
    stage_ca = rng.choice([1, 2, 3, 4], n_ca).astype(np.int8)
    hn_ca = np.zeros(n_ca, dtype=bool)
    cand = np.where((yca == 0) & (stage_ca >= 3))[0][:12]
    assert len(cand) >= 5
    hn_ca[cand] = True
    base = S.tier05_model(Xtr, p_tr, Xca, yca, stage_cal=stage_ca)
    patched = S.tier05_model(Xtr, p_tr, Xca, yca, stage_cal=stage_ca,
                             hard_neg_cal=hn_ca)
    # cal-only: identical fitted trees, only calibration changed
    assert patched.trees == base.trees
    exp_base = int(((yca == 0) & np.isin(stage_ca, (1, 2))).sum())
    exp_patched = int(((yca == 0) & (np.isin(stage_ca, (1, 2))
                                    | hn_ca)).sum())
    assert base.views["n_cal_benign"] == exp_base
    assert patched.views["n_cal_benign"] == exp_patched
    assert exp_patched == exp_base + len(cand)
    scores = S.predict_many(patched, Xca)
    thr, _ = S.calibrate_tau(
        scores, (yca == 0) & (np.isin(stage_ca, (1, 2)) | hn_ca),
        S.TARGET_FPR)
    assert patched.threshold == thr
    assert patched.views["hard_neg_upweight"][
        "n_cal_hard_neg_rows"] == len(cand)


def case_specs_attach_threshold_source(tmp):
    """write_specs -> read_bin -> attach_specs makes calibrate report spec."""
    from scripts.v2_rescore_frozen_phase2 import (
        attach_specs, calibrate_frozen, read_bin)

    X, y, p = _data()
    m05 = S.tier05_model(X[:400], p[:400], X[400:], y[400:])
    bin_path = Path(tmp) / "tier0_5.bin"
    E.write_bin(bin_path, m05)
    specs_path = Path(tmp) / "og_models_v2_specs.json"
    E.write_specs(specs_path, [m05])
    frozen = read_bin(bin_path)
    assert frozen.views is None and frozen.threshold == 0
    att = attach_specs({"tier0_5": frozen}, specs_path)
    assert att["found"] and att["attached"], att
    assert frozen.views["tau_05"] == frozen.threshold
    m1 = S.tier1_model(X[:400], p[:400], y[:400], X[400:], y[400:],
                       eps_frac=0.05)
    d = {"X": X, "y": y, "stage": np.ones(len(y), dtype=np.int8),
         "fam": np.zeros(len(y), dtype=np.int8)}
    tr = np.zeros(len(y), dtype=bool)
    tr[:400] = True
    ca = ~tr
    thr = calibrate_frozen(frozen, m1, d, tr, ca)
    assert thr["threshold_source"] == "spec", thr
    assert thr["tau_05"] == frozen.views["tau_05"], thr
    # no specs attached -> the deterministic recalibration fallback
    plain = read_bin(bin_path)
    fallback = calibrate_frozen(plain, m1, d, tr, ca)
    assert fallback["threshold_source"] == "recalibrated", fallback


def _synth_view(n=5000, seed=0):
    from control_plane.v2.distill import data_loader as DL

    rng = np.random.RandomState(seed)
    fam = rng.choice([0, 1, 2, 3], n).astype(np.int8)
    return EV.typed_view(DL.TypedCorpus(
        X=rng.randint(0, 1000, (n, 30)).astype(np.int32),
        y_bin=(fam > 0).astype(np.int8), y_family=fam,
        eval_stage=rng.choice([1, 2, 3, 4], n).astype(np.int8),
        is_short_flow=rng.randint(0, 2, n).astype(np.int8),
        split_code=np.zeros(n, np.int8), dataset_code=np.zeros(n, np.int16),
        subtype_code=np.zeros(n, np.int16),
        flow_snap_weight=np.ones(n, np.float32),
        flow_uid_hash=np.repeat(np.arange(n // 4), 4).astype(np.uint64),
        datasets=["ds"], subtypes=["s"], splits=["train"]))


def case_balanced_eot_sample(tmp):
    from control_plane.v2.distill import eval_blocks as EB

    view = _synth_view()
    tagged, meta = EB.balanced_eot_sample(view, view, n_ben=300, n_atk=300)
    sample = EB.eot_sample_arrays(view, view, tagged)
    assert meta["n_benign"] == 300 and meta["n_attack"] == 300
    assert len(np.unique(sample["y"])) == 2
    assert all(meta["attack_per_family"][k] > 0 for k in ("1", "2", "3"))


def _eot_view(n_ben, n_atk, seed=0):
    from control_plane.v2.distill import data_loader as DL

    rng = np.random.RandomState(seed)
    fam = np.array([0] * n_ben + [1, 2, 3] * n_atk, dtype=np.int8)
    n = len(fam)
    return EV.typed_view(DL.TypedCorpus(
        X=rng.randint(0, 1000, (n, 30)).astype(np.int32),
        y_bin=(fam > 0).astype(np.int8), y_family=fam,
        eval_stage=np.ones(n, np.int8), is_short_flow=np.ones(n, np.int8),
        split_code=np.zeros(n, np.int8), dataset_code=np.zeros(n, np.int16),
        subtype_code=np.zeros(n, np.int16),
        flow_snap_weight=np.ones(n, np.float32),
        flow_uid_hash=np.arange(n, dtype=np.uint64),
        datasets=["ds"], subtypes=["s"], splits=["train"]))


def case_eot_cal_fill(tmp):
    """Cal-fill indices are source-tagged and the filled rows are benign."""
    from control_plane.v2.distill import eval_blocks as EB

    dte = _eot_view(3, 2, seed=1)   # only 3 benign -> fill from dcal
    dcal = _eot_view(50, 1, seed=2)
    tagged, meta = EB.balanced_eot_sample(dcal, dte, n_ben=10, n_atk=6)
    sample = EB.eot_sample_arrays(dcal, dte, tagged)
    assert meta["benign_source"] == "test+cal_fill", meta
    assert meta["n_benign_from_test"] == 3, meta
    assert meta["n_benign_from_cal"] == 7, meta
    assert (sample["y"][:10] == 0).all(), "cal fill produced non-benign rows"
    assert (sample["y"][10:] == 1).all()
    for code, i in tagged:
        view = dte if code == EB.EOT_SRC_TEST else dcal
        assert 0 <= i < len(view["y"])


def case_modern_cohort_weights(tmp):
    """Scenario-normalized weighting hits the target share exactly."""
    n = 1000
    is_mod = np.zeros(n, dtype=bool)
    is_mod[:100] = True
    scen = np.zeros(n, dtype=np.int64)
    scen[:100] = np.repeat(np.arange(5), [40, 25, 15, 10, 10])
    base = np.ones(n)
    w = S.modern_cohort_weights(is_mod, scen, base=base, target_share=0.10)
    assert abs(w[is_mod].sum() / w.sum() - 0.10) < 1e-9
    totals = [w[is_mod & (scen == k)].sum() for k in range(5)]
    assert max(totals) - min(totals) < 1e-9, totals
    assert np.array_equal(w[~is_mod], base[~is_mod])
    # a chatty scenario gets less per row than a rare one
    assert w[is_mod & (scen == 0)].mean() < w[is_mod & (scen == 4)].mean()
    # clamped to the documented band
    w2 = S.modern_cohort_weights(is_mod, scen, base=base, target_share=0.9)
    assert abs(w2[is_mod].sum() / w2.sum() - 0.12) < 1e-9
    # no modern rows -> base unchanged
    w3 = S.modern_cohort_weights(np.zeros(n, dtype=bool), scen, base=base)
    assert np.array_equal(w3, base)


def case_modern_tau_exclusion(tmp):
    """The modern cohort never sets tau_05 (stage filter and fallback)."""
    rng = np.random.RandomState(0)
    n_tr, n_ca = 300, 400
    Xtr = rng.randint(0, 5000, (n_tr, 30)).astype(np.int64)
    Xca = rng.randint(0, 5000, (n_ca, 30)).astype(np.int64)
    p_tr = rng.rand(n_tr)
    yca = (rng.rand(n_ca) < 0.4).astype(np.int64)
    stage_ca = rng.choice([1, 2, 3, 4], n_ca).astype(np.int8)
    modern = np.zeros(n_ca, dtype=bool)
    modern[::4] = True
    m = S.tier05_model(Xtr, p_tr, Xca, yca, stage_cal=stage_ca,
                       modern_cal=modern)
    expected = (yca == 0) & np.isin(stage_ca, (1, 2)) & ~modern
    assert m.views["n_cal_benign"] == int(expected.sum())
    thr, _ = S.calibrate_tau(S.predict_many(m, Xca), expected, S.TARGET_FPR)
    assert m.threshold == thr
    assert m.views["modern_cohort_upweight"]["tau_cohort"] == \
        "clean_public_excluding_modern"
    # <20 fallback still excludes the modern cohort
    stage_deep = np.full(n_ca, 3, dtype=np.int8)
    stage_deep[:10] = 1
    m2 = S.tier05_model(Xtr, p_tr, Xca, yca, stage_cal=stage_deep,
                        modern_cal=modern)
    assert m2.views["cal_fallback_used"] is True
    assert m2.views["n_cal_benign"] == int(((yca == 0) & ~modern).sum())


def case_quantize_floor_matches_sklearn(tmp):
    """Exported integer thresholds use floor, matching sklearn's <=."""
    from sklearn.tree import DecisionTreeRegressor

    rng = np.random.RandomState(0)
    X = rng.randint(0, 50, (800, 6)).astype(np.int64)
    z = (X[:, 0] * 0.37 - X[:, 1] * 1.21 + X[:, 2] * 0.05
         + rng.rand(800) * 0.1)
    dt = DecisionTreeRegressor(max_depth=4, random_state=0).fit(X, z)
    nodes = S.quantize_tree(dt)
    for nd, th in zip(nodes, dt.tree_.threshold):
        if nd["feature"] >= 0:
            assert nd["threshold"] == int(np.floor(float(th))), (nd, th)

    def exported_leaf(x):
        i = 0
        while nodes[i]["feature"] >= 0:
            nd = nodes[i]
            i = (nd["left"] if x[nd["feature"]] <= nd["threshold"]
                 else nd["right"])
        return i

    ref = dt.apply(X)
    got = np.array([exported_leaf(x) for x in X])
    assert np.array_equal(got, ref), int((got != ref).sum())


def case_flow_cascade_strict_default(tmp):
    """The headline cascade is strict by default."""
    import inspect

    from control_plane.v2.distill import eval_blocks as EB

    assert inspect.signature(
        EB.flow_cascade).parameters["strict_tier2"].default is True
    assert inspect.signature(
        EB.flow_operating_curve).parameters["strict_tier2"].default is True


def case_operating_curve(tmp):
    from control_plane.v2.distill import eval_blocks as EB

    view = _synth_view(8000, seed=3)
    rng = np.random.RandomState(5)
    t05 = rng.randint(-2000, 2000, len(view["y"])).astype(np.int64)
    mtd = rng.randint(-100, 100, len(view["y"])).astype(np.int64)
    ps = 0.05 + 0.9 * view["y"].astype(np.float64)
    models = {"tier0_5": S.tier05_model(view["X"], ps, view["X"], view["y"]),
              "tier1_eps05": S.tier1_model(view["X"], ps, view["y"],
                                          view["X"], view["y"], eps_frac=0.05)}
    scores = {"tier0_5": t05, "og_v2_gbdt_mtd": mtd, "og_v2_nomtd": mtd,
              "tiny_mlp_int8": mtd}
    curve = EB.flow_operating_curve(view, view, scores, scores, models,
                                    targets=(0.015,))
    row = curve["target_1.5pct"]["models"]["og_v2_gbdt_mtd"]
    for k in ("recall", "f1", "short_flow_recall", "per_cia_family_recall",
              "overall_fpr", "clean_non_mawi_fpr", "decision_tiers"):
        assert k in row


def case_modern_split_routing(tmp):
    from control_plane.v2.distill import data_loader as DL

    out = Path(tmp) / "d"
    for role, rows in (("train_pool", 300), ("heldout_eval", 120)):
        w = parquet_io.ShardWriter(out, "og_modern_cia", role + ".pcap",
                                   chunk_rows=50)
        for i in range(rows):
            row = _row("og_modern_cia", i)
            row["flow_uid"] = "og_modern_cia:%s:%d" % (role, i // 2)
            w.write(row)
        w.close()
    c = DL.load_shards(sorted(str(p) for p in out.rglob("*.parquet")))
    assert set(np.unique(c.split_code.tolist())) <= {0, 1, 3}
    cache = {}
    held = [DL._uid_hash("og_modern_cia:heldout_eval:%d" % i, cache)
            for i in range(60)]
    pool = [DL._uid_hash("og_modern_cia:train_pool:%d" % i, cache)
            for i in range(150)]
    assert (c.split_code[np.isin(c.flow_uid_hash, held)] == 3).all()
    assert not np.isin(c.split_code[np.isin(c.flow_uid_hash, held)],
                       (0, 1)).any()
    pool_sc = c.split_code[np.isin(c.flow_uid_hash, pool)]
    assert set(np.unique(pool_sc).tolist()) <= {0, 1}
    assert abs(float(np.mean(pool_sc == 1)) - 0.2) < 0.12


CASES = {
    "teacher": case_teacher,
    "tier05": case_tier05,
    "calibrate_tau": case_calibrate_tau,
    "smooth_quantile": case_smooth_quantile,
    "calibrate_guarded": case_calibrate_guarded,
    "tier1_holdout_metrics": case_tier1_holdout_metrics,
    "tier1_zero_benign_collision": case_tier1_zero_benign_collision,
    "export_threshold_agreement": case_export_threshold_agreement,
    "phase2_parity_skip_exit": case_phase2_parity_skip_exit,
    "rescore_modern_exclusion": case_rescore_modern_exclusion,
    "problem_space_operator": case_problem_space_operator,
    "modern_hn_mask_heldout": case_modern_hn_mask_heldout,
    "tier05_hard_neg_cal": case_tier05_hard_neg_cal,
    "specs_attach_threshold_source": case_specs_attach_threshold_source,
    "balanced_eot_sample": case_balanced_eot_sample,
    "eot_cal_fill": case_eot_cal_fill,
    "modern_cohort_weights": case_modern_cohort_weights,
    "modern_tau_exclusion": case_modern_tau_exclusion,
    "quantize_floor": case_quantize_floor_matches_sklearn,
    "flow_cascade_strict_default": case_flow_cascade_strict_default,
    "operating_curve": case_operating_curve,
    "modern_split_routing": case_modern_split_routing,
    "tier1_multileaf": case_tier1_multileaf,
    "ilog2_q4": case_ilog2_q4,
    "data_loader": case_data_loader,
    "vectorized_cascade": case_vectorized_cascade,
    "typed_pipeline_static": case_typed_pipeline_static,
    "full_pipeline_500k": case_full_pipeline_500k,
    "candidate_a": case_candidate_a,
    "mlp_int8": case_mlp_int8,
    "parity_c": case_parity_c,
    "eot": case_eot,
    "kernel_metadata": case_kernel_metadata,
}


def main():
    passed, failed = [], []
    for name, fn in CASES.items():
        with tempfile.TemporaryDirectory(prefix="og_p2_%s_" % name) as tmp:
            try:
                fn(tmp)
                print("CASE %-16s PASS" % name)
                passed.append(name)
            except Exception as exc:  # noqa: BLE001 - report and continue
                print("CASE %-16s FAIL  %s: %s"
                      % (name, type(exc).__name__, exc))
                failed.append(name)
    print("SUMMARY: %d passed, %d failed" % (len(passed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
