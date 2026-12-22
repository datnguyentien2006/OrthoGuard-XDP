#!/usr/bin/env python3
"""Phase 3 BPF/kernel tests + always-run eval-consistency assertions.

pytest-compatible (functions named test_*), also runnable directly:
    python3 -B tests/v2/test_phase3_bpf.py

Kernel tests SKIP when their prerequisites are absent (no compiled v2 BPF
sources, no libbpf toolchain, no root/CAP_BPF, no live pinned deployment);
the eval-consistency assertions always run (no privileges needed):

  * tunnel_e2e >= tunnel_tier05 after the modern_scorecard fix,
  * the operating curve's short-flow decision is independent of the
    Tier-2 model under strict_tier2=True,
  * salt_unaware != NoMTD on a synthetic 3-expert fixture with a nonzero
    per-flow salt.
"""
import json
import os
import shutil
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

try:  # pytest is optional: the file also runs as a plain script
    import pytest
except ImportError:  # pragma: no cover - depends on the environment
    pytest = None


class SkipTest(Exception):
    """Skip marker used when pytest is not installed."""


def _skip(msg):
    if pytest is not None:
        pytest.skip(msg)
    raise SkipTest(msg)


def _require_root(why):
    """Skip unless root; os.geteuid is absent on Windows (skip there too)."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        _skip("os.geteuid unavailable on this platform (Windows)")
    if geteuid():
        _skip("requires root/CAP_BPF for %s" % why)


# --------------------------------------------------------------------------
# BPF compile / verifier / BPF_PROG_TEST_RUN / hot-swap (guarded)
# --------------------------------------------------------------------------
V2_BPF_DIR = REPO / "data_plane" / "v2"
V2_BPF_SOURCES = (sorted(V2_BPF_DIR.glob("*.bpf.c"))
                  if V2_BPF_DIR.is_dir() else [])
HARNESS = HERE / "verifier_parity_harness"
GATE_OBJECT = HERE / "bpf_abi_compile_check.bpf.o"
KERNEL_PARITY = HERE / "test_kernel_parity.py"
OG_LOADER = REPO / "data_plane" / "og_loader"
LOADER_C = r"""
#include <bpf/libbpf.h>
int main(int argc, char **argv)
{
	struct bpf_object *obj;
	if (argc < 2)
		return 2;
	obj = bpf_object__open_file(argv[1], NULL);
	if (!obj)
		return 2;
	return bpf_object__load(obj) == 0 ? 0 : 1;
}
"""


def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=600,
                          **kw)


def _bpf_cflags():
    inc = ["-I", str(REPO / "common"), "-I", str(REPO / "data_plane" / "v2")]
    if shutil.which("gcc"):
        triple = _run(["gcc", "-print-multiarch"]).stdout.strip()
        if triple:
            inc += ["-I/usr/include/%s" % triple]
    return ["-O2", "-g", "-target", "bpf", "-D__TARGET_ARCH_x86",
            "-Wall", "-Wextra", "-Werror", "-c"] + inc


def _compile_v2_bpf(tmpdir):
    """Compile every data_plane/v2/*.bpf.c; returns {source: object}."""
    if not V2_BPF_SOURCES:
        _skip("no data_plane/v2/*.bpf.c sources yet (Track A)")
    clang = shutil.which("clang")
    if not clang:
        _skip("clang not installed")
    objs = {}
    for src in V2_BPF_SOURCES:
        obj = Path(tmpdir) / (src.name[:-2] + ".o")  # x.bpf.c -> x.bpf.o
        res = _run([clang] + _bpf_cflags() + [str(src), "-o", str(obj)])
        assert res.returncode == 0, (
            "BPF compile failed for %s:\n%s" % (src, res.stderr[-1500:]))
        assert obj.exists() and obj.stat().st_size > 0
        objs[src] = obj
    return objs


def test_bpf_compile_v2_sources():
    """data_plane/v2/*.bpf.c compiles with clang -target bpf (rc=0)."""
    with tempfile.TemporaryDirectory(prefix="og_p3_bpf_") as td:
        objs = _compile_v2_bpf(td)
    assert objs, "no objects produced"


def test_verifier_load_and_stack_limit():
    """Load every v2 object through the kernel verifier (stack <= 512).

    The kernel verifier rejects any program whose stack usage exceeds 512
    bytes at load time, so a successful bpf_object__load is exactly the
    stack-limit check (no attach, no XDP mutation).
    """
    if not HARNESS.exists():
        _skip("verifier harness not built: %s" % HARNESS)
    _require_root("bpf_object__load")
    gcc = shutil.which("gcc")
    if not gcc or not Path("/usr/include/bpf/libbpf.h").exists():
        _skip("libbpf development headers not installed")
    with tempfile.TemporaryDirectory(prefix="og_p3_load_") as td:
        objs = _compile_v2_bpf(td)
        loader = Path(td) / "load_only"
        cc = _run([gcc, "-O2", "-Wall", "-Wextra", "-Werror", "-x", "c", "-",
                   "-o", str(loader), "-lbpf", "-lelf", "-lz"],
                  input=LOADER_C)
        if cc.returncode != 0:
            _skip("libbpf loader does not compile: %s" % cc.stderr[-400:])
        for src, obj in objs.items():
            res = _run([str(loader), str(obj)])
            assert res.returncode == 0, (
                "verifier rejected %s (stack > 512 or other):\n%s"
                % (src, res.stderr[-1200:]))


def test_bpf_prog_test_run_parity():
    """BPF_PROG_TEST_RUN feature parity (kernel vs C11 vs Python) = 0 miss."""
    if not (HARNESS.exists() and GATE_OBJECT.exists()
            and KERNEL_PARITY.exists()):
        _skip("kernel parity harness/object not built")
    _require_root("BPF_PROG_TEST_RUN")
    res = _run([sys.executable, str(KERNEL_PARITY)])
    assert res.returncode == 0, (res.stdout[-1200:] + res.stderr[-1200:])
    out = json.loads(res.stdout[res.stdout.index("{"):])
    assert out["mismatches"] == 0, out["mismatch_details"]
    assert out["features_compared"] > 0


def test_runtime_hot_swap():
    """Double-buffered shadow-bank hot swap + bank flip on a live pin dir."""
    if not OG_LOADER.exists():
        _skip("og_loader not built")
    _require_root("pinned-map hot swap")
    pin = os.environ.get("OG_PIN_DIR")
    if not pin or not Path(pin).exists():
        _skip("no live pinned deployment: set OG_PIN_DIR to a pinned map dir")
    t1 = os.environ.get("OG_TIER1_CSV")
    t2 = os.environ.get("OG_TIER2_CSV")
    if not (t1 and t2):
        _skip("set OG_TIER1_CSV and OG_TIER2_CSV to the swap model CSVs")
    bank = os.environ.get("OG_SHADOW_BANK", "1")
    res = _run([str(OG_LOADER), "og-hot-swap", pin, "--shadow-bank", bank,
                "--tier1", t1, "--tier2", t2])
    assert res.returncode == 0, res.stderr[-1200:]
    res = _run([str(OG_LOADER), "og-flip-bank", pin, "--bank", bank])
    assert res.returncode == 0, res.stderr[-1200:]


# --------------------------------------------------------------------------
# always-run eval-consistency assertions
# --------------------------------------------------------------------------
def _typed_view(n=4000, seed=0, dataset_names=("ds",), subtype_names=("s",),
                uid_hashes=None, fam=None, y=None, stage=None,
                sub_code=None):
    from control_plane.v2.distill import data_loader as DL
    from control_plane.v2.distill import evaluator as EV

    rng = np.random.RandomState(seed)
    if fam is None:
        fam = rng.choice([0, 1, 2, 3], n).astype(np.int8)
    if y is None:
        y = (np.asarray(fam) > 0).astype(np.int8)
    if stage is None:
        stage = rng.choice([1, 2, 3, 4], n).astype(np.int8)
    if uid_hashes is None:
        uid_hashes = np.repeat(np.arange(n // 4 + 1), 4)[:n]
    if sub_code is None:
        sub_code = np.zeros(n, dtype=np.int16)
    return EV.typed_view(DL.TypedCorpus(
        X=rng.randint(0, 1000, (n, 30)).astype(np.int32),
        y_bin=np.asarray(y, dtype=np.int8),
        y_family=np.asarray(fam, dtype=np.int8),
        eval_stage=np.asarray(stage, dtype=np.int8),
        is_short_flow=np.ones(n, dtype=np.int8),
        split_code=np.zeros(n, np.int8),
        dataset_code=np.zeros(n, np.int16),
        subtype_code=np.asarray(sub_code, dtype=np.int16),
        flow_snap_weight=np.ones(n, np.float32),
        flow_uid_hash=np.asarray(uid_hashes, dtype=np.uint64),
        datasets=list(dataset_names), subtypes=list(subtype_names),
        splits=["train", "cal", "golden_benign", "test"]))


class _StubModel:
    """Duck-typed integer model: predict_int / predict_int_many."""

    def __init__(self, fn, leaf=0, threshold=0):
        self._fn = fn
        self._leaf = leaf
        self.threshold = threshold
        self.views = {"leaf_class": {}}

    def predict_int(self, x):
        return int(self._fn(np.asarray(x, dtype=np.int64)))

    def predict_int_many(self, X):
        return np.array([self.predict_int(x) for x in X], dtype=np.int64)

    def leaf_index(self, x):
        return self._leaf


MODERN_SUBTYPES = [
    "modern_benign_keepalive", "modern_atk_dns_tunnel",
    "modern_benign_dns_cdn", "modern_benign_dns_normal",
    "modern_atk_bulk_tls_exfil", "modern_benign_chunked",
    "modern_atk_stealth", "modern_atk_fast",
    "modern_atk_http2_rapid_reset", "modern_atk_slowloris",
    "modern_atk_rudy", "modern_atk_slowread", "modern_atk_https_c2_beacon",
    "modern_atk_keepalive_mimicry", "modern_atk_cred_stuffing_api",
    "modern_atk_reverse_shell_dump", "modern_atk_syn_ack_udp_flood",
    "modern_atk_http_sqli_abuse",
]


def test_modern_scorecard_e2e_dominates_tier05():
    """e2e is the cascade decision: tunnel_e2e >= tunnel_tier05 always."""
    from control_plane.v2.distill import eval_blocks as EB

    n = 20 * len(MODERN_SUBTYPES)
    sub = np.tile(np.arange(len(MODERN_SUBTYPES)), 20).astype(np.int16)
    view = _typed_view(n=n, seed=1, dataset_names=("og_modern_cia",),
                       subtype_names=MODERN_SUBTYPES, sub_code=sub,
                       fam=np.zeros(n, dtype=np.int8),
                       y=np.zeros(n, dtype=np.int8))
    # Tier-0.5 fires on every DNS-tunnel row; Tier-2 stays cold everywhere.
    t05 = np.full(n, -500, dtype=np.int64)
    is_tunnel = view["sub_code"] == MODERN_SUBTYPES.index(
        "modern_atk_dns_tunnel")
    t05[is_tunnel] = 500
    mtd = np.full(n, -1000, dtype=np.int64)
    scores = {"tier0_5": t05, "og_v2_gbdt_mtd": mtd}
    models = {"tier0_5": _StubModel(lambda x: 0, threshold=0),
              "tier1_eps05": _StubModel(lambda x: 0)}
    card = EB.modern_scorecard(view, scores, models, tau_2=250, t05_thr=0)
    dt = card["dns_tunnel_vs_cdn"]
    assert dt["tunnel_tier05_rate"] == 1.0, dt
    assert dt["tunnel_e2e_rate"] >= dt["tunnel_tier05_rate"], dt
    assert card["e2e_rule"].startswith("cascade:")
    assert card["tau_2"] == 250 and card["tau_05"] == 0
    # a Tier-2-only row is still reached when tau_2 is exceeded
    scores["og_v2_gbdt_mtd"] = np.full(n, 1000, dtype=np.int64)
    card2 = EB.modern_scorecard(view, scores, models, tau_2=250, t05_thr=0)
    assert card2["compound"]["any_modern_attack_rate"] >= \
        card["compound"]["any_modern_attack_rate"]


def test_operating_curve_short_flow_independent_of_tier2():
    """strict_tier2: all 3 Tier-2 candidates share the short-flow decision."""
    from control_plane.v2.distill import eval_blocks as EB
    from control_plane.v2.distill import students as S

    view = _typed_view(n=8000, seed=3)
    rng = np.random.RandomState(5)
    ps = 0.05 + 0.9 * view["y"].astype(np.float64)
    models = {"tier0_5": S.tier05_model(view["X"], ps, view["X"], view["y"]),
              "tier1_eps05": S.tier1_model(view["X"], ps, view["y"],
                                          view["X"], view["y"], eps_frac=0.05)}
    n = len(view["y"])
    t05 = rng.randint(-2000, 2000, n).astype(np.int64)
    # 3 maximally different Tier-2 scorers: cold, hot, random
    scores = {"tier0_5": t05,
              "og_v2_gbdt_mtd": np.full(n, -10 ** 6, dtype=np.int64),
              "og_v2_nomtd": np.full(n, 10 ** 6, dtype=np.int64),
              "tiny_mlp_int8": rng.randint(-100, 100, n).astype(np.int64)}
    strict = EB.flow_operating_curve(view, view, scores, scores, models,
                                    targets=(0.015,), strict_tier2=True)
    rows = strict["target_1.5pct"]["models"]
    assert len(rows) == 3
    for field in ("recall", "short_flow_recall", "overall_fpr",
                  "decision_tiers", "per_cia_family_recall"):
        vals = [json.dumps(r[field], sort_keys=True) for r in rows.values()]
        assert len(set(vals)) == 1, (field, vals)
    # the fixture is sensitive: without strict_tier2 the models diverge
    loose = EB.flow_operating_curve(view, view, scores, scores, models,
                                   targets=(0.015,), strict_tier2=False)
    lrows = loose["target_1.5pct"]["models"]
    assert len({r["short_flow_recall"] for r in lrows.values()}) > 1


def test_flow_cascade_empty_view():
    """Empty input: flows=0 and no TypeError from empty-array bool ops."""
    from control_plane.v2.distill import eval_blocks as EB
    from control_plane.v2.distill import evaluator as EV

    view = _typed_view(n=200, seed=0)
    empty = EV.subset(view, np.zeros(len(view["y"]), dtype=bool))
    models = {"tier0_5": _StubModel(lambda x: 0, threshold=0),
              "tier1_eps05": _StubModel(lambda x: 0)}
    scores = {"tier0_5": np.zeros(0, dtype=np.int64),
              "og_v2_gbdt_mtd": np.zeros(0, dtype=np.int64)}
    out = EB.flow_cascade(empty, scores, models)
    assert out["flows"] == 0
    assert out["decision_tiers"] == {}
    assert out["short_flow_recall"] == 0.0


def test_eot_salt_unaware_differs_from_nomtd():
    """Per-flow secret salt: salt_unaware is NOT the equal-weight NoMTD."""
    from control_plane.v2.distill import eval_blocks as EB

    n = 1200
    # force a nonzero salt (p = 1) on every flow of the fixture
    uid = next(int(u) for u in range(10000)
               if EB.flow_salt(np.array([u], dtype=np.uint64))[0] == 1)
    view = _typed_view(n=n, seed=2,
                       uid_hashes=np.full(n, uid, dtype=np.uint64))
    salt = EB.flow_salt(view["uid"])
    assert (salt == 1).all()

    def row_fn(x):
        return int(x[0]), int(x[1]), int(x[2])

    models = {"expert_0": _StubModel(lambda x: row_fn(x)[0]),
              "expert_1": _StubModel(lambda x: row_fn(x)[1]),
              "expert_2": _StubModel(lambda x: row_fn(x)[2]),
              "tiny_mlp_int8": _StubModel(lambda x: int(x[3])),
              "static_gbdt": _StubModel(lambda x: int(x[4])),
              "vanilla": _StubModel(lambda x: int(x[5])),
              "advtrain": _StubModel(lambda x: int(x[6]))}
    # helper-level identity: the 24:13:13 mean equals the 1:1:1 mean, but the
    # salted permutation does not
    es = np.array([[1000, 0, 0], [0, 900, 100], [500, 500, 0],
                   [1, 2, 300], [700, 20, 30]], dtype=np.int64)
    perm = EB._salt_perm_scores(es)
    salted = perm[np.arange(len(es)), np.ones(len(es), dtype=np.int64)]
    assert not np.array_equal(salted, es.sum(axis=1) // 3)
    out = EB.eot_salt_aware(models, view, view, seed=1, n_ben=60, n_atk=60)
    assert out["salt"]["derivation"] == "splitmix64(flow_uid_hash) % 3"
    assert out["salt"]["n_sample"] == 120
    assert out["salt"]["histogram"] == {"0": 0, "1": 120, "2": 0}
    assert out["statistic"].startswith("min_of_")
    su = out["B4"]["models"]["og_v2_gbdt_mtd"]["salt_unaware"]
    nm = out["B4"]["models"]["og_v2_nomtd"]
    assert (su["roc_auc_clean"] != nm["roc_auc_clean"]
            or su["det_rate_clean_at_thr"] != nm["det_rate_clean_at_thr"]), \
        (su, nm)
    # every model is scored on the same sample and shares the same threshold
    # statistic: the adv FPR at the calibrated cut is bounded by the target
    for b in ("B2", "B4"):
        for cell in out[b]["models"].values():
            cells = cell.values() if isinstance(cell, dict) and \
                "salt_unaware" in cell else [cell]
            for c in cells:
                if isinstance(c, dict) and "fpr_adv_at_thr" in c:
                    assert c["fpr_adv_at_thr"] <= 0.05, c


# --------------------------------------------------------------------------
# plain-script runner (pytest optional)
# --------------------------------------------------------------------------
def main():
    fns = [(k, v) for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed, skipped, failed = [], [], []
    for name, fn in fns:
        try:
            fn()
            print("TEST %-46s PASS" % name)
            passed.append(name)
        except BaseException as exc:  # noqa: BLE001 - report and continue
            kind = type(exc).__name__
            if kind in ("SkipTest", "Skipped"):
                print("TEST %-46s SKIP  %s" % (name, exc))
                skipped.append(name)
            else:
                print("TEST %-46s FAIL  %s: %s" % (name, kind, exc))
                failed.append(name)
    print("SUMMARY: %d passed, %d skipped, %d failed"
          % (len(passed), len(skipped), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
