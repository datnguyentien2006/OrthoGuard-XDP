#!/usr/bin/env python3
"""Phase 7A seed/split hygiene unit tests.

Unit mode only (no sockets are bound, no server is started):
canonical SeedRegistry values and immutability, assert_distinct_seeds
duplicate/collision rejection, assert_disjoint_flow_splits disjoint
pass plus every pairwise overlap rejection, tuple flow-key helpers
converting dict/tuple rows, and import-safety contract checks for
testbed/tls_c2_server.py and the Phase-7A upload sink.  Contract
modules are loaded by file path with importlib and only inspected
(handler/coroutine names, exposed stats-key constants); main() is
never called, so importing binds nothing.  A missing upload-sink
module or a missing contract attribute fails loudly here -- that
module is owned by a sibling Phase-7A brief, not by this test.
"""

import argparse
import dataclasses
import importlib.util
import inspect
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import seed_hygiene as sh  # noqa: E402

REPO = Path(__file__).resolve().parents[1]

EXPECTED_SEEDS = {"train": 104729, "calibration": 224737, "golden": 350377,
                  "eval": 479909, "chaos": 611953}
SPLIT_PARAMS = ("train", "cal", "golden", "eval")


def _load_module(mod_name, path):
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    if spec is None or spec.loader is None:
        raise ImportError("cannot load module from %s" % path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _raises_value_error(fn):
    try:
        fn()
    except ValueError as exc:
        return str(exc)
    raise AssertionError("expected ValueError, none raised")


def _unit_registry_seeds_exact_distinct_immutable():
    reg = sh.SeedRegistry()
    frozen_ok = False
    try:
        reg.train = 1
    except dataclasses.FrozenInstanceError:
        frozen_ok = True
    constants = {"train": sh.SeedRegistry.TRAIN_SEED,
                 "calibration": sh.SeedRegistry.CALIBRATION_SEED,
                 "golden": sh.SeedRegistry.GOLDEN_SEED,
                 "eval": sh.SeedRegistry.EVAL_SEED,
                 "chaos": sh.SeedRegistry.CHAOS_SEED}
    dup_error = _raises_value_error(lambda: sh.SeedRegistry(train=104729, chaos=104729))
    ok = bool(reg.as_dict() == EXPECTED_SEEDS and constants == EXPECTED_SEEDS
              and len(set(reg.as_dict().values())) == 5 and frozen_ok
              and reg.train == 104729)
    return {"seeds": reg.as_dict(), "class_constants": constants,
            "distinct": bool(len(set(reg.as_dict().values())) == 5),
            "frozen": bool(frozen_ok), "duplicate_seed_error": dup_error,
            "pass": ok}


def _unit_assert_distinct_seeds():
    sh.assert_distinct_seeds(sh.SeedRegistry().as_dict())
    sh.assert_distinct_seeds(sh.SeedRegistry())
    sh.assert_distinct_seeds({"train": 104729})
    dup_error = _raises_value_error(
        lambda: sh.assert_distinct_seeds({"train": 104729, "eval": 104729}))
    collision_error = _raises_value_error(
        lambda: sh.assert_distinct_seeds({"train": 224737}))
    alias_collision_error = _raises_value_error(
        lambda: sh.assert_distinct_seeds({"cal": 479909}))
    sh.SeedRegistry().assert_distinct_seeds()
    ok = bool("duplicate" in dup_error and "calibration" in collision_error
              and "eval" in alias_collision_error)
    return {"duplicate_error": dup_error, "collision_error": collision_error,
            "alias_collision_error": alias_collision_error, "pass": ok}


def _key(i):
    return ("10.10.9.%d" % (i % 250 + 1), 40000 + i, "10.10.2.2", 8080, 6)


def _unit_disjoint_pass_and_pairwise_reject():
    splits = {"train": [_key(1), _key(2)], "cal": [_key(3)],
              "golden": [_key(4), _key(5)], "eval": [_key(6)]}
    # Generators/sets/lists are all accepted (any iterable of hashables).
    sh.assert_disjoint_flow_splits(iter(splits["train"]), set(splits["cal"]),
                                   list(splits["golden"]), tuple(splits["eval"]))
    rejections = {}
    for a_idx, a in enumerate(SPLIT_PARAMS):
        for b in SPLIT_PARAMS[a_idx + 1:]:
            overlap_key = _key(900 + a_idx)
            trial = {name: list(keys) for name, keys in splits.items()}
            trial[a].append(overlap_key)
            trial[b].append(overlap_key)
            message = _raises_value_error(
                lambda trial=trial: sh.assert_disjoint_flow_splits(
                    trial["train"], trial["cal"], trial["golden"], trial["eval"]))
            pair = "%s_%s" % (a, b)
            label_a = "calibration" if a == "cal" else a
            label_b = "calibration" if b == "cal" else b
            rejections[pair] = {"error": message,
                                "names_pair": bool(label_a in message and label_b in message),
                                "names_count": bool("1 key(s)" in message)}
    ok = bool(len(rejections) == 6
              and all(v["names_pair"] and v["names_count"] for v in rejections.values()))
    # Explicitly required named pairs are covered above: train/eval and cal/golden.
    return {"rejections": rejections,
            "train_eval_rejected": bool("train_eval" in rejections),
            "cal_golden_rejected": bool("cal_golden" in rejections), "pass": ok}


def _unit_flow_key_helpers_from_rows():
    dict_rows = [{"src_ip": "10.10.1.2", "src_port": 50000 + i,
                  "dst_ip": "10.10.2.2", "dst_port": 8080, "proto": 6}
                 for i in range(3)]
    tuple_rows = [("10.10.1.2", 50000 + i, "10.10.2.2", 8080, 6) for i in range(3)]
    dict_keys = sh.flow_keys_from_rows(dict_rows)
    tuple_keys = sh.flow_keys_from_rows(tuple_rows)
    single = sh.flow_key_from_row(dict_rows[0])
    sh.assert_disjoint_flow_splits(dict_keys, [_key(700)], [_key(701)], [_key(702)])
    overlap_error = _raises_value_error(lambda: sh.assert_disjoint_flow_splits(
        dict_keys, [_key(703)], [_key(704)], [tuple_rows[1]]))
    missing_error = _raises_value_error(lambda: sh.flow_key_from_row({"src_ip": "10.10.1.2"}))
    short_error = _raises_value_error(lambda: sh.flow_key_from_row(("10.10.1.2", 50000)))
    ok = bool(dict_keys == tuple_keys and single == tuple_rows[0]
              and all(type(k) is tuple and len(k) == 5 for k in dict_keys)
              and "eval" in overlap_error and "src_port" in missing_error
              and "expected 5" in short_error)
    return {"dict_keys": [list(k) for k in dict_keys],
            "tuple_keys_match": bool(dict_keys == tuple_keys),
            "overlap_error": overlap_error, "missing_field_error": missing_error,
            "short_tuple_error": short_error, "pass": ok}


def _scan_contract(mod):
    handlers, coroutines, stats_constants = [], [], {}
    for name in sorted(vars(mod)):
        if name.startswith("__"):
            continue
        obj = getattr(mod, name)
        low = name.lower()
        if callable(obj) and ("handler" in low or low.startswith("handle_")
                              or low == "handle"):
            handlers.append(name)
        if inspect.iscoroutinefunction(obj):
            coroutines.append(name)
        if inspect.isclass(obj):
            for meth in sorted(vars(obj)):
                mobj = getattr(obj, meth, None)
                if callable(mobj) and ("handler" in meth.lower()
                                      or meth.lower().startswith("handle")):
                    handlers.append("%s.%s" % (name, meth))
                if inspect.iscoroutinefunction(mobj):
                    coroutines.append("%s.%s" % (name, meth))
        if ("STAT" in name.upper() and ("KEY" in name.upper() or "FIELD" in name.upper())
                and isinstance(obj, (tuple, list, set, frozenset))):
            stats_constants[name] = sorted(str(v) for v in obj)
    return handlers, coroutines, stats_constants


def _unit_tls_c2_server_contract():
    path = REPO / "testbed" / "tls_c2_server.py"
    if not path.is_file():
        return {"pass": False, "error": "tls_c2_server not found at %s" % path}
    mod = _load_module("og_phase7a_tls_c2_contract", path)
    # Core entry points present in both the Phase-1 socketserver design
    # and the Phase-7A asyncio rewrite; handler/coroutine shape and
    # snapshot method names are discovered defensively below because
    # the rewrite renamed them (C2Handler.handle -> handle_* coroutines,
    # _snapshot_locked -> _snapshot).  Legacy stats keys are the
    # contract existing telemetry consumers delta on (valid/total).
    required = ["StatsStore", "build_parser", "main"]
    missing = [n for n in required if not hasattr(mod, n)]
    handlers, coroutines, stats_constants = _scan_contract(mod)
    stats_keys = []
    stats_error = None
    if hasattr(mod, "StatsStore"):
        store = None
        with tempfile.TemporaryDirectory() as tmp:
            stats_path = str(Path(tmp) / "c2_stats.json")
            errors = []
            for extra_args in ((), ("https-backend",), ("raw-tls",)):
                try:
                    store = mod.StatsStore(stats_path, *extra_args)
                    break
                except TypeError as exc:
                    errors.append(str(exc))
            if store is None:
                stats_error = "; ".join(errors)
            else:
                for meth_name in ("_snapshot", "_snapshot_locked", "snapshot",
                                  "to_dict", "as_dict"):
                    meth = getattr(store, meth_name, None)
                    if callable(meth):
                        try:
                            snapshot = meth()
                        except TypeError as exc:
                            stats_error = "%s() %s" % (meth_name, exc)
                            continue
                        if isinstance(snapshot, dict):
                            stats_keys = sorted(snapshot.keys())
                        break
                if not stats_keys:
                    stats_keys = sorted(k for k in vars(store)
                                        if not k.startswith("_"))
    legacy_keys = ["first_ts", "invalid", "last_ts", "received_seqs",
                   "total", "valid"]
    missing_keys = [k for k in legacy_keys if k not in stats_keys]
    max_constants = {n: int(getattr(mod, n)) for n in
                     ("MAX_PAYLOAD_BYTES", "MAX_LINE_BYTES")
                     if hasattr(mod, n) and isinstance(getattr(mod, n), int)}
    max_ok = bool(max_constants) and all(v == 64 * 1024 for v in max_constants.values())
    stats_ok = bool(all(len(v) > 0 and all(v) for v in stats_constants.values()))
    ok = bool(not missing and (handlers or coroutines) and not missing_keys
              and max_ok and stats_ok)
    return {"path": str(path), "missing_attrs": missing,
            "handler_names": handlers, "coroutine_names": coroutines,
            "stats_key_constants": stats_constants, "stats_keys": stats_keys,
            "missing_legacy_stats_keys": missing_keys, "stats_error": stats_error,
            "max_constants": max_constants,
            "imported_without_calling_main": bool(mod.__name__ != "__main__"),
            "pass": ok}



def _find_upload_sink():
    preferred = [REPO / "testbed" / "upload_sink.py",
                 REPO / "attack_engine" / "upload_sink.py",
                 REPO / "control_plane" / "upload_sink.py"]
    for path in preferred:
        if path.is_file():
            return path, [str(p) for p in preferred]
    found = sorted(REPO.rglob("upload_sink.py"))
    if found:
        return found[0], [str(p) for p in preferred]
    return None, [str(p) for p in preferred]


def _unit_upload_sink_contract():
    path, searched = _find_upload_sink()
    if path is None:
        return {"pass": False,
                "error": "upload_sink module not found (sibling Phase-7A brief owns it); searched %s"
                         % ", ".join(searched),
                "searched": searched}
    mod = _load_module("og_phase7a_upload_sink_contract", path)
    handlers, coroutines, stats_constants = _scan_contract(mod)
    stats_ok = bool(all(len(v) > 0 and all(v) for v in stats_constants.values()))
    has_handler_or_coroutine = bool(handlers or coroutines)
    ok = bool(has_handler_or_coroutine and stats_ok)
    return {"path": str(path), "handler_names": handlers,
            "coroutine_names": coroutines, "stats_key_constants": stats_constants,
            "stats_constants_nonempty": bool(stats_ok),
            "imported_without_calling_main": bool(mod.__name__ != "__main__"),
            "attrs_scanned": sorted(n for n in vars(mod) if not n.startswith("__")),
            "pass": ok}


def run_unit():
    unit = {}

    def _try(key, fn):
        try:
            unit[key] = fn()
        except Exception as exc:
            unit[key] = {"pass": False, "error": "%s: %s" % (type(exc).__name__, exc)}

    _try("registry_seeds_exact_distinct_immutable", _unit_registry_seeds_exact_distinct_immutable)
    _try("assert_distinct_seeds_rejects", _unit_assert_distinct_seeds)
    _try("disjoint_pass_and_pairwise_reject", _unit_disjoint_pass_and_pairwise_reject)
    _try("flow_key_helpers_from_rows", _unit_flow_key_helpers_from_rows)
    _try("tls_c2_server_contract", _unit_tls_c2_server_contract)
    _try("upload_sink_contract", _unit_upload_sink_contract)
    keys = ["registry_seeds_exact_distinct_immutable", "assert_distinct_seeds_rejects",
            "disjoint_pass_and_pairwise_reject", "flow_key_helpers_from_rows",
            "tls_c2_server_contract", "upload_sink_contract"]
    unit["pass"] = bool(all(bool(unit[k].get("pass")) for k in keys))
    return unit


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["unit"], default="unit")
    args = parser.parse_args(argv)
    out = {"unit": run_unit()}
    print(json.dumps(out, sort_keys=True))
    return 0 if out["unit"]["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
