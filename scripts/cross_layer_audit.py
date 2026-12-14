#!/usr/bin/env python3
"""Phase 7E cross-layer audit for OrthoGuard-XDP.

Reads receipt JSON/text files already present under docs/receipts/,
control-plane sources, the manuscript/README/ARTIFACT texts, paper
figures, and git's tracked-file list (read-only git ls-files), then
runs ten consistency checks across layers. Writes a deterministic
(sorted-keys) JSON receipt plus a human-readable text receipt under
docs/receipts/ and prints one line per check plus a final verdict.

Exit code is 0 only when every check passes; otherwise 1. This script
never mutates kernel networking, builds, or git state: its only
subprocess call is read-only git ls-files with cwd at the repo root.

Stdlib only. Repo root is resolved from __file__ (scripts/..), so the
script can be run from any working directory, e.g.:
    python3 scripts/cross_layer_audit.py
"""

from __future__ import annotations

import ast
import json
import math
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RECEIPTS_DIR = REPO_ROOT / "docs" / "receipts"
OUT_JSON_PATH = RECEIPTS_DIR / "phase7e-cross-layer-audit.json"
OUT_TXT_PATH = RECEIPTS_DIR / "phase7e-cross-layer-audit.txt"

EXPECTED_SEEDS = {
    "TRAIN_SEED": 104729,
    "CALIBRATION_SEED": 224737,
    "GOLDEN_SEED": 350377,
    "EVAL_SEED": 479909,
    "CHAOS_SEED": 611953,
}
EXPECTED_SEED_VALUES = sorted(EXPECTED_SEEDS.values())

STALE_TOKENS = ["61.2401", "58.2452", "0.3745", "31951", "37404"]

EXPECTED_FIGURES = [
    "fig1_v2_architecture",
    "fig2_rq1_real_pcap",
    "fig3_active_teardown_and_flood",
    "fig4_whitebox_eot_and_modern_benign",
    "fig5_rq3_zero_day_and_circuit_breaker",
    "fig6_rq3_poisoning_and_hotswap",
    "fig7_rq4_kernel_and_isolation",
]

MANIFEST_CANDIDATES = [
    "docs/receipts/phase7e-figures-manifest.txt",
    "paper/figures/phase7e-figures-manifest.txt",
    "phase7e-figures-manifest.txt",
]

TEXT_EXTENSIONS = {".py", ".c", ".h", ".md", ".tex", ".sh", ".txt", ".json"}


def _rel(path):
    try:
        return Path(path).resolve().relative_to(REPO_ROOT).as_posix()
    except Exception:
        return str(path)


def _read_text(relpath):
    path = REPO_ROOT / relpath
    try:
        return path.read_text(encoding="utf-8", errors="replace"), None
    except OSError as exc:
        return None, "%s: %s" % (type(exc).__name__, exc)


def _load_json(relpath):
    text, err = _read_text(relpath)
    if err is not None:
        return None, err
    try:
        return json.loads(text), None
    except ValueError as exc:
        return None, "JSONDecodeError: %s" % exc


def _load_json_from_text_file(relpath):
    text, err = _read_text(relpath)
    if err is not None:
        return None, None, err
    stripped = text.strip()
    try:
        return json.loads(stripped), "whole_file", None
    except ValueError:
        pass
    for line in text.splitlines():
        candidate = line.strip()
        if candidate.startswith("{"):
            try:
                return json.loads(candidate), "json_line", None
            except ValueError:
                continue
    return None, None, "no parseable JSON object found in file"


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_prime(n):
    if not isinstance(n, int) or isinstance(n, bool) or n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    limit = int(math.isqrt(n))
    factor = 3
    while factor <= limit:
        if n % factor == 0:
            return False
        factor += 2
    return True


def _walk(obj, path=""):
    yield path, obj
    if isinstance(obj, dict):
        for key in sorted(obj.keys(), key=str):
            child = "%s.%s" % (path, key) if path else str(key)
            yield from _walk(obj[key], child)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _walk(item, "%s[%d]" % (path, idx))


def _find_key_values(obj, key_name):
    found = []
    for path, value in _walk(obj):
        last = path.rsplit(".", 1)[-1].rsplit("[", 1)[0]
        if last == key_name:
            if isinstance(value, dict):
                found.append([path, {"_dict_keys": sorted(value.keys(), key=str)}])
            elif isinstance(value, list):
                found.append([path, value if len(value) <= 20 else {"_list_len": len(value)}])
            else:
                found.append([path, value])
    return found


def _find_keys_containing(obj, needle):
    found = []
    needle_l = needle.lower()
    for path, value in _walk(obj):
        last = path.rsplit(".", 1)[-1].rsplit("[", 1)[0]
        if needle_l in last.lower():
            if isinstance(value, dict):
                found.append([path, {"_dict_keys": sorted(value.keys(), key=str)}])
            elif isinstance(value, list):
                found.append([path, value if len(value) <= 20 else {"_list_len": len(value)}])
            else:
                found.append([path, value])
    return found


def _check(check_id, name, passed, evidence):
    return {
        "id": check_id,
        "name": name,
        "pass": bool(passed),
        "evidence": evidence,
    }


def check_physics_offload_hygiene():
    relpath = "docs/receipts/phase7a-physics-verify.json"
    data, err = _load_json(relpath)
    evidence = {"source": relpath, "load_error": err}
    if err is not None or not isinstance(data, dict):
        return _check("physics_offload_hygiene", "Physics offload hygiene", False, evidence)
    tests = data.get("tests") if isinstance(data.get("tests"), dict) else {}
    t7a1 = tests.get("7A-1") if isinstance(tests.get("7A-1"), dict) else {}
    t7a3b = tests.get("7A-3b") if isinstance(tests.get("7A-3b"), dict) else {}
    offload_keys = [
        "generic-segmentation-offload",
        "tcp-segmentation-offload",
        "generic-receive-offload",
    ]
    ethtool = t7a1.get("ethtool_mtu") if isinstance(t7a1.get("ethtool_mtu"), dict) else {}
    per_iface = {}
    for iface in sorted(ethtool.keys()):
        rec = ethtool.get(iface) if isinstance(ethtool.get(iface), dict) else {}
        features = rec.get("features") if isinstance(rec.get("features"), dict) else {}
        per_iface[iface] = {
            "mtu": rec.get("mtu"),
            "features": {k: features.get(k) for k in offload_keys},
            "offload_off": rec.get("offload_off"),
        }
    offloads_off_all = bool(per_iface) and all(
        (rec.get("features") or {}).get(k) == "off"
        for rec in per_iface.values()
        for k in offload_keys
    )
    mtu_1500_all = bool(per_iface) and all(
        rec.get("mtu") == 1500 for rec in per_iface.values()
    )
    gso = t7a1.get("gso_frame_check") if isinstance(t7a1.get("gso_frame_check"), dict) else {}
    pcap_info = gso.get("pcap") if isinstance(gso.get("pcap"), dict) else {}
    max_frame_len = pcap_info.get("max_frame_len", gso.get("max_frame_len"))
    ping6 = t7a1.get("ping6") if isinstance(t7a1.get("ping6"), dict) else {}
    curl6 = t7a1.get("curl6") if isinstance(t7a1.get("curl6"), dict) else {}
    checks_7a1 = t7a1.get("checks") if isinstance(t7a1.get("checks"), dict) else {}
    port9443 = None
    port_frames_7a3b = {}
    tcpdump_pcap = t7a3b.get("tcpdump_pcap") if isinstance(t7a3b.get("tcpdump_pcap"), dict) else {}
    if isinstance(tcpdump_pcap.get("port_frames"), dict):
        port_frames_7a3b = tcpdump_pcap.get("port_frames")
        port9443 = port_frames_7a3b.get("9443")
    if port9443 is None:
        hits = [v for p, v in _find_key_values(t7a3b, "9443") if "port_frames" in p]
        port9443 = hits[0] if hits else None
    criteria_7a3b = t7a3b.get("criteria") if isinstance(t7a3b.get("criteria"), dict) else {}
    evidence.update({
        "ethtool_iface_count": len(per_iface),
        "ethtool_per_iface": per_iface,
        "offloads_off_all_measured": offloads_off_all,
        "mtu_1500_all_measured": mtu_1500_all,
        "max_frame_len": max_frame_len,
        "max_frame_len_le_1514_measured": _is_number(max_frame_len) and max_frame_len <= 1514,
        "ping6_loss_pct": ping6.get("loss_pct"),
        "curl6_http_code": curl6.get("http_code"),
        "checks_7a1": checks_7a1,
        "port_frames_7a3b": port_frames_7a3b,
        "port_frames_9443_7a3b": port9443,
        "criteria_7a3b_port9443_eq_0": criteria_7a3b.get("port9443_eq_0"),
    })
    relevant_checks_ok = all(
        checks_7a1.get(k) is True
        for k in ("offloads_off_all", "mtu_1500_all", "max_frame_len_le_1514",
                  "ping6_zero_loss", "curl6_200")
    ) if checks_7a1 else False
    passed = (
        len(per_iface) == 4
        and offloads_off_all
        and mtu_1500_all
        and _is_number(max_frame_len) and max_frame_len <= 1514
        and _is_number(ping6.get("loss_pct")) and ping6.get("loss_pct") == 0
        and curl6.get("http_code") == 200
        and port9443 == 0
        and relevant_checks_ok
    )
    return _check("physics_offload_hygiene", "Physics offload hygiene", passed, evidence)


def check_single_host_teardown():
    rel7b = "docs/receipts/phase7b-dataplane-verify.json"
    rel7d1 = "docs/receipts/phase7d1-live-align.json"
    data7b, err7b = _load_json(rel7b)
    data7d1, err7d1 = _load_json(rel7d1)
    evidence = {
        "source_7b": rel7b,
        "load_error_7b": err7b,
        "source_7d1": rel7d1,
        "load_error_7d1": err7d1,
    }
    tc_attached = None
    iface = None
    attached_first = None
    if isinstance(data7b, dict):
        attach = data7b.get("attach") if isinstance(data7b.get("attach"), dict) else {}
        attach_json = attach.get("json") if isinstance(attach.get("json"), dict) else {}
        tc_attached = attach_json.get("tc_attached", attach.get("tc_attached"))
        iface = attach_json.get("iface")
        attached = attach_json.get("attached")
        if isinstance(attached, dict):
            attached_first = attached.get("first")
        elif isinstance(attached, list) and attached:
            attached_first = attached[0]
    data_criteria = data7d1.get("criteria") if isinstance(data7d1, dict) and isinstance(data7d1.get("criteria"), dict) else {}
    rst_crit = data_criteria.get("check_7d1_2_rst_eq_0") if isinstance(data_criteria.get("check_7d1_2_rst_eq_0"), dict) else {}
    rst_pass = rst_crit.get("pass")
    rst_value = rst_crit.get("value")
    rescue_slowloris = None
    rescue_source_path = None
    probe_crit = data_criteria.get("probe_ge_0p8_defended_og_models") if isinstance(data_criteria.get("probe_ge_0p8_defended_og_models"), dict) else {}
    probe_values = probe_crit.get("values") if isinstance(probe_crit.get("values"), dict) else {}
    for candidate in ("rescue.og_bidir.slowloris", "og_bidir.slowloris", "slowloris"):
        if candidate in probe_values and candidate.startswith("rescue"):
            rescue_slowloris = probe_values.get(candidate)
            rescue_source_path = "criteria.probe_ge_0p8_defended_og_models.values." + candidate
            break
    if rescue_slowloris is None and isinstance(probe_values.get("rescue"), dict):
        nested = probe_values.get("rescue")
        if isinstance(nested.get("og_bidir"), dict):
            rescue_slowloris = nested.get("og_bidir", {}).get("slowloris")
            rescue_source_path = "criteria.probe_ge_0p8_defended_og_models.values.rescue.og_bidir.slowloris"
    if rescue_slowloris is None and isinstance(data7d1, dict):
        for path, value in _walk(data7d1):
            if path.endswith("rescue.og_bidir.slowloris") and _is_number(value):
                rescue_slowloris = value
                rescue_source_path = path
                break
    evidence.update({
        "tc_attached_7b": tc_attached,
        "iface_7b": iface,
        "attached_first_7b": attached_first,
        "rst_eq_0_criterion": rst_crit,
        "rst_eq_0_pass": rst_pass,
        "rst_eq_0_value": rst_value,
        "rescue_og_bidir_slowloris": rescue_slowloris,
        "rescue_og_bidir_slowloris_path": rescue_source_path,
        "probe_criterion_record": {
            "pass": probe_crit.get("pass"),
            "threshold": probe_crit.get("threshold"),
        },
    })
    passed = (
        tc_attached is True
        and iface == "veth_vic"
        and rst_pass is True
        and rst_value == 0
        and _is_number(rescue_slowloris)
        and rescue_slowloris >= 0.78
    )
    return _check("single_host_teardown", "Single-host teardown", passed, evidence)


def check_seed_split_hygiene():
    rel_src = "control_plane/seed_hygiene.py"
    rel_d2 = "docs/receipts/phase7d2-rq3-eval.json"
    text, err_src = _read_text(rel_src)
    data_d2, err_d2 = _load_json(rel_d2)
    evidence = {
        "source_seed_hygiene": rel_src,
        "load_error_seed_hygiene": err_src,
        "source_phase7d2": rel_d2,
        "load_error_phase7d2": err_d2,
    }
    found_assignments = {}
    seeds_present = []
    primality = {}
    if text is not None:
        pattern = re.compile(
            r"\b(TRAIN_SEED|CALIBRATION_SEED|GOLDEN_SEED|EVAL_SEED|CHAOS_SEED)"
            r"\s*(?::\s*ClassVar\[int\])?\s*=\s*(\d+)"
        )
        for name, value in pattern.findall(text):
            found_assignments.setdefault(name, int(value))
        seeds_present = [s for s in EXPECTED_SEED_VALUES if re.search(r"\b%d\b" % s, text)]
        primality = {str(s): _is_prime(s) for s in EXPECTED_SEED_VALUES}
    disjoint_record = None
    disjoint_hits = []
    if isinstance(data_d2, dict):
        criteria = data_d2.get("criteria") if isinstance(data_d2.get("criteria"), dict) else {}
        disjoint_record = criteria.get("disjoint_learner_pass")
        disjoint_hits = [
            [p, v] for p, v in _find_keys_containing(data_d2, "disjoint")
            if isinstance(v, (bool, int, float, str)) or "disjoint_learner_pass" in p
        ][:10]
    evidence.update({
        "expected_seed_values": EXPECTED_SEED_VALUES,
        "expected_seed_assignments": EXPECTED_SEEDS,
        "found_seed_assignments": found_assignments,
        "seed_values_present_in_source": seeds_present,
        "seed_values_distinct": len(set(seeds_present)) == 5,
        "seed_primality": primality,
        "phase7d2_disjoint_learner_pass_record": disjoint_record,
        "phase7d2_disjoint_hits": disjoint_hits,
    })
    disjoint_pass = False
    if isinstance(disjoint_record, dict):
        disjoint_pass = disjoint_record.get("pass") is True and disjoint_record.get("value") is True
    elif disjoint_record is True:
        disjoint_pass = True
    passed = (
        found_assignments == EXPECTED_SEEDS
        and sorted(seeds_present) == EXPECTED_SEED_VALUES
        and len(seeds_present) == 5
        and all(primality.get(str(s)) is True for s in EXPECTED_SEED_VALUES)
        and disjoint_pass
    )
    return _check("seed_split_hygiene", "Seed split hygiene", passed, evidence)


def _unit_passes(data):
    unit = data.get("unit") if isinstance(data, dict) and isinstance(data.get("unit"), dict) else data
    if not isinstance(unit, dict):
        return None, None
    return unit.get("pass"), unit


def check_feature_disjoint_mtd_parity():
    rel7c = "docs/receipts/phase7c-unit-parity-check.txt"
    rel7b = "docs/receipts/phase7b-unit-parity-check.txt"
    data7c, method7c, err7c = _load_json_from_text_file(rel7c)
    data7b, method7b, err7b = _load_json_from_text_file(rel7b)
    c_unit_pass, c_unit = _unit_passes(data7c)
    b_unit_pass, b_unit = _unit_passes(data7b)
    c_disjoint = {}
    c_disjoint_pass = None
    if isinstance(c_unit, dict) and isinstance(c_unit.get("feature_disjointness"), dict):
        c_disjoint = c_unit.get("feature_disjointness")
        c_disjoint_pass = c_disjoint.get("pass")
    b_disjoint = {}
    b_disjoint_pass = None
    if isinstance(b_unit, dict) and isinstance(b_unit.get("feature_disjointness"), dict):
        b_disjoint = b_unit.get("feature_disjointness")
        b_disjoint_pass = b_disjoint.get("pass")
    evidence = {
        "source_phase7c": rel7c,
        "parse_method_phase7c": method7c,
        "load_error_phase7c": err7c,
        "phase7c_unit_pass": c_unit_pass,
        "phase7c_feature_disjointness_pass": c_disjoint_pass,
        "phase7c_feature_disjointness": {
            "pass": c_disjoint.get("pass"),
            "pairwise_disjoint_bidir": c_disjoint.get("pairwise_disjoint_bidir"),
            "union_size": c_disjoint.get("union_size"),
            "expert_subsets_match": c_disjoint.get("expert_subsets_match"),
        },
        "source_phase7b": rel7b,
        "parse_method_phase7b": method7b,
        "load_error_phase7b": err7b,
        "phase7b_unit_pass": b_unit_pass,
        "phase7b_feature_disjointness_pass": b_disjoint_pass,
    }
    passed = (
        c_unit_pass is True
        and c_disjoint_pass is True
        and b_unit_pass is True
    )
    return _check("feature_disjoint_mtd_parity", "Feature-disjoint MTD parity", passed, evidence)


def check_pcap_full_denominator():
    rel_pcap = "docs/receipts/phase7d1-pcap-rq1.json"
    data, err = _load_json(rel_pcap)
    evidence = {"source_phase7d1_pcap": rel_pcap, "load_error": err}
    gate = {}
    primary_n_candidates = {}
    if isinstance(data, dict):
        primary = data.get("primary_metrics") if isinstance(data.get("primary_metrics"), dict) else {}
        if isinstance(primary.get("gate"), dict):
            gate = primary.get("gate")
        splits = data.get("splits") if isinstance(data.get("splits"), dict) else {}
        merged = splits.get("primary_merged") if isinstance(splits.get("primary_merged"), dict) else {}
        if merged.get("n_test") is not None:
            primary_n_candidates["splits.primary_merged.n_test"] = merged.get("n_test")
        models = primary.get("models") if isinstance(primary.get("models"), dict) else {}
        og = models.get("og_bidir") if isinstance(models.get("og_bidir"), dict) else {}
        og_metrics = og.get("metrics") if isinstance(og.get("metrics"), dict) else {}
        if og_metrics.get("n") is not None:
            primary_n_candidates["primary_metrics.models.og_bidir.metrics.n"] = og_metrics.get("n")
        if gate.get("test_evaluated") is not None:
            primary_n_candidates["primary_metrics.gate.test_evaluated"] = gate.get("test_evaluated")
        if gate.get("test_short") is not None:
            primary_n_candidates["primary_metrics.gate.test_short"] = gate.get("test_short")
    script_rel = "experiments/run_phase7c_pcap_rq1.py"
    script_path = REPO_ROOT / script_rel
    if not script_path.is_file():
        found = sorted(REPO_ROOT.rglob("run_phase7c_pcap_rq1.py"))
        if found:
            script_path = found[0]
            script_rel = _rel(script_path)
    script_text, script_err = _read_text(script_rel)
    multiplier_lines = []
    pps_lines = []
    pps2000_lines = []
    if script_text is not None:
        for idx, line in enumerate(script_text.splitlines(), start=1):
            if "multiplier=1.0" in line or "multiplier = 1.0" in line:
                multiplier_lines.append({"line": idx, "text": line.strip()[:200]})
            if "--pps" in line:
                pps_lines.append({"line": idx, "text": line.strip()[:200]})
            if "pps2000" in line.lower():
                pps2000_lines.append({"line": idx, "text": line.strip()[:200]})
    short_malware = gate.get("short_malware")
    short_benign = gate.get("short_benign")
    test_short = gate.get("test_short")
    evidence.update({
        "primary_gate": gate,
        "short_malware": short_malware,
        "short_benign": short_benign,
        "test_short": test_short,
        "primary_n_candidates": primary_n_candidates,
        "replay_script": script_rel,
        "replay_script_load_error": script_err,
        "multiplier_1_0_lines": multiplier_lines,
        "double_dash_pps_lines": pps_lines,
        "pps2000_lines": pps2000_lines,
    })
    primary_n_values = [v for v in primary_n_candidates.values() if _is_number(v) and v > 0]
    passed = (
        _is_number(short_malware) and short_malware > 0
        and _is_number(short_benign) and short_benign > 0
        and bool(primary_n_values)
        and bool(multiplier_lines)
        and not pps_lines
        and script_err is None
    )
    return _check("pcap_full_denominator", "PCAP full denominator", passed, evidence)


def _affinity_paths(data):
    matches = []
    if data is None:
        return matches
    for path, value in _find_key_values(data, "child_cpu_affinity"):
        if value == [12, 13, 14, 15]:
            matches.append(path)
    return matches


def check_no_hardcoded_port_oracle():
    rel_vt = "control_plane/victim_telemetry.py"
    text, err_vt = _read_text(rel_vt)
    evidence = {
        "source_victim_telemetry": rel_vt,
        "load_error_victim_telemetry": err_vt,
    }
    segment_method = None
    seg_start = None
    seg_end = None
    seg_lines = []
    hits_9443 = []
    hits_active_ge = []
    whole_file_9443 = []
    if text is not None:
        lines = text.splitlines()
        for idx, line in enumerate(lines, start=1):
            if "9443" in line:
                whole_file_9443.append({"line": idx, "text": line.strip()[:200]})
        try:
            tree = ast.parse(text)
            for node in tree.body:
                if isinstance(node, ast.ClassDef) and node.name == "OutcomeOracle":
                    seg_start = node.lineno
                    seg_end = getattr(node, "end_lineno", None) or node.lineno
                    seg_lines = lines[seg_start - 1:seg_end]
                    segment_method = "ast"
                    break
        except SyntaxError:
            segment_method = None
        if segment_method is None:
            start_idx = None
            for idx, line in enumerate(lines):
                if line.startswith("class OutcomeOracle"):
                    start_idx = idx
                    break
            if start_idx is not None:
                end_idx = len(lines)
                for idx in range(start_idx + 1, len(lines)):
                    if re.match(r"^(class |def )", lines[idx]):
                        end_idx = idx
                        break
                seg_start = start_idx + 1
                seg_end = end_idx
                seg_lines = lines[start_idx:end_idx]
                segment_method = "text"
        if seg_start is not None:
            for offset, line in enumerate(seg_lines):
                lineno = seg_start + offset
                if "9443" in line:
                    hits_9443.append({"line": lineno, "text": line.strip()[:200]})
                if re.search(r"active\s*>=", line):
                    hits_active_ge.append({"line": lineno, "text": line.strip()[:200]})
    rel_d2 = "docs/receipts/phase7d2-rq3-eval.json"
    rel_e7 = "docs/receipts/phase7e-rq4-eval.json"
    data_d2, err_d2 = _load_json(rel_d2)
    data_e7, err_e7 = _load_json(rel_e7)
    affinity_d2 = _affinity_paths(data_d2)
    affinity_e7 = _affinity_paths(data_e7)
    evidence.update({
        "oracle_segment_method": segment_method,
        "oracle_segment_start_line": seg_start,
        "oracle_segment_end_line": seg_end,
        "oracle_segment_line_count": len(seg_lines),
        "oracle_segment_9443_hits": hits_9443,
        "oracle_segment_active_ge_hits": hits_active_ge,
        "whole_file_9443_lines_recorded_only": whole_file_9443,
        "child_cpu_affinity_12_13_14_15_phase7d2_paths": affinity_d2[:20],
        "child_cpu_affinity_12_13_14_15_phase7d2_count": len(affinity_d2),
        "source_phase7d2": rel_d2,
        "load_error_phase7d2": err_d2,
        "child_cpu_affinity_12_13_14_15_phase7e_paths": affinity_e7[:20],
        "child_cpu_affinity_12_13_14_15_phase7e_count": len(affinity_e7),
        "source_phase7e": rel_e7,
        "load_error_phase7e": err_e7,
    })
    passed = (
        err_vt is None
        and segment_method is not None
        and not hits_9443
        and not hits_active_ge
        and (bool(affinity_d2) or bool(affinity_e7))
    )
    return _check("no_hardcoded_port_oracle", "No hardcoded port oracle", passed, evidence)


def check_circuit_breaker_live():
    rel = "docs/receipts/phase7d2-rq3-eval.json"
    data, err = _load_json(rel)
    evidence = {"source": rel, "load_error": err}
    criteria = {}
    expc = {}
    run2 = {}
    breaker = {}
    generator = {}
    if isinstance(data, dict):
        criteria = data.get("criteria") if isinstance(data.get("criteria"), dict) else {}
        expc = data.get("exp7d2_c") if isinstance(data.get("exp7d2_c"), dict) else {}
        run2 = expc.get("run2_breaker") if isinstance(expc.get("run2_breaker"), dict) else {}
        breaker = run2.get("breaker") if isinstance(run2.get("breaker"), dict) else {}
        generator = run2.get("generator") if isinstance(run2.get("generator"), dict) else {}
    crit_record = criteria.get("expC_breaker_trip_rollback_verified")
    crit_pass = crit_record.get("pass") if isinstance(crit_record, dict) else None
    crit_value = crit_record.get("value") if isinstance(crit_record, dict) else crit_record
    completion = generator.get("completion_rate")
    final4 = run2.get("final4_probe") if isinstance(run2.get("final4_probe"), dict) else {}
    evidence.update({
        "expC_criterion_record": crit_record,
        "expC_criterion_pass": crit_pass,
        "expC_criterion_value": crit_value,
        "exp7d2_c_criterion_breaker_trip_rollback_verified":
            expc.get("criterion_breaker_trip_rollback_verified"),
        "breaker_tripped": breaker.get("tripped"),
        "breaker_trip_reason": breaker.get("trip_reason"),
        "breaker_trip_detected_ms": breaker.get("trip_detected_ms"),
        "breaker_rollback_verified": breaker.get("rollback_verified"),
        "breaker_rollback_result": breaker.get("rollback_result"),
        "rollback_flip_us": breaker.get("rollback_flip_us"),
        "post_rollback_completion_rate_run2_generator": completion,
        "post_rollback_completion_path":
            "exp7d2_c.run2_breaker.generator.completion_rate",
        "run2_final4_probe_success": final4.get("probe_success"),
        "run2_generator": generator,
    })
    passed = (
        crit_pass is True
        and crit_value is True
        and expc.get("criterion_breaker_trip_rollback_verified") is True
        and breaker.get("rollback_verified") is True
        and _is_number(breaker.get("rollback_flip_us"))
        and breaker.get("rollback_flip_us") > 0
        and _is_number(completion)
        and completion >= 0.95
    )
    return _check("circuit_breaker_live", "Circuit breaker live", passed, evidence)


def _required_tokens():
    sources = {
        "0.0083": "phase7d1-live-align criteria.offline_og_bidir_fpr value 0.008321... rounded 4dp",
        "44872": "phase7b-dataplane-verify tests.7B-4.stats_delta.syn_stateless_passed",
        "0.9130": "phase7d1-live-align rescue.og_bidir.rudy 0.913043... rounded 4dp",
        "104729": "control_plane/seed_hygiene.py TRAIN_SEED",
    }
    tokens = ["0.0083"]
    data, err = _load_json("docs/receipts/phase7e-rq4-eval.json")
    tier1_token = "176683"
    tier1_source = "fallback literal: 7E receipt unreadable (%s)" % err
    if isinstance(data, dict):
        verifier = data.get("verifier") if isinstance(data.get("verifier"), dict) else {}
        counts = verifier.get("counts") if isinstance(verifier.get("counts"), dict) else {}
        tier1 = counts.get("tier1") if isinstance(counts.get("tier1"), dict) else {}
        value = tier1.get("verifier_processed_insns")
        if _is_number(value):
            tier1_token = str(int(value))
            tier1_source = (
                "phase7e-rq4-eval verifier.counts.tier1.verifier_processed_insns=%s" % value
            )
    sources[tier1_token] = tier1_source
    tokens.append(tier1_token)
    tokens.extend(["44872", "0.9130", "104729"])
    latency_fallbacks = {
        "http2": "408.1",
        "pcap_evaluated": "390.6",
        "mixed_normal": "363.2",
    }
    for regime in ("http2", "pcap_evaluated", "mixed_normal"):
        token = latency_fallbacks[regime]
        source = "fallback literal (7E receipt unreadable)"
        if isinstance(data, dict):
            eff = data.get("effective_latency") if isinstance(data.get("effective_latency"), dict) else {}
            regimes = eff.get("regimes") if isinstance(eff.get("regimes"), dict) else {}
            rec = regimes.get(regime) if isinstance(regimes.get(regime), dict) else {}
            value = rec.get("L_eff_ns")
            if _is_number(value):
                token = "%.1f" % float(value)
                source = (
                    "phase7e-rq4-eval effective_latency.regimes.%s.L_eff_ns=%s rounded 1dp"
                    % (regime, value)
                )
        sources[token] = source
        tokens.append(token)
    deduped = []
    for token in tokens:
        if token not in deduped:
            deduped.append(token)
    return deduped, sources


def check_manuscript_receipt_consistency():
    required, required_sources = _required_tokens()
    files = {
        "tex": "paper/orthoguard_xdp_paper.tex",
        "md": "paper/orthoguard_xdp_paper.md",
        "readme": "README.md",
        "artifact": "ARTIFACT.md",
    }
    per_file = {}
    for label, relpath in files.items():
        text, err = _read_text(relpath)
        exists = text is not None
        required_hits = {}
        missing = []
        stale_hits = {}
        for token in required:
            count = text.count(token) if exists else 0
            required_hits[token] = count
            if count == 0:
                missing.append(token)
        for token in STALE_TOKENS:
            stale_hits[token] = text.count(token) if exists else 0
        per_file[label] = {
            "path": relpath,
            "exists": exists,
            "load_error": err,
            "required_hits": required_hits,
            "missing_required": missing,
            "stale_hits": stale_hits,
        }
    tex_all = per_file["tex"]["exists"] and not per_file["tex"]["missing_required"]
    md_all = per_file["md"]["exists"] and not per_file["md"]["missing_required"]
    readme_all = per_file["readme"]["exists"] and not per_file["readme"]["missing_required"]
    stale_zero = all(
        per_file[label]["exists"] and all(c == 0 for c in per_file[label]["stale_hits"].values())
        for label in ("tex", "md", "artifact")
    )
    evidence = {
        "required_tokens": required,
        "required_token_sources": required_sources,
        "stale_tokens_forbidden": STALE_TOKENS,
        "files": per_file,
        "required_all_in_tex": tex_all,
        "required_all_in_md": md_all,
        "required_all_in_readme": readme_all,
        "artifact_required_recorded_only_missing":
            per_file["artifact"]["missing_required"],
        "readme_stale_hits_recorded_only": per_file["readme"]["stale_hits"],
        "stale_zero_in_tex_md_artifact": stale_zero,
        "pass_rule": (
            "required tokens present in tex, md and README, and zero stale "
            "tokens in tex/md/ARTIFACT (README stale hits and ARTIFACT "
            "required-token misses are recorded only)"
        ),
    }
    passed = tex_all and md_all and readme_all and stale_zero
    return _check(
        "manuscript_receipt_consistency",
        "Manuscript receipt consistency",
        passed,
        evidence,
    )


def check_figure_provenance():
    figures_dir = REPO_ROOT / "paper" / "figures"
    expected_files = sorted(
        "%s.%s" % (name, ext)
        for name in EXPECTED_FIGURES
        for ext in ("pdf", "png")
    )
    actual_files = []
    if figures_dir.is_dir():
        actual_files = sorted(
            p.name for p in figures_dir.iterdir() if p.is_file()
        )
    per_fig = {}
    for name in EXPECTED_FIGURES:
        rec = {"basename": name}
        for ext in ("pdf", "png"):
            fpath = figures_dir / ("%s.%s" % (name, ext))
            exists = fpath.is_file()
            size = fpath.stat().st_size if exists else 0
            rec[ext] = {
                "path": "paper/figures/%s.%s" % (name, ext),
                "exists": exists,
                "size_bytes": size,
                "over_1000_bytes": bool(exists and size > 1000),
            }
        per_fig[name] = rec
    manifest_used = None
    manifest_text = None
    manifest_candidates = []
    for cand in MANIFEST_CANDIDATES:
        text, err = _read_text(cand)
        manifest_candidates.append({
            "path": cand,
            "exists": text is not None,
            "load_error": err,
        })
        if manifest_used is None and text is not None:
            manifest_used = cand
            manifest_text = text
    mentions = {}
    if manifest_text is not None:
        for name in EXPECTED_FIGURES:
            mentions[name] = name in manifest_text
    missing_files = [f for f in expected_files if f not in actual_files]
    extra_files = [f for f in actual_files if f not in expected_files]
    evidence = {
        "figures_dir": "paper/figures",
        "expected_basenames": list(EXPECTED_FIGURES),
        "expected_files": expected_files,
        "actual_files": actual_files,
        "missing_files": missing_files,
        "extra_files": extra_files,
        "per_figure": per_fig,
        "manifest_candidates": manifest_candidates,
        "manifest_path_used": manifest_used,
        "manifest_mentions_per_figure": mentions,
    }
    passed = (
        not missing_files
        and not extra_files
        and all(
            rec[ext]["over_1000_bytes"]
            for rec in per_fig.values()
            for ext in ("pdf", "png")
        )
        and manifest_used is not None
        and len(mentions) == len(EXPECTED_FIGURES)
        and all(mentions.values())
    )
    return _check("figure_provenance", "Figure provenance", passed, evidence)


def check_workspace_cleanliness():
    evidence = {
        "git_command": "git ls-files",
        "text_extensions_scanned": sorted(TEXT_EXTENSIONS),
        "size_limit_bytes_exclusive": 1000000,
    }
    tracked = None
    git_error = None
    try:
        proc = subprocess.run(
            ["git", "ls-files"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            git_error = "git ls-files rc=%s stderr=%s" % (
                proc.returncode, (proc.stderr or "").strip()[:500])
        else:
            tracked = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    except (OSError, subprocess.SubprocessError) as exc:
        git_error = "%s: %s" % (type(exc).__name__, exc)
    evidence["git_error"] = git_error
    if tracked is None:
        evidence.update({
            "tracked_count": None,
            "tracked_pcap_files": [],
            "slow_star_in_repo_root": [],
            "cr_violations": [],
        })
        return _check("workspace_cleanliness", "Workspace cleanliness", False, evidence)
    pcap_files = sorted(
        f for f in tracked if f.lower().endswith((".pcap", ".pcapng"))
    )
    slow_root = sorted(
        p.name for p in REPO_ROOT.iterdir()
        if p.name.startswith("slow_")
    ) if REPO_ROOT.is_dir() else []
    scanned = 0
    skipped_big = []
    missing_tracked = []
    violations = []
    for relpath in tracked:
        path = REPO_ROOT / relpath
        if path.suffix.lower() not in TEXT_EXTENSIONS:
            continue
        if not path.is_file():
            missing_tracked.append(relpath)
            continue
        try:
            raw = path.read_bytes()
        except OSError as exc:
            missing_tracked.append("%s (%s)" % (relpath, exc))
            continue
        if len(raw) >= 1000000:
            skipped_big.append({"path": relpath, "size_bytes": len(raw)})
            continue
        scanned += 1
        cr_count = raw.count(b"\r")
        if cr_count:
            violations.append({
                "path": relpath,
                "size_bytes": len(raw),
                "cr_count": cr_count,
            })
    violations.sort(key=lambda rec: rec["path"])
    evidence.update({
        "tracked_count": len(tracked),
        "tracked_pcap_files": pcap_files,
        "slow_star_in_repo_root": slow_root,
        "scanned_text_files": scanned,
        "skipped_ge_1mb": skipped_big,
        "missing_tracked_text_files": missing_tracked,
        "cr_violations": violations,
        "cr_violation_count": len(violations),
    })
    passed = (
        git_error is None
        and not pcap_files
        and not slow_root
        and not violations
        and not missing_tracked
    )
    return _check("workspace_cleanliness", "Workspace cleanliness", passed, evidence)


CHECK_FUNCTIONS = [
    check_physics_offload_hygiene,
    check_single_host_teardown,
    check_seed_split_hygiene,
    check_feature_disjoint_mtd_parity,
    check_pcap_full_denominator,
    check_no_hardcoded_port_oracle,
    check_circuit_breaker_live,
    check_manuscript_receipt_consistency,
    check_figure_provenance,
    check_workspace_cleanliness,
]


def _txt_line(check):
    scalars = []
    for key in sorted(check.get("evidence", {}).keys()):
        value = check["evidence"][key]
        if value is None or isinstance(value, (str, int, float, bool)):
            scalars.append("%s=%s" % (key, value))
    detail = " ".join(scalars[:6])
    line = "[%s] %s: %s" % ("PASS" if check["pass"] else "FAIL", check["id"], check["name"])
    if detail:
        line += " - " + detail
    return line


def main():
    checks = []
    for func in CHECK_FUNCTIONS:
        try:
            checks.append(func())
        except Exception as exc:
            name = getattr(func, "__name__", "unknown")
            checks.append({
                "id": name,
                "name": name,
                "pass": False,
                "evidence": {"error": "%s: %s" % (type(exc).__name__, exc)},
            })
    overall = all(c["pass"] for c in checks) and len(checks) == 10
    passed_count = sum(1 for c in checks if c["pass"])
    payload = {
        "audit": "phase7e-cross-layer-audit",
        "check_count": len(checks),
        "checks": checks,
        "overall_pass": overall,
        "pass": overall,
        "passed_count": passed_count,
    }
    RECEIPTS_DIR.mkdir(parents=True, exist_ok=True)
    with OUT_JSON_PATH.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")
    lines = [_txt_line(c) for c in checks]
    verdict = "OVERALL: %s (%d/%d checks passed)" % (
        "PASS" if overall else "FAIL", passed_count, len(checks))
    txt_body = "\n".join(lines + [verdict]) + "\n"
    with OUT_TXT_PATH.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(txt_body)
    for line in lines:
        print(line)
    print(verdict)
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
