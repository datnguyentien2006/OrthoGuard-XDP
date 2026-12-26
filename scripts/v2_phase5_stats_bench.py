#!/usr/bin/env python3
"""Phase 5A (v2-next) Stage 2: 10-trial harness latency + 5+5-trial T4 stats.

Run under WSL2 as root from the repository root:

    python3 scripts/v2_phase5_stats_bench.py --harness /tmp/og_4c_harness

Outputs (default ``docs/receipts/v2/phase5/``):
  * ``latency-10trial-stats.json``  + ``latency-10trial-receipt.txt``
      10 independent invocations of the Phase 4C harness
      (``--bench-repeat 100000``), the 7 benchmark paths, and
      min/median/mean/p95/IQR/max ns/pkt per path over the 10 trials.
  * ``t4-5trial-stats.json``        + ``t4-5trial-receipt.txt``
      5 bidirectional trials + 5 RX-only trials of the Phase 4B-2 T4
      sustained-exfil generator (``exfil_sustained``; reused verbatim
      from ``tests/v2/test_phase4b2_live_redteam.py``). Each trial is an
      independent single-mode run with a fresh ``RedTeamTestbed``
      ``setup()``, one attach context (default for bidir,
      ``--no-tc-egress`` for RX-only), the generator, detach, and
      ``teardown()`` with ``teardown.clean == True`` required.

Honesty (project-memory Rules 7 and 9):
  * The latency numbers are ``bpf_prog_test_run`` kernel durations on the
    generic XDP/TC path under WSL2 reported by the harness as ns/pkt; they
    are NOT native-XDP hardware, line-rate, or Mpps measurements.
  * The T4 trials are Linux NetNS veth, generic XDP ingress + clsact TC
    egress under WSL2; functional red-team/plumbing measurements only, no
    native-XDP/Mpps/latency claim.
  * Nothing is estimated: every number in a receipt is parsed from an
    actual subprocess run in this session. A failed trial is recorded as
    failed (``ok: false``) and makes the overall receipt ``FAIL`` and the
    process exit non-zero; missing prerequisites abort with the exact
    unblocking message instead of fabricating a pass.
"""
import argparse
import hashlib
import json
import math
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
V2_TESTS = REPO / "tests" / "v2"

DEFAULT_HARNESS = "/tmp/og_4c_harness"
DEFAULT_XDP = REPO / "data_plane" / "v2" / "og_xdp_v2.bpf.o"
DEFAULT_TC = REPO / "data_plane" / "v2" / "og_tc_egress_v2.bpf.o"
DEFAULT_OUT_DIR = REPO / "docs" / "receipts" / "v2" / "phase5"
DEFAULT_TRIALS = 10
DEFAULT_REPEAT = 100000
DEFAULT_T4_TRIALS = 5

LATENCY_PATHS = (
    "entry_cached_drop",
    "entry_cached_pass(amortized)",
    "tier05",
    "tier1_clear_benign",
    "tier1_to_t2_gbdt_mtd",
    "tier1_to_t2_tinymlp",
    "tc_egress",
)
REQUIRED_STAT_KEYS = ("min", "median", "mean", "p95", "iqr", "max")

BENCH_LINE_RE = re.compile(
    r"^\s*(\S+)\s+retval=(\d+)\s+repeat=(\d+)\s+(\d+)\s+ns/pkt\s*$")

T4_METRICS = (
    "rows_attempted",
    "rows_sent",
    "bytes_attempted",
    "bytes_sent",
    "pings_sent",
    "pongs_ok",
    "pings_failed",
    "elapsed_s",
    "pkts_seen_delta",
    "pkts_parsed_delta",
    "verdict_block_delta",
    "verdict_pass_delta",
    "stage_tier05_delta",
    "stage_tier1_delta",
    "stage_tier2_gbdt_delta",
    "stage_tier2_mlp_delta",
    "stage_periodic_delta",
    "egress_pkts_delta",
    "egress_bytes_delta",
    "egress_drop_delta",
    "tailcall_fail_delta",
    "flows_created_delta",
    "cache_hits_delta",
)

LATENCY_HONESTY = (
    "BPF_PROG_TEST_RUN kernel durations on the generic XDP/TC path under "
    "WSL2, reported by the harness as ns/pkt with --bench-repeat 100000; "
    "NOT native-XDP hardware, line-rate, or Mpps (project-memory Rule 9)"
)
T4_HONESTY = (
    "Linux NetNS veth, generic XDP ingress + clsact TC egress under WSL2; "
    "functional red-team/plumbing suite only, no native-XDP, Mpps or "
    "latency claim (project-memory Rules 7 and 9)"
)


class T4PreflightError(RuntimeError):
    """T4 preflight could not run (missing root/prereqs); no receipt written."""


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def percentile(sorted_vals, q):
    """Linear-interpolation percentile (Hyndman-Fan type 7)."""
    if not sorted_vals:
        raise ValueError("percentile of empty sequence")
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * q
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[f] +
                 (sorted_vals[c] - sorted_vals[f]) * (k - f))


def compute_stats(values):
    vals = [float(v) for v in values]
    if not vals:
        raise ValueError("compute_stats requires at least one value")
    s = sorted(vals)
    n = len(s)
    p25 = percentile(s, 0.25)
    med = percentile(s, 0.5)
    p75 = percentile(s, 0.75)
    p95 = percentile(s, 0.95)
    mean = sum(s) / n
    return {
        "n": n,
        "min": round(s[0], 6),
        "p25": round(p25, 6),
        "median": round(med, 6),
        "mean": round(mean, 6),
        "p75": round(p75, 6),
        "p95": round(p95, 6),
        "iqr": round(p75 - p25, 6),
        "max": round(s[-1], 6),
    }


def _fmt_num(value):
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return str(value)
    f = float(value)
    if f.is_integer():
        return str(int(f))
    return ("%.6f" % f).rstrip("0").rstrip(".")


def _stats_tokens(scope, stats):
    parts = ["STATS", scope]
    for key in ("n", "min", "p25", "median", "mean", "p75", "p95", "iqr",
                "max"):
        if key in stats:
            parts.append("%s=%s" % (key, _fmt_num(stats[key])))
    return " ".join(parts)


def environment_info():
    info = {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
    }
    if hasattr(os, "uname"):
        u = os.uname()
        info["uname"] = " ".join(
            [u.sysname, u.nodename, u.release, u.version, u.machine])
    else:
        info["uname"] = platform.platform()
    return info


def command_line():
    return " ".join(
        shlex.quote(str(a)) for a in [sys.executable] + sys.argv)


def write_receipt_outputs(out_dir, stem, payload, receipt_text):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / (stem + ".json")
    txt_stem = stem[:-len("-stats")] if stem.endswith("-stats") else stem
    txt_path = out_dir / (txt_stem + "-receipt.txt")
    json_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    txt_path.write_text(receipt_text, encoding="utf-8", newline="\n")
    return json_path, txt_path


# ---------------------------------------------------------------------------
# Latency: 10 independent harness invocations
# ---------------------------------------------------------------------------
def parse_bench_output(stdout):
    found = {}
    bench_lines = []
    for line in stdout.splitlines():
        m = BENCH_LINE_RE.match(line)
        if not m:
            continue
        name, retval, repeat, ns_per_pkt = m.groups()
        if name in found:
            raise ValueError("duplicate bench line for path %r" % name)
        found[name] = {
            "retval": int(retval),
            "repeat": int(repeat),
            "ns_per_pkt": int(ns_per_pkt),
        }
        bench_lines.append(line.strip())
    return found, bench_lines


def run_latency_section(harness, xdp, tc, trials, repeat, timeout):
    argv_template = [
        str(harness), "--xdp", str(xdp), "--tc", str(tc),
        "--bench-repeat", str(repeat),
    ]
    trial_records = []
    for idx in range(1, trials + 1):
        argv = list(argv_template)
        rec = {
            "trial": idx,
            "argv": argv,
            "rc": None,
            "duration_s": None,
            "harness_pass": False,
            "harness_summary": None,
            "harness_rc_line": None,
            "paths": {},
            "missing_paths": [],
            "repeat_mismatch": [],
            "ok": False,
            "error": None,
            "stdout_sha256": None,
            "stderr_tail": "",
            "bench_lines": [],
        }
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                argv, cwd=str(REPO), capture_output=True, text=True,
                timeout=timeout)
            elapsed = time.perf_counter() - t0
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            rec["rc"] = proc.returncode
            rec["duration_s"] = round(elapsed, 3)
            rec["stdout_sha256"] = hashlib.sha256(
                stdout.encode("utf-8", "replace")).hexdigest()
            rec["stderr_tail"] = stderr[-2000:]
            rec["harness_pass"] = any(
                ln.strip() == "HARNESS: PASS" for ln in stdout.splitlines())
            for ln in stdout.splitlines():
                s = ln.strip()
                if s.startswith("== summary:"):
                    rec["harness_summary"] = s
                elif s.startswith("harness_rc="):
                    rec["harness_rc_line"] = s
            parsed, bench_lines = parse_bench_output(stdout)
            rec["paths"] = parsed
            rec["bench_lines"] = bench_lines
            rec["missing_paths"] = [
                p for p in LATENCY_PATHS if p not in parsed]
            rec["repeat_mismatch"] = [
                p for p, v in parsed.items() if v["repeat"] != repeat]
            reasons = []
            if proc.returncode != 0:
                reasons.append("rc=%s" % proc.returncode)
            if not rec["harness_pass"]:
                reasons.append("missing 'HARNESS: PASS'")
            if rec["missing_paths"]:
                reasons.append("missing paths: %s" %
                               ", ".join(rec["missing_paths"]))
            if rec["repeat_mismatch"]:
                reasons.append("repeat mismatch: %s" %
                               ", ".join(rec["repeat_mismatch"]))
            if rec["harness_rc_line"]:
                m = re.search(r"harness_rc=(\d+)", rec["harness_rc_line"])
                if m and int(m.group(1)) != proc.returncode:
                    reasons.append("harness_rc line %s != rc=%s" % (
                        rec["harness_rc_line"], proc.returncode))
            if reasons:
                rec["error"] = "; ".join(reasons)
            else:
                rec["ok"] = True
        except subprocess.TimeoutExpired:
            rec["duration_s"] = round(time.perf_counter() - t0, 3)
            rec["error"] = "timeout after %ss" % timeout
        except ValueError as exc:
            rec["duration_s"] = round(time.perf_counter() - t0, 3)
            rec["error"] = "parse error: %s" % exc
        trial_records.append(rec)

    stats = {}
    for path in LATENCY_PATHS:
        values = [
            rec["paths"][path]["ns_per_pkt"]
            for rec in trial_records if path in rec["paths"]
        ]
        stats[path] = compute_stats(values) if values else {"n": 0}
    checks = {
        "n_trials_requested": trials,
        "n_trials_rc0": sum(1 for r in trial_records if r["rc"] == 0),
        "n_harness_pass": sum(
            1 for r in trial_records if r["harness_pass"]),
        "all_trials_ok": all(r["ok"] for r in trial_records),
        "all_paths_complete": all(
            stats[p].get("n") == trials for p in LATENCY_PATHS),
        "repeat": repeat,
        "n_paths": len(LATENCY_PATHS),
    }
    checks["ok"] = bool(
        checks["all_trials_ok"] and checks["all_paths_complete"])

    payload = {
        "schema": "orthoguard-v2-phase5a-latency-10trial/1",
        "phase": "v2-next Phase 5A Stage 2",
        "generated_utc": utc_now(),
        "command": command_line(),
        "environment": dict(
            environment_info(),
            harness=str(harness),
            harness_sha256=sha256_file(harness),
            xdp_obj=str(xdp),
            xdp_sha256=sha256_file(xdp),
            tc_obj=str(tc),
            tc_sha256=sha256_file(tc),
            honesty=LATENCY_HONESTY,
        ),
        "method": {
            "trials": trials,
            "repeat": repeat,
            "paths": list(LATENCY_PATHS),
            "units": "ns/pkt",
            "statistics": list(REQUIRED_STAT_KEYS),
            "aux_statistics": ["n", "p25", "p75"],
            "percentile_method":
                "linear interpolation (Hyndman-Fan type 7)",
            "rounding_decimals": 6,
            "argv_template": argv_template,
            "invocation": "one independent harness process per trial",
            "honesty": LATENCY_HONESTY,
        },
        "trials": trial_records,
        "stats": stats,
        "checks": checks,
    }
    return payload


def build_latency_receipt_text(payload):
    p = payload
    lines = [
        "OrthoGuard-XDP v2 - Phase 5A Stage 2 latency 10-trial bench receipt",
        "generated_utc: %s" % p["generated_utc"],
        "command: %s" % p["command"],
        "harness: %s" % p["environment"]["harness"],
        "harness_sha256: %s" % p["environment"]["harness_sha256"],
        "xdp_obj: %s" % p["environment"]["xdp_obj"],
        "xdp_sha256: %s" % p["environment"]["xdp_sha256"],
        "tc_obj: %s" % p["environment"]["tc_obj"],
        "tc_sha256: %s" % p["environment"]["tc_sha256"],
        "environment: %s" % p["environment"]["uname"],
        "python: %s" % p["environment"]["python"],
        "method: %d independent harness invocations; --bench-repeat %d; "
        "%d paths; units=ns/pkt (harness-reported)" % (
            p["method"]["trials"], p["method"]["repeat"],
            len(p["method"]["paths"])),
        "statistics: min/median/mean/p95/IQR/max (+ n/p25/p75); "
        "percentile=linear interpolation (Hyndman-Fan type 7)",
        "honesty: %s" % p["environment"]["honesty"],
        "== trials ==",
    ]
    for tr in p["trials"]:
        lines.append(
            "TRIAL %d rc=%s ok=%s harness_pass=%s duration_s=%s" % (
                tr["trial"], tr["rc"], tr["ok"], tr["harness_pass"],
                tr["duration_s"]))
        if tr.get("argv"):
            lines.append("  argv: %s" % " ".join(tr["argv"]))
        if tr.get("harness_summary"):
            lines.append("  summary: %s" % tr["harness_summary"])
        if tr.get("error"):
            lines.append("  error: %s" % tr["error"])
        if tr.get("stderr_tail"):
            lines.append("  stderr_tail: %s" %
                         tr["stderr_tail"].replace("\n", " | ")[-500:])
        for path in LATENCY_PATHS:
            entry = tr["paths"].get(path)
            if entry is None:
                lines.append("  %-28s MISSING" % path)
            else:
                lines.append(
                    "  %-28s retval=%d repeat=%d ns_per_pkt=%d" % (
                        path, entry["retval"], entry["repeat"],
                        entry["ns_per_pkt"]))
    lines.append("== stats (ns/pkt) ==")
    for path in LATENCY_PATHS:
        lines.append(_stats_tokens(path, p["stats"][path]))
    lines.append("== checks ==")
    for key in ("n_trials_requested", "n_trials_rc0", "n_harness_pass",
                "all_trials_ok", "all_paths_complete", "repeat",
                "n_paths", "ok"):
        lines.append("%s=%s" % (key, p["checks"][key]))
    lines.append("PHASE5A_LATENCY_10TRIAL: %s" %
                 ("PASS" if p["checks"]["ok"] else "FAIL"))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# T4: 5 bidir trials + 5 rx-only trials reusing the phase4b2 generator
# ---------------------------------------------------------------------------
def load_redteam():
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))
    if str(V2_TESTS) not in sys.path:
        sys.path.insert(0, str(V2_TESTS))
    try:
        import test_phase4b2_live_redteam as RT  # noqa: E402
    except Exception as exc:  # noqa: BLE001 - report preflight blocker
        raise T4PreflightError(
            "cannot import tests/v2/test_phase4b2_live_redteam.py: %s: %s"
            % (type(exc).__name__, exc))
    return RT


def _t4_mode_summary(result, mode):
    prefix = mode + "_"
    ex = result[prefix + "exfil"]  # KeyError if the scenario shape drifted
    client = ex["client"]
    summary = {
        "outcome": ex.get("outcome"),
        "completed": bool(client.get("completed")),
        "rows_attempted": client.get("rows_attempted"),
        "rows_sent": ex.get("rows_before_block_or_completion"),
        "bytes_attempted": client.get("bytes_attempted"),
        "bytes_sent": ex.get("bytes_before_block_or_completion"),
        "pings_sent": ex.get("pings_sent"),
        "pongs_ok": ex.get("pongs_ok"),
        "pings_failed": ex.get("pings_failed"),
        "elapsed_s": client.get("elapsed_s"),
        "stop_reason": client.get("stop_reason"),
        "stop_at": client.get("stop_at"),
        "detach_ok": ex.get("detach_ok"),
        "daemon_errors": ex.get("daemon_errors"),
        "flows_f28_f29_dump": ex.get("flows_f28_f29_dump"),
        "f28_f29_note": ex.get("f28_f29_note"),
        "attach_argv": ex.get("attach_argv"),
        "bundle_before": result.get(prefix + "bundle_before"),
        "bundle_after": result.get(prefix + "bundle_after"),
    }
    delta_names = (
        "pkts_seen_delta", "pkts_parsed_delta", "verdict_block_delta",
        "verdict_pass_delta", "stage_tier05_delta", "stage_tier1_delta",
        "stage_tier2_gbdt_delta", "stage_tier2_mlp_delta",
        "stage_periodic_delta", "egress_pkts_delta", "egress_bytes_delta",
        "egress_drop_delta", "tailcall_fail_delta", "flows_created_delta",
        "cache_hits_delta",
    )
    for name in delta_names:
        summary[name] = result.get(prefix + name)
    numeric_required = (
        "rows_attempted", "rows_sent", "bytes_attempted", "bytes_sent",
        "pings_sent", "pongs_ok", "pings_failed", "elapsed_s",
    ) + delta_names
    for key in numeric_required:
        val = summary.get(key)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValueError(
                "%s%s is not numeric in T4 result: %r" % (
                    prefix, key, val))
    return summary


def _assert_t4_single_mode(result, client, mode, attach_argv,
                           detach_ok, errors):
    """Mirror the per-mode assertion block of scenario_table4_sustained_exfil."""
    prefix = mode + "_"
    assert client.get("error") is None, client
    assert client.get("connect_error") is None, client
    assert client.get("rows_attempted") == 260, client
    assert client.get("bytes_attempted", 0) >= 256 * 1024, client
    assert client.get("bytes_sent", 0) <= client.get(
        "bytes_attempted", 0), client
    assert client.get("rows_sent", 0) <= 260, client
    assert isinstance(client.get("pings_sent"), int), client
    assert 0 <= client.get("pongs_ok", 0) <= client.get(
        "pings_sent", 0), client
    if client.get("completed"):
        assert client.get("rows_sent") == 260, client
        assert client.get("bytes_sent") == client.get(
            "bytes_attempted"), client
        assert client.get("pings_failed") == 0, client
    else:
        assert client.get("stop_reason"), client
    assert not any(str(a).startswith("--tau") for a in attach_argv), \
        attach_argv
    for key in (
            "pkts_seen_delta", "verdict_block_delta", "verdict_pass_delta",
            "stage_periodic_delta", "egress_pkts_delta",
            "egress_bytes_delta", "egress_drop_delta",
            "tailcall_fail_delta"):
        value = result.get(prefix + key)
        assert isinstance(value, int) and not isinstance(value, bool), (
            prefix + key, value)
    if mode == "bidir":
        assert "--no-tc-egress" not in attach_argv, attach_argv
        assert result[prefix + "egress_pkts_delta"] >= 1, result
        assert result[prefix + "egress_bytes_delta"] >= 0, result
        assert 0 <= result[prefix + "egress_drop_delta"] <= \
            result[prefix + "egress_pkts_delta"], result
        assert result[prefix + "stage_periodic_delta"] >= 0, result
        assert result[prefix + "pkts_seen_delta"] >= 1, result
        assert result[prefix + "tailcall_fail_delta"] == 0, result
    else:
        assert "--no-tc-egress" in attach_argv, attach_argv
        assert result[prefix + "egress_pkts_delta"] == 0, result
        assert result[prefix + "egress_bytes_delta"] == 0, result
        assert result[prefix + "egress_drop_delta"] == 0, result
        assert result[prefix + "stage_periodic_delta"] >= 0, result
        assert result[prefix + "pkts_seen_delta"] >= 1, result
        assert result[prefix + "tailcall_fail_delta"] == 0, result
    assert detach_ok is True, result
    assert not errors, errors
    rows = client.get("rows_sent", 0)
    if rows >= 48:
        assert result[prefix + "stage_periodic_delta"] >= 1, (
            "sustained %s exfil sent >=48 rows but recorded no "
            "stage_periodic delta: %s" % (mode, result))
    return bool(rows >= 48 and result[prefix + "stage_periodic_delta"] >= 1)


def _run_one_t4_trial(idx, pair_index, mode, RT, shipped):
    prefix = mode + "_"
    rec = {
        "trial": idx,
        "pair_index": pair_index,
        "mode": mode,
        "ok": False,
        "scenario_ok": False,
        "error": None,
        "teardown": None,
        "teardown_clean": False,
        "work_dir": None,
        "work_dir_removed": False,
        "work_dir_removal_error": None,
        "summary": None,
        "periodic_crossing_observed": None,
        "scenario_result": None,
    }
    work = None
    tb = None
    try:
        work = Path(tempfile.mkdtemp(
            prefix="og_phase5a_t4_%02d_%s_" % (idx, mode)))
        rec["work_dir"] = str(work)
        tb = RT.RedTeamTestbed(work)
        tb.setup()
        if mode == "bidir":
            attach_ctx = RT.P3B.attached()
        elif mode == "rx_only":
            attach_ctx = RT.P3B.attached(
                extra_attach_args=("--no-tc-egress",))
        else:
            raise ValueError("unknown T4 mode: %r" % (mode,))
        with attach_ctx as daemon:
            fields_before = RT.read_bundle_fields()
            RT.assert_shipped_bundle(fields_before, shipped)
            before = daemon.poll_once()
            RT._require_stats_keys(
                before, ("egress_drop", "stage_periodic"),
                "t4 " + mode)
            exfil = tb.run_client(*RT._sustained_exfil_args(), timeout=120)
            after = daemon.poll_once()
            flows = RT.P3B._dump_flow_egress(daemon)
            attach_argv = list(daemon.attach_argv_used or [])
            fields_after = RT.read_bundle_fields()
            RT.assert_shipped_bundle(fields_after, shipped)
        detach_ok = daemon.detach_ok
        errors = list(daemon.errors)
        deltas = RT._deltas(before, after)
        RT._require_stats_keys(
            after, ("egress_drop", "stage_periodic"), "t4 " + mode)
        result = {
            prefix + "bundle_before": fields_before,
            prefix + "bundle_after": fields_after,
        }
        result.update({prefix + k: v for k, v in deltas.items()})
        block = RT._t4_block(result, prefix, exfil, flows, attach_argv)
        block["detach_ok"] = detach_ok
        block["daemon_errors"] = errors
        result[prefix + "exfil"] = block
        periodic_crossed = _assert_t4_single_mode(
            result, exfil, mode, attach_argv, detach_ok, errors)
        rec["scenario_result"] = result
        rec["summary"] = _t4_mode_summary(result, mode)
        rec["periodic_crossing_observed"] = periodic_crossed
        rec["scenario_ok"] = True
    except Exception as exc:  # noqa: BLE001 - record failed trial honestly
        rec["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        if tb is not None:
            try:
                td = tb.teardown()
            except Exception as exc:  # noqa: BLE001 - teardown recorded
                td = {
                    "clean": False,
                    "teardown_errors": [
                        "teardown raised %s: %s" % (
                            type(exc).__name__, exc)],
                }
            rec["teardown"] = td
            rec["teardown_clean"] = bool(
                isinstance(td, dict) and td.get("clean") is True)
        else:
            rec["teardown"] = {
                "clean": False,
                "skipped": True,
                "teardown_errors": [
                    "teardown skipped: RedTeamTestbed not constructed"],
            }
            rec["teardown_clean"] = False
    if work is not None and (rec["teardown_clean"] or tb is None):
        try:
            shutil.rmtree(work)
        except Exception as exc:  # noqa: BLE001 - removal failure recorded
            rec["work_dir_removal_error"] = "%s: %s" % (
                type(exc).__name__, exc)
        rec["work_dir_removed"] = not work.exists()
    rec["ok"] = bool(
        rec["scenario_ok"] and rec["teardown_clean"]
        and rec["work_dir_removed"]
        and rec["work_dir_removal_error"] is None
        and rec["error"] is None)
    return rec


def run_t4_section(trials):
    RT = load_redteam()
    P3B = RT.P3B
    try:
        P3B._preflight()
    except BaseException as exc:  # includes SkipTest when prereqs absent
        msg = str(exc) or type(exc).__name__
        raise T4PreflightError(
            "P3B._preflight failed: %s: %s" % (type(exc).__name__, msg))
    shipped = RT.shipped_defaults()
    try:
        RT.require_shipped_defaults(shipped)
        if set(shipped) != set(RT.P4A.SHIPPED_FIELDS):
            raise T4PreflightError(
                "shipped defaults keys %r != expected %r" % (
                    sorted(shipped), sorted(RT.P4A.SHIPPED_FIELDS)))
    except T4PreflightError:
        raise
    except Exception as exc:
        raise T4PreflightError(
            "shipped defaults check failed: %s: %s" % (
                type(exc).__name__, exc))
    gen_args = [str(a) for a in RT._sustained_exfil_args()]
    recs = []
    idx = 0
    total = trials * 2
    for pair_index in range(1, trials + 1):
        for mode in ("bidir", "rx_only"):
            idx += 1
            rec = _run_one_t4_trial(
                idx, pair_index, mode, RT, shipped)
            recs.append(rec)
            print(
                "T4 trial %d/%d [%s #%d]: ok=%s teardown_clean=%s%s" % (
                    idx, total, mode, pair_index, rec["ok"],
                    rec["teardown_clean"],
                    "" if rec["error"] is None else
                    " error=%s" % rec["error"]))
    return RT, shipped, gen_args, recs


def build_t4_stats(records, trials):
    valid = [r for r in records if r.get("ok") is True]
    stats = {
        "n_trials_requested": trials * 2,
        "n_trials_ok": len(valid),
        "bidir": {
            "metrics": {},
            "outcome_counts": {},
            "completed_count": 0,
            "periodic_crossing_count": 0,
        },
        "rx_only": {
            "metrics": {},
            "outcome_counts": {},
            "completed_count": 0,
            "periodic_crossing_count": 0,
        },
        "measured_difference": {
            "bytes_rx_minus_bidir": {},
            "pairs": [],
        },
    }
    for mode in ("bidir", "rx_only"):
        summaries = [
            r["summary"] for r in valid
            if r.get("mode") == mode
            and isinstance(r.get("summary"), dict)
        ]
        for metric in T4_METRICS:
            vals = [
                s[metric] for s in summaries
                if isinstance(s.get(metric), (int, float))
                and not isinstance(s.get(metric), bool)
            ]
            stats[mode]["metrics"][metric] = (
                compute_stats(vals) if vals else {"n": 0})
        outcomes = {}
        for s in summaries:
            name = str(s.get("outcome"))
            outcomes[name] = outcomes.get(name, 0) + 1
        stats[mode]["outcome_counts"] = dict(sorted(outcomes.items()))
        stats[mode]["completed_count"] = sum(
            1 for s in summaries if s.get("completed") is True)
        stats[mode]["periodic_crossing_count"] = sum(
            1 for r in valid
            if r.get("mode") == mode
            and r.get("periodic_crossing_observed") is True)

    pairs = []
    diffs = []
    for pair_index in range(1, trials + 1):
        b = next(
            (r for r in valid if r.get("mode") == "bidir"
             and r.get("pair_index") == pair_index), None)
        rx = next(
            (r for r in valid if r.get("mode") == "rx_only"
             and r.get("pair_index") == pair_index), None)
        if b is None or rx is None:
            continue
        b_bytes = (b.get("summary") or {}).get("bytes_sent")
        rx_bytes = (rx.get("summary") or {}).get("bytes_sent")
        if (isinstance(b_bytes, bool) or not isinstance(b_bytes, (int, float))
                or isinstance(rx_bytes, bool)
                or not isinstance(rx_bytes, (int, float))):
            continue
        diff = rx_bytes - b_bytes
        pairs.append({
            "pair_index": pair_index,
            "bidir_trial": b.get("trial"),
            "rx_only_trial": rx.get("trial"),
            "bidir_bytes_sent": b_bytes,
            "rx_only_bytes_sent": rx_bytes,
            "bytes_difference_rx_minus_bidir": diff,
        })
        diffs.append(diff)
    stats["measured_difference"]["pairs"] = pairs
    if diffs:
        stats["measured_difference"]["bytes_rx_minus_bidir"] = \
            compute_stats(diffs)
    else:
        stats["measured_difference"]["bytes_rx_minus_bidir"] = {"n": 0}

    checks = {
        "n_trials_requested": trials * 2,
        "n_trials_ok": len(valid),
        "n_bidir_trials_ok": sum(
            1 for r in valid if r.get("mode") == "bidir"),
        "n_rx_only_trials_ok": sum(
            1 for r in valid if r.get("mode") == "rx_only"),
        "n_bidir_summaries": sum(
            1 for r in valid if r.get("mode") == "bidir"
            and isinstance(r.get("summary"), dict)),
        "n_rx_only_summaries": sum(
            1 for r in valid if r.get("mode") == "rx_only"
            and isinstance(r.get("summary"), dict)),
        "all_teardowns_clean": (
            len(records) == trials * 2
            and all(r.get("teardown_clean") is True for r in records)),
        "all_scenarios_ok": (
            len(records) == trials * 2
            and all(r.get("scenario_ok") is True for r in records)),
        "all_trials_ok": len(valid) == trials * 2,
        "all_metric_stats_complete": all(
            stats[m]["metrics"].get(metric, {}).get("n") == trials
            for m in ("bidir", "rx_only") for metric in T4_METRICS),
        "all_teardowns_recorded": (
            len(records) == trials * 2
            and all(isinstance(r.get("teardown"), dict)
                    for r in records)),
        "all_work_dirs_removed": (
            len(records) == trials * 2
            and all(r.get("work_dir_removed") is True
                    for r in records)),
        "n_pairs": len(pairs),
        "all_pairs_complete": len(pairs) == trials,
    }
    checks["ok"] = bool(
        checks["n_trials_ok"] == trials * 2
        and checks["n_bidir_trials_ok"] == trials
        and checks["n_rx_only_trials_ok"] == trials
        and checks["n_bidir_summaries"] == trials
        and checks["n_rx_only_summaries"] == trials
        and checks["all_teardowns_clean"]
        and checks["all_scenarios_ok"]
        and checks["all_trials_ok"]
        and checks["all_metric_stats_complete"]
        and checks["all_teardowns_recorded"]
        and checks["all_work_dirs_removed"]
        and checks["all_pairs_complete"])
    return stats, checks


def build_t4_payload(RT, shipped, gen_args, records, trials):
    stats, checks = build_t4_stats(records, trials)
    payload = {
        "schema": "orthoguard-v2-phase5a-t4-5trial/1",
        "phase": "v2-next Phase 5A Stage 2",
        "generated_utc": utc_now(),
        "command": command_line(),
        "environment": dict(environment_info(), honesty=T4_HONESTY),
        "shipped_thresholds": shipped,
        "shipped_thresholds_source": str(RT.P4A.EXPORTED_H),
        "method": {
            "trials_per_mode": trials,
            "trials_total": trials * 2,
            "modes": ["bidir", "rx_only"],
            "mode_execution": (
                "alternating independent single-mode trials (for each "
                "pair 1..N run bidir then rx_only): every trial creates a "
                "fresh RedTeamTestbed, setup(), one attach context "
                "(bidir default; rx_only --no-tc-egress), the "
                "exfil_sustained generator, detach, then teardown()"),
            "generator_module": "tests/v2/test_phase4b2_live_redteam.py",
            "generator_function": (
                "RedTeamTestbed + _sustained_exfil_args + _t4_block + "
                "_deltas + _require_stats_keys (exfil_sustained generator; "
                "assertions mirror scenario_table4_sustained_exfil)"),
            "generator_client_mode": "exfil_sustained",
            "generator_args": gen_args,
            "teardown_per_trial": True,
            "metrics": list(T4_METRICS),
            "statistics": list(REQUIRED_STAT_KEYS),
            "aux_statistics": ["n", "p25", "p75"],
            "percentile_method":
                "linear interpolation (Hyndman-Fan type 7)",
            "rounding_decimals": 6,
            "honesty": T4_HONESTY,
        },
        "trials": records,
        "stats": stats,
        "checks": checks,
    }
    return payload


def build_t4_receipt_text(payload):
    p = payload
    lines = [
        "OrthoGuard-XDP v2 - Phase 5A Stage 2 T4 5-trial sustained-exfil "
        "receipt",
        "generated_utc: %s" % p["generated_utc"],
        "command: %s" % p["command"],
        "environment: %s" % p["environment"]["uname"],
        "python: %s" % p["environment"]["python"],
        "shipped_thresholds: %s" % json.dumps(
            p["shipped_thresholds"], sort_keys=True),
        "shipped_thresholds_source: %s" %
        p["shipped_thresholds_source"],
        "generator: %s (%s)" % (
            p["method"]["generator_module"],
            p["method"]["generator_function"]),
        "generator_mode: %s" % p["method"]["generator_client_mode"],
        "generator_args: %s" % " ".join(p["method"]["generator_args"]),
        "method: %d trials per mode (%d total); %s; "
        "teardown_per_trial=%s" % (
            p["method"]["trials_per_mode"],
            p["method"]["trials_total"],
            p["method"]["mode_execution"],
            p["method"]["teardown_per_trial"]),
        "statistics: min/median/mean/p95/IQR/max (+ n/p25/p75); "
        "percentile=linear interpolation (Hyndman-Fan type 7)",
        "honesty: %s" % p["environment"]["honesty"],
        "== trials ==",
    ]
    for tr in p["trials"]:
        lines.append(
            "TRIAL %d mode=%s pair_index=%s ok=%s scenario_ok=%s "
            "teardown_clean=%s%s" % (
                tr["trial"], tr.get("mode"), tr.get("pair_index"),
                tr["ok"], tr.get("scenario_ok"), tr["teardown_clean"],
                "" if tr["error"] is None else
                " error=%s" % tr["error"]))
        td = tr.get("teardown") or {}
        lines.append(
            "  teardown: clean=%s netns_remaining=%s bpffs_files=%s "
            "bpffs_dirs=%s detach_errors=%s teardown_errors=%s" % (
                td.get("clean"), td.get("netns_remaining"),
                td.get("bpffs_files"), td.get("bpffs_dirs"),
                td.get("detach_errors"), td.get("teardown_errors")))
        lines.append("  work_dir_removed=%s%s" % (
            tr.get("work_dir_removed"),
            "" if not tr.get("work_dir_removal_error") else
            " work_dir_removal_error=%s" % tr["work_dir_removal_error"]))
        m = tr.get("summary")
        if not isinstance(m, dict):
            lines.append("  summary: MISSING")
            continue
        lines.append(
            "  summary: outcome=%s completed=%s rows=%s/%s bytes=%s/%s "
            "pings=%s pongs=%s failed=%s periodic=%s block=%s pass=%s "
            "pkts_seen=%s egress_pkts=%s egress_bytes=%s egress_drop=%s "
            "tailcall_fail=%s" % (
                m.get("outcome"), m.get("completed"),
                m.get("rows_sent"), m.get("rows_attempted"),
                m.get("bytes_sent"), m.get("bytes_attempted"),
                m.get("pings_sent"), m.get("pongs_ok"),
                m.get("pings_failed"), m.get("stage_periodic_delta"),
                m.get("verdict_block_delta"),
                m.get("verdict_pass_delta"), m.get("pkts_seen_delta"),
                m.get("egress_pkts_delta"), m.get("egress_bytes_delta"),
                m.get("egress_drop_delta"),
                m.get("tailcall_fail_delta")))
    lines.append("== stats ==")
    for mode in ("bidir", "rx_only"):
        mc = p["stats"][mode]
        lines.append("OUTCOMES %s counts=%s completed=%d "
                     "periodic_crossing=%d" % (
                         mode, json.dumps(mc["outcome_counts"],
                                          sort_keys=True),
                         mc["completed_count"],
                         mc["periodic_crossing_count"]))
        for metric in T4_METRICS:
            lines.append(_stats_tokens(
                "%s.%s" % (mode, metric), mc["metrics"][metric]))
    md = p["stats"]["measured_difference"]
    for pair in md.get("pairs", []):
        lines.append(
            "PAIR %d bidir_trial=%s rx_only_trial=%s bidir_bytes=%s "
            "rx_only_bytes=%s bytes_difference_rx_minus_bidir=%s" % (
                pair["pair_index"], pair["bidir_trial"],
                pair["rx_only_trial"], pair["bidir_bytes_sent"],
                pair["rx_only_bytes_sent"],
                pair["bytes_difference_rx_minus_bidir"]))
    bytes_stats = md.get("bytes_rx_minus_bidir", {})
    if bytes_stats.get("n"):
        lines.append(_stats_tokens(
            "measured_difference.bytes", bytes_stats))
    else:
        lines.append("STATS measured_difference.bytes n=0")
    lines.append("== checks ==")
    for key in ("n_trials_requested", "n_trials_ok",
                "n_bidir_trials_ok", "n_rx_only_trials_ok",
                "n_bidir_summaries", "n_rx_only_summaries",
                "all_teardowns_clean", "all_scenarios_ok",
                "all_trials_ok", "all_metric_stats_complete",
                "all_teardowns_recorded", "all_work_dirs_removed",
                "n_pairs", "all_pairs_complete", "ok"):
        lines.append("%s=%s" % (key, p["checks"][key]))
    lines.append("PHASE5A_T4_5TRIAL: %s" %
                 ("PASS" if p["checks"]["ok"] else "FAIL"))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--harness", default=DEFAULT_HARNESS,
                    help="compiled og_v2_test_harness binary "
                         "(default: %s)" % DEFAULT_HARNESS)
    ap.add_argument("--xdp", default=str(DEFAULT_XDP))
    ap.add_argument("--tc", default=str(DEFAULT_TC))
    ap.add_argument("--trials", type=int, default=DEFAULT_TRIALS)
    ap.add_argument("--repeat", type=int, default=DEFAULT_REPEAT)
    ap.add_argument("--t4-trials", type=int, default=DEFAULT_T4_TRIALS)
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    ap.add_argument("--timeout", type=float, default=600.0,
                    help="timeout per harness invocation (s)")
    ap.add_argument("--skip-latency", action="store_true")
    ap.add_argument("--skip-t4", action="store_true")
    args = ap.parse_args(argv)

    out_dir = Path(args.out_dir)
    ok_overall = True

    if not args.skip_latency:
        harness = Path(args.harness)
        xdp = Path(args.xdp)
        tc = Path(args.tc)
        problems = []
        if not harness.is_file():
            problems.append("harness not found: %s" % harness)
        elif not os.access(str(harness), os.X_OK):
            problems.append("harness not executable: %s" % harness)
        for label, path in (("xdp object", xdp), ("tc object", tc)):
            if not path.is_file():
                problems.append("%s not found: %s" % (label, path))
        if problems:
            for msg in problems:
                print("LATENCY_INPUT_MISSING: %s" % msg, file=sys.stderr)
            return 2
        if args.trials < 1 or args.repeat < 1:
            print("LATENCY_INPUT_INVALID: --trials and --repeat must be >= 1",
                  file=sys.stderr)
            return 2
        payload = run_latency_section(
            harness, xdp, tc, args.trials, args.repeat, args.timeout)
        stem = "latency-%dtrial-stats" % args.trials
        txt = build_latency_receipt_text(payload)
        jp, tp = write_receipt_outputs(out_dir, stem, payload, txt)
        print("wrote %s (%d trials, repeat=%d, 7 paths)" % (
            jp, args.trials, args.repeat))
        print("wrote %s" % tp)
        print("latency checks ok=%s" % payload["checks"]["ok"])
        if not payload["checks"]["ok"]:
            ok_overall = False

    if not args.skip_t4:
        if args.t4_trials < 1:
            print("T4_INPUT_INVALID: --t4-trials must be >= 1",
                  file=sys.stderr)
            return 2
        try:
            RT, shipped, gen_args, records = run_t4_section(
                args.t4_trials)
        except T4PreflightError as exc:
            print("T4_PREFLIGHT_BLOCKED: %s" % exc, file=sys.stderr)
            return 2
        payload = build_t4_payload(
            RT, shipped, gen_args, records, args.t4_trials)
        stem = "t4-%dtrial-stats" % args.t4_trials
        txt = build_t4_receipt_text(payload)
        jp, tp = write_receipt_outputs(out_dir, stem, payload, txt)
        print("wrote %s (%d trials bidir + %d trials rx-only)" % (
            jp, args.t4_trials, args.t4_trials))
        print("wrote %s" % tp)
        print("t4 checks ok=%s" % payload["checks"]["ok"])
        if not payload["checks"]["ok"]:
            ok_overall = False

    return 0 if ok_overall else 1


if __name__ == "__main__":
    sys.exit(main())
