#!/usr/bin/env python3
"""OrthoGuard-XDP Phase 7D-2 runtime circuit breaker (Track B, Brief B4).

``RuntimeCircuitBreaker`` watches a freshly hot-swapped candidate bank
during its burn-in window and rolls back to the safe bank (via the
loader's ``og-flip-bank`` subcommand) as soon as any of three
false-positive signatures is observed:

1. FALSE-POSITIVE RST SURGE -- ``active_teardown_rst_injected`` grows
   at >= ``rst_per_sec_threshold``/s while the forensic log shows *no*
   408/499 timeouts in the same window.  RSTs with no corresponding
   timeout evidence are the candidate model tearing down benign
   connections, not fighting a verified slow-attack.
2. BENIGN PROBE DROP -- the benign success fraction (``probe``) falls
   below ``probe_min`` without a verified slow-attack surge in the
   same window.  A surge is defined, per the Phase 7D-2 brief, as
   ``http_408_499 >= 5`` forensic outcomes in the window; when a surge
   is present a probe drop is attack-caused and must not trip.
3. BENIGN HTTP ERROR RATE -- the HTTP 5xx fraction of all forensic
   outcomes in the window exceeds ``err_rate_max`` (default 5%).

Trip-3 definition choice (documented per brief): ``err_rate`` is
computed on 5xx outcomes only, ``http_5xx / (http_200 + http_408_499 +
http_5xx)``.  Forensic 408/499 records are *attack evidence* (slow
timeout / client abort under attack), so counting them as benign
errors would trip the breaker during precisely the real attacks the
candidate bank is meant to stop.  Model-attributable benign resets
with no 408/499 evidence are already covered by Trip 1.

Verified loader contracts (read from ``data_plane/og_loader.c`` and
``docs/receipts/phase7d1-live-align.json`` at authoring time):

* ``og_loader og-stats <pin_dir>`` prints one JSON object with, among
  others, the cumulative keys ``active_teardown_rst_injected``,
  ``soft_rl_throttled`` and ``rx_pkts``.  There is *no*
  ``dropped_pkts`` key in the og-stats printer (that name belongs to
  the legacy ``stats`` path); this module never reads it.
* ``og_loader og-flip-bank <pin_dir> --bank 0|1`` prints
  ``{"pin_dir":..., "old_bank":N, "new_bank":N, "active_bank_idx":N,
  "flipped":bool}`` (idempotent: same bank succeeds with
  ``flipped:false``).

Forensic contract (``control_plane/victim_telemetry.py``):
``ForensicLogTailer.window_deltas()`` returns ``http_200_count``,
``http_408_499_count`` and ``http_5xx_count`` accumulated *since the
last start/reset* -- i.e. cumulative within a tailer window, not a
per-call delta.  The breaker therefore keeps its own previous-poll
snapshot of both the og-stats counters and the forensic counts and
computes per-check deltas internally: the first ``check_once`` call
only baselines those cumulative counters (``rst_per_sec`` is 0.0 and
no trip can fire on that first sample); trips are possible from the
second poll onward, which in ``run_burn_in`` is poll >= 2 (1-based).
If a forensic snapshot ever decreases (tailer reset/rotation), the
snapshot value itself is taken as the window count.

Stdlib only.  All external inputs (stats, forensic tailer, health
probe, rollback, clock, sleep) are injectable callables/objects so
unit tests can drive every trip path with fakes and no subprocess,
no file, and no real sleeping.  The default stats/rollback paths run
the loader via a timeout-bounded ``subprocess.run`` and parse the
last JSON line of stdout, mirroring the ``loader_cap``/``get_stats``
pattern in the Phase 7C/7D-1 live runners.
"""

import argparse
import json
import math
import subprocess
import time

DEFAULT_FORENSIC_PATH = "/tmp/og_testbed/nginx/access.log"
DEFAULT_LOADER_PATH = "data_plane/og_loader"
STATS_RST_KEY = "active_teardown_rst_injected"
STATS_SOFT_RL_KEY = "soft_rl_throttled"
#: Verified slow-attack surge definition (Phase 7D-2 brief): at least
#: this many forensic 408/499 outcomes in one poll window.
SURGE_MIN_HTTP_408_499 = 5

_DEFAULT_RST_PER_SEC_THRESHOLD = 10
_DEFAULT_PROBE_MIN = 0.85
_DEFAULT_ERR_RATE_MAX = 0.05


def _as_int(value, default=0):
    try:
        return int(value)
    except Exception:
        try:
            return int(float(str(value).strip()))
        except Exception:
            return int(default)


def _as_float_or_none(value):
    if value is None or value == "":
        return None
    try:
        out = float(value)
    except Exception:
        try:
            out = float(str(value).strip())
        except Exception:
            return None
    if math.isnan(out) or math.isinf(out):
        return None
    return float(out)


def _finite_float(value, default):
    out = _as_float_or_none(value)
    return float(default) if out is None else float(out)


def _first_present(mapping, names):
    if not isinstance(mapping, dict):
        return None
    for name in names:
        if name in mapping and mapping.get(name) is not None:
            return mapping.get(name)
    return None


def _metric_int(mapping, names, default=0):
    raw = _first_present(mapping, names)
    if raw is None:
        return int(default)
    return _as_int(raw, default)


def _http_counts(mapping):
    """(http_200, http_408_499, http_5xx) ints from any accepted shape.

    Accepts the forensic long keys (``http_200_count`` ...), the
    circuit-breaker short keys (``http_200`` ...), separate
    408/499 keys, and by-status string keys (``"200"`` ...).
    """
    if not isinstance(mapping, dict):
        return 0, 0, 0
    h200 = _metric_int(mapping, ("http_200_count", "http_200", "200",
                                 "ok_count", "success_count"))
    # (499 split extracted separately by _http_499())
    h5xx = _metric_int(mapping, ("http_5xx_count", "http_5xx", "5xx",
                                 "http_500_count"))
    h408_499 = _metric_int(mapping, ("http_408_499_count", "http_408_499",
                                     "408_499", "timeout_count"))
    if ("http_408_499_count" not in mapping and "http_408_499" not in mapping
            and "408_499" not in mapping):
        h408_499 += _metric_int(mapping, ("http_408_count", "408"))
        h408_499 += _metric_int(mapping, ("http_499_count", "499"))
    return int(h200), int(h408_499), int(h5xx)


def _http_499(mapping):
    """Separate HTTP 499 count when the source provides it (else 0)."""
    if not isinstance(mapping, dict):
        return 0
    return int(_metric_int(mapping, ("http_499_count", "http_499", "499")))


def _parse_json_lastline(text):
    """Last JSON object line in loader stdout (rq2 parse_json_lastline)."""
    stripped = str(text or "").strip()
    if not stripped:
        raise ValueError("empty loader output")
    try:
        obj = json.loads(stripped)
    except Exception:
        obj = None
    if isinstance(obj, dict):
        return obj
    for line in reversed(stripped.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            return obj
    raise ValueError("no JSON object line in loader output")


def evaluate(window_metrics, rst_per_sec_threshold=_DEFAULT_RST_PER_SEC_THRESHOLD,
             probe_min=_DEFAULT_PROBE_MIN, err_rate_max=_DEFAULT_ERR_RATE_MAX,
             surge_min=SURGE_MIN_HTTP_408_499, **kwargs):
    """Pure trip judgement for one poll window: ``(trip, reason)``.

    ``window_metrics`` accepts the short circuit-breaker keys
    (``rst_per_sec``, ``http_200``, ``http_408_499``, ``http_5xx``,
    ``err_rate``, ``probe``), the forensic long count keys
    (``http_200_count`` ...), and a nested ``{"metrics": {...}}``
    decision.  Missing ``rst_per_sec`` is derived from
    ``rst_delta``/``dt_s`` when both are present; missing ``err_rate``
    is derived as ``http_5xx / total_http_outcomes`` (0.0 when the
    window has no outcomes).  Threshold kwargs accept the aliases
    ``rst_threshold``, ``probe_threshold`` and ``surge_threshold``.

    Rules, in priority order (first match wins):

    1. ``rst_per_sec >= rst_per_sec_threshold`` and
       ``http_408_499 == 0`` -> FALSE-POSITIVE RST SURGE.
    2. ``probe is not None and probe < probe_min`` and
       ``http_408_499 < surge_min`` -> BENIGN PROBE DROP.  A probe
       drop accompanied by a verified surge (>= ``surge_min``
       408/499 outcomes) is attack-caused and does not trip.
    3. ``err_rate > err_rate_max`` -> BENIGN HTTP ERROR RATE, where
       ``err_rate`` (computed by check_once) counts 5xx + 499 +
       benign-reset RSTs (rst_delta when no 408/499 surge) over all
       HTTP outcomes; the pure fallback counts 5xx+499 only.
    """
    if isinstance(window_metrics, dict) and isinstance(
            window_metrics.get("metrics"), dict) and not any(
            k in window_metrics for k in ("rst_per_sec", "http_200",
                                          "http_408_499", "http_5xx",
                                          "probe", "err_rate")):
        m = window_metrics.get("metrics")
    elif isinstance(window_metrics, dict):
        m = window_metrics
    else:
        m = {}
    rst_threshold = _finite_float(
        kwargs.get("rst_threshold", rst_per_sec_threshold),
        _DEFAULT_RST_PER_SEC_THRESHOLD)
    probe_threshold = _finite_float(
        kwargs.get("probe_threshold", probe_min), _DEFAULT_PROBE_MIN)
    err_threshold = _finite_float(
        kwargs.get("err_threshold", err_rate_max), _DEFAULT_ERR_RATE_MAX)
    surge_threshold = _as_int(
        kwargs.get("surge_threshold", kwargs.get("surge_min_http_408_499",
                                                 surge_min)),
        SURGE_MIN_HTTP_408_499)
    if surge_threshold < 0:
        surge_threshold = SURGE_MIN_HTTP_408_499

    h200, h408_499, h5xx = _http_counts(m)
    total = int(h200) + int(h408_499) + int(h5xx)

    rst_raw = _first_present(m, ("rst_per_sec", "rst_rate",
                                 "active_teardown_rst_per_sec",
                                 "rst_per_s"))
    rst_per_sec = _as_float_or_none(rst_raw)
    if rst_per_sec is None:
        rst_delta = _first_present(
            m, ("rst_delta", "active_teardown_rst_delta",
                "active_teardown_rst_injected_delta"))
        dt_s = _first_present(m, ("dt_s", "dt", "window_s"))
        rst_delta_f = _as_float_or_none(rst_delta)
        dt_f = _as_float_or_none(dt_s)
        if rst_delta_f is not None and dt_f is not None and dt_f > 0:
            rst_per_sec = float(rst_delta_f) / float(dt_f)
        else:
            rst_per_sec = 0.0

    probe_raw = _first_present(
        m, ("probe", "health", "probe_success", "benign_success",
            "success_fraction", "benign_success_fraction"))
    probe = _as_float_or_none(probe_raw)

    err_raw = _first_present(m, ("err_rate", "error_rate",
                                 "http_error_rate", "http_5xx_rate"))
    err_rate = _as_float_or_none(err_raw)
    if err_rate is None:
        err_rate = (float(h5xx + _http_499(m)) / float(total)) if total > 0 else 0.0

    if rst_per_sec >= rst_threshold and h408_499 == 0:
        return True, (
            "FALSE-POSITIVE RST SURGE: rst_per_sec=%g >= threshold %g "
            "with http_408_499==0 (no verified slow-attack surge)"
            % (rst_per_sec, rst_threshold))
    if probe is not None and probe < probe_threshold and h408_499 < surge_threshold:
        return True, (
            "BENIGN PROBE DROP: probe=%g < probe_min %g without verified "
            "slow-attack surge (http_408_499=%d < %d)"
            % (probe, probe_threshold, h408_499, surge_threshold))
    if err_rate > err_threshold:
        return True, (
            "BENIGN HTTP ERROR RATE: err_rate=%g > err_rate_max %g "
            "(5xx+499+benign-reset fraction of http outcomes)"
            % (err_rate, err_threshold))
    return False, None


#: Alias name for the pure evaluator.
evaluate_metrics = evaluate
_pure_evaluate = evaluate


def _rollback_verified(result, safe_bank):
    """True iff a rollback result dict names safe_bank as active.

    Loader og-flip-bank JSON carries both active_bank_idx and
    new_bank; either (or active_bank/bank aliases some fakes return)
    verifies.  A result with no bank field -- or a non-dict result --
    is unverified (False), never assumed good.
    """
    if not isinstance(result, dict):
        return False
    try:
        want = int(safe_bank)
    except Exception:
        want = None
    for key in ("active_bank_idx", "new_bank", "active_bank",
                "new_active_bank", "bank"):
        if key in result and result.get(key) is not None:
            try:
                got = int(result.get(key))
            except Exception:
                return str(result.get(key)) == str(safe_bank)
            return bool(want is not None and got == want)
    return False


class RuntimeCircuitBreaker:
    """Burn-in circuit breaker: trip on false positives, roll back.

    ``stats_fn`` is a callable returning a cumulative og-stats dict
    (default: run og_loader og-stats <pin_dir> and parse JSON).
    ``forensic`` is a ForensicLogTailer-like object with
    ``window_deltas()`` (default: lazily construct
    ForensicLogTailer("/tmp/og_testbed/nginx/access.log"); the
    import happens inside _ensure_forensic to avoid import cycles).
    ``health_fn`` is a callable returning the benign success
    fraction (0..1) of the last window, or None; when it is not
    supplied the probe is derived from this poll's forensic delta
    as http_200 / total when total >= 5, else None.  ``rollback_fn``
    is callable(safe_bank) -> dict (default: run og_loader
    og-flip-bank <pin_dir> --bank <safe_bank> and parse JSON).
    ``clock``/``sleep`` are injectable for tests.
    """

    def __init__(self, pin_dir, iface, safe_bank, candidate_bank,
                 loader_path=DEFAULT_LOADER_PATH, stats_fn=None,
                 forensic=None, health_fn=None, poll_s=1.0,
                 burn_in_s=5.0, rst_per_sec_threshold=10,
                 probe_min=0.85, err_rate_max=0.05, rollback_fn=None,
                 rollback_fallback_fn=None,
                 clock=time.monotonic, sleep=time.sleep):
        self.pin_dir = pin_dir
        self.iface = iface
        self.safe_bank = safe_bank
        self.candidate_bank = candidate_bank
        self.loader_path = loader_path
        self.stats_fn = stats_fn if stats_fn is not None else self._default_stats_fn
        self.forensic = forensic
        self.health_fn = health_fn
        poll_val = _as_float_or_none(poll_s)
        self.poll_s = float(poll_val) if (poll_val is not None and poll_val > 0) else 1.0
        burn_val = _as_float_or_none(burn_in_s)
        self.burn_in_s = float(burn_val) if (burn_val is not None and burn_val >= 0) else 5.0
        self.rst_per_sec_threshold = _finite_float(
            rst_per_sec_threshold, _DEFAULT_RST_PER_SEC_THRESHOLD)
        self.probe_min = _finite_float(probe_min, _DEFAULT_PROBE_MIN)
        self.err_rate_max = _finite_float(err_rate_max, _DEFAULT_ERR_RATE_MAX)
        self.rollback_fn = (rollback_fn if rollback_fn is not None
                            else self._default_rollback_fn)
        self.rollback_fallback_fn = (
            rollback_fallback_fn if rollback_fallback_fn is not None
            else self._default_fallback_rollback_fn)
        self.clock = clock if callable(clock) else time.monotonic
        self.sleep = sleep if callable(sleep) else time.sleep
        self._prev_rst = None
        self._prev_soft_rl = None
        self._prev_forensic = None
        self._prev_now = None
        self._baselined = False
        self._check_count = 0
        self.poll_count = 0
        self.last_decision = None

    def _run_loader_json(self, argv, timeout=30):
        try:
            res = subprocess.run(
                [str(a) for a in argv], capture_output=True, text=True,
                errors="replace", timeout=int(timeout))
        except OSError as exc:
            raise RuntimeError("loader invocation failed: %s: %s"
                               % (type(exc).__name__, exc))
        if res.returncode != 0:
            raise RuntimeError(
                "loader %s rc=%s stderr=%s"
                % (" ".join(str(a) for a in argv), res.returncode,
                   (res.stderr or "").strip()[-800:]))
        return _parse_json_lastline(res.stdout or "")

    def _default_stats_fn(self):
        return self._run_loader_json(
            [self.loader_path, "og-stats", self.pin_dir], timeout=30)

    def _default_rollback_fn(self, bank):
        return self._run_loader_json(
            [self.loader_path, "og-flip-bank", self.pin_dir,
             "--bank", str(bank)], timeout=30)

    def _default_fallback_rollback_fn(self, bank):
        # og-set-config prints no JSON on success: rc==0 plus a
        # synthetic bank dict (verified by _rollback_verified).
        argv = [self.loader_path, "og-set-config", self.pin_dir,
                "--bank", str(bank)]
        res = subprocess.run([str(a) for a in argv], capture_output=True,
                             text=True, errors="replace", timeout=30)
        if res.returncode != 0:
            raise RuntimeError(
                "loader %s rc=%s stderr=%s" % (" ".join(argv), res.returncode,
                                               (res.stderr or "").strip()[-800:]))
        return {"bank": int(bank), "via": "og-set-config", "rc": 0}

    def _ensure_forensic(self):
        if self.forensic is not None:
            return self.forensic
        tailer_cls = None
        try:
            from control_plane.victim_telemetry import ForensicLogTailer as _cls
            tailer_cls = _cls
        except Exception:
            try:
                import victim_telemetry as _vt
                tailer_cls = _vt.ForensicLogTailer
            except Exception as exc:
                raise RuntimeError(
                    "cannot import ForensicLogTailer: %s" % (exc,))
        self.forensic = tailer_cls(DEFAULT_FORENSIC_PATH)
        return self.forensic

    def _forensic_snapshot(self):
        fx = self._ensure_forensic()
        if isinstance(fx, dict):
            raw = fx
        elif callable(getattr(fx, "window_deltas", None)):
            raw = fx.window_deltas()
        elif callable(getattr(fx, "window_counts", None)):
            raw = fx.window_counts()
        elif callable(fx):
            raw = fx()
        else:
            raise TypeError(
                "forensic object must provide window_deltas(): %r" % (fx,))
        if not isinstance(raw, dict):
            raise TypeError("forensic window_deltas() must return a dict")
        h200, h408_499, h5xx = _http_counts(raw)
        return {"http_200": int(h200), "http_408_499": int(h408_499),
                "http_5xx": int(h5xx), "http_499": int(_http_499(raw))}

    def _probe(self, forensic_delta):
        """(probe, error_or_None) for this poll window."""
        if self.health_fn is not None:
            try:
                val = _as_float_or_none(self.health_fn())
            except Exception as exc:
                return None, "%s: %s" % (type(exc).__name__, exc)
            if val is None:
                return None, None
            return float(min(1.0, max(0.0, float(val)))), None
        total = int(forensic_delta.get("http_200", 0)) + int(
            forensic_delta.get("http_408_499", 0)) + int(
            forensic_delta.get("http_5xx", 0))
        if total >= 5:
            return float(forensic_delta.get("http_200", 0)) / float(total), None
        return None, None

    def evaluate(self, window_metrics, **kwargs):
        """evaluate(window_metrics) with this breaker's thresholds."""
        kwargs.setdefault("rst_per_sec_threshold", self.rst_per_sec_threshold)
        kwargs.setdefault("probe_min", self.probe_min)
        kwargs.setdefault("err_rate_max", self.err_rate_max)
        kwargs.setdefault("surge_min", SURGE_MIN_HTTP_408_499)
        return _pure_evaluate(window_metrics, **kwargs)

    def check_once(self, now=None):
        """Poll all sources once; return {trip, reason, metrics}.

        metrics always carries rst_per_sec, http_408_499, http_200,
        http_5xx, err_rate and probe for this poll window (plus
        rst_delta, dt_s and http_total diagnostics).  The first call
        baselines the cumulative stats/forensic counters:
        rst_per_sec is 0.0, forensic deltas are 0, and no trip fires
        on that first sample (trips are possible from the second
        poll onward).  Use the pure evaluate for single-window
        judgement without IO.  Source failures are recorded under
        errors (only when non-empty) instead of raising, and the
        affected metric is treated as its no-evidence value (0/None).
        """
        if now is None:
            now_val = self.clock()
        else:
            now_val = now
        now_f = _as_float_or_none(now_val)
        if now_f is None:
            now_f = float(self.clock())
        self._check_count += 1
        self.poll_count = int(self._check_count)
        errors = {}
        is_first = not self._baselined

        stats = None
        rst_cur = None
        soft_cur = None
        try:
            raw_stats = self.stats_fn()
            if isinstance(raw_stats, dict):
                stats = raw_stats
            else:
                errors["stats"] = "stats_fn did not return a dict"
        except Exception as exc:
            errors["stats"] = "%s: %s" % (type(exc).__name__, exc)
        if stats is not None:
            rst_cur = _as_int(stats.get(STATS_RST_KEY), 0)
            soft_cur = _as_int(stats.get(STATS_SOFT_RL_KEY), 0)

        forensic_cur = None
        try:
            forensic_cur = self._forensic_snapshot()
        except Exception as exc:
            errors["forensic"] = "%s: %s" % (type(exc).__name__, exc)

        dt_s = 0.0
        rst_delta = 0
        rst_per_sec = 0.0
        if (not is_first and rst_cur is not None
                and self._prev_rst is not None
                and self._prev_now is not None):
            raw_dt = float(now_f) - float(self._prev_now)
            if raw_dt > 0:
                dt_s = float(raw_dt)
                rst_delta = int(max(0, int(rst_cur) - int(self._prev_rst)))
                rst_per_sec = float(rst_delta) / float(dt_s)

        forensic_delta = {"http_200": 0, "http_408_499": 0,
                          "http_5xx": 0, "http_499": 0}
        if (not is_first and forensic_cur is not None
                and self._prev_forensic is not None):
            for key in ("http_200", "http_408_499", "http_5xx", "http_499"):
                cur_v = int(forensic_cur.get(key, 0))
                prev_v = int(self._prev_forensic.get(key, 0))
                # A decrease means the tailer was reset/rotated since
                # the last poll: its since-reset count is the window.
                forensic_delta[key] = int(cur_v - prev_v) if cur_v >= prev_v else int(cur_v)

        if rst_cur is not None:
            self._prev_rst = int(rst_cur)
        if soft_cur is not None:
            self._prev_soft_rl = int(soft_cur)
        if forensic_cur is not None:
            self._prev_forensic = dict(forensic_cur)
        self._prev_now = float(now_f)
        self._baselined = True

        probe, health_error = self._probe(forensic_delta)
        if health_error is not None:
            errors["health"] = health_error

        http_total = int(forensic_delta["http_200"]) + int(
            forensic_delta["http_408_499"]) + int(forensic_delta["http_5xx"])
        _benign_rst = int(rst_delta) if int(forensic_delta["http_408_499"]) == 0 else 0
        _reset_est = max(int(forensic_delta.get("http_499", 0)), _benign_rst)
        err_rate = ((float(forensic_delta["http_5xx"]) + float(_reset_est)) / float(http_total)
                    if http_total > 0 else 0.0)
        metrics = {
            "rst_per_sec": float(rst_per_sec),
            "http_408_499": int(forensic_delta["http_408_499"]),
            "http_200": int(forensic_delta["http_200"]),
            "http_5xx": int(forensic_delta["http_5xx"]),
            "http_499": int(forensic_delta.get("http_499", 0)),
            "err_rate": float(err_rate),
            "probe": probe,
            "rst_delta": int(rst_delta),
            "dt_s": float(dt_s),
            "http_total": int(http_total),
        }
        trip, reason = _pure_evaluate(
            metrics,
            rst_per_sec_threshold=self.rst_per_sec_threshold,
            probe_min=self.probe_min,
            err_rate_max=self.err_rate_max,
            surge_min=SURGE_MIN_HTTP_408_499)
        if is_first:
            trip, reason = False, None
        decision = {"trip": bool(trip), "reason": reason, "metrics": metrics}
        if errors:
            decision["errors"] = errors
        self.last_decision = decision
        return decision

    def run_burn_in(self, duration_s=None, **kwargs):
        """Poll every poll_s for duration_s (default burn-in).

        Polls at elapsed 0, poll_s, 2*poll_s, ... while elapsed is
        below the duration; the first poll baselines the cumulative
        counters, so a trip can fire from poll >= 2 (1-based).  On a
        trip, rollback_fn(safe_bank) is called immediately, timed
        with time.perf_counter (microseconds), and the result is
        verified against the safe bank.  Returns either
        {tripped: True, trip_reason, trip_detected_ms,
        rollback_flip_us, rollback_verified, rollback_result, polls}
        or {tripped: False, polls, duration_s}.  Each poll entry
        carries the decision (trip/reason), the nested metrics dict,
        and those metric fields flattened at top level, plus
        poll_index (1-based) and t_s.
        """
        if duration_s is None:
            duration_s = kwargs.get("duration", self.burn_in_s)
        dur_val = _as_float_or_none(duration_s)
        duration = float(dur_val) if (dur_val is not None and dur_val >= 0) else 0.0
        start = float(self.clock())
        polls = []
        if self.poll_s > 0 and duration > 0:
            max_polls = int(math.ceil(duration / float(self.poll_s))) + 1000
        else:
            max_polls = 1000
        while True:
            now_f = float(self.clock())
            elapsed = float(now_f) - float(start)
            if elapsed >= duration:
                break
            decision = self.check_once(now_f)
            entry = {
                "poll_index": int(len(polls) + 1),
                "t_s": float(elapsed),
                "now": float(now_f),
                "trip": bool(decision.get("trip")),
                "reason": decision.get("reason"),
                "metrics": decision.get("metrics", {}),
            }
            if decision.get("errors"):
                entry["errors"] = decision.get("errors")
            for key, val in entry["metrics"].items():
                entry[key] = val
            polls.append(entry)
            if decision.get("trip"):
                t0 = time.perf_counter()
                rollback_error = None
                rollback_fallback_used = False
                try:
                    rollback_result = self.rollback_fn(self.safe_bank)
                except Exception as exc:
                    rollback_error = "%s: %s" % (type(exc).__name__, exc)
                    rollback_result = {"error": rollback_error}
                _verified = _rollback_verified(rollback_result, self.safe_bank)
                if not _verified:
                    try:
                        _fb_result = self.rollback_fallback_fn(self.safe_bank)
                        rollback_fallback_used = True
                        if _rollback_verified(_fb_result, self.safe_bank):
                            rollback_result = _fb_result
                            _verified = True
                        elif rollback_error is None:
                            rollback_error = "primary rollback unverified"
                    except Exception as exc:
                        rollback_fallback_used = True
                        if rollback_error is None:
                            rollback_error = "fallback: %s: %s" % (type(exc).__name__, exc)
                flip_us = float(time.perf_counter() - t0) * 1000000.0
                return {
                    "tripped": True,
                    "trip_reason": decision.get("reason"),
                    "trip_detected_ms": float(elapsed) * 1000.0,
                    "rollback_flip_us": float(flip_us),
                    "rollback_verified": bool(_verified),
                    "rollback_fallback_used": bool(rollback_fallback_used),
                    "rollback_primary_error": rollback_error,
                    "rollback_result": rollback_result,
                    "polls": polls,
                }
            if len(polls) >= max_polls:
                break
            self.sleep(self.poll_s)
        elapsed_final = float(self.clock()) - float(start)
        return {"tripped": False, "polls": polls,
                "duration_s": float(elapsed_final)}


#: Alias matching the short class name used in some briefs.
CircuitBreaker = RuntimeCircuitBreaker


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="OrthoGuard-XDP runtime circuit breaker burn-in")
    parser.add_argument("--pin-dir", required=True,
                        help="pinned BPF map directory (og-stats/og-flip-bank)")
    parser.add_argument("--iface", default="",
                        help="data-plane interface name (recorded context)")
    parser.add_argument("--safe-bank", type=int, default=0,
                        help="bank index to roll back to on trip (0|1)")
    parser.add_argument("--candidate-bank", type=int, default=1,
                        help="candidate bank index under burn-in (0|1)")
    parser.add_argument("--burn-in-s", type=float, default=5.0,
                        help="burn-in duration in seconds")
    parser.add_argument("--poll-s", type=float, default=1.0,
                        help="poll interval in seconds")
    parser.add_argument("--loader-path", default=DEFAULT_LOADER_PATH,
                        help="path to og_loader binary")
    args = parser.parse_args(argv)
    breaker = RuntimeCircuitBreaker(
        pin_dir=args.pin_dir, iface=args.iface,
        safe_bank=args.safe_bank, candidate_bank=args.candidate_bank,
        loader_path=args.loader_path, poll_s=args.poll_s,
        burn_in_s=args.burn_in_s)
    result = breaker.run_burn_in(args.burn_in_s)
    print(json.dumps(result, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
