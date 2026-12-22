#!/usr/bin/env python3
"""OrthoGuard-XDP v2 control-plane daemon: a thin, testable wrapper around
the ``og_v2_ctl`` data-plane control CLI.

What it does
------------
* ``attach``   - loads the v2 XDP/TC stack on one interface (optionally in a
  target netns) with the model bundle the ctl loads.
* salt rotation - every ``--salt-interval`` seconds it updates the MTD epoch
  salt in the live model bundle (flows keep their sticky expert assignment;
  no program is reloaded, no attach/detach happens).
* engine swap  - ``--engine`` selects the active Tier-2 program (``gbdt`` or
  ``mlp``) and ``--engine-swap-interval`` toggles it on a timer; again a map
  update only, zero reload.
* telemetry    - polls ``og_v2_ctl stats`` every ``--poll-interval``
  seconds, keeps the parsed JSON objects in memory and optionally appends
  them as JSON Lines to ``--telemetry-jsonl``.
* detach       - SIGINT/SIGTERM only set a flag from the handler (the only
  async-signal-safe work); the ``run()`` ``finally`` block performs the
  ``detach`` through the ctl (with one bounded retry). ``detach()`` is
  idempotent and clears its state only when the ctl succeeds, so a failed
  detach is retried rather than mistaken for success.

The ``og_v2_ctl`` contract
--------------------------
The default command layout targets the Track-A ``og_v2_ctl``
(``tools/og_v2_dataplane/og_v2_ctl.c``). Every token is overridable
through ``--layout-json FILE`` and every optional attach flag name
through ``--flag-map-json FILE`` (both JSON objects with the same keys):

    attach      --iface IFACE --pin-dir DIR
                [--xdp-mode generic|native|offload] [--xdp OBJ] [--tc OBJ]
    detach      --iface IFACE --pin-dir DIR
    rotate-salt --pin-dir DIR --salt HEX [--tier2 gbdt|mlp]
    stats       --pin-dir DIR

The ctl has no separate set-engine command, so an engine swap re-renders
``rotate-salt`` with the current salt plus ``--tier2 ENGINE``. ``--salt``
is hexadecimal on the ctl command line (the daemon renders ``{salt_hex}``
as ``%08x``), and the ctl prints a JSON reply
(``mtd_epoch_salt``/``old_mtd_epoch_salt``/``tier2_active_slot``/
``old_tier2_active_slot``/``reload``); the daemon records the applied
values when present and warns when they disagree with its own state.

Netns: the current ``og_v2_ctl`` has no ``--netns`` option. To act on an
interface inside a namespace while keeping bpffs pins visible in the host
mount namespace, pass ``--ctl-prefix "nsenter --net=/var/run/netns/NS"``
(setns(NEWNET) only) - ``ip netns exec`` would also create a private
mount namespace and hide the pins. ``--netns`` is still supported for
ctl variants that implement it themselves.

``stats`` must print one JSON object (per-CPU counters already aggregated
by the ctl, ideally). Recognised telemetry keys are the ``og_v2_stats``
field names from ``data_plane/v2/og_maps_v2.h`` (``pkts_seen``,
``verdict_block``, ``cache_hits``, ``stage_tier05``, ``egress_pkts``,
``egress_bytes``, ...); the daemon does not depend on any of them - it
forwards whatever object the ctl prints and only reconciles the optional
``mtd_epoch_salt`` / ``tier2_active_slot`` echoes when present.

Honesty notes (project-memory Rules 7 and 9): the daemon reports the data
plane's own counters verbatim. It never claims "zero packet loss" - the
claim it can support is "zero lock-induced drops" and "zero reloads during
salt rotation / engine swap", and even those are only asserted from the
counters and ctl call log of the run, which the caller must inspect. It
makes no performance claim; under WSL2/veth this is the generic XDP path,
not native-XDP line rate.
"""
import argparse
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional, Tuple

REPO = Path(__file__).resolve().parents[2]

DEFAULT_PIN_DIR = "/sys/fs/bpf/og_v2"
DEFAULT_SALT = 0x9E3779B9
DEFAULT_SALT_STEP = 0x9E3779B9  # odd golden-ratio constant, never 0
DEFAULT_CTL_TIMEOUT_S = 60.0
INT32_MIN = -2147483648
INT32_MAX = 2147483647

ENGINES = ("gbdt", "mlp")
# og_progs_map slots (data_plane/v2/og_maps_v2.h).
ENGINE_SLOTS = {"gbdt": 2, "mlp": 3}

CTL_CANDIDATES = (
    "data_plane/v2/og_v2_ctl",
    "tools/og_v2_dataplane/og_v2_ctl",
    "data_plane/og_v2_ctl",
    "tools/og_v2_dataplane/og_v2_ctl.py",
)

# Optional attach flags, appended in this order when the value is not None.
# These are the ones the Track-A og_v2_ctl accepts; extra ctl options can be
# expressed in the attach layout template (all values are in _attach_values)
# or through extra_attach_args.
ATTACH_FLAGS = (
    ("xdp", "--xdp"),
    ("tc", "--tc"),
    ("xdp_mode", "--xdp-mode"),
    ("netns", "--netns"),
)
DETACH_FLAGS = (("netns", "--netns"),)


def find_ctl(explicit=None):
    """Locate og_v2_ctl: explicit argument, OG_V2_CTL, repo paths, PATH.

    Returns the path as a string, or None when nothing was found.
    """
    cand = explicit if explicit is not None else os.environ.get("OG_V2_CTL")
    if cand:
        return str(cand)
    for rel in CTL_CANDIDATES:
        path = REPO / rel
        if path.is_file():
            return str(path)
    return shutil.which("og_v2_ctl")


def parse_json_object(text):
    """Parse one JSON object from ctl output.

    Tries every non-empty line from the bottom up first (ctl tools often log
    to stdout before printing the object), then the whole text. Raises
    ValueError when no JSON object is found.
    """
    if text is None:
        raise ValueError("empty ctl output")
    stripped = text.strip()
    if not stripped:
        raise ValueError("empty ctl output")
    for line in reversed(stripped.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    obj = json.loads(stripped)
    if not isinstance(obj, dict):
        raise ValueError("ctl output JSON is not an object")
    return obj


def as_int(value):
    """Best-effort integer view of a counter (int, float, decimal/hex str)."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        return int(value.strip(), 0)
    if isinstance(value, (list, tuple)):
        return sum(as_int(v) for v in value)
    return int(value)


def lookup(obj, names):
    """First present key among *names* in obj (or obj["stats"]), else None."""
    containers = [obj]
    if isinstance(obj, dict) and isinstance(obj.get("stats"), dict):
        containers.append(obj["stats"])
    for container in containers:
        if not isinstance(container, dict):
            continue
        for name in names:
            if name in container and container[name] is not None:
                return container[name]
    return None


def try_json_object(text):
    """parse_json_object without the exception: dict or None."""
    try:
        return parse_json_object(text)
    except ValueError:
        return None


class CtlError(RuntimeError):
    """og_v2_ctl exited non-zero (or timed out)."""

    def __init__(self, argv, rc, stderr=""):
        self.argv = list(argv)
        self.rc = rc
        self.stderr = stderr or ""
        tail = "\n".join(self.stderr.strip().splitlines()[-3:])
        msg = "og_v2_ctl failed rc=%d: %s" % (rc, " ".join(self.argv))
        if tail:
            msg += "\n" + tail
        super().__init__(msg)


@dataclass(frozen=True)
class CtlLayout:
    """Argument templates for every og_v2_ctl subcommand.

    Each template is a token tuple rendered with ``str.format`` against the
    values the daemon supplies (``iface``, ``pin_dir``, ``netns``, ``salt``,
    ``engine``, ``out_csv``, model paths, thresholds). Override any subset
    from JSON with :meth:`from_dict`.
    """

    attach: Tuple[str, ...] = ("attach", "--iface", "{iface}",
                               "--pin-dir", "{pin_dir}")
    detach: Tuple[str, ...] = ("detach", "--iface", "{iface}",
                               "--pin-dir", "{pin_dir}")
    rotate_salt: Tuple[str, ...] = ("rotate-salt", "--pin-dir", "{pin_dir}",
                                   "--salt", "{salt_hex}")
    set_engine: Tuple[str, ...] = ("rotate-salt", "--pin-dir", "{pin_dir}",
                                  "--salt", "{salt_hex}",
                                  "--tier2", "{engine}")
    stats: Tuple[str, ...] = ("stats", "--pin-dir", "{pin_dir}")
    dump_flows: Tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data):
        known = cls.__dataclass_fields__.keys()
        bad = sorted(set(data) - set(known))
        if bad:
            raise ValueError("unknown layout keys: %s (known: %s)"
                             % (", ".join(bad), ", ".join(sorted(known))))
        kwargs = {k: tuple(str(t) for t in v) for k, v in data.items()}
        return cls(**kwargs)

    def render(self, name, values):
        template = getattr(self, name)
        out = []
        for token in template:
            try:
                out.append(token.format(**values))
            except KeyError as exc:
                raise ValueError(
                    "layout %r placeholder %s has no value"
                    % (name, exc.args[0]))
        return out


@dataclass
class DaemonV2Config:
    """Everything DaemonV2 needs; no kernel state is touched on creation."""

    ctl: str
    iface: str
    pin_dir: str = DEFAULT_PIN_DIR
    netns: Optional[str] = None
    xdp_obj: Optional[str] = None
    tc_obj: Optional[str] = None
    xdp_mode: Optional[str] = None
    ctl_prefix: Tuple[str, ...] = ()
    tier05: Optional[str] = None
    tier1: Optional[str] = None
    expert0: Optional[str] = None
    expert1: Optional[str] = None
    expert2: Optional[str] = None
    mlp: Optional[str] = None
    tau05: Optional[int] = None
    tau2: Optional[int] = None
    tau2_mlp: Optional[int] = None
    salt: int = DEFAULT_SALT
    salt_step: int = DEFAULT_SALT_STEP
    engine: str = "gbdt"
    salt_interval_s: float = 10.0
    engine_swap_interval_s: float = 0.0
    poll_interval_s: float = 1.0
    duration_s: Optional[float] = None
    ctl_timeout_s: float = DEFAULT_CTL_TIMEOUT_S
    layout: CtlLayout = field(default_factory=CtlLayout)
    flag_map: Dict[str, str] = field(default_factory=dict)
    extra_attach_args: Tuple[str, ...] = ()
    telemetry_jsonl: Optional[str] = None
    log_path: Optional[str] = None


class DaemonV2:
    """Control-plane daemon state machine (attach, rotate, swap, poll,
    detach) around one og_v2_ctl binary.

    All ctl invocations go through :meth:`_ctl` and are recorded in
    ``ctl_calls`` (with rc/duration/stdout/stderr tails), so a caller can
    prove exactly what ran. Rotations and engine swaps never invoke
    ``attach``/``detach``; ``reloads`` counts extra attaches beyond the
    first.
    """

    def __init__(self, config):
        if not isinstance(config, DaemonV2Config):
            raise TypeError("config must be a DaemonV2Config")
        if config.engine not in ENGINES:
            raise ValueError("engine must be one of %s" % (ENGINES,))
        if config.salt_step == 0:
            raise ValueError("salt_step must be non-zero")
        self.cfg = config
        self.salt = int(config.salt) & 0xFFFFFFFF
        self.engine = config.engine
        self.attached = False
        self.detach_pending = False
        self.detach_ok = False
        self.attach_attempts = 0
        self.attach_calls = 0
        self.detach_calls = 0
        self.rotations = 0
        self.engine_swaps = 0
        self.epoch = 0
        self.stats_polls = 0
        self.last_stats = {}
        self.telemetry = deque(maxlen=1024)
        self.ctl_calls = []
        self.salt_history = []
        self.engine_history = []
        self.signals = []
        self.errors = []
        self.warnings = []
        self.stop_event = threading.Event()
        self._prev_handlers = {}
        self.attached_at = None
        self.detached_at = None
        self.started_at = None
        self.finished_at = None
        self.attach_argv_used = None

    # -- ctl plumbing ----------------------------------------------------
    def _ctl_argv(self):
        ctl = str(self.cfg.ctl)
        if ctl.lower().endswith(".py"):
            argv = [sys.executable, ctl]
        else:
            argv = [ctl]
        return [str(t) for t in self.cfg.ctl_prefix] + argv

    def _ctl(self, args, timeout=None):
        argv = self._ctl_argv() + [str(a) for a in args]
        timeout = self.cfg.ctl_timeout_s if timeout is None else timeout
        t0 = time.monotonic()
        try:
            res = subprocess.run(argv, capture_output=True, text=True,
                                 timeout=timeout)
        except subprocess.TimeoutExpired:
            rec = {"ts": time.time(), "argv": argv, "rc": None,
                   "duration_s": round(time.monotonic() - t0, 3),
                   "stdout": "", "stderr": "timeout after %.1fs" % timeout}
            self.ctl_calls.append(rec)
            self._log(rec)
            raise CtlError(argv, -1, "timeout after %.1fs" % timeout)
        rec = {"ts": time.time(), "argv": argv, "rc": res.returncode,
               "duration_s": round(time.monotonic() - t0, 3),
               "stdout": (res.stdout or "")[-2000:],
               "stderr": (res.stderr or "")[-2000:]}
        self.ctl_calls.append(rec)
        self._log(rec)
        if res.returncode != 0:
            raise CtlError(argv, res.returncode, res.stderr)
        return res

    def _log(self, record):
        if not self.cfg.log_path:
            return
        with open(self.cfg.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")

    def _attach_values(self):
        return {
            "iface": self.cfg.iface,
            "pin_dir": self.cfg.pin_dir,
            "netns": self.cfg.netns,
            "xdp": self.cfg.xdp_obj,
            "tc": self.cfg.tc_obj,
            "xdp_mode": self.cfg.xdp_mode,
            "tier05": self.cfg.tier05,
            "tier1": self.cfg.tier1,
            "expert0": self.cfg.expert0,
            "expert1": self.cfg.expert1,
            "expert2": self.cfg.expert2,
            "mlp": self.cfg.mlp,
            "tau05": self.cfg.tau05,
            "tau2": self.cfg.tau2,
            "tau2_mlp": self.cfg.tau2_mlp,
            "salt": self.salt,
            "engine": self.engine,
        }

    def attach_argv(self):
        values = self._attach_values()
        argv = self.cfg.layout.render("attach", values)
        for key, flag in ATTACH_FLAGS:
            flag = self.cfg.flag_map.get(key, flag)
            if not flag or values.get(key) is None or flag in argv:
                continue
            argv += [flag, str(values[key])]
        return argv + [str(a) for a in self.cfg.extra_attach_args]

    def detach_argv(self):
        argv = self.cfg.layout.render("detach", {
            "iface": self.cfg.iface, "pin_dir": self.cfg.pin_dir,
            "netns": self.cfg.netns})
        for key, flag in DETACH_FLAGS:
            flag = self.cfg.flag_map.get(key, flag)
            if self.cfg.netns is None or flag in argv:
                continue
            argv += [flag, str(self.cfg.netns)]
        return argv

    def rotate_argv(self, salt):
        salt = int(salt) & 0xFFFFFFFF
        return self.cfg.layout.render("rotate_salt", {
            "pin_dir": self.cfg.pin_dir, "salt": salt,
            "salt_hex": "%08x" % salt})

    def set_engine_argv(self, engine):
        salt = self.salt & 0xFFFFFFFF
        return self.cfg.layout.render("set_engine", {
            "pin_dir": self.cfg.pin_dir, "engine": engine,
            "salt": salt, "salt_hex": "%08x" % salt})

    def stats_argv(self):
        return self.cfg.layout.render("stats", {"pin_dir": self.cfg.pin_dir})

    # -- lifecycle -------------------------------------------------------
    def attach(self):
        """Run the attach command once; on failure attempt a cleanup detach.

        The attempt is marked BEFORE the ctl runs: a ctl that fails halfway
        can still have pinned maps or attached programs, so the daemon must
        be able to detach afterwards. The original error is re-raised; a
        failed cleanup leaves ``attached``/``detach_pending`` set so a
        later :meth:`detach` call can retry.
        """
        if self.attached or self.detach_pending:
            raise RuntimeError("already attached")
        argv = self.attach_argv()
        self.attached = True
        self.detach_pending = True
        self.detach_ok = False
        self.attach_attempts += 1
        self.attach_argv_used = argv
        try:
            self._ctl(argv)
        except BaseException:
            self.detach()
            raise
        self.attach_calls += 1
        self.attached_at = time.time()

    def detach(self):
        """One idempotent detach attempt; True only when the ctl succeeded.

        ``attached``/``detach_pending`` are kept until the ctl detach
        succeeds (a failed detach is recorded in ``errors`` and can be
        retried), so the daemon never pretends the stack is gone.
        """
        if not self.detach_pending:
            return False
        self.detach_calls += 1
        try:
            self._ctl(self.detach_argv())
        except (CtlError, ValueError, OSError) as exc:
            self.errors.append("detach: %s" % exc)
            self.detach_ok = False
            return False
        self.detach_ok = True
        self.detach_pending = False
        self.attached = False
        self.detached_at = time.time()
        return True

    def _detach_bounded(self, retries=1):
        """Detach once, then retry while the ctl keeps failing (bounded)."""
        ok = self.detach()
        for _ in range(max(0, retries)):
            if ok or not self.detach_pending:
                break
            time.sleep(0.05)
            ok = self.detach()
        return ok

    def __enter__(self):
        self.attach()
        return self

    def __exit__(self, exc_type, exc, tb):
        self._detach_bounded()
        return False

    # -- live updates (zero reload) --------------------------------------
    def next_salt(self):
        salt = (self.salt + (self.cfg.salt_step & 0xFFFFFFFF)) & 0xFFFFFFFF
        if salt == 0:
            salt = self.cfg.salt_step & 0xFFFFFFFF or 1
        return salt

    def rotate_salt(self, salt=None):
        """Update the epoch salt in the live bundle; returns the new salt."""
        new = self.next_salt() if salt is None else int(salt) & 0xFFFFFFFF
        res = self._ctl(self.rotate_argv(new))
        reply = try_json_object(res.stdout)
        applied = None
        if reply is not None:
            if reply.get("mtd_epoch_salt") is not None:
                applied = as_int(reply["mtd_epoch_salt"]) & 0xFFFFFFFF
                if applied != new:
                    self.warnings.append(
                        "ctl applied salt 0x%08x != requested 0x%08x"
                        % (applied, new))
            if reply.get("reload"):
                self.warnings.append(
                    "ctl reported reload=true on salt rotation")
        self.salt = new
        self.epoch += 1
        self.rotations += 1
        self.salt_history.append({
            "epoch": self.epoch, "salt": "0x%08x" % new,
            "applied": None if applied is None else "0x%08x" % applied,
            "reload": None if reply is None else reply.get("reload"),
            "ts": time.time()})
        return new

    def set_engine(self, engine):
        """Select the active Tier-2 program in the live bundle."""
        if engine not in ENGINES:
            raise ValueError("engine must be one of %s" % (ENGINES,))
        previous = self.engine
        res = self._ctl(self.set_engine_argv(engine))
        reply = try_json_object(res.stdout)
        applied_slot = None
        if reply is not None:
            if reply.get("tier2_active_slot") is not None:
                applied_slot = as_int(reply["tier2_active_slot"])
                if applied_slot != ENGINE_SLOTS[engine]:
                    self.warnings.append(
                        "ctl applied tier2 slot %s != %d for engine %s"
                        % (applied_slot, ENGINE_SLOTS[engine], engine))
            if reply.get("reload"):
                self.warnings.append(
                    "ctl reported reload=true on engine swap")
        self.engine = engine
        if engine != previous:
            self.engine_swaps += 1
        self.engine_history.append({
            "engine": engine, "previous": previous,
            "slot": ENGINE_SLOTS[engine], "applied_slot": applied_slot,
            "reload": None if reply is None else reply.get("reload"),
            "ts": time.time()})
        return engine

    def poll_once(self):
        """Poll ``stats`` once; returns the parsed telemetry object."""
        res = self._ctl(self.stats_argv())
        stats = parse_json_object(res.stdout)
        self.stats_polls += 1
        self.last_stats = stats
        rec = {"ts": time.time(), "epoch": self.epoch,
               "salt": "0x%08x" % self.salt, "engine": self.engine,
               "stats": stats}
        self.telemetry.append(rec)
        if self.cfg.telemetry_jsonl:
            with open(self.cfg.telemetry_jsonl, "a",
                      encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        self._reconcile(stats)
        return stats

    def _reconcile(self, stats):
        echo_salt = lookup(stats, ("mtd_epoch_salt", "epoch_salt"))
        if echo_salt is not None:
            try:
                if as_int(echo_salt) & 0xFFFFFFFF != self.salt:
                    self.warnings.append(
                        "stats salt echo 0x%08x != daemon salt 0x%08x"
                        % (as_int(echo_salt) & 0xFFFFFFFF, self.salt))
            except (TypeError, ValueError):
                self.warnings.append(
                    "unparseable salt echo: %r" % (echo_salt,))
        slot = lookup(stats, ("tier2_active_slot", "active_slot"))
        if slot is not None:
            try:
                if as_int(slot) != ENGINE_SLOTS[self.engine]:
                    self.warnings.append(
                        "stats active slot %s != %d for engine %s"
                        % (slot, ENGINE_SLOTS[self.engine], self.engine))
            except (TypeError, ValueError):
                self.warnings.append("unparseable slot echo: %r" % (slot,))

    # -- signals ---------------------------------------------------------
    def _install_signal_handlers(self):
        if threading.current_thread() is not threading.main_thread():
            return
        for sig in (signal.SIGINT, signal.SIGTERM):
            self._prev_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, self._on_signal)

    def _restore_signal_handlers(self):
        for sig, handler in self._prev_handlers.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass
        self._prev_handlers = {}

    def _on_signal(self, signum, _frame):
        # Async-signal-safe: append a name and set an Event, nothing else.
        try:
            name = signal.Signals(signum).name
        except ValueError:
            name = "SIG%d" % signum
        self.signals.append(name)
        self.stop_event.set()

    # -- main loop -------------------------------------------------------
    def run(self, duration_s=None):
        """Attach, poll/rotate/swap until stop, then detach exactly once.

        Returns the summary dict. A ctl failure during rotation or polling
        is recorded in ``errors`` and retried on the next interval; attach
        and detach failures propagate/are recorded as described above.
        """
        duration = self.cfg.duration_s if duration_s is None else duration_s
        if self.started_at is not None:
            raise RuntimeError("DaemonV2.run() is single-use per instance")
        self._install_signal_handlers()
        self.started_at = time.time()
        t0 = time.monotonic()
        try:
            self.attach()
            poll_every = max(0.01, float(self.cfg.poll_interval_s))
            rot_every = float(self.cfg.salt_interval_s or 0.0)
            swap_every = float(self.cfg.engine_swap_interval_s or 0.0)
            next_poll = t0
            next_rot = t0 + rot_every if rot_every > 0 else None
            next_swap = t0 + swap_every if swap_every > 0 else None
            while not self.stop_event.is_set():
                now = time.monotonic()
                if duration is not None and now - t0 >= duration:
                    break
                if now >= next_poll:
                    try:
                        self.poll_once()
                    except (CtlError, ValueError, OSError) as exc:
                        self.errors.append("poll: %s" % exc)
                    next_poll = now + poll_every
                if next_rot is not None and now >= next_rot:
                    try:
                        self.rotate_salt()
                    except (CtlError, ValueError, OSError) as exc:
                        self.errors.append("rotate: %s" % exc)
                    next_rot = now + rot_every
                if next_swap is not None and now >= next_swap:
                    target = "mlp" if self.engine == "gbdt" else "gbdt"
                    try:
                        self.set_engine(target)
                    except (CtlError, ValueError, OSError) as exc:
                        self.errors.append("engine: %s" % exc)
                    next_swap = now + swap_every
                due = [next_poll] + [t for t in (next_rot, next_swap)
                                     if t is not None]
                wait = max(0.0, min(due) - time.monotonic())
                if duration is not None:
                    wait = min(wait, max(0.0, t0 + duration -
                                         time.monotonic()))
                self.stop_event.wait(min(wait, 0.5))
        finally:
            try:
                self._detach_bounded()
            finally:
                self._restore_signal_handlers()
                self.finished_at = time.time()
        return self.summary()

    # -- reporting -------------------------------------------------------
    def summary(self):
        return {
            "ctl": str(self.cfg.ctl),
            "ctl_prefix": list(self.cfg.ctl_prefix),
            "iface": self.cfg.iface,
            "pin_dir": self.cfg.pin_dir,
            "netns": self.cfg.netns,
            "attached": self.attached,
            "detach_pending": self.detach_pending,
            "attach_attempts": self.attach_attempts,
            "attach_calls": self.attach_calls,
            "detach_calls": self.detach_calls,
            "detach_ok": self.detach_ok,
            "reloads": max(0, self.attach_calls - 1),
            "zero_reload": self.attach_calls <= 1,
            "rotations": self.rotations,
            "epoch": self.epoch,
            "salt": "0x%08x" % self.salt,
            "salt_history": list(self.salt_history),
            "engine": self.engine,
            "engine_swaps": self.engine_swaps,
            "engine_history": list(self.engine_history),
            "stats_polls": self.stats_polls,
            "last_stats": self.last_stats,
            "signals": list(self.signals),
            "warnings": list(self.warnings),
            "errors": list(self.errors),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "attach_argv": self.attach_argv_used,
        }

    def planned_commands(self):
        """Every argv the daemon would use in a run, for --dry-run."""
        return {
            "attach": self.attach_argv(),
            "stats": self.stats_argv(),
            "rotate_salt": self.rotate_argv(self.next_salt()),
            "set_engine": self.set_engine_argv(
                "mlp" if self.engine == "gbdt" else "gbdt"),
            "detach": self.detach_argv(),
        }


def _int0(text):
    return int(text, 0)


def build_parser():
    ap = argparse.ArgumentParser(
        description="OrthoGuard-XDP v2 control-plane daemon (og_v2_ctl "
                    "wrapper)")
    ap.add_argument("--ctl", default=None,
                    help="path to og_v2_ctl (default: $OG_V2_CTL or repo "
                         "search)")
    ap.add_argument("--iface", required=True, help="interface to attach to")
    ap.add_argument("--pin-dir", default=DEFAULT_PIN_DIR)
    ap.add_argument("--netns", default=None,
                    help="target netns name (ctl does setns(NEWNET) only)")
    ap.add_argument("--xdp", default=None, help="v2 XDP object path")
    ap.add_argument("--tc", default=None, help="v2 TC egress object path")
    ap.add_argument("--xdp-mode", dest="xdp_mode",
                    choices=("generic", "native", "offload"), default=None,
                    help="XDP attach mode passed to the ctl")
    ap.add_argument("--ctl-prefix", default="",
                    help="argv prefix for every ctl call, shell-split "
                         "(e.g. 'nsenter --net=/var/run/netns/og_v2s')")
    ap.add_argument("--tier05", default=None, help="Tier-0.5 model file")
    ap.add_argument("--tier1", default=None, help="Tier-1 model file")
    ap.add_argument("--expert0", default=None)
    ap.add_argument("--expert1", default=None)
    ap.add_argument("--expert2", default=None)
    ap.add_argument("--mlp", default=None, help="TinyMLP model file")
    ap.add_argument("--tau05", type=_int0, default=None)
    ap.add_argument("--tau2", type=_int0, default=None)
    ap.add_argument("--tau2-mlp", dest="tau2_mlp", type=_int0, default=None)
    ap.add_argument("--salt", type=_int0, default=DEFAULT_SALT,
                    help="starting epoch salt; must match the ctl's live "
                         "bundle default when attach cannot set it "
                         "(og_v2_ctl default: 0x9e3779b9)")
    ap.add_argument("--salt-step", type=_int0, default=DEFAULT_SALT_STEP)
    ap.add_argument("--salt-interval", type=float, default=10.0,
                    help="seconds between epoch-salt rotations (0=off)")
    ap.add_argument("--engine", choices=ENGINES, default="gbdt")
    ap.add_argument("--engine-swap-interval", type=float, default=0.0,
                    help="seconds between gbdt<->mlp swaps (0=off)")
    ap.add_argument("--poll-interval", type=float, default=1.0)
    ap.add_argument("--duration", type=float, default=None,
                    help="stop after N seconds (default: until signal)")
    ap.add_argument("--layout-json", default=None,
                    help="JSON file overriding ctl argument templates")
    ap.add_argument("--flag-map-json", default=None,
                    help="JSON file mapping attach flag keys to ctl flags "
                         "(e.g. {\"tier05\": \"--model-t05\"})")
    ap.add_argument("--json-out", default=None,
                    help="write the final summary JSON here too")
    ap.add_argument("--telemetry-jsonl", default=None,
                    help="append every polled stats object here")
    ap.add_argument("--log", default=None,
                    help="append every ctl invocation (JSONL) here")
    ap.add_argument("--ctl-timeout", type=float,
                    default=DEFAULT_CTL_TIMEOUT_S)
    ap.add_argument("--once", action="store_true",
                    help="attach, poll one stats object, detach")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the planned ctl commands and exit")
    return ap


def config_from_args(args, allow_missing_ctl=False):
    ctl = args.ctl or find_ctl()
    if not ctl:
        if not allow_missing_ctl:
            raise SystemExit("og_v2_ctl not found: pass --ctl PATH or set "
                             "OG_V2_CTL")
        ctl = "<og_v2_ctl>"
    layout = CtlLayout()
    if args.layout_json:
        data = json.loads(Path(args.layout_json).read_text(encoding="utf-8"))
        layout = CtlLayout.from_dict(data)
    flag_map = {}
    if args.flag_map_json:
        flag_map = json.loads(
            Path(args.flag_map_json).read_text(encoding="utf-8"))
        if not isinstance(flag_map, dict):
            raise SystemExit("--flag-map-json must contain a JSON object")
    return DaemonV2Config(
        ctl=ctl, iface=args.iface, pin_dir=args.pin_dir, netns=args.netns,
        xdp_obj=args.xdp, tc_obj=args.tc, xdp_mode=args.xdp_mode,
        ctl_prefix=tuple(shlex.split(args.ctl_prefix)),
        tier05=args.tier05,
        tier1=args.tier1, expert0=args.expert0, expert1=args.expert1,
        expert2=args.expert2, mlp=args.mlp, tau05=args.tau05,
        tau2=args.tau2, tau2_mlp=args.tau2_mlp, salt=args.salt,
        salt_step=args.salt_step, engine=args.engine,
        salt_interval_s=args.salt_interval,
        engine_swap_interval_s=args.engine_swap_interval,
        poll_interval_s=args.poll_interval, duration_s=args.duration,
        ctl_timeout_s=args.ctl_timeout, layout=layout,
        flag_map=flag_map,
        telemetry_jsonl=args.telemetry_jsonl, log_path=args.log)


def main(argv=None):
    args = build_parser().parse_args(argv)
    config = config_from_args(args, allow_missing_ctl=args.dry_run)
    daemon = DaemonV2(config)
    if args.dry_run:
        print(json.dumps(daemon.planned_commands(), indent=2,
                         sort_keys=True))
        return 0
    error = None
    try:
        if args.once:
            daemon.attach()
            try:
                daemon.poll_once()
            finally:
                daemon._detach_bounded()
            summary = daemon.summary()
        else:
            summary = daemon.run()
    except (CtlError, OSError, ValueError) as exc:
        error = exc
        summary = daemon.summary()
    print(json.dumps(summary, indent=2, sort_keys=True))
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
    if error is not None:
        print("daemon_v2: %s" % error, file=sys.stderr)
        return 1
    ok = (summary["attach_calls"] >= 1 and summary["detach_ok"]
          and not summary["errors"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
