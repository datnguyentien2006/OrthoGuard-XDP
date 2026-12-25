#!/usr/bin/env python3
"""Phase 3B: live NetNS client-server test of the v2 daemon + data plane.

pytest-compatible (``test_*`` functions), also runnable directly:
    sudo python3 -B tests/v2/test_phase3b_live_netns.py

Topology (two network namespaces joined by one veth pair)::

    og_v2c (client)                            og_v2s (server)
    veth_c 10.213.0.1/24  <--- veth pair --->  veth_s 10.213.0.2/24
                                              XDP ingress + TC egress
                                              (attached by og_v2_ctl)

The v2 stack is attached to veth_s inside og_v2s (the single-host
victim layout: XDP sees client requests, TC egress sees server replies).
Client/server processes run through ``ip netns exec``. ``og_v2_ctl`` has
no ``--netns`` option, so the daemon runs it through
``nsenter --net=/var/run/netns/og_v2s`` (setns(NEWNET) only): that keeps
the host mount namespace, so bpffs pins stay visible at
/sys/fs/bpf/og_v2 and the teardown check is meaningful (``ip netns exec``
would create a private mount namespace and hide them).

Five scenarios over real TCP/UDP sockets
----------------------------------------
  S1 benign TCP keep-alive passes with stats increments (one connection,
     N ping/pong round trips; pkts_seen/pkts_parsed/verdict_pass/flows
     grow, verdict_block does not).
  S2 short-flow TCP+UDP flood triggers Tier-0.5 drops and the cached-drop
     path (tau_05 forced to INT32_MIN; stage_tier05, verdict_block and
     cache_hits all grow).
  S3 bidirectional UDP batch transfer updates the TC egress counters
     (the same per-flow egress_pkts/egress_bytes/cum_srv_bytes the TC
     program feeds into features f28/f29) and enforces TC_ACT_SHOT once
     the flow is blocked (phase B: tau_2 forced to INT32_MIN so Tier-1
     blocks at packet 6; the UDP server buffers its replies for 0.6 s, so
     packets 1-8 are all client datagrams and the test first observes the
     block in the stats, then the buffered server replies are shot at
     egress, the client receives none, and the tc action drop counter
     grows).
  S4 mid-stream epoch-salt rotation and gbdt<->mlp engine swap succeed
     with zero reload (attach_calls == 1) and zero dropped benign
     connections (the single keep-alive connection never fails or
     reconnects). A hidden ctl-side reload would show up as a stats
     counter reset, which the monotonic pkts_seen delta assertion fails
     on; the ctl's own JSON reply is checked for reload=false and for the
     applied salt/slot when it prints them.
  S5 teardown leaves no og_v2 NetNS and no /sys/fs/bpf/og_v2 files.

Thresholds: og_v2_ctl attaches with the bundle defaults and only exposes
salt/tier2 updates, so each scenario patches tau_05/tau_2/tau_2_mlp in
the pinned og_models_map with one BPF_MAP_UPDATE_ELEM - exactly the
read-modify-write the ctl's rotate-salt performs. The patch is test-side
plumbing to isolate one mechanism per scenario, NOT a claim that the
shipped detector uses these thresholds.

Every attach is paired with a detach in try/finally; the whole testbed is
torn down in an outer finally, and S5 is asserted on the teardown report.

Environment honesty (project-memory Rules 7 and 9): WSL2/veth with the
generic XDP path - no native-XDP, Mpps or line-rate claim is made. This
is a plumbing/control-plane test, not a detection-quality measurement.

Skip policy: skips unless Linux + root + iproute2/nsenter + a bpf()
backend (libbpf's bpf() wrapper or libc.syscall(__NR_bpf)) + og_v2_ctl
+ the v2 BPF objects + a bpf-mounted /sys/fs/bpf are all present (the
skip message names the exact missing prerequisite and, for bpffs, the
unblocking command). Never fabricates a pass.
"""
import contextlib
import ctypes
import csv
import json
import os
import platform
import re
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for _p in (str(REPO), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from control_plane.v2.daemon_v2 import (  # noqa: E402
    CtlLayout, DaemonV2, DaemonV2Config, ENGINE_SLOTS, INT32_MAX,
    INT32_MIN, DEFAULT_SALT, find_ctl, parse_json_object)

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


# --------------------------------------------------------------------------
# fixed paths / names
# --------------------------------------------------------------------------
DAEMON_PY = REPO / "control_plane" / "v2" / "daemon_v2.py"
XDP_OBJ = REPO / "data_plane" / "v2" / "og_xdp_v2.bpf.o"
TC_OBJ = REPO / "data_plane" / "v2" / "og_tc_egress_v2.bpf.o"

CTL = find_ctl(os.environ.get("OG_V2_CTL"))

NS_C, NS_S = "og_v2c", "og_v2s"
IF_C, IF_S = "veth_c", "veth_s"
IP_C, IP_S = "10.213.0.1", "10.213.0.2"
PIN_DIR = "/sys/fs/bpf/og_v2"
MODELS_PIN = PIN_DIR + "/og_models_map"

BIG = INT32_MAX       # never blocks (pass-all isolation)
LOW = INT32_MIN      # always blocks at the first evaluated stage


def ctl_prefix():
    """argv prefix that enters og_v2s for the ctl (netns only, no mount)."""
    raw = os.environ.get("OG_V2_CTL_PREFIX")
    if raw is not None:
        return tuple(shlex.split(raw))
    return ("nsenter", "--net=/var/run/netns/" + NS_S)


# --------------------------------------------------------------------------
# environment gates
# --------------------------------------------------------------------------
def _bpffs_fstype():
    try:
        for line in Path("/proc/mounts").read_text(
                encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == "/sys/fs/bpf":
                return parts[2]
    except OSError:
        pass
    return ""


def _require_root():
    if platform.system() != "Linux":
        _skip("live NetNS/XDP test requires Linux (run under WSL2 Ubuntu)")
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() != 0:
        _skip("requires root for NetNS creation and XDP/TC attach")


def _preflight():
    _require_root()
    if shutil.which("ip") is None:
        _skip("iproute2 'ip' not found")
    if (os.environ.get("OG_V2_CTL_PREFIX") is None
            and shutil.which("nsenter") is None):
        _skip("nsenter (util-linux) not found; needed to enter og_v2s for "
              "the ctl, or set OG_V2_CTL_PREFIX")
    if CTL is None or not Path(CTL).is_file():
        _skip("og_v2_ctl not built (pass OG_V2_CTL or build "
              "tools/og_v2_dataplane/og_v2_ctl)")
    missing = [str(p) for p in (XDP_OBJ, TC_OBJ) if not p.is_file()]
    if missing:
        _skip("missing v2 BPF objects: %s" % ", ".join(missing))
    if not Path("/sys/fs/bpf").is_dir():
        _skip("no /sys/fs/bpf; as root run: mount -t bpf bpf /sys/fs/bpf")
    fstype = _bpffs_fstype()
    if fstype != "bpf":
        _skip("/sys/fs/bpf is not bpffs (fstype=%r); as root run: "
              "mount -t bpf bpf /sys/fs/bpf" % fstype)
    if _load_libbpf() is None:
        _skip("no bpf() backend: libbpf exports no bpf() symbol and this "
              "machine has no known __NR_bpf (needed for the pinned "
              "model-bundle threshold patch)")


# ---------------------------------------------------------------------------
# stats helpers: the ctl's stats JSON is the og_v2_stats field names, but a
# wrapper may nest or rename them, so counter reads go through aliases and a
# nested-container flattener while staying honest about what was found.
# ---------------------------------------------------------------------------
STAT_ALIASES = {
    "pkts_seen": ("pkts_seen", "rx_pkts", "packets"),
    "pkts_parsed": ("pkts_parsed", "parsed_pkts"),
    "pkts_malformed": ("pkts_malformed", "malformed_pkts"),
    "flows_created": ("flows_created", "new_flows"),
    "stage_tier05": ("stage_tier05", "tier05", "tier0_5_stage"),
    "stage_tier1": ("stage_tier1", "tier1", "tier1_stage"),
    "stage_tier2_gbdt": ("stage_tier2_gbdt", "tier2_gbdt"),
    "stage_tier2_mlp": ("stage_tier2_mlp", "tier2_mlp"),
    "verdict_block": ("verdict_block", "drops", "dropped", "verdict_drop"),
    "verdict_pass": ("verdict_pass", "passes", "passed"),
    "cache_hits": ("cache_hits", "cached_drops", "cache_drop",
                   "fast_path_cache_hits"),
    "tailcall_fail": ("tailcall_fail", "tail_call_fail"),
    "egress_pkts": ("egress_pkts", "tc_egress_pkts"),
    "egress_bytes": ("egress_bytes", "tc_egress_bytes"),
}
SALT_KEYS = ("mtd_epoch_salt", "epoch_salt", "salt")
SLOT_KEYS = ("tier2_active_slot", "active_slot", "engine_slot")


def flatten_counters(obj):
    """Sum every numeric leaf of a nested telemetry object by leaf name."""
    out = {}

    def walk(node):
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            if isinstance(value, dict):
                walk(value)
            elif isinstance(value, bool):
                continue
            elif isinstance(value, (int, float)):
                out[key] = out.get(key, 0) + int(value)
            elif isinstance(value, (list, tuple)) and all(
                    isinstance(x, (int, float)) for x in value):
                out[key] = out.get(key, 0) + int(sum(value))
            elif isinstance(value, str):
                try:
                    out[key] = out.get(key, 0) + int(value, 0)
                except ValueError:
                    pass

    walk(obj)
    return out


def counter(stats, name):
    """Aggregated counter by canonical name (0 when absent)."""
    flat = flatten_counters(stats)
    for alias in STAT_ALIASES.get(name, (name,)):
        if alias in flat:
            return flat[alias]
    return 0


def delta(before, after, name):
    return counter(after, name) - counter(before, name)


def echo(stats, names):
    """Raw echo value (salt/slot) from the top level or a nested 'stats'."""
    for container in (stats, (stats or {}).get("stats")):
        if not isinstance(container, dict):
            continue
        for name in names:
            if name in container and container[name] is not None:
                return container[name]
    return None


def _as_int(value):
    if isinstance(value, (list, tuple)):
        return sum(_as_int(v) for v in value)
    if isinstance(value, str):
        return int(value, 0)
    return int(value)


# ---------------------------------------------------------------------------
# pinned og_models_map patch: the ctl has no threshold option, so the test
# performs the same single-element read-modify-write rotate-salt does.
# ---------------------------------------------------------------------------
_BPF_MAP_LOOKUP_ELEM = 1
_BPF_MAP_UPDATE_ELEM = 2
_BPF_OBJ_GET = 7
_BPF_OBJ_GET_INFO_BY_FD = 15
_BPF_ANY = 0

_LIBBPF = None

# __NR_bpf per architecture, for the libc.syscall() fallback. libbpf 1.3.0
# does not export its bpf() wrapper, so this is the normal path on WSL2.
_SYS_BPF_BY_MACHINE = {
    "x86_64": 321,
    "amd64": 321,
    "i386": 357,
    "i686": 357,
    "aarch64": 280,
    "arm64": 280,
    "riscv64": 280,
    "ppc64le": 361,
    "s390x": 351,
}


class _LibcSyscall:
    """bpf() through libc.syscall(__NR_bpf) when libbpf exports no bpf()."""

    def __init__(self, nr):
        self.nr = int(nr)
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.syscall.restype = ctypes.c_long

    def bpf(self, cmd, attr_ptr, size):
        return int(self.libc.syscall(
            ctypes.c_long(self.nr), ctypes.c_long(cmd),
            attr_ptr, ctypes.c_long(size)))


class _AttrObjGet(ctypes.Structure):
    _fields_ = [("pathname", ctypes.c_uint64),
                ("file_flags", ctypes.c_uint32),
                ("pad", ctypes.c_uint32)]


class _AttrElem(ctypes.Structure):
    _fields_ = [("map_fd", ctypes.c_uint32),
                ("pad", ctypes.c_uint32),
                ("key", ctypes.c_uint64),
                ("value", ctypes.c_uint64),
                ("flags", ctypes.c_uint64)]


class _AttrInfo(ctypes.Structure):
    _fields_ = [("bpf_fd", ctypes.c_uint32),
                ("info_len", ctypes.c_uint32),
                ("info", ctypes.c_uint64)]


class _MapInfo(ctypes.Structure):
    _fields_ = [("map_type", ctypes.c_uint32),
                ("id", ctypes.c_uint32),
                ("key_size", ctypes.c_uint32),
                ("value_size", ctypes.c_uint32),
                ("max_entries", ctypes.c_uint32),
                ("map_flags", ctypes.c_uint32),
                ("inner_map_idx", ctypes.c_uint32),
                ("numa_node", ctypes.c_uint32)]


def _load_libbpf():
    """A bpf() backend: libbpf's wrapper or libc.syscall(__NR_bpf).

    Returns an object with ``bpf(cmd, attr_ptr, size)`` semantics, or
    None. libbpf 1.3.0 exports no bpf() symbol (hasattr is False even
    though the library loads), so on Linux the fallback is the raw syscall
    number for this machine; an unknown architecture returns None and the
    live test skips instead of guessing.
    """
    global _LIBBPF
    if _LIBBPF is not None:
        return _LIBBPF
    for name in ("libbpf.so.1", "libbpf.so", "libbpf.dylib", "libbpf.dll"):
        try:
            lib = ctypes.CDLL(name, use_errno=True)
        except OSError:
            continue
        if not hasattr(lib, "bpf"):
            continue
        lib.bpf.restype = ctypes.c_int
        lib.bpf.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint)
        _LIBBPF = lib
        return lib
    if platform.system() != "Linux":
        return None
    nr = _SYS_BPF_BY_MACHINE.get(platform.machine().lower())
    if nr is None:
        return None
    try:
        lib = _LibcSyscall(nr)
    except OSError:
        return None
    _LIBBPF = lib
    return lib


def _bpf(lib, cmd, attr):
    rc = lib.bpf(cmd, ctypes.byref(attr), ctypes.sizeof(attr))
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return rc


class PinnedModelsMap:
    """Read/patch the pinned og_v2_model_bundle through one BPF map fd.

    Field offsets are the first u32 fields of struct og_v2_model_bundle
    (magic, abi_version, tau_05, tau_2, tau_2_mlp, mtd_epoch_salt,
    tier2_active_slot), which is all this test needs; magic/abi are
    validated before any write.
    """

    MAGIC = 0x324D4F47
    ABI_VERSION = 2
    FIELDS = {
        "tau_05": (8, "i"),
        "tau_2": (12, "i"),
        "tau_2_mlp": (16, "i"),
        "mtd_epoch_salt": (20, "I"),
        "tier2_active_slot": (24, "I"),
    }

    def __init__(self, path):
        self.lib = _load_libbpf()
        if self.lib is None:
            raise RuntimeError("no bpf() backend (libbpf or libc.syscall)")
        self.fd = None
        try:
            self._pathname = ctypes.create_string_buffer(
                str(path).encode("utf-8") + b"\0")
            attr = _AttrObjGet(pathname=ctypes.addressof(self._pathname))
            self.fd = _bpf(self.lib, _BPF_OBJ_GET, attr)
            info = _MapInfo()
            _bpf(self.lib, _BPF_OBJ_GET_INFO_BY_FD,
                 _AttrInfo(bpf_fd=self.fd, info_len=ctypes.sizeof(info),
                           info=ctypes.addressof(info)))
            self.value_size = int(info.value_size)
            self._key = ctypes.c_uint32(0)
            self._value = ctypes.create_string_buffer(self.value_size)
            self._lookup()
            magic, abi = struct.unpack_from("<II", self._value.raw, 0)
            if magic != self.MAGIC or abi != self.ABI_VERSION:
                raise RuntimeError(
                    "not a v2 model bundle: magic=0x%08x abi=%d"
                    % (magic, abi))
        except BaseException:
            self.close()
            raise

    def _lookup(self):
        """Fresh BPF_MAP_LOOKUP_ELEM into the local value buffer."""
        _bpf(self.lib, _BPF_MAP_LOOKUP_ELEM,
             _AttrElem(map_fd=self.fd, key=ctypes.addressof(self._key),
                       value=ctypes.addressof(self._value)))

    def read(self, name):
        self._lookup()
        off, fmt = self.FIELDS[name]
        return struct.unpack_from("<" + fmt, self._value.raw, off)[0]

    def patch(self, **fields):
        for name, value in fields.items():
            if name not in self.FIELDS:
                raise KeyError("unknown bundle field: %s" % name)
            off, fmt = self.FIELDS[name]
            struct.pack_into("<" + fmt, self._value, off, int(value))
        _bpf(self.lib, _BPF_MAP_UPDATE_ELEM,
             _AttrElem(map_fd=self.fd, key=ctypes.addressof(self._key),
                       value=ctypes.addressof(self._value), flags=_BPF_ANY))

    # Phase 4B-3: exact 3-state tier1_leaf_class[] sidecar in the bundle
    # (offsetof verified against data_plane/v2/og_maps_v2.h). The tau-based
    # steering above no longer reaches Tier-1 routing (leaf class decides:
    # 1=CLEAR_BENIGN, 2=CLEAR_ATTACK, else ESCALATE), so tau-steered
    # scenarios also patch the class table explicitly.
    LEAF_CLASS_OFFSET = 3960
    LEAF_CLASS_LEN = 64

    def read_leaf_classes(self):
        self._lookup()
        off = self.LEAF_CLASS_OFFSET
        return bytes(self._value.raw[off:off + self.LEAF_CLASS_LEN])

    def patch_leaf_classes(self, data):
        data = bytes(data)
        assert len(data) == self.LEAF_CLASS_LEN, len(data)
        self._lookup()
        ctypes.memmove(ctypes.addressof(self._value) + self.LEAF_CLASS_OFFSET,
                       bytes(data), self.LEAF_CLASS_LEN)
        _bpf(self.lib, _BPF_MAP_UPDATE_ELEM,
             _AttrElem(map_fd=self.fd, key=ctypes.addressof(self._key),
                        value=ctypes.addressof(self._value), flags=_BPF_ANY))

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


@contextlib.contextmanager
def bundle_patched(leaf_classes=None, **fields):
    """Patch thresholds/salt/slot on the attached bundle for a scenario.

    Phase 4B-3: Tier-1 routing is by exact leaf class, not tau gray band,
    so tau-steered scenarios pass leaf_classes=bytes(64) (all ESCALATE)
    to keep their original steering intent (tier2 tau decides after the
    ESCALATE tail call); the shipped class table is never mutated by the
    shipped-bundle suites, only by this phase-3B steering harness.
    """
    models = PinnedModelsMap(MODELS_PIN)
    try:
        before = {name: models.read(name) for name in fields}
        if leaf_classes is not None:
            before["tier1_leaf_class"] = list(models.read_leaf_classes())
        models.patch(**fields)
        if leaf_classes is not None:
            models.patch_leaf_classes(leaf_classes)
        after = {name: models.read(name) for name in fields}
        if leaf_classes is not None:
            after["tier1_leaf_class"] = list(models.read_leaf_classes())
        yield {"before": before, "after": after}
    finally:
        models.close()


def read_bundle_field(name):
    """Kernel readback of one og_v2_model_bundle field (fresh lookup)."""
    models = PinnedModelsMap(MODELS_PIN)
    try:
        return models.read(name)
    finally:
        models.close()


# ---------------------------------------------------------------------------
# child-process scripts (stdlib only; written to the testbed work dir)
# ---------------------------------------------------------------------------
SERVER_SRC = r'''
import argparse
import json
import socket
import threading
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ready", required=True)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    lock = threading.Lock()
    seq = [0]

    def log(rec):
        with lock:
            seq[0] += 1
            rec["seq"] = seq[0]
            rec["ts"] = time.time()
            with open(a.log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")

    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("0.0.0.0", 0))
    tcp.listen(64)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", 0))
    with open(a.ready, "w", encoding="utf-8") as fh:
        json.dump({"tcp_port": tcp.getsockname()[1],
                   "udp_port": udp.getsockname()[1]}, fh)

    def handle(conn):
        conn.settimeout(30)
        buf = b""
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    parts = line.split()
                    if not parts:
                        continue
                    if parts[0] == b"ping":
                        conn.sendall(b"pong " + parts[1] + b"\n")
                    elif parts[0] == b"ignore":
                        continue
                    elif parts[0] == b"quit":
                        return
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def accept_loop():
        while True:
            try:
                conn, _ = tcp.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    udp_buf = {}
    udp_lock = threading.Lock()
    udp_timers = {}

    def flush_udp(peer):
        time.sleep(0.6)
        with udp_lock:
            batch = udp_buf.pop(peer, [])
            udp_timers.pop(peer, None)
        sent = 0
        for payload in batch:
            try:
                udp.sendto(b"E" + payload, peer)
                sent += 1
            except OSError:
                pass
        log({"event": "udp_flush", "peer_port": peer[1],
             "buffered": len(batch), "replies": sent})

    def udp_loop():
        while True:
            try:
                data, peer = udp.recvfrom(65535)
            except ConnectionResetError:
                # Windows may deliver ICMP port-unreachable from an
                # earlier reply as a reset on this unconnected socket.
                continue
            except OSError:
                return
            with udp_lock:
                udp_buf.setdefault(peer, []).append(data)
                if peer not in udp_timers:
                    t = threading.Thread(target=flush_udp, args=(peer,),
                                         daemon=True)
                    udp_timers[peer] = t
                    t.start()

    threading.Thread(target=accept_loop, daemon=True).start()
    threading.Thread(target=udp_loop, daemon=True).start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


main()
'''


CLIENT_SRC = r'''
import argparse
import json
import socket
import time


def report(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, sort_keys=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True)
    ap.add_argument("--host", required=True)
    ap.add_argument("--tcp-port", type=int, required=True)
    ap.add_argument("--udp-port", type=int, default=0)
    ap.add_argument("--result", required=True)
    ap.add_argument("--duration", type=float, default=3.0)
    ap.add_argument("--interval", type=float, default=0.1)
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--payload", type=int, default=16)
    ap.add_argument("--flush-wait", type=float, default=2.0)
    a = ap.parse_args()
    out = {"mode": a.mode}
    try:
        if a.mode == "keepalive":
            run_keepalive(a, out)
        elif a.mode == "flood":
            run_flood(a, out)
        elif a.mode == "udp_batch":
            run_udp_batch(a, out)
        else:
            out["error"] = "unknown mode"
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    report(a.result, out)


def run_keepalive(a, out):
    t0 = time.time()
    s = socket.create_connection((a.host, a.tcp_port), timeout=5)
    s.settimeout(5)
    f = s.makefile("rwb")
    ok = fail = 0
    try:
        while time.time() - t0 < a.duration:
            i = ok + fail
            try:
                f.write(("ping %d\n" % i).encode())
                f.flush()
                line = f.readline()
                if line != ("pong %d\n" % i).encode():
                    fail += 1
                    break
                ok += 1
            except OSError:
                fail += 1
                break
            time.sleep(a.interval)
    finally:
        try:
            s.close()
        except OSError:
            pass
    out.update({"connects": 1, "reconnects": 0, "requests_ok": ok,
                "requests_failed": fail,
                "elapsed_s": round(time.time() - t0, 3)})


def run_flood(a, out):
    t0 = time.time()
    ok = fail = 0
    for _ in range(a.count):
        try:
            s = socket.create_connection((a.host, a.tcp_port), timeout=1.0)
            s.sendall(b"y" * a.payload)
            s.close()
            ok += 1
        except OSError:
            fail += 1
    udp_sent = 0
    if a.udp_port:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(a.count):
            try:
                u.sendto(b"z" * a.payload, (a.host, a.udp_port))
                udp_sent += 1
            except OSError:
                pass
        u.close()
    out.update({"tcp_attempts": a.count, "tcp_ok": ok, "tcp_fail": fail,
                "udp_sent": udp_sent,
                "elapsed_s": round(time.time() - t0, 3)})


def run_udp_batch(a, out):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.1)
    sent = 0
    for i in range(a.count):
        body = ("R%03d" % i).encode()
        body += b"x" * max(0, a.payload - len(body))
        s.sendto(body, (a.host, a.udp_port))
        sent += 1
    t0 = time.time()
    replies = 0
    sample = []
    while time.time() - t0 < a.flush_wait:
        try:
            data, _ = s.recvfrom(65535)
        except socket.timeout:
            continue
        replies += 1
        if len(sample) < 4:
            sample.append(data[:16].decode("latin-1"))
    s.close()
    out.update({"sent": sent, "replies_received": replies,
                "reply_sample": sample,
                "elapsed_s": round(time.time() - t0, 3)})


main()
'''


# ---------------------------------------------------------------------------
# testbed: netns pair, helper processes, teardown report
# ---------------------------------------------------------------------------
class NetnsTestbed:
    def __init__(self, workdir):
        self.work = Path(workdir)
        self.work.mkdir(parents=True, exist_ok=True)
        self.server_py = self.work / "v2_server.py"
        self.client_py = self.work / "v2_client.py"
        self.server_py.write_text(SERVER_SRC, encoding="utf-8")
        self.client_py.write_text(CLIENT_SRC, encoding="utf-8")
        self.ready = self.work / "ready.json"
        self.server_log = self.work / "server.jsonl"
        self.server_proc = None
        self.tcp_port = None
        self.udp_port = None
        self._seq = 0

    # -- ip helper -------------------------------------------------------
    @staticmethod
    def ip_argv(args, ns=None):
        """Full argv for an ip command, re-entering ip inside *ns*.

        ``ip netns exec NS <argv...>`` runs the program named by the
        first trailing token *inside* the namespace, so the inner command
        must itself be ``ip`` (a bare ``addr add ...`` would be exec'd as
        a program named "addr").
        """
        cmd = ["ip"]
        if ns:
            cmd += ["netns", "exec", ns, "ip"]
        return cmd + [str(a) for a in args]

    @classmethod
    def ip(cls, *args, ns=None, check=True, timeout=60):
        cmd = cls.ip_argv(args, ns=ns)
        res = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout)
        if check and res.returncode != 0:
            raise RuntimeError(
                "command failed rc=%d: %s\n%s"
                % (res.returncode, " ".join(cmd), (res.stderr or "")[-1500:]))
        return res

    @staticmethod
    def netns_names():
        res = subprocess.run(["ip", "netns", "list"], capture_output=True,
                             text=True, timeout=30)
        return [ln.split()[0] for ln in res.stdout.splitlines()
                if ln.strip()]

    def cleanup_stale(self):
        # This test owns the dedicated pin dir: clear whatever a previous
        # (possibly crashed) run left there. detach tolerates a missing
        # iface, so it is safe before the netns pair is recreated.
        if CTL is not None:
            argv = list(ctl_prefix()) if NS_S in self.netns_names() else []
            argv += ([sys.executable, str(CTL)] if str(CTL).endswith(".py")
                     else [str(CTL)])
            argv += ["detach", "--iface", IF_S, "--pin-dir", PIN_DIR]
            try:
                subprocess.run(argv, capture_output=True, text=True,
                               timeout=60)
            except (OSError, subprocess.TimeoutExpired):
                pass
        for ns in (NS_C, NS_S):
            self.ip("netns", "del", ns, check=False)
        self.ip("link", "del", IF_C, check=False)

    # -- lifecycle -------------------------------------------------------
    def setup(self):
        self.cleanup_stale()
        self.ip("netns", "add", NS_C)
        self.ip("netns", "add", NS_S)
        self.ip("link", "add", IF_C, "type", "veth", "peer", "name", IF_S)
        self.ip("link", "set", IF_C, "netns", NS_C)
        self.ip("link", "set", IF_S, "netns", NS_S)
        for ns, ifc, addr in ((NS_C, IF_C, IP_C + "/24"),
                              (NS_S, IF_S, IP_S + "/24")):
            self.ip("addr", "add", addr, "dev", ifc, ns=ns)
            self.ip("link", "set", ifc, "up", ns=ns)
            self.ip("link", "set", "lo", "up", ns=ns)
        self.start_server()

    def start_server(self):
        for path in (self.ready, self.server_log):
            if path.exists():
                path.unlink()
        argv = ["ip", "netns", "exec", NS_S, sys.executable, "-B",
                str(self.server_py), "--ready", str(self.ready),
                "--log", str(self.server_log)]
        self.server_proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE,
                                            text=True)
        deadline = time.time() + 15.0
        while time.time() < deadline:
            if self.ready.exists():
                # The file can exist before its JSON is fully written.
                try:
                    data = json.loads(
                        self.ready.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    data = None
                if data is not None:
                    self.tcp_port = int(data["tcp_port"])
                    self.udp_port = int(data["udp_port"])
                    return
            if self.server_proc.poll() is not None:
                _out, err = self.server_proc.communicate()
                raise RuntimeError("v2 server exited rc=%s: %s"
                                   % (self.server_proc.returncode,
                                      (err or "")[-2000:]))
            time.sleep(0.05)
        raise RuntimeError("v2 server did not become ready in 15s")

    def _stop_server(self):
        if self.server_proc is None or self.server_proc.poll() is not None:
            return
        self.server_proc.terminate()
        try:
            self.server_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.server_proc.kill()
            self.server_proc.wait(timeout=10)

    def _fallback_detach(self, out):
        # Last-resort detach so a failed scenario cannot poison the pin dir.
        if CTL is None or NS_S not in self.netns_names():
            return
        argv = list(ctl_prefix())
        argv += ([sys.executable, str(CTL)] if str(CTL).endswith(".py")
                 else [str(CTL)])
        argv += ["detach", "--iface", IF_S, "--pin-dir", PIN_DIR]
        try:
            res = subprocess.run(argv, capture_output=True, text=True,
                                 timeout=60)
            if res.returncode != 0:
                out["detach_errors"].append(
                    {"argv": argv, "rc": res.returncode,
                     "stderr": (res.stderr or "")[-1000:]})
        except (OSError, subprocess.TimeoutExpired) as exc:
            out["detach_errors"].append(
                {"argv": argv, "rc": None, "stderr": str(exc)[-1000:]})

    @staticmethod
    def _bpffs_og_entries():
        bpf_root = Path("/sys/fs/bpf")
        if not bpf_root.is_dir():
            return []
        return sorted(str(p) for p in bpf_root.rglob("og_v2*"))

    def teardown(self):
        """Best-effort teardown; never raises, reports what it could check.

        ``clean`` requires no og_v2 netns, no og_v2 bpffs files AND no
        og_v2 bpffs directories, and is False (not True) when a check
        could not run at all.
        """
        out = {"detach_errors": [], "teardown_errors": []}

        def guard(label, fn):
            try:
                return fn()
            except Exception as exc:  # noqa: BLE001 - teardown never raises
                out["teardown_errors"].append(
                    "%s: %s: %s" % (label, type(exc).__name__, exc))
                return None

        guard("server", self._stop_server)
        guard("detach", lambda: self._fallback_detach(out))
        for ns in (NS_C, NS_S):
            guard("netns-del-%s" % ns,
                  lambda ns=ns: self.ip("netns", "del", ns, check=False))
        guard("link-del", lambda: self.ip("link", "del", IF_C, check=False))
        names = guard("netns-list", self.netns_names)
        out["netns_remaining"] = (
            None if names is None
            else [n for n in names if n.startswith("og_v2")])
        found = guard("bpffs-scan", self._bpffs_og_entries)
        if found is None:
            out["bpffs_files"] = None
            out["bpffs_dirs"] = None
        else:
            out["bpffs_files"] = [p for p in found if Path(p).is_file()]
            out["bpffs_dirs"] = [p for p in found if Path(p).is_dir()]
        out["clean"] = (out["netns_remaining"] == []
                        and out["bpffs_files"] == []
                        and out["bpffs_dirs"] == [])
        return out

    # -- traffic helpers -------------------------------------------------
    def _client_argv(self, args, result):
        return (["ip", "netns", "exec", NS_C, sys.executable, "-B",
                 str(self.client_py), "--host", IP_S,
                 "--tcp-port", str(self.tcp_port),
                 "--udp-port", str(self.udp_port or 0),
                 "--result", str(result)] + [str(a) for a in args])

    def start_client(self, *args):
        self._seq += 1
        result = self.work / ("client_%03d.json" % self._seq)
        proc = subprocess.Popen(self._client_argv(args, result),
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        return proc, result

    def wait_client(self, started, timeout=60):
        proc, result = started
        try:
            _out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            _out, err = proc.communicate()
            raise AssertionError("client did not finish in %ss" % timeout)
        data = {}
        if result.exists():
            data = json.loads(result.read_text(encoding="utf-8"))
        data["_rc"] = proc.returncode
        data["_stderr"] = (err or "")[-1500:]
        return data

    def run_client(self, *args, timeout=60):
        return self.wait_client(self.start_client(*args), timeout=timeout)

    # -- server observations --------------------------------------------
    def server_events(self):
        rows = []
        if not self.server_log.exists():
            return rows
        for line in self.server_log.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
        return rows

    def server_seq(self):
        rows = self.server_events()
        return max([r.get("seq", 0) for r in rows] or [0])

    def wait_server_event(self, event, after_seq=0, timeout=10.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            rows = [r for r in self.server_events()
                    if r.get("event") == event and r.get("seq", 0) > after_seq]
            if rows:
                return rows[-1]
            time.sleep(0.05)
        return None

    def tc_action_dropped(self):
        res = self.ip("tc", "-s", "filter", "show", "dev", IF_S, "egress",
                      ns=NS_S, check=False)
        if res.returncode != 0:
            return None
        values = [int(m) for m in re.findall(r"dropped\s+(\d+)", res.stdout)]
        return sum(values) if values else None


# ---------------------------------------------------------------------------
# daemon configuration for the live scenarios
# ---------------------------------------------------------------------------
def daemon_for(**overrides):
    # Escape hatches for ctl interface drift (all optional, JSON files):
    #   OG_V2_CTL_LAYOUT_JSON    - CtlLayout token templates
    #   OG_V2_CTL_FLAG_MAP_JSON  - attach flag keys -> ctl flags ("" drops)
    #   OG_V2_TEST_EXTRA_ATTACH  - extra attach argv, shell-split
    layout = CtlLayout()
    layout_path = os.environ.get("OG_V2_CTL_LAYOUT_JSON")
    if layout_path:
        layout = CtlLayout.from_dict(
            json.loads(Path(layout_path).read_text(encoding="utf-8")))
    flag_map = {}
    flag_path = os.environ.get("OG_V2_CTL_FLAG_MAP_JSON")
    if flag_path:
        flag_map = json.loads(Path(flag_path).read_text(encoding="utf-8"))
    extra = tuple(shlex.split(os.environ.get("OG_V2_TEST_EXTRA_ATTACH", "")))
    cfg = DaemonV2Config(
        ctl=str(CTL), iface=IF_S, pin_dir=PIN_DIR,
        xdp_obj=str(XDP_OBJ), tc_obj=str(TC_OBJ), xdp_mode="generic",
        ctl_prefix=ctl_prefix(),
        salt=DEFAULT_SALT, engine="gbdt",
        salt_interval_s=0.0, engine_swap_interval_s=0.0,
        poll_interval_s=0.05, ctl_timeout_s=90.0,
        layout=layout, flag_map=flag_map, extra_attach_args=extra)
    for key, value in overrides.items():
        if not hasattr(cfg, key):
            raise AttributeError("unknown DaemonV2Config field: %s" % key)
        setattr(cfg, key, value)
    return DaemonV2(cfg)


@contextlib.contextmanager
def attached(**overrides):
    daemon = daemon_for(**overrides)
    daemon.attach()
    try:
        yield daemon
    finally:
        daemon.detach()
        if daemon.detach_calls and not daemon.detach_ok:
            # Last-resort cleanup: a leaked pin dir would poison every
            # later scenario. The original failure stays in daemon.errors.
            try:
                subprocess.run(daemon._ctl_argv() + daemon.detach_argv(),
                               capture_output=True, text=True, timeout=60)
            except (OSError, subprocess.TimeoutExpired):
                pass


def _dump_flow_egress(daemon):
    """Best-effort f28/f29 readback through an optional dump-flows.

    Returns None when the ctl layout has no usable dump-flows (the Track-A
    og_v2_ctl does not implement one yet), else a dict of summed
    egress-ish columns.
    """
    if not daemon.cfg.layout.dump_flows:
        return None
    tmp = Path(tempfile.mkdtemp(prefix="og_p3b_dump_"))
    out_csv = tmp / "flows.csv"
    try:
        try:
            daemon._ctl(daemon.cfg.layout.render(
                "dump_flows", {"pin_dir": daemon.cfg.pin_dir,
                               "out_csv": str(out_csv)}), timeout=60)
        except Exception:  # noqa: BLE001 - optional capability
            return None
        if not out_csv.exists():
            return None
        totals = {}
        with open(out_csv, newline="", encoding="utf-8",
                  errors="replace") as fh:
            for row in csv.DictReader(fh):
                for key, value in row.items():
                    if key is None or not re.search(
                            r"egress|up_down|cum_srv", key, re.I):
                        continue
                    try:
                        totals[key] = totals.get(key, 0) + int(float(value))
                    except (TypeError, ValueError):
                        continue
        return totals or None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# S1 - benign TCP keep-alive passes with stats increments
# ---------------------------------------------------------------------------
def scenario1_benign_keepalive(tb):
    result = {"scenario": "s1_benign_keepalive"}
    with attached() as daemon, bundle_patched(
            leaf_classes=bytes(64), tau_05=BIG, tau_2=BIG, tau_2_mlp=BIG) as bundle:
        before = daemon.poll_once()
        client = tb.run_client("--mode", "keepalive", "--duration", "3.0",
                               "--interval", "0.1")
        after = daemon.poll_once()
    result["bundle"] = bundle
    result["client"] = client
    for name in ("pkts_seen", "pkts_parsed", "verdict_pass",
                 "flows_created", "verdict_block", "stage_tier05",
                 "stage_tier1", "tailcall_fail"):
        result[name + "_delta"] = delta(before, after, name)
    assert client.get("error") is None, client
    assert client.get("connects") == 1 and client.get("reconnects") == 0, \
        client
    assert client.get("requests_failed") == 0, client
    assert client.get("requests_ok", 0) >= 10, client
    assert result["pkts_seen_delta"] >= 1, result
    assert result["pkts_parsed_delta"] >= 1, result
    assert result["verdict_pass_delta"] >= 1, result
    assert result["flows_created_delta"] >= 1, result
    assert result["verdict_block_delta"] == 0, result
    assert result["stage_tier05_delta"] >= 1, result
    assert result["stage_tier1_delta"] >= 1, result
    assert result["tailcall_fail_delta"] == 0, (
        "a cascade tail call did not execute in S1: %s" % result)
    return result


# ---------------------------------------------------------------------------
# S2 - short-flow flood triggers Tier-0.5 drop + cached-drop counters
# ---------------------------------------------------------------------------
def scenario2_short_flow_flood(tb):
    result = {"scenario": "s2_short_flow_flood"}
    with attached() as daemon, bundle_patched(tau_05=LOW) as bundle:
        before = daemon.poll_once()
        client = tb.run_client("--mode", "flood", "--count", "30",
                               "--payload", "16")
        after = daemon.poll_once()
        rotations = daemon.rotations
        swaps = daemon.engine_swaps
        tau_after_traffic = read_bundle_field("tau_05")
    result["bundle"] = bundle
    result["client"] = client
    result["rotations"] = rotations
    result["engine_swaps"] = swaps
    result["tau_05_after_traffic"] = tau_after_traffic
    for name in ("stage_tier05", "verdict_block", "cache_hits",
                 "verdict_pass", "tailcall_fail"):
        result[name + "_delta"] = delta(before, after, name)
    assert client.get("error") is None, client
    assert client.get("tcp_ok", 0) >= 10, client
    # The daemon must not rewrite the bundle behind the scenario's back.
    assert rotations == 0 and swaps == 0, result
    assert tau_after_traffic == LOW, (
        "bundle tau_05 changed during traffic: %s" % result)
    assert result["stage_tier05_delta"] >= 1, result
    # Decisive link: a t05 stage whose tail call executes MUST block with
    # tau_05=INT32_MIN (og_xdp_v2.bpf.c: score > tau_05, strict). tailcall_fail
    # distinguishes "tail call never ran" from "ran against another bundle".
    assert result["tailcall_fail_delta"] == 0, (
        "tier-0.5 tail call did not execute: %s" % result)
    assert result["verdict_block_delta"] >= result["stage_tier05_delta"], (
        "t05 evaluated %d times with tau_05=INT32_MIN but blocked only %d "
        "times: the running program is not reading the patched bundle"
        % (result["stage_tier05_delta"], result["verdict_block_delta"]))
    assert result["cache_hits_delta"] >= 1, result
    return result


# ---------------------------------------------------------------------------
# S3 - bidirectional transfer: TC egress accounting + TC_ACT_SHOT
# ---------------------------------------------------------------------------
def scenario3_bidirectional_tc_shot(tb):
    result = {"scenario": "s3_bidirectional_tc_shot"}
    # Phase A: pass-all - replies flow and the TC egress counters grow.
    with attached() as daemon, bundle_patched(
            leaf_classes=bytes(64), tau_05=BIG, tau_2=BIG, tau_2_mlp=BIG):
        before = daemon.poll_once()
        client = tb.run_client("--mode", "udp_batch", "--count", "8",
                               "--payload", "64", "--flush-wait", "2.0")
        after = daemon.poll_once()
        dump = _dump_flow_egress(daemon)
    result["phase_a"] = {
        "client": client,
        "egress_pkts_delta": delta(before, after, "egress_pkts"),
        "egress_bytes_delta": delta(before, after, "egress_bytes"),
        "verdict_block_delta": delta(before, after, "verdict_block"),
        "dump_egress": dump,
    }
    assert client.get("error") is None, client
    assert client.get("sent") == 8, client
    assert client.get("replies_received", 0) >= 8, client
    assert result["phase_a"]["egress_pkts_delta"] >= 8, result["phase_a"]
    assert result["phase_a"]["egress_bytes_delta"] >= 8 * 64, result["phase_a"]
    assert result["phase_a"]["verdict_block_delta"] == 0, result["phase_a"]
    if dump:
        assert sum(dump.values()) > 0, dump
    # Phase B: Tier-1 always blocks at packet 6; buffered replies are shot.
    # The server holds replies for 0.6 s, so the test can observe the block
    # in the stats BEFORE the replies leave: the flush timestamp must be
    # after the block observation, otherwise this scenario proves nothing.
    seq0 = tb.server_seq()
    with attached() as daemon, bundle_patched(
            leaf_classes=bytes(64), tau_05=BIG, tau_2=LOW, tau_2_mlp=LOW):
        before = daemon.poll_once()
        started = tb.start_client("--mode", "udp_batch", "--count", "8",
                                  "--payload", "64", "--flush-wait", "2.0")
        block_at = None
        deadline = time.time() + 10.0
        while time.time() < deadline:
            mid = daemon.poll_once()
            if (counter(mid, "verdict_block")
                    > counter(before, "verdict_block")):
                block_at = time.time()
                break
            time.sleep(0.05)
        client = tb.wait_client(started, timeout=60)
        after = daemon.poll_once()
        tc_dropped = tb.tc_action_dropped()
    flush = tb.wait_server_event("udp_flush", after_seq=seq0, timeout=10.0)
    result["phase_b"] = {
        "client": client, "server_flush": flush,
        "tc_action_dropped": tc_dropped,
        "block_observed_at": block_at,
        "egress_pkts_delta": delta(before, after, "egress_pkts"),
        "verdict_block_delta": delta(before, after, "verdict_block"),
        "tailcall_fail_delta": delta(before, after, "tailcall_fail"),
    }
    assert client.get("error") is None, client
    assert block_at is not None, result["phase_b"]
    assert flush is not None, result["phase_b"]
    assert flush["ts"] > block_at, (
        "flush happened before the block was observed: %s"
        % result["phase_b"])
    assert flush["replies"] >= 5, result["phase_b"]
    assert client.get("replies_received", -1) == 0, result["phase_b"]
    assert result["phase_b"]["egress_pkts_delta"] >= 5, result["phase_b"]
    assert result["phase_b"]["verdict_block_delta"] >= 1, result["phase_b"]
    assert result["phase_b"]["tailcall_fail_delta"] == 0, (
        "tier-1 tail call did not execute: %s" % result["phase_b"])
    if tc_dropped is not None:
        assert tc_dropped >= 1, result["phase_b"]
    return result


# ---------------------------------------------------------------------------
# S4 - mid-stream salt rotation + engine swap, zero reload, zero drops
# ---------------------------------------------------------------------------
def scenario4_rotation_and_swap(tb):
    result = {"scenario": "s4_rotation_and_swap"}
    daemon = daemon_for()
    daemon.attach()
    try:
        with bundle_patched(leaf_classes=bytes(64), tau_05=BIG, tau_2=BIG, tau_2_mlp=BIG):
            before = daemon.poll_once()
            started = tb.start_client("--mode", "keepalive",
                                      "--duration", "8.0", "--interval",
                                      "0.1")
            time.sleep(1.0)
            daemon.rotate_salt()
            daemon.poll_once()
            daemon.set_engine("mlp")
            daemon.poll_once()
            daemon.rotate_salt()
            daemon.set_engine("gbdt")
            after = daemon.poll_once()
            client = tb.wait_client(started, timeout=60)
        mid_attach_calls = daemon.attach_calls
        rotations = daemon.rotations
        swaps = daemon.engine_swaps
        reloads = max(0, daemon.attach_calls - 1)
        salts = list(daemon.salt_history)
        engines = list(daemon.engine_history)
        final_salt = daemon.salt
        final_engine = daemon.engine
    finally:
        daemon.detach()
    errors = list(daemon.errors)
    result.update({
        "client": client,
        "attach_calls_mid_stream": mid_attach_calls,
        "reloads": reloads,
        "detach_ok": daemon.detach_ok,
        "rotations": rotations,
        "engine_swaps": swaps,
        "salt_history": salts,
        "engine_history": engines,
        "verdict_block_delta": delta(before, after, "verdict_block"),
        "pkts_seen_delta": delta(before, after, "pkts_seen"),
        "tailcall_fail_delta": delta(before, after, "tailcall_fail"),
        "salt_echo": echo(after, SALT_KEYS),
        "slot_echo": echo(after, SLOT_KEYS),
        "daemon_errors": errors,
    })
    assert client.get("error") is None, client
    assert client.get("connects") == 1 and client.get("reconnects") == 0, \
        client
    assert client.get("requests_failed") == 0, client
    assert client.get("requests_ok", 0) >= 20, client
    assert mid_attach_calls == 1, result
    assert reloads == 0, result
    assert rotations == 2, result
    assert swaps == 2, result
    assert len({s["salt"] for s in salts}) == 2, result
    assert [e["engine"] for e in engines] == ["mlp", "gbdt"], result
    assert final_salt != DEFAULT_SALT, result
    assert final_engine == "gbdt", result
    assert result["verdict_block_delta"] == 0, result
    assert result["pkts_seen_delta"] >= 1, result
    assert result["tailcall_fail_delta"] == 0, result
    assert result["detach_ok"] is True, result
    assert not errors, errors
    # ctl-reported kernel state: no reload, applied salt/slot when printed.
    assert all(s.get("reload") in (None, False) for s in salts), result
    assert all(e.get("reload") in (None, False) for e in engines), result
    applied_salts = [s.get("applied") for s in salts]
    if all(a is not None for a in applied_salts):
        assert applied_salts[-1] == "0x%08x" % final_salt, result
    applied_slots = [e.get("applied_slot") for e in engines]
    if all(s is not None for s in applied_slots):
        assert applied_slots == [ENGINE_SLOTS["mlp"],
                                 ENGINE_SLOTS["gbdt"]], result
    if result["salt_echo"] is not None:
        assert _as_int(result["salt_echo"]) & 0xFFFFFFFF == final_salt, result
    if result["slot_echo"] is not None:
        assert _as_int(result["slot_echo"]) == ENGINE_SLOTS[final_engine], \
            result
    return result


# ---------------------------------------------------------------------------
# S5 - teardown leaves no og_v2 NetNS and no /sys/fs/bpf/og_v2 files
# ---------------------------------------------------------------------------
def scenario5_teardown_check(teardown):
    result = {"scenario": "s5_teardown"}
    result.update(teardown)
    assert teardown["clean"], teardown
    return result


# ---------------------------------------------------------------------------
# the live test
# ---------------------------------------------------------------------------
def test_bpf_attr_layout():
    """ctypes views of bpf_attr/bpf_map_info match the kernel union offsets."""
    assert _AttrElem.map_fd.offset == 0
    assert _AttrElem.key.offset == 8
    assert _AttrElem.value.offset == 16
    assert _AttrElem.flags.offset == 24
    assert _AttrObjGet.pathname.offset == 0
    assert _AttrInfo.bpf_fd.offset == 0
    assert _AttrInfo.info_len.offset == 4
    assert _AttrInfo.info.offset == 8
    assert _MapInfo.value_size.offset == 12
    assert _SYS_BPF_BY_MACHINE["x86_64"] == 321
    assert PinnedModelsMap.FIELDS["tau_05"] == (8, "i")
    assert PinnedModelsMap.FIELDS["tier2_active_slot"] == (24, "I")


def test_ip_netns_argv():
    """ip netns exec must re-enter ip: never 'ip netns exec NS addr ...'."""
    argv = NetnsTestbed.ip_argv(["addr", "add", "10.213.0.1/24",
                                 "dev", "veth_c"], ns="og_v2c")
    assert argv[:5] == ["ip", "netns", "exec", "og_v2c", "ip"], argv
    assert argv[5:] == ["addr", "add", "10.213.0.1/24", "dev",
                        "veth_c"], argv
    tc = NetnsTestbed.ip_argv(["tc", "-s", "filter", "show"], ns="og_v2s")
    assert tc[:5] == ["ip", "netns", "exec", "og_v2s", "ip"], tc
    assert tc[5] == "tc", tc
    host = NetnsTestbed.ip_argv(["netns", "list"])
    assert host == ["ip", "netns", "list"], host


def test_phase3b_live_netns():
    """Five live scenarios over a client-server veth pair + try/finally."""
    _preflight()
    work = Path(tempfile.mkdtemp(prefix="og_p3b_netns_"))
    tb = NetnsTestbed(work)
    results = {}
    teardown = None
    completed = False
    try:
        tb.setup()
        results["s1"] = scenario1_benign_keepalive(tb)
        results["s2"] = scenario2_short_flow_flood(tb)
        results["s3"] = scenario3_bidirectional_tc_shot(tb)
        results["s4"] = scenario4_rotation_and_swap(tb)
        completed = True
    finally:
        teardown = tb.teardown()
    results["s5"] = scenario5_teardown_check(teardown)
    print(json.dumps(results, indent=2, sort_keys=True))
    if completed and teardown["clean"]:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print("kept testbed work dir for inspection: %s" % work)
    return results


# ---------------------------------------------------------------------------
# daemon signal-safe detach (no root needed; fake ctl, POSIX only)
# ---------------------------------------------------------------------------
FAKE_CTL_SRC = r'''
import json
import os
import sys

argv = sys.argv[1:]
log = os.environ["FAKE_CTL_LOG"]
with open(log, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(argv) + "\n")
cmd = argv[0] if argv else ""
if cmd == "stats":
    print(json.dumps({"pkts_seen": 7, "verdict_pass": 3}))
elif cmd == "rotate-salt":
    salt = int(argv[argv.index("--salt") + 1], 16) if "--salt" in argv else 0
    slot = 2
    if "--tier2" in argv:
        slot = 3 if argv[argv.index("--tier2") + 1] == "mlp" else 2
    print(json.dumps({"mtd_epoch_salt": salt, "tier2_active_slot": slot,
                      "reload": False}))
sys.exit(0)
'''


def _read_calls(path):
    if not path.exists():
        return []
    calls = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            calls.append(json.loads(line))
        except ValueError:
            continue
    return calls


def test_daemon_signal_detach_fake_ctl():
    """SIGTERM during a run still detaches exactly once (fake ctl)."""
    if platform.system() != "Linux":
        _skip("POSIX signal semantics required (run under WSL2/Linux)")
    with tempfile.TemporaryDirectory(prefix="og_p3b_sig_") as tmp:
        tmp = Path(tmp)
        fake = tmp / "fake_ctl.py"
        fake.write_text(FAKE_CTL_SRC, encoding="utf-8")
        calls_path = tmp / "calls.jsonl"
        telemetry_path = tmp / "telemetry.jsonl"
        env = dict(os.environ, FAKE_CTL_LOG=str(calls_path))
        proc = subprocess.Popen(
            [sys.executable, str(DAEMON_PY), "--ctl", str(fake),
             "--iface", "fake0", "--pin-dir", str(tmp / "pin"),
             "--duration", "60", "--salt-interval", "0.2",
             "--engine-swap-interval", "0.2", "--poll-interval", "0.05",
             "--telemetry-jsonl", str(telemetry_path),
             "--json-out", str(tmp / "summary.json")],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True)
        try:
            deadline = time.time() + 20.0
            while time.time() < deadline:
                cmds = [c[0] for c in _read_calls(calls_path) if c]
                salts = {p.get("salt") for p in
                         _read_calls(telemetry_path)}
                if ("attach" in cmds
                        and cmds.count("rotate-salt") >= 3
                        and len(salts) >= 2):
                    break
                time.sleep(0.05)
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=30)
        assert proc.returncode == 0, (proc.returncode, out[-2000:],
                                      err[-2000:])
        calls = [c for c in _read_calls(calls_path) if c]
        cmds = [c[0] for c in calls]
        assert cmds[0] == "attach", cmds
        assert cmds[-1] == "detach", cmds
        assert cmds.count("attach") == 1, cmds
        assert cmds.count("detach") == 1, cmds
        rotates = [c for c in calls if c[0] == "rotate-salt"]
        assert len(rotates) >= 2, calls
        assert any("--tier2" in c for c in rotates), calls
        summary = parse_json_object(out)
        assert summary["attach_calls"] == 1, summary
        assert summary["detach_calls"] == 1, summary
        assert summary["detach_ok"] is True, summary
        assert summary["reloads"] == 0, summary
        assert summary["signals"], summary
        assert summary["rotations"] >= 1, summary
        assert summary["engine_swaps"] >= 1, summary
        # ctl reply parsing: applied values come from the ctl's JSON.
        assert all(s["applied"] == s["salt"]
                   for s in summary["salt_history"]), summary["salt_history"]
        slots = [e["applied_slot"] for e in summary["engine_history"]]
        assert slots[:2] == [3, 2] and all(s in (2, 3) for s in slots), \
            summary["engine_history"]
        assert all(s["reload"] is False for s in summary["salt_history"]), \
            summary["salt_history"]
        # JSON telemetry polling really recorded every poll.
        polls = [json.loads(ln) for ln in
                 telemetry_path.read_text(encoding="utf-8").splitlines()
                 if ln.strip()]
        assert len(polls) >= 2, polls
        assert all(p["stats"]["pkts_seen"] == 7 for p in polls), polls[:2]
        assert len({p["salt"] for p in polls}) >= 2, polls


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
