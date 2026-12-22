#!/usr/bin/env python3
"""Unit tests for the pure control-plane daemon logic (no kernel needed).

pytest-compatible (functions named test_*), also runnable directly:
    python3 -B tests/v2/test_daemon_v2.py

Covers control_plane/v2/daemon_v2.py: ctl layout/argv construction, JSON
parsing, telemetry echo reconciliation, the attach/detach state machine
(fake ctl subprocess), and the ENGINE_SLOTS / DEFAULT_SALT constants
cross-checked against data_plane/v2/og_maps_v2.h (including the
og_v2_model_bundle u32 field order that the pinned-map offsets rely on).
No NetNS, no XDP, no root.
"""
import json
import os
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for _p in (str(REPO), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from control_plane.v2.daemon_v2 import (  # noqa: E402
    CtlError, CtlLayout, DaemonV2, DaemonV2Config, DEFAULT_PIN_DIR,
    DEFAULT_SALT, DEFAULT_SALT_STEP, ENGINE_SLOTS, as_int, lookup,
    parse_json_object, try_json_object)

OG_MAPS_H = REPO / "data_plane" / "v2" / "og_maps_v2.h"


# ---------------------------------------------------------------------------
# og_maps_v2.h constant cross-check
# ---------------------------------------------------------------------------
def _header_defines():
    """{name: int} for the numeric #defines of og_maps_v2.h."""
    text = OG_MAPS_H.read_text(encoding="utf-8")
    out = {}
    for match in re.finditer(
            r"^#define\s+(OG_V2_[A-Z0-9_]+)\s+([^/\n]+)", text, re.M):
        raw = re.sub(r"[uUlL]+$", "", match.group(2).strip())
        try:
            out[match.group(1)] = int(raw, 0)
        except ValueError:
            out[match.group(1)] = raw
    return out


def test_engine_slots_match_og_maps_header():
    """ENGINE_SLOTS / DEFAULT_SALT equal the C header's og_progs_map slots."""
    defs = _header_defines()
    assert ENGINE_SLOTS == {
        "gbdt": defs["OG_V2_SLOT_TIER2_GBDT_MTD"],
        "mlp": defs["OG_V2_SLOT_TIER2_TINYMLP"],
    }
    assert ENGINE_SLOTS["gbdt"] == 2
    assert ENGINE_SLOTS["mlp"] == 3
    assert DEFAULT_SALT == defs["OG_V2_DEFAULT_MTD_EPOCH_SALT"]
    # The kernel defaults the active Tier-2 slot to the GBDT expert.
    assert defs["OG_V2_DEFAULT_TIER2_ACTIVE_SLOT"] == \
        "OG_V2_SLOT_TIER2_GBDT_MTD"
    assert set(ENGINE_SLOTS) == {"gbdt", "mlp"}
    assert len(set(ENGINE_SLOTS.values())) == 2


def test_bundle_layout_matches_og_maps_header():
    """og_v2_model_bundle's first u32 fields give the pinned-map offsets."""
    text = OG_MAPS_H.read_text(encoding="utf-8")
    body = re.search(r"struct og_v2_model_bundle\s*\{(.*?)\n\};",
                     text, re.S).group(1)
    fields = re.findall(r"^\s*(?:og_u32|og_s32)\s+(\w+);", body, re.M)
    expected = ["magic", "abi_version", "tau_05", "tau_2", "tau_2_mlp",
                "mtd_epoch_salt", "tier2_active_slot", "pad0"]
    assert fields[:len(expected)] == expected, fields
    offsets = {name: 4 * i for i, name in enumerate(fields)}
    assert offsets["tau_05"] == 8
    assert offsets["tau_2"] == 12
    assert offsets["tau_2_mlp"] == 16
    assert offsets["mtd_epoch_salt"] == 20
    assert offsets["tier2_active_slot"] == 24


# ---------------------------------------------------------------------------
# layout / argv construction
# ---------------------------------------------------------------------------
def _daemon(**overrides):
    cfg = DaemonV2Config(ctl="og_v2_ctl", iface="veth_s")
    for key, value in overrides.items():
        if not hasattr(cfg, key):
            raise AttributeError("unknown DaemonV2Config field: %s" % key)
        setattr(cfg, key, value)
    return DaemonV2(cfg)


def test_ctl_layout_defaults_and_render():
    layout = CtlLayout()
    assert layout.attach == ("attach", "--iface", "{iface}",
                             "--pin-dir", "{pin_dir}")
    assert layout.detach == ("detach", "--iface", "{iface}",
                             "--pin-dir", "{pin_dir}")
    assert layout.stats == ("stats", "--pin-dir", "{pin_dir}")
    assert "{salt_hex}" in layout.rotate_salt
    assert "--tier2" in layout.set_engine
    assert layout.dump_flows == ()
    assert layout.render("stats", {"pin_dir": "/x"}) == \
        ["stats", "--pin-dir", "/x"]
    custom = CtlLayout.from_dict({"stats": ["stats", "{pin_dir}"]})
    assert custom.stats == ("stats", "{pin_dir}")
    assert custom.attach == layout.attach
    for bad in ({"nope": ["x"]},):
        try:
            CtlLayout.from_dict(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("unknown layout key must raise: %r" % bad)
    try:
        layout.render("attach", {"iface": "i"})
    except ValueError:
        pass
    else:
        raise AssertionError("missing placeholder must raise")


def test_attach_and_detach_argv():
    daemon = _daemon()
    assert daemon.attach_argv() == [
        "attach", "--iface", "veth_s", "--pin-dir", DEFAULT_PIN_DIR]
    assert daemon.detach_argv() == [
        "detach", "--iface", "veth_s", "--pin-dir", DEFAULT_PIN_DIR]
    daemon = _daemon(xdp_obj="x.o", tc_obj="t.o", xdp_mode="generic",
                     netns="og_v2s")
    assert daemon.attach_argv() == [
        "attach", "--iface", "veth_s", "--pin-dir", DEFAULT_PIN_DIR,
        "--xdp", "x.o", "--tc", "t.o", "--xdp-mode", "generic",
        "--netns", "og_v2s"]
    assert daemon.detach_argv() == [
        "detach", "--iface", "veth_s", "--pin-dir", DEFAULT_PIN_DIR,
        "--netns", "og_v2s"]


def test_ctl_prefix_and_python_ctl():
    daemon = _daemon(ctl_prefix=("nsenter", "--net=/run/netns/og_v2s"))
    assert daemon._ctl_argv() == [
        "nsenter", "--net=/run/netns/og_v2s", "og_v2_ctl"]
    daemon = _daemon(ctl="ctl.py")
    assert daemon._ctl_argv() == [sys.executable, "ctl.py"]


def test_flag_map_and_extra_args():
    daemon = _daemon(xdp_obj="x.o", flag_map={"xdp": "--object"},
                     extra_attach_args=("--enforce", "1"))
    assert daemon.attach_argv()[-4:] == [
        "--object", "x.o", "--enforce", "1"]
    daemon = _daemon(xdp_obj="x.o", flag_map={"xdp": ""})
    assert "--xdp" not in daemon.attach_argv()
    assert "x.o" not in daemon.attach_argv()


def test_rotate_and_engine_argv_are_hex():
    daemon = _daemon()
    assert daemon.rotate_argv(0xDEADBEEF) == [
        "rotate-salt", "--pin-dir", DEFAULT_PIN_DIR, "--salt", "deadbeef"]
    daemon.salt = 0x0A0B0C0D
    assert daemon.set_engine_argv("mlp") == [
        "rotate-salt", "--pin-dir", DEFAULT_PIN_DIR, "--salt", "0a0b0c0d",
        "--tier2", "mlp"]
    assert daemon.next_salt() == \
        ((0x0A0B0C0D + DEFAULT_SALT_STEP) & 0xFFFFFFFF)
    # the wrap-to-zero case must not produce salt 0
    daemon.salt = (0 - DEFAULT_SALT_STEP) & 0xFFFFFFFF
    assert daemon.next_salt() != 0


# ---------------------------------------------------------------------------
# JSON parsing / telemetry reconciliation
# ---------------------------------------------------------------------------
def test_parse_json_object():
    assert parse_json_object('log line\n{"a": 1}\n') == {"a": 1}
    assert parse_json_object('{\n  "a": 1\n}') == {"a": 1}
    for bad in ("", "   ", "[1, 2]"):
        try:
            parse_json_object(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("must raise for %r" % bad)
    assert try_json_object("no json here") is None
    assert try_json_object('{"ok": true}') == {"ok": True}


def test_lookup_and_as_int():
    assert lookup({"stats": {"x": 5}}, ("y", "x")) == 5
    assert lookup({"x": None}, ("x",)) is None
    assert lookup({"x": 7}, ("x",)) == 7
    assert as_int("0x10") == 16
    assert as_int([1, 2, 3]) == 6
    assert as_int(3.9) == 3


def test_reconcile_echoes():
    daemon = _daemon()
    daemon._reconcile({"mtd_epoch_salt": daemon.salt,
                       "tier2_active_slot": ENGINE_SLOTS["gbdt"]})
    assert daemon.warnings == [], daemon.warnings
    daemon._reconcile({"mtd_epoch_salt": (daemon.salt + 1) & 0xFFFFFFFF,
                       "tier2_active_slot": ENGINE_SLOTS["mlp"]})
    assert len(daemon.warnings) == 2, daemon.warnings
    daemon2 = _daemon()
    daemon2._reconcile({"stats": {"mtd_epoch_salt": "0x%08x" % daemon2.salt}})
    assert daemon2.warnings == [], daemon2.warnings
    daemon3 = _daemon()
    daemon3._reconcile({"mtd_epoch_salt": "zzz", "tier2_active_slot": "zzz"})
    assert len(daemon3.warnings) == 2, daemon3.warnings


def test_summary_defaults():
    summary = _daemon().summary()
    assert summary["attach_calls"] == 0
    assert summary["attach_attempts"] == 0
    assert summary["reloads"] == 0 and summary["zero_reload"] is True
    assert summary["attached"] is False
    assert summary["detach_pending"] is False
    assert summary["detach_ok"] is False and summary["detach_calls"] == 0
    assert summary["engine"] == "gbdt"
    assert summary["salt"] == "0x9e3779b9"
    assert summary["errors"] == [] and summary["warnings"] == []


# ---------------------------------------------------------------------------
# attach/detach state machine against a fake ctl
# ---------------------------------------------------------------------------
FAKE_CTL_SRC = r'''
import json
import os
import sys

with open(os.environ["FAKE_STATE"], encoding="utf-8") as fh:
    state = json.load(fh)
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\n")
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
seq = state.get(cmd + "_rc_seq")
if seq:
    rc = int(seq.pop(0))
    state[cmd + "_rc_seq"] = seq
    with open(os.environ["FAKE_STATE"], "w", encoding="utf-8") as fh:
        json.dump(state, fh)
else:
    rc = int(state.get(cmd + "_rc", 0))
sys.exit(rc)
'''


def _expect_ctl_error(fn):
    try:
        fn()
    except CtlError:
        return
    raise AssertionError("expected CtlError")


def test_attach_detach_state_machine():
    """A failed attach detaches; a failed detach stays pending and retries."""
    saved = {key: os.environ.get(key) for key in ("FAKE_STATE", "FAKE_LOG")}
    try:
        with tempfile.TemporaryDirectory(prefix="og_daemon_") as tmp:
            tmp = Path(tmp)

            def make(tag):
                sub = tmp / tag
                sub.mkdir()
                ctl = sub / "fake_ctl.py"
                ctl.write_text(FAKE_CTL_SRC, encoding="utf-8")
                state = sub / "state.json"
                log = sub / "calls.jsonl"

                def set_state(**kw):
                    state.write_text(json.dumps(kw), encoding="utf-8")

                def calls():
                    if not log.exists():
                        return []
                    return [json.loads(line) for line in
                            log.read_text(encoding="utf-8").splitlines()
                            if line.strip()]

                os.environ["FAKE_STATE"] = str(state)
                os.environ["FAKE_LOG"] = str(log)
                daemon = DaemonV2(DaemonV2Config(
                    ctl=str(ctl), iface="fake0", pin_dir=str(sub / "pin")))
                return daemon, set_state, calls

            # (3) attach fails but the cleanup detach succeeds.
            daemon, set_state, calls = make("a")
            set_state(attach_rc=1, detach_rc=0)
            _expect_ctl_error(daemon.attach)
            assert daemon.attach_attempts == 1, daemon.summary()
            assert daemon.attach_calls == 0, daemon.summary()
            assert daemon.attached is False, daemon.summary()
            assert daemon.detach_pending is False, daemon.summary()
            assert daemon.detach_ok is True, daemon.summary()
            assert daemon.detach_calls == 1, daemon.summary()
            assert [c[0] for c in calls()] == ["attach", "detach"], calls()

            # (4) a failed detach keeps attached/detach_pending for a retry.
            daemon, set_state, calls = make("b")
            set_state(attach_rc=0, detach_rc=1)
            daemon.attach()
            assert daemon.attached is True, daemon.summary()
            assert daemon.detach_pending is True, daemon.summary()
            assert daemon.detach() is False
            assert daemon.attached is True, daemon.summary()
            assert daemon.detach_pending is True, daemon.summary()
            assert len(daemon.errors) == 1, daemon.errors
            set_state(attach_rc=0, detach_rc=0)
            assert daemon.detach() is True
            assert daemon.attached is False, daemon.summary()
            assert daemon.detach_pending is False, daemon.summary()
            assert daemon.detach_calls == 2, daemon.summary()
            assert daemon.detach_ok is True, daemon.summary()
            assert [c[0] for c in calls()] == \
                ["attach", "detach", "detach"], calls()

            # (3)+(4) attach and cleanup both fail: state stays retryable.
            daemon, set_state, calls = make("c")
            set_state(attach_rc=1, detach_rc=1)
            _expect_ctl_error(daemon.attach)
            assert daemon.attached is True, daemon.summary()
            assert daemon.detach_pending is True, daemon.summary()
            assert daemon.detach_ok is False, daemon.summary()
            set_state(detach_rc=0)
            assert daemon.detach() is True
            assert daemon.attached is False, daemon.summary()
            assert daemon.detach_pending is False, daemon.summary()

            # bounded automatic retry used by run(): first detach fails.
            daemon, set_state, calls = make("d")
            set_state(attach_rc=0, detach_rc_seq=[1, 0])
            daemon.attach()
            assert daemon._detach_bounded() is True
            assert daemon.detach_calls == 2, daemon.summary()
            assert daemon.attached is False, daemon.summary()
            assert daemon.detach_pending is False, daemon.summary()
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


# --------------------------------------------------------------------------
# plain-script runner (pytest optional)
# --------------------------------------------------------------------------
def main():
    fns = [(k, v) for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed, failed = [], []
    for name, fn in fns:
        try:
            fn()
            print("TEST %-46s PASS" % name)
            passed.append(name)
        except BaseException as exc:  # noqa: BLE001 - report and continue
            print("TEST %-46s FAIL  %s: %s"
                  % (name, type(exc).__name__, exc))
            failed.append(name)
    print("SUMMARY: %d passed, %d failed" % (len(passed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
