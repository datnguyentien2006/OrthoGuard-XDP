#!/usr/bin/env python3
"""Seed and flow-split hygiene for OrthoGuard-XDP (Phase 7A).

Canonical, immutable seed registry plus guards against the two
split-hygiene failures that silently invalidate experiments:

* seed collisions -- two splits sharing one RNG seed, or a split
  seed colliding with another split's canonical registry seed;
* flow-key overlap -- the same flow key appearing in more than one
  of the train / calibration / golden / eval splits (leakage).

Stdlib only.  Raising ValueError (never returning a flag) keeps a
hygiene violation loud at the call site that caused it.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar

__all__ = [
    "CANONICAL_FIELDS",
    "DEFAULT_FLOW_KEY_FIELDS",
    "DEFAULT_SEED_REGISTRY",
    "SeedRegistry",
    "assert_distinct_seeds",
    "assert_disjoint_flow_splits",
    "flow_key_from_row",
    "flow_keys_from_rows",
]

CANONICAL_FIELDS = ("train", "calibration", "golden", "eval", "chaos")

_FIELD_ALIASES = {
    "cal": "calibration",
    "evaluate": "eval",
    "evaluation": "eval",
    "testing": "eval",
    "test": "eval",
}

DEFAULT_FLOW_KEY_FIELDS = ("src_ip", "src_port", "dst_ip", "dst_port", "proto")


def _canonical_field_name(name):
    text = str(name)
    return _FIELD_ALIASES.get(text, text)


def _check_seed_value(name, value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            "seed for %r must be int, got %s %r"
            % (name, type(value).__name__, value))


def _raise_on_seed_collision(items):
    canonical_by_value = {}
    for field_name in CANONICAL_FIELDS:
        canonical_by_value[getattr(SeedRegistry, field_name.upper() + "_SEED")] = field_name
    seen = {}
    for name, value in items:
        _check_seed_value(name, value)
        if value in seen and seen[value] != str(name):
            raise ValueError(
                "duplicate seed value %r for %r and %r"
                % (value, seen[value], str(name)))
        seen[value] = str(name)
        owner = canonical_by_value.get(value)
        if owner is not None and owner != _canonical_field_name(name):
            raise ValueError(
                "seed collision: %s=%r collides with registry field %r "
                "(canonical seed %r)" % (name, value, owner, value))


@dataclass(frozen=True)
class SeedRegistry:
    """Immutable canonical seeds, one distinct seed per split.

    Class constants TRAIN_SEED etc. mirror the field defaults so
    callers can reference a canonical seed without instantiating.
    Frozen: attribute assignment raises FrozenInstanceError.
    Construction raises ValueError on duplicate or non-int seeds.
    """

    TRAIN_SEED: ClassVar[int] = 104729
    CALIBRATION_SEED: ClassVar[int] = 224737
    GOLDEN_SEED: ClassVar[int] = 350377
    EVAL_SEED: ClassVar[int] = 479909
    CHAOS_SEED: ClassVar[int] = 611953

    train: int = 104729
    calibration: int = 224737
    golden: int = 350377
    eval: int = 479909
    chaos: int = 611953

    def __post_init__(self):
        seen = {}
        for name in CANONICAL_FIELDS:
            value = getattr(self, name)
            _check_seed_value(name, value)
            if value in seen:
                raise ValueError(
                    "duplicate seed value %r in SeedRegistry for %r and %r"
                    % (value, seen[value], name))
            seen[value] = name

    def as_dict(self):
        """Return {field: seed} for the five canonical fields."""
        return {name: int(getattr(self, name)) for name in CANONICAL_FIELDS}

    def assert_distinct_seeds(self):
        """Raise ValueError if this registry's seeds are not distinct."""
        _raise_on_seed_collision(list(self.as_dict().items()))
        return None


DEFAULT_SEED_REGISTRY = SeedRegistry()


def assert_distinct_seeds(seed_map):
    """Raise ValueError on duplicate seed values in seed_map.

    seed_map is a Mapping[str, int] (a SeedRegistry is also
    accepted and converted via as_dict()).  Duplicates within the
    map raise, and so does any value that collides with the
    canonical seed of a different registry field -- e.g.
    {"train": 224737} collides with calibration -- whether the map
    is partial or the full registry map.  Keys "cal" and eval
    aliases are normalised for the collision check.
    """
    if isinstance(seed_map, SeedRegistry):
        items = list(seed_map.as_dict().items())
    elif isinstance(seed_map, Mapping):
        items = list(seed_map.items())
    else:
        raise ValueError(
            "assert_distinct_seeds expects a Mapping[str, int] or "
            "SeedRegistry, got %s" % type(seed_map).__name__)
    _raise_on_seed_collision(items)
    return None


def flow_key_from_row(row, fields=DEFAULT_FLOW_KEY_FIELDS):
    """Convert one row to a hashable tuple flow key.

    Mapping rows are read by fields names; tuple/list rows must
    have exactly len(fields) items and are returned as a tuple;
    other rows are read by attribute name.  Missing fields raise
    ValueError naming the field.  Default fields are the standard
    5-tuple (src_ip, src_port, dst_ip, dst_port, proto) used across
    the trainer tests.
    """
    fields = tuple(fields)
    if isinstance(row, Mapping):
        missing = [f for f in fields if f not in row]
        if missing:
            raise ValueError(
                "flow row missing field(s) %s for key fields %s"
                % (", ".join(repr(f) for f in missing), fields))
        return tuple(row[f] for f in fields)
    if isinstance(row, (tuple, list)):
        if len(row) != len(fields):
            raise ValueError(
                "flow row tuple has %d items, expected %d for fields %s"
                % (len(row), len(fields), fields))
        return tuple(row)
    missing = [f for f in fields if not hasattr(row, f)]
    if missing:
        raise ValueError(
            "flow row object missing attribute(s) %s for key fields %s"
            % (", ".join(repr(f) for f in missing), fields))
    return tuple(getattr(row, f) for f in fields)


def flow_keys_from_rows(rows, fields=DEFAULT_FLOW_KEY_FIELDS):
    """Convert an iterable of rows to a list of tuple flow keys."""
    return [flow_key_from_row(row, fields=fields) for row in rows]


def _as_key_set(label, keys):
    try:
        return set(keys)
    except TypeError as exc:
        raise ValueError(
            "flow split %r contains an unhashable key: %s" % (label, exc)) from exc


def assert_disjoint_flow_splits(train_keys, cal_keys, golden_keys, eval_keys):
    """Raise ValueError if any two splits share a flow key.

    Accepts any iterables of hashable flow keys (tuples from
    flow_key_from_row/flow_keys_from_rows, strings, ints).
    On overlap the message names the overlapping pair (both the
    parameter name and its split label) and the overlap count.
    Returns None when all four splits are pairwise disjoint.
    """
    splits = (
        ("train", "train", _as_key_set("train_keys", train_keys)),
        ("cal", "calibration", _as_key_set("cal_keys", cal_keys)),
        ("golden", "golden", _as_key_set("golden_keys", golden_keys)),
        ("eval", "eval", _as_key_set("eval_keys", eval_keys)),
    )
    for i in range(len(splits)):
        for j in range(i + 1, len(splits)):
            a_param, a_label, a_keys = splits[i]
            b_param, b_label, b_keys = splits[j]
            overlap = a_keys & b_keys
            if overlap:
                raise ValueError(
                    "flow split overlap: %s (%s_keys) and %s (%s_keys) "
                    "share %d key(s)"
                    % (a_label, a_param, b_label, b_param, len(overlap)))
    return None
