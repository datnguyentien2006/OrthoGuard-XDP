#!/usr/bin/env python3
"""Integer-only model container + flat binary exporter (OGM2 format).

The binary layout is the one documented in common/og_model_v2_abi.h and
is read byte-for-byte by tools/og_eval_v2/og_eval_v2.c.
"""
import json
import struct
import sys
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

MAGIC = 0x324D474F
KIND_GBDT = 0
KIND_MLP = 1
SCORE_SHIFT = 10
INT16_MIN, INT16_MAX = -32768, 32767


def ilog2_q4(x):
    """Exact Python mirror of og_v2_ilog2_q4 in og_model_v2_abi.h."""
    x = int(x) & 0xFFFFFFFF
    if x == 0:
        return 0
    b = x.bit_length() - 1
    frac = ((x << (31 - b)) & 0xFFFFFFFF) >> 27
    return (b << 4) | (frac & 0xF)


class GBDTModel:
    """List of trees; each tree is a list of node dicts."""

    def __init__(self, name, trees, score_shift=SCORE_SHIFT, views=None,
                 mtd_weights=None):
        self.name = name
        self.trees = trees
        self.score_shift = score_shift
        self.views = views
        self.mtd_weights = mtd_weights
        self.threshold = 0

    def predict_int(self, x):
        """Exact integer score (x1024 logit units)."""
        total = 0
        for tree in self.trees:
            i = 0
            while True:
                nd = tree[i]
                if nd["feature"] < 0:
                    total += nd["leaf_score"]
                    break
                i = nd["left"] if x[nd["feature"]] <= nd["threshold"] \
                    else nd["right"]
        return total

    def leaf_index(self, x, tree_idx=0):
        """Node index reached in one tree (for leaf-class demotion)."""
        tree = self.trees[tree_idx]
        i = 0
        while True:
            nd = tree[i]
            if nd["feature"] < 0:
                return i
            i = nd["left"] if x[nd["feature"]] <= nd["threshold"] \
                else nd["right"]

    def bin_bytes(self):
        out = bytearray(struct.pack("<IIII", MAGIC, KIND_GBDT,
                                    len(self.trees), self.score_shift))
        for tree in self.trees:
            out += struct.pack("<I", len(tree))
            for nd in tree:
                out += struct.pack("<iiiii", nd["feature"], nd["threshold"],
                                   nd["left"], nd["right"], nd["leaf_score"])
        return bytes(out)

    def spec(self):
        return {"name": self.name, "kind": "gbdt",
                "n_trees": len(self.trees), "score_shift": self.score_shift,
                "n_nodes": sum(len(t) for t in self.trees),
                "threshold": self.threshold, "views": self.views,
                "mtd_weights": self.mtd_weights}


class MLPModel:
    def __init__(self, name, layers, mean_q4=None, inv_std_q8=None):
        self.name = name
        self.layers = layers  # [{in,out,shift,weights[[int8]],bias[[]]}]
        self.mean_q4 = [int(v) for v in (mean_q4 or [0] * 30)]
        self.inv_std_q8 = [int(v) for v in (inv_std_q8 or [256] * 30)]
        self.threshold = 0

    def quantize_input(self, x):
        """Exact ilog2_q4 standardization shared with og_eval_v2.c."""
        out = []
        for v, mu, inv in zip(np.asarray(x).ravel().tolist(),
                              self.mean_q4, self.inv_std_q8):
            q = ((ilog2_q4(max(0, int(v))) - mu) * inv) >> 8
            out.append(max(-127, min(127, q)))
        return out

    def predict_int(self, x):
        act = self.quantize_input(x)
        for k, ly in enumerate(self.layers):
            nxt = []
            for o in range(ly["out"]):
                acc = ly["bias"][o]
                wrow = ly["weights"][o]
                for i in range(ly["in"]):
                    acc += wrow[i] * act[i]
                acc >>= ly["shift"]
                if k != len(self.layers) - 1 and acc < 0:
                    acc = 0  # ReLU
                nxt.append(acc)
            act = nxt
        return act[0]

    def predict_int_many(self, X):
        return np.array([self.predict_int(row) for row in X], dtype=np.int64)

    def bin_bytes(self):
        out = bytearray(struct.pack("<IIII", MAGIC, KIND_MLP,
                                    len(self.layers), SCORE_SHIFT))
        out += struct.pack("<I", len(self.mean_q4))
        out += struct.pack("<%di" % len(self.mean_q4), *self.mean_q4)
        out += struct.pack("<%di" % len(self.inv_std_q8), *self.inv_std_q8)
        for ly in self.layers:
            out += struct.pack("<IIi", ly["in"], ly["out"], ly["shift"])
            for o in range(ly["out"]):
                out += struct.pack("<%db" % ly["in"], *ly["weights"][o])
            out += struct.pack("<%di" % ly["out"], *ly["bias"])
        return bytes(out)

    def spec(self):
        return {"name": self.name, "kind": "mlp", "n_layers": len(self.layers),
                "dims": [self.layers[0]["in"]] + [ly["out"]
                                                  for ly in self.layers],
                "mean_q4": self.mean_q4, "inv_std_q8": self.inv_std_q8,
                "threshold": self.threshold}


def write_bin(path, model):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(model.bin_bytes())
    return path


def write_specs(path, models):
    spec = {"abi_sha256": __import__(
                "control_plane.v2.abi_v2", fromlist=["ABI_SHA256"]).ABI_SHA256,
            "models": [m.spec() for m in models]}
    Path(path).write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
    return spec


def clamp_i16(v):
    return max(INT16_MIN, min(INT16_MAX, int(v)))
