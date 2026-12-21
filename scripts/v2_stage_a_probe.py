"""Stage A forensic probe: tiers, Tier-1 leaves, TinyMLP scaling, EoT wiring.

Usage: python3 scripts/v2_stage_a_probe.py [eval.json]
"""
import json
import struct
import sys
from pathlib import Path

R = Path("/mnt/c/OrthoGuard-XDP")
P = Path(sys.argv[1]) if len(sys.argv) > 1 else R / "docs/receipts/v2/v2-phase2-distillation-eval.json"
m = json.load(open(P))
print("=== 1. named tiers + cascade ===")
c = m["phase2c_end_to_end_flow_cascade"]
print("decision_tiers:", json.dumps(c["decision_tiers"], sort_keys=True))
print("cascade:", {k: c[k] for k in ("f1", "recall", "fpr", "short_flow_recall")})
print("per-family:", json.dumps(c["per_cia_family_recall"]))
p4 = m["pillar4_tier1_offload_escape"]
print("tier1:", json.dumps(p4))

print("=== 2. Tier-1 leaves (from views) ===")
bd = m["pillar1_within_dataset_temporal_holdout"]["balanced_diagnostic_cal_golden_benign_vs_test_attack"]
print("tier1 balanced AUC:", bd["tier1_eps05"]["roc_auc"],
      "| macro:", m["pillar1_within_dataset_temporal_holdout"]["macro_roc_auc_two_class_datasets"]["tier1_eps05"])
print("note: AUC uses the summed integer leaf score; offload/escape use the leaf classes")

print("=== 3. TinyMLP exported scaling ===")
b = (R / "control_plane/v2/models/tiny_mlp_int8.bin").read_bytes()
magic, kind, n_units, shift = struct.unpack_from("<IIII", b, 0)
n_in = struct.unpack_from("<I", b, 16)[0]
mean_q4 = struct.unpack_from("<%di" % n_in, b, 20)
inv = struct.unpack_from("<%di" % n_in, b, 20 + 4 * n_in)
print("kind", kind, "layers", n_units, "n_in", n_in,
      "inv_std_q8 min/max", min(inv), max(inv), "mean_q4 min/max",
      min(mean_q4), max(mean_q4))
p1 = m["pillar1_within_dataset_temporal_holdout"]["per_dataset"]
for did, d in p1.items():
    if d["tiny_mlp_int8"]["roc_auc"] is not None:
        print("dataset", did, "mlp auc", d["tiny_mlp_int8"]["roc_auc"],
              "gbdt-mtd", d["og_v2_gbdt_mtd"]["roc_auc"], "n", d["tiny_mlp_int8"]["n"])

print("=== 4. Pillar-6 EoT MTD branch ===")
src = (R / "control_plane/v2/distill/eval_blocks.py").read_text()
i = src.find("def eot_salt_aware")
print(src[i:i + 700])
