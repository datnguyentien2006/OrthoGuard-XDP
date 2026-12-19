#!/usr/bin/env python3
"""Canonical OrthoGuard-XDP v2 dataset schema, taxonomy and ABI lock.

Single source of truth for the Parquet shard layout, the unified C-I-A
label ontology and the metadata columns that must NEVER reach an ML model.

Every shard column is declared here; every adapter and the hygiene
auditor import this module instead of re-declaring columns.
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2.abi_v2 import (  # noqa: E402
    ABI_SHA256, FEATURE_NAMES, NUM_FEATURES)

# ---------------------------------------------------------------------------
# Unified label ontology (binary + 4-class C-I-A family + subtype)
# ---------------------------------------------------------------------------

BENIGN = 0
AVAILABILITY_DOS = 1
CONFIDENTIALITY_EXFIL_C2 = 2
INTEGRITY_SCAN_ABUSE = 3

FAMILY_NAMES = {
    BENIGN: "BENIGN",
    AVAILABILITY_DOS: "AVAILABILITY_DOS",
    CONFIDENTIALITY_EXFIL_C2: "CONFIDENTIALITY_EXFIL_C2",
    INTEGRITY_SCAN_ABUSE: "INTEGRITY_SCAN_ABUSE",
}

# C-I-A reading of each family (documented, not used programmatically).
FAMILY_CIA_NOTES = {
    BENIGN: "no attack",
    AVAILABILITY_DOS: "Availability - resource exhaustion / floods",
    CONFIDENTIALITY_EXFIL_C2: "Confidentiality - exfiltration, C2, backdoor",
    INTEGRITY_SCAN_ABUSE: "Integrity - scans, brute force, injection, exploits",
}

EVAL_STAGE_SHORT = (1, 2)  # EARLY_PKT1, EARLY_PKT3

METADATA_COLUMNS = [
    "abi_sha256", "dataset_id", "capture_file", "flow_uid",
    "host_pair_hash", "proto", "first_ts_us", "snap_ts_us", "pkt_idx",
    "eval_stage", "is_short_flow", "flow_snap_weight",
]

LABEL_COLUMNS = ["y_bin", "y_family", "y_subtype"]

FEATURE_COLUMNS = ["f%d" % i for i in range(NUM_FEATURES)]

ALL_COLUMNS = METADATA_COLUMNS + LABEL_COLUMNS + FEATURE_COLUMNS

# Columns a model may consume: features and targets only, never metadata.
ML_INPUT_COLUMNS = FEATURE_COLUMNS
ML_TARGET_COLUMNS = LABEL_COLUMNS


class SchemaError(RuntimeError):
    """Raised when a shard violates the frozen v2 schema or ABI."""


def assert_ml_inputs(columns):
    """Fail loudly if any metadata column is passed as a model input."""
    bad = [c for c in columns if c in METADATA_COLUMNS]
    if bad:
        raise SchemaError(
            "metadata columns must never be fed to an ML model: %s" % bad)
    unknown = [c for c in columns if c not in ML_INPUT_COLUMNS]
    if unknown:
        raise SchemaError("non-feature columns in ML input: %s" % unknown)
    return list(columns)


def parquet_schema():
    """pyarrow schema of a v2 shard (imported lazily: pyarrow optional)."""
    import pyarrow as pa

    fields = [
        pa.field("abi_sha256", pa.string()),
        pa.field("dataset_id", pa.string()),
        pa.field("capture_file", pa.string()),
        pa.field("flow_uid", pa.string()),
        pa.field("host_pair_hash", pa.string()),
        pa.field("proto", pa.int8()),
        pa.field("first_ts_us", pa.int64()),
        pa.field("snap_ts_us", pa.int64()),
        pa.field("pkt_idx", pa.int32()),
        pa.field("eval_stage", pa.int8()),
        pa.field("is_short_flow", pa.int8()),
        pa.field("flow_snap_weight", pa.float32()),
        pa.field("y_bin", pa.int8()),
        pa.field("y_family", pa.int8()),
        pa.field("y_subtype", pa.string()),
    ]
    fields += [pa.field(c, pa.int32()) for c in FEATURE_COLUMNS]
    return pa.schema(fields)


def validate_table(table, source="<shard>"):
    """Hard ABI + column + range validation of one Arrow table."""
    import pyarrow as pa

    if not isinstance(table, pa.Table):
        raise SchemaError("%s: not an Arrow table" % source)
    expected = parquet_schema()
    if table.schema.names != expected.names:
        missing = [c for c in expected.names if c not in table.schema.names]
        extra = [c for c in table.schema.names if c not in expected.names]
        raise SchemaError(
            "%s: column set deviates from ABI v2 (missing=%s extra=%s)"
            % (source, missing, extra))
    abis = set(table.column("abi_sha256").to_pylist())
    if abis != {ABI_SHA256}:
        raise SchemaError(
            "%s: abi_sha256 mismatch %s != %s"
            % (source, sorted(abis), ABI_SHA256))
    for c in FEATURE_COLUMNS:
        col = table.column(c)
        if col.null_count:
            raise SchemaError("%s: null in feature %s" % (source, c))
        mm = _min_max(col)
        if mm[0] < 0 or mm[1] > 2147483647:
            raise SchemaError("%s: feature %s out of range %s" % (source, c, mm))
    return True


def _min_max(col):
    import pyarrow.compute as pc

    return (pc.min(col).as_py(), pc.max(col).as_py())


# ---------------------------------------------------------------------------
# Label maps: external dataset strings -> (y_bin, y_family)
# ---------------------------------------------------------------------------

def norm_tokens(s):
    return "".join(ch.lower() if ch.isalnum() else " "
                   for ch in str(s)).split()


def map_cic(label):
    """CIC-IDS2017/2018 + CIC-DDoS2019 label -> (y_bin, y_family)."""
    s = " ".join(norm_tokens(label))
    if s == "benign":
        return 0, BENIGN
    if "ddos" in s or s.startswith("dos") or "dos " in s or s == "dos":
        return 1, AVAILABILITY_DOS
    if "heartbleed" in s or s.startswith("bot") or "infiltration" in s:
        return 1, CONFIDENTIALITY_EXFIL_C2
    if ("patator" in s or "portscan" in s or "port scan" in s
            or s.startswith("web attack") or "brute force" in s
            or "sql injection" in s or "xss" in s):
        return 1, INTEGRITY_SCAN_ABUSE
    return None  # ambiguous -> caller drops


def map_unsw(category):
    """UNSW-NB15 attack category -> (y_bin, y_family)."""
    s = " ".join(norm_tokens(category))
    if s in ("normal", "benign", ""):
        return 0, BENIGN
    if s == "dos":
        return 1, AVAILABILITY_DOS
    if s in ("backdoors", "backdoor", "worms", "worm"):
        return 1, CONFIDENTIALITY_EXFIL_C2
    if s in ("reconnaissance", "fuzzers", "exploits", "analysis",
             "generic", "shellcode"):
        return 1, INTEGRITY_SCAN_ABUSE
    return None


def map_ton_iot(label, type_=None):
    """ToN-IoT label/type -> (y_bin, y_family)."""
    for raw in (type_, label):
        s = " ".join(norm_tokens(raw))
        if not s:
            continue
        if s == "normal":
            return 0, BENIGN
        if "dos" in s:
            return 1, AVAILABILITY_DOS
        if s in ("backdoor", "ransomware", "exfiltration", "ddos"):
            return 1, CONFIDENTIALITY_EXFIL_C2
        if s in ("scanning", "injection", "xss", "password", "mitm"):
            return 1, INTEGRITY_SCAN_ABUSE
    return None
