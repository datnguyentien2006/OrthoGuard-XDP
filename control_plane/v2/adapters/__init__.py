"""Pluggable ground-truth label adapters for the v2 dataset factory.

Each adapter streams og-extract-v2 CSV output and writes labeled
Parquet shards under the frozen ABI v2 schema (control_plane/v2/
schema_v2.py). Adapters attach labels only; f0..f29 are never modified.
"""
