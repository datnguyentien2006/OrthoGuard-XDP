# datasets/

Real-world PCAP captures used by Phase 4.5A+ live here under
`real_pcaps/` and are **git-ignored** (`*.pcap` + `datasets/*`;
this README is the sole tracked exception). They are multi-MB
and regenerable via `bash scripts/fetch_real_pcaps.sh`, which
downloads `.pcap` files only and writes provenance (source URL,
SHA256, sizes, packet counts) to
`docs/receipts/phase4.5a-pcap-manifest.json`. Never commit PCAPs.
