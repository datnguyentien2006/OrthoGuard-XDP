#!/usr/bin/env bash
# OrthoGuard-XDP Phase 4.5A: fetch real packet captures for live replay tests.
#
# Downloads only .pcap files into datasets/real_pcaps/ (git-ignored; see
# .gitignore) and writes a manifest receipt to
# docs/receipts/phase4.5a-pcap-manifest.json. This script is run by the
# primary agent on the Linux/WSL testbed host; it is never run by workers.
#
# Sources (only .pcap URLs are ever fetched):
#   - Tcpreplay sample capture smallFlows.pcap.
#   - Stratosphere Laboratory MCFP index pages (CTU-Normal /
#     CTU-Malware-Capture-Botnet), from which the first .pcap candidate
#     whose Content-Length is within [1000000, 62914560] bytes is picked.
#
# Error handling is explicit (set -u only, no global set -e): every
# download/validation step checks its return code, records per-file
# status in the manifest, and the script exits 1 if any file failed.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
DEST="$REPO/datasets/real_pcaps"
MANIFEST="$REPO/docs/receipts/phase4.5a-pcap-manifest.json"
mkdir -p "$DEST"
mkdir -p "$(dirname "$MANIFEST")"

TMP_TSV="$(mktemp)"
trap 'rm -f "$TMP_TSV"' EXIT

ANY_ERROR=0
DOWNLOAD_ERROR=""
DOWNLOAD_SOURCE=""

# valid_pcap <file>: exists, non-empty, tcpdump can read at least 1 packet.
valid_pcap() {
    _vp_file="$1"
    _vp_size="$(stat -c%s "$_vp_file" 2>/dev/null)" || return 1
    case "$_vp_size" in
        ''|*[!0-9]*) return 1 ;;
    esac
    if [ "$_vp_size" -le 0 ]; then
        return 1
    fi
    timeout 30 tcpdump -nr "$_vp_file" -c 1 >/dev/null 2>/dev/null
}

# sanitize <text>: strip tabs/CR/LF so the TSV row stays one line.
sanitize() {
    printf '%s' "$1" | tr '\t\r\n' '   '
}

# count_packets <file> [filter]: prints the packet count (trimmed).
count_packets() {
    _cp_file="$1"
    _cp_filter="${2:-}"
    if [ -n "$_cp_filter" ]; then
        _cp_n="$(timeout 120 tcpdump -nr "$_cp_file" -q "$_cp_filter" 2>/dev/null | wc -l)"
    else
        _cp_n="$(timeout 120 tcpdump -nr "$_cp_file" -q 2>/dev/null | wc -l)"
    fi
    printf '%s' "$_cp_n" | tr -d '[:space:]'
}

# download <url> <dest>: skip if dest is already a valid pcap (disk-cache);
# otherwise curl to dest.tmp, validate, then move into place. On failure
# sets DOWNLOAD_ERROR after removing the tmp file and returns 1. On
# success sets DOWNLOAD_SOURCE to "disk-cache" or "download".
download() {
    _dl_url="$1"
    _dl_dest="$2"
    DOWNLOAD_ERROR=""
    DOWNLOAD_SOURCE=""
    if valid_pcap "$_dl_dest"; then
        DOWNLOAD_SOURCE="disk-cache"
        return 0
    fi
    _dl_tmp="${_dl_dest}.tmp"
    rm -f "$_dl_tmp"
    curl -fL --retry 3 -o "$_dl_tmp" "$_dl_url"
    _dl_rc=$?
    if [ "$_dl_rc" -ne 0 ]; then
        DOWNLOAD_ERROR="curl failed rc=${_dl_rc} for ${_dl_url}"
        rm -f "$_dl_tmp"
        return 1
    fi
    if ! valid_pcap "$_dl_tmp"; then
        DOWNLOAD_ERROR="invalid pcap after download from ${_dl_url}"
        rm -f "$_dl_tmp"
        return 1
    fi
    mv "$_dl_tmp" "$_dl_dest"
    _dl_rc=$?
    if [ "$_dl_rc" -ne 0 ]; then
        DOWNLOAD_ERROR="mv failed rc=${_dl_rc} for ${_dl_dest}"
        rm -f "$_dl_tmp"
        return 1
    fi
    DOWNLOAD_SOURCE="download"
    return 0
}

# ctu_pick <base_url>...: for each base index page, fetch the listing,
# extract hrefs ending in .pcap (only .pcap -- never .pcapng/.zip/etc.),
# HEAD each candidate and echo the first URL whose Content-Length lies
# in [1000000, 62914560]. Returns 0 with the URL on stdout, else 1.
ctu_pick() {
    for _cp_base in "$@"; do
        _cp_index="$(mktemp)"
        timeout 30 curl -fsSL "$_cp_base" > "$_cp_index" 2>/dev/null
        _cp_rc=$?
        if [ "$_cp_rc" -ne 0 ]; then
            rm -f "$_cp_index"
            continue
        fi
        _cp_hrefs="$(grep -oE 'href="[^"]+\.pcap"' "$_cp_index" 2>/dev/null | sed -E 's/^href="([^"]+\.pcap)"$/\1/')"
        rm -f "$_cp_index"
        # Intentional word splitting: hrefs are whitespace-free URLs.
        for _cp_href in $_cp_hrefs; do
            case "$_cp_href" in
                http://*|https://*) _cp_url="$_cp_href" ;;
                *) _cp_url="${_cp_base}${_cp_href}" ;;
            esac
            _cp_size="$(timeout 30 curl -sIL "$_cp_url" 2>/dev/null | grep -i '^content-length:' | tail -n 1 | tr -d '\r' | awk '{print $2}')"
            case "$_cp_size" in
                ''|*[!0-9]*) continue ;;
            esac
            if [ "$_cp_size" -ge 1000000 ] && [ "$_cp_size" -le 62914560 ]; then
                printf '%s\n' "$_cp_url"
                return 0
            fi
        done
    done
    return 1
}

# record_ok <filename> <url> <source> <path>: stats + sha256 into the TSV.
record_ok() {
    _ro_name="$1"
    _ro_url="$2"
    _ro_source="$3"
    _ro_path="$4"
    _ro_size="$(stat -c%s "$_ro_path" 2>/dev/null)"
    _ro_sha="$(sha256sum "$_ro_path" 2>/dev/null | awk '{print $1}')"
    _ro_pkts="$(count_packets "$_ro_path")"
    _ro_tcp="$(count_packets "$_ro_path" tcp)"
    _ro_udp="$(count_packets "$_ro_path" udp)"
    _ro_icmp="$(count_packets "$_ro_path" icmp)"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$_ro_name" "$_ro_url" "$_ro_source" "$_ro_size" "$_ro_sha" \
        "$_ro_pkts" "$_ro_tcp" "$_ro_udp" "$_ro_icmp" "ok" "" >> "$TMP_TSV"
}

# record_error <filename> <url> <error-text>
record_error() {
    _re_name="$1"
    _re_url="$2"
    _re_error="$(sanitize "$3")"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$_re_name" "$_re_url" "" "0" "" "0" "0" "0" "0" "error" "$_re_error" >> "$TMP_TSV"
}

# fetch_one <filename> <url>: download (or disk-cache) + record outcome.
fetch_one() {
    _fo_name="$1"
    _fo_url="$2"
    _fo_dest="$DEST/$_fo_name"
    echo "[fetch] ${_fo_name} <- ${_fo_url}"
    if download "$_fo_url" "$_fo_dest"; then
        echo "[fetch] ${_fo_name}: ok (source=${DOWNLOAD_SOURCE})"
        record_ok "$_fo_name" "$_fo_url" "$DOWNLOAD_SOURCE" "$_fo_dest"
        return 0
    fi
    echo "[fetch] ${_fo_name}: ERROR: ${DOWNLOAD_ERROR}" >&2
    record_error "$_fo_name" "$_fo_url" "$DOWNLOAD_ERROR"
    ANY_ERROR=1
    return 1
}

# fetch_ctu <filename> <base_url>...: pick a .pcap via ctu_pick, then fetch.
fetch_ctu() {
    _fc_name="$1"
    shift
    echo "[fetch] ${_fc_name}: picking candidate via ctu_pick"
    _fc_url="$(ctu_pick "$@")"
    _fc_rc=$?
    if [ "$_fc_rc" -ne 0 ] || [ -z "$_fc_url" ]; then
        echo "[fetch] ${_fc_name}: ERROR: ctu_pick found no in-range .pcap candidate" >&2
        record_error "$_fc_name" "" "ctu_pick found no .pcap candidate in size range 1000000..62914560 bytes"
        ANY_ERROR=1
        return 1
    fi
    fetch_one "$_fc_name" "$_fc_url"
}

echo "[fetch] DEST=${DEST}"
echo "[fetch] MANIFEST=${MANIFEST}"

fetch_one "real_benign_smallflows.pcap" \
    "https://s3.amazonaws.com/tcpreplay-pcap-files/smallFlows.pcap"

fetch_ctu "real_benign_ctu_normal.pcap" \
    "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-12/" \
    "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-9/" \
    "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-8-1/" \
    "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-18/" \
    "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-20/"

fetch_ctu "real_malware_ctu_botnet.pcap" \
    "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-44/" \
    "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-45/" \
    "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-83-1/" \
    "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-4/"

# Build the manifest JSON from the TSV rows with python3.
MANIFEST_TSV="$TMP_TSV" MANIFEST_OUT="$MANIFEST" python3 <<'PYEOF'
import csv
import datetime
import json
import os
import pathlib

tsv_path = os.environ["MANIFEST_TSV"]
out_path = os.environ["MANIFEST_OUT"]


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


files = []
with open(tsv_path, newline="", encoding="utf-8") as fh:
    for row in csv.reader(fh, delimiter="\t"):
        while len(row) < 11:
            row.append("")
        (filename, url, source, size, sha, pkts, tcp, udp, icmp,
         status, error) = row[:11]
        if not filename:
            continue
        entry = {
            "filename": filename,
            "source_url": url,
            "source": source,
            "size_bytes": to_int(size),
            "sha256": sha,
            "packet_count": to_int(pkts),
            "tcp_count": to_int(tcp),
            "udp_count": to_int(udp),
            "icmp_count": to_int(icmp),
            "status": status,
        }
        if error:
            entry["error"] = error
        files.append(entry)

manifest = {
    "generated_at": datetime.datetime.now(
        datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
    "files": files,
    "citation": (
        "Stratosphere Laboratory MCFP datasets (CTU-Normal / "
        "CTU-Malware-Capture-Botnet), "
        "https://mcfp.felk.cvut.cz/publicDatasets/ ; Tcpreplay sample "
        "captures https://tcpreplay.appneta.com/ (smallFlows.pcap)"
    ),
}
pathlib.Path(out_path).parent.mkdir(parents=True, exist_ok=True)
with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True)
    fh.write("\n")
PYEOF
PY_RC=$?
if [ "$PY_RC" -ne 0 ]; then
    echo "[fetch] ERROR: manifest generation failed rc=${PY_RC}" >&2
    exit 1
fi
echo "[fetch] manifest written to ${MANIFEST}"

if [ "$ANY_ERROR" -ne 0 ]; then
    exit 1
fi
echo "[fetch] all files ok"
exit 0