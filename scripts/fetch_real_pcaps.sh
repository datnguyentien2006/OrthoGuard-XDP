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
# Phase 4.5B adds a 4th target, real_malware_ctu_tcp.pcap: the first
# in-range Botnet candidate (bases 42, 43, 48, 50, 46, 51, 54 in that
# order) whose capture holds >= 2000 TCP packets. The 4.5A manifest now
# lists all 4 files; docs/receipts/phase4.5b-pcap-manifest.json holds
# only the TCP file entry (same fields, citation, and generated_at).
#
# Error handling is explicit (set -u only, no global set -e): every
# download/validation step checks its return code, records per-file
# status in the manifest, and the script exits 1 if any file failed.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
DEST="$REPO/datasets/real_pcaps"
MANIFEST="$REPO/docs/receipts/phase4.5a-pcap-manifest.json"
MANIFEST_B="$REPO/docs/receipts/phase4.5b-pcap-manifest.json"
mkdir -p "$DEST"
mkdir -p "$(dirname "$MANIFEST")"
mkdir -p "$(dirname "$MANIFEST_B")"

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

# record_ok <filename> <url> <source> <path> [tcp_verified]: stats +
# sha256 into the TSV. tcp_verified is "true"/"false" (Phase 4.5B TCP
# file only; omitted/empty for the other files).
record_ok() {
    _ro_name="$1"
    _ro_url="$2"
    _ro_source="$3"
    _ro_path="$4"
    _ro_tcpverified="${5:-}"
    _ro_size="$(stat -c%s "$_ro_path" 2>/dev/null)"
    _ro_sha="$(sha256sum "$_ro_path" 2>/dev/null | awk '{print $1}')"
    _ro_pkts="$(count_packets "$_ro_path")"
    _ro_tcp="$(count_packets "$_ro_path" tcp)"
    _ro_udp="$(count_packets "$_ro_path" udp)"
    _ro_icmp="$(count_packets "$_ro_path" icmp)"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$_ro_name" "$_ro_url" "$_ro_source" "$_ro_size" "$_ro_sha" \
        "$_ro_pkts" "$_ro_tcp" "$_ro_udp" "$_ro_icmp" "ok" "" "$_ro_tcpverified" >> "$TMP_TSV"
}

# record_error <filename> <url> <error-text> [tcp_verified]
record_error() {
    _re_name="$1"
    _re_url="$2"
    _re_error="$(sanitize "$3")"
    _re_tcpverified="${4:-}"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$_re_name" "$_re_url" "" "0" "" "0" "0" "0" "0" "error" "$_re_error" "$_re_tcpverified" >> "$TMP_TSV"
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

# pick_tcp_heavy <dest>: disk-cache skip if dest is a valid pcap with
# >= 2000 TCP packets; otherwise iterate the Botnet bases in order
# (42, 43, 48, 50, 46, 51, 54), fetch each index with
# curl -fsSL --max-time 30, extract only .pcap hrefs (never
# .zip/.exe/.bin/.tar*), HEAD each candidate in listed order, download
# in-range [1000000, 62914560] candidates via download() to a candidate
# path, and accept the first with >= 2000 TCP packets by moving it to
# dest. Echoes the chosen URL on stdout (an empty line on a dest
# disk-cache hit); all diagnostics go to stderr so stdout stays
# capture-safe for the caller's command substitution. Returns 0 on
# accept/cache-hit, else 1 (ALL bases/candidates exhausted).
pick_tcp_heavy() {
    _pt_dest="$1"
    _pt_cand="${_pt_dest}.candidate"
    if valid_pcap "$_pt_dest"; then
        _pt_tcp="$(timeout 120 tcpdump -nr "$_pt_dest" 'tcp' 2>/dev/null | wc -l)"
        _pt_tcp="$(printf '%s' "$_pt_tcp" | tr -d '[:space:]')"
        case "$_pt_tcp" in
            ''|*[!0-9]*) _pt_tcp=0 ;;
        esac
        if [ "$_pt_tcp" -ge 2000 ]; then
            printf '%s\n' ""
            return 0
        fi
        echo "[fetch] pick_tcp_heavy: cached ${_pt_dest} has tcp=${_pt_tcp} (<2000); re-picking" >&2
    fi
    for _pt_base in \
        "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/" \
        "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-43/" \
        "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-48/" \
        "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-50/" \
        "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-46/" \
        "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-51/" \
        "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-54/"
    do
        _pt_index="$(mktemp)"
        timeout 30 curl -fsSL --max-time 30 "$_pt_base" > "$_pt_index" 2>/dev/null
        _pt_rc=$?
        if [ "$_pt_rc" -ne 0 ]; then
            echo "[fetch] pick_tcp_heavy: index fetch failed rc=${_pt_rc} for ${_pt_base}; trying next base" >&2
            rm -f "$_pt_index"
            continue
        fi
        _pt_hrefs="$(grep -oE 'href="[^"]+\.pcap"' "$_pt_index" 2>/dev/null | sed -E 's/^href="([^"]+\.pcap)"$/\1/')"
        rm -f "$_pt_index"
        # Intentional word splitting: hrefs are whitespace-free URLs.
        for _pt_href in $_pt_hrefs; do
            case "$_pt_href" in
                http://*|https://*) _pt_url="$_pt_href" ;;
                *) _pt_url="${_pt_base}${_pt_href}" ;;
            esac
            _pt_size="$(timeout 30 curl -sIL --max-time 30 "$_pt_url" 2>/dev/null | grep -i '^content-length:' | tail -n 1 | tr -d '\r' | awk '{print $2}')"
            case "$_pt_size" in
                ''|*[!0-9]*) continue ;;
            esac
            if [ "$_pt_size" -lt 1000000 ] || [ "$_pt_size" -gt 62914560 ]; then
                continue
            fi
            if ! download "$_pt_url" "$_pt_cand"; then
                echo "[fetch] pick_tcp_heavy: download failed for ${_pt_url}: ${DOWNLOAD_ERROR}" >&2
                rm -f "$_pt_cand"
                continue
            fi
            _pt_tcp="$(timeout 120 tcpdump -nr "$_pt_cand" 'tcp' 2>/dev/null | wc -l)"
            _pt_tcp="$(printf '%s' "$_pt_tcp" | tr -d '[:space:]')"
            case "$_pt_tcp" in
                ''|*[!0-9]*) _pt_tcp=0 ;;
            esac
            if [ "$_pt_tcp" -ge 2000 ]; then
                mv "$_pt_cand" "$_pt_dest"
                _pt_rc=$?
                if [ "$_pt_rc" -ne 0 ]; then
                    echo "[fetch] pick_tcp_heavy: mv failed rc=${_pt_rc} for ${_pt_url}" >&2
                    rm -f "$_pt_cand"
                    continue
                fi
                printf '%s\n' "$_pt_url"
                return 0
            fi
            echo "[fetch] pick_tcp_heavy: ${_pt_url} has tcp=${_pt_tcp} (<2000); trying next candidate" >&2
            rm -f "$_pt_cand"
        done
    done
    return 1
}

# fetch_tcp_heavy <filename>: pick_tcp_heavy into DEST, then record the
# usual packet/tcp/udp/icmp summary counts. tcp_verified_ge_2000 is
# recorded as true only when a recount of the accepted file confirms
# >= 2000 TCP packets; false on any error entry for this file.
fetch_tcp_heavy() {
    _ft_name="$1"
    _ft_dest="$DEST/$_ft_name"
    echo "[fetch] ${_ft_name}: picking TCP-heavy candidate via pick_tcp_heavy"
    _ft_url="$(pick_tcp_heavy "$_ft_dest")"
    _ft_rc=$?
    if [ "$_ft_rc" -ne 0 ]; then
        echo "[fetch] ${_ft_name}: ERROR: pick_tcp_heavy found no .pcap candidate with >=2000 TCP packets in size range 1000000..62914560 bytes" >&2
        record_error "$_ft_name" "" "pick_tcp_heavy found no .pcap candidate with >=2000 TCP packets in size range 1000000..62914560 bytes" "false"
        ANY_ERROR=1
        return 1
    fi
    if [ -z "$_ft_url" ]; then
        _ft_source="disk-cache"
    else
        _ft_source="download"
    fi
    _ft_tcp="$(count_packets "$_ft_dest" tcp)"
    case "$_ft_tcp" in
        ''|*[!0-9]*) _ft_tcp=0 ;;
    esac
    if ! valid_pcap "$_ft_dest" || [ "$_ft_tcp" -lt 2000 ]; then
        echo "[fetch] ${_ft_name}: ERROR: accepted file failed re-verification (tcp=${_ft_tcp})" >&2
        record_error "$_ft_name" "$_ft_url" "accepted file failed re-verification: tcp=${_ft_tcp} (<2000 or invalid pcap)" "false"
        ANY_ERROR=1
        return 1
    fi
    echo "[fetch] ${_ft_name}: ok (source=${_ft_source}, tcp=${_ft_tcp} >=2000)"
    record_ok "$_ft_name" "$_ft_url" "$_ft_source" "$_ft_dest" "true"
    return 0
}

echo "[fetch] DEST=${DEST}"
echo "[fetch] MANIFEST=${MANIFEST}"
echo "[fetch] MANIFEST_B=${MANIFEST_B}"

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

fetch_tcp_heavy "real_malware_ctu_tcp.pcap"

# Build both manifest JSONs from the TSV rows with python3: the 4.5A
# manifest lists all files; the 4.5B manifest lists only the TCP file
# entry (its error entry too, if it failed), with the same citation
# and generated_at.
MANIFEST_TSV="$TMP_TSV" MANIFEST_OUT="$MANIFEST" MANIFEST_B_OUT="$MANIFEST_B" python3 <<'PYEOF'
import csv
import datetime
import json
import os
import pathlib

tsv_path = os.environ["MANIFEST_TSV"]
out_path = os.environ["MANIFEST_OUT"]
out_b_path = os.environ["MANIFEST_B_OUT"]


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


files = []
with open(tsv_path, newline="", encoding="utf-8") as fh:
    for row in csv.reader(fh, delimiter="\t"):
        while len(row) < 12:
            row.append("")
        (filename, url, source, size, sha, pkts, tcp, udp, icmp,
         status, error, tcp_verified) = row[:12]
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
        if filename == "real_malware_ctu_tcp.pcap":
            entry["tcp_verified_ge_2000"] = (tcp_verified == "true")
        if error:
            entry["error"] = error
        files.append(entry)

generated_at = datetime.datetime.now(
    datetime.timezone.utc).isoformat().replace("+00:00", "Z")
citation = (
    "Stratosphere Laboratory MCFP datasets (CTU-Normal / "
    "CTU-Malware-Capture-Botnet), "
    "https://mcfp.felk.cvut.cz/publicDatasets/ ; Tcpreplay sample "
    "captures https://tcpreplay.appneta.com/ (smallFlows.pcap)"
)
manifest = {
    "generated_at": generated_at,
    "files": files,
    "citation": citation,
}
manifest_b = {
    "generated_at": generated_at,
    "files": [entry for entry in files
              if entry.get("filename") == "real_malware_ctu_tcp.pcap"],
    "citation": citation,
}
for _out_path, _manifest in ((out_path, manifest), (out_b_path, manifest_b)):
    pathlib.Path(_out_path).parent.mkdir(parents=True, exist_ok=True)
    with open(_out_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(_manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")
PYEOF
PY_RC=$?
if [ "$PY_RC" -ne 0 ]; then
    echo "[fetch] ERROR: manifest generation failed rc=${PY_RC}" >&2
    exit 1
fi
echo "[fetch] manifest written to ${MANIFEST}"
echo "[fetch] manifest (tcp-only) written to ${MANIFEST_B}"

if [ "$ANY_ERROR" -ne 0 ]; then
    exit 1
fi
echo "[fetch] all files ok"
exit 0