#!/usr/bin/env bash
# OrthoGuard-XDP Phase 4.5A: chaos network profiles for the og_att egress.
#
# Usage:
#   chaos_profiles.sh clear
#   chaos_profiles.sh status
#   chaos_profiles.sh apply <gilbert_burst|ecmp_reorder|severe_chaos>
#
# "clean"/"clear" restores exactly the default testbed shaping from
# testbed/setup_testbed.sh (prio root, band 1:2 netem applied only to
# source 10.10.1.3/32). The apply profiles instead install a SINGLE
# netem root qdisc on veth_att, which shapes ALL veth_att traffic --
# including the 10.10.1.2 benign source as well as the "3G" 10.10.1.3
# source. That is intentional for Phase 4.5A Test 4: the LAN-side
# asymmetric-drop mechanism must be exercised under chaos applied to
# every flow through og_att, not only to the 3G-marked source.
#
# Run as root by the primary agent only (ip netns exec ... tc ...).
# Error handling is explicit (set -u only, no global set -e): tc return
# codes are checked and propagated, except for the documented
# paretonormal-distribution fallback in the apply path.
set -u

NS="og_att"
DEV="veth_att"

usage() {
    echo "usage: $0 <apply|status|clear> [profile]" >&2
    echo "  profiles: gilbert_burst, ecmp_reorder, severe_chaos" >&2
}

# show_qdisc: print the current qdisc state; propagates the tc rc.
show_qdisc() {
    ip netns exec "$NS" tc -s qdisc show dev "$DEV"
}

# del_root: best-effort removal of the current root qdisc.
del_root() {
    ip netns exec "$NS" tc qdisc del dev "$DEV" root 2>/dev/null || true
}

# do_clean: restore the default setup_testbed.sh shaping exactly:
#   tc qdisc add dev veth_att root handle 1: prio bands 3 priomap <16x 0>
#   tc qdisc add dev veth_att parent 1:2 handle 2: netem delay 120ms 40ms distribution normal loss 3%
#   tc filter add dev veth_att protocol ip parent 1:0 prio 1 u32 match ip src 10.10.1.3/32 flowid 1:2
do_clean() {
    del_root
    ip netns exec "$NS" tc qdisc add dev "$DEV" root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    _dc_rc=$?
    if [ "$_dc_rc" -ne 0 ]; then
        echo "[chaos] clean: prio root add failed rc=${_dc_rc}" >&2
        return "$_dc_rc"
    fi
    ip netns exec "$NS" tc qdisc add dev "$DEV" parent 1:2 handle 2: netem delay 120ms 40ms distribution normal loss 3%
    _dc_rc=$?
    if [ "$_dc_rc" -ne 0 ]; then
        echo "[chaos] clean: netem band add failed rc=${_dc_rc}" >&2
        return "$_dc_rc"
    fi
    ip netns exec "$NS" tc filter add dev "$DEV" protocol ip parent 1:0 prio 1 u32 match ip src 10.10.1.3/32 flowid 1:2
    _dc_rc=$?
    if [ "$_dc_rc" -ne 0 ]; then
        echo "[chaos] clean: u32 filter add failed rc=${_dc_rc}" >&2
        return "$_dc_rc"
    fi
    show_qdisc
}

# apply_profile <profile>: single netem root shaping ALL veth_att traffic.
apply_profile() {
    _ap_profile="$1"
    case "$_ap_profile" in
        gilbert_burst|ecmp_reorder|severe_chaos) ;;
        *)
            echo "[chaos] unknown profile: ${_ap_profile}" >&2
            usage
            return 2
            ;;
    esac
    del_root
    case "$_ap_profile" in
        gilbert_burst)
            ip netns exec "$NS" tc qdisc add dev "$DEV" root netem delay 80ms 50ms distribution paretonormal loss gemodel 2% 25% 70% 0.5%
            _ap_rc=$?
            if [ "$_ap_rc" -ne 0 ]; then
                echo "[chaos] gilbert_burst: paretonormal add failed rc=${_ap_rc}; falling back without distribution paretonormal" >&2
                ip netns exec "$NS" tc qdisc add dev "$DEV" root netem delay 80ms 50ms loss gemodel 2% 25% 70% 0.5%
                _ap_rc=$?
            fi
            ;;
        ecmp_reorder)
            ip netns exec "$NS" tc qdisc add dev "$DEV" root netem delay 20ms 5ms reorder 15% 50% duplicate 3%
            _ap_rc=$?
            ;;
        severe_chaos)
            ip netns exec "$NS" tc qdisc add dev "$DEV" root netem delay 80ms 50ms distribution paretonormal loss gemodel 3% 20% 75% 0.5% corrupt 0.2%
            _ap_rc=$?
            if [ "$_ap_rc" -ne 0 ]; then
                echo "[chaos] severe_chaos: paretonormal add failed rc=${_ap_rc}; falling back without distribution paretonormal" >&2
                ip netns exec "$NS" tc qdisc add dev "$DEV" root netem delay 80ms 50ms loss gemodel 3% 20% 75% 0.5% corrupt 0.2%
                _ap_rc=$?
            fi
            ;;
        *)
            echo "[chaos] unknown profile: ${_ap_profile}" >&2
            usage
            return 2
            ;;
    esac
    echo "[chaos] apply ${_ap_profile} rc=${_ap_rc}"
    if [ "$_ap_rc" -ne 0 ]; then
        show_qdisc
        return "$_ap_rc"
    fi
    show_qdisc
    _ap_show_rc=$?
    if [ "$_ap_show_rc" -ne 0 ]; then
        return "$_ap_show_rc"
    fi
    return 0
}

_action="${1:-}"
_profile="${2:-}"

case "$_action" in
    apply)
        if [ -z "$_profile" ]; then
            usage
            exit 2
        fi
        apply_profile "$_profile"
        exit $?
        ;;
    status)
        show_qdisc
        exit $?
        ;;
    clear)
        do_clean
        exit $?
        ;;
    *)
        usage
        exit 2
        ;;
esac