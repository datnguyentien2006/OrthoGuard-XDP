#!/usr/bin/env bash
# OrthoGuard-XDP Phase 1 testbed teardown. Best-effort and idempotent:
# this script never exits non-zero. Run as root by primary agent only.
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

ns_exists() { ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "$1"; }

# Pids of any lingering Phase 7A backends (empty output = none).
lingering_backends() {
    if command -v pgrep >/dev/null 2>&1; then
        pgrep -f 'python.*(upload_sink|tls_c2_server)\.py' 2>/dev/null || true
    fi
}

# 1) Detach XDP from og_mid veth_wan if this stack is present.
if ns_exists og_mid; then
    if [ -x "$REPO_ROOT/data_plane/og_loader" ] && [ -e /sys/fs/bpf/og_phase1 ]; then
        echo "[teardown] detaching XDP via og_loader"
        "$REPO_ROOT/data_plane/og_loader" detach veth_wan /sys/fs/bpf/og_phase1 --netns og_mid || true
    fi
    ip netns exec og_mid ip link set veth_wan xdpgeneric off || true
fi

# 2) Terminate only processes whose pids are recorded in the runtime
# pid files created by setup (numeric-validated, nothing else).
pids=""
for pidfile in /tmp/og_testbed/*.pid; do
    [ -e "$pidfile" ] || continue
    pid="$(cat "$pidfile" 2>/dev/null || true)"
    case "$pid" in
        ''|*[!0-9]*)
            echo "[teardown] skipping non-numeric pid in $pidfile: $pid"
            continue
            ;;
    esac
    if [ "${#pid}" -gt 7 ]; then
        echo "[teardown] skipping absurd-length pid in $pidfile: $pid"
        continue
    fi
    pid_dec=$((10#$pid))
    if [ "$pid_dec" -le 1 ]; then
        echo "[teardown] skipping pid <= 1 in $pidfile: $pid"
        continue
    fi
    pids="$pids $pid_dec"
done

if [ -n "$pids" ]; then
    for pid in $pids; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    # Wait up to 5s for graceful exit.
    for _ in $(seq 1 25); do
        alive=0
        for pid in $pids; do
            if kill -0 "$pid" 2>/dev/null; then
                alive=1
            fi
        done
        [ "$alive" -eq 0 ] && break
        sleep 0.2
    done
    for pid in $pids; do
        if kill -0 "$pid" 2>/dev/null; then
            echo "[teardown] sending SIGKILL to stubborn pid $pid"
            kill -KILL "$pid" 2>/dev/null || true
        fi
    done
fi

# 2b) Explicit Phase 7A backend termination before netns deletion:
# upload_sink / tls_c2 https-backend pidfiles, then nginx quit/stop.
# Step 2 already TERM/wait/KILLs every /tmp/og_testbed/*.pid; this named
# pass makes the backend + nginx handling auditable and is a no-op for
# pids step 2 already reaped. TERM to the nginx master is its
# quit/stop signal (same pidfile pattern as step 2).
backend_pids=""
for pidfile in /tmp/og_testbed/upload_sink.pid /tmp/og_testbed/tls_c2.pid; do
    [ -e "$pidfile" ] || continue
    pid="$(cat "$pidfile" 2>/dev/null || true)"
    case "$pid" in
        ''|*[!0-9]*)
            echo "[teardown] skipping non-numeric pid in $pidfile: $pid"
            continue
            ;;
    esac
    if [ "${#pid}" -gt 7 ]; then
        echo "[teardown] skipping absurd-length pid in $pidfile: $pid"
        continue
    fi
    pid_dec=$((10#$pid))
    if [ "$pid_dec" -le 1 ]; then
        echo "[teardown] skipping pid <= 1 in $pidfile: $pid"
        continue
    fi
    backend_pids="$backend_pids $pid_dec"
done
if [ -n "$backend_pids" ]; then
    for pid in $backend_pids; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    # Wait up to 5s for graceful exit.
    for _ in $(seq 1 25); do
        alive=0
        for pid in $backend_pids; do
            if kill -0 "$pid" 2>/dev/null; then
                alive=1
            fi
        done
        [ "$alive" -eq 0 ] && break
        sleep 0.2
    done
    for pid in $backend_pids; do
        if kill -0 "$pid" 2>/dev/null; then
            echo "[teardown] sending SIGKILL to stubborn backend pid $pid"
            kill -KILL "$pid" 2>/dev/null || true
        fi
    done
fi

# nginx quit/stop via its setup-copied pidfile.
if [ -e /tmp/og_testbed/nginx.pid ]; then
    nginx_pid="$(cat /tmp/og_testbed/nginx.pid 2>/dev/null || true)"
    case "$nginx_pid" in
        ''|*[!0-9]*)
            echo "[teardown] skipping non-numeric nginx pid: $nginx_pid"
            nginx_pid=""
            ;;
    esac
    if [ -n "$nginx_pid" ] && [ "${#nginx_pid}" -le 7 ]; then
        nginx_pid_dec=$((10#$nginx_pid))
        if [ "$nginx_pid_dec" -le 1 ]; then
            echo "[teardown] skipping nginx pid <= 1: $nginx_pid_dec"
        elif kill -0 "$nginx_pid_dec" 2>/dev/null; then
            echo "[teardown] quitting nginx pid $nginx_pid_dec"
            kill -TERM "$nginx_pid_dec" 2>/dev/null || true
            for _ in $(seq 1 25); do
                kill -0 "$nginx_pid_dec" 2>/dev/null || break
                sleep 0.2
            done
            if kill -0 "$nginx_pid_dec" 2>/dev/null; then
                echo "[teardown] sending SIGKILL to stubborn nginx pid $nginx_pid_dec"
                kill -KILL "$nginx_pid_dec" 2>/dev/null || true
            fi
        fi
    elif [ -n "$nginx_pid" ]; then
        echo "[teardown] skipping absurd-length nginx pid: $nginx_pid"
    fi
fi

# Report any lingering backend processes before netns deletion.
lingering_pids="$(lingering_backends)"
if [ -n "$lingering_pids" ]; then
    echo "[teardown] lingering upload_sink/tls_c2_server pids before netns deletion: $lingering_pids"
else
    echo "[teardown] no lingering upload_sink/tls_c2_server processes before netns deletion"
fi

# 3) Remove the pinned BPF directory (exact literal path only).
rm -rf /sys/fs/bpf/og_phase1

# 4) Delete the testbed network namespaces if present.
for ns in og_att og_mid og_vic; do
    if ns_exists "$ns"; then
        echo "[teardown] deleting netns $ns"
        ip netns del "$ns" || true
    fi
done

# 5) Remove the testbed runtime directory (exact literal path only).
rm -rf /tmp/og_testbed

# 6) Summary. grep -c prints 0 and exits non-zero when nothing matches;
# normalize to a single clean count.
remaining="$(ip netns list 2>/dev/null | grep -c 'og_' || true)"
if [ -z "$remaining" ]; then
    remaining=0
fi
echo "[teardown] remaining og netns count: $remaining"
if [ -e /sys/fs/bpf/og_phase1 ]; then
    echo "[teardown] /sys/fs/bpf/og_phase1 still exists"
else
    echo "[teardown] /sys/fs/bpf/og_phase1 absent"
fi
echo "[teardown] /tmp/og_testbed removed"
lingering_pids="$(lingering_backends)"
if [ -n "$lingering_pids" ]; then
    lingering_count="$(printf '%s\n' "$lingering_pids" | wc -l | tr -d '[:space:]')"
    echo "[teardown] lingering upload_sink/tls_c2_server count: $lingering_count (pids: $lingering_pids)"
else
    echo "[teardown] lingering upload_sink/tls_c2_server count: 0"
fi

exit 0
