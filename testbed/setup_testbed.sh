#!/usr/bin/env bash
# OrthoGuard-XDP Phase 1 testbed setup. Run as root by the primary agent only.
#
# Environment honesty (Rule 9): this harness creates WSL2/Linux network
# namespaces joined by veth pairs. Any XDP attached later is SKB/generic
# XDP on veth_wan in og_mid; results from this testbed must never be
# reported as bare-metal native-XDP / line-rate results.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OG_DIR="/tmp/og_testbed"
CERT_DIR="/tmp/og_testbed/certs"
NGINX_DIR="/tmp/og_testbed/nginx"
WWW_DIR="/tmp/og_testbed/www"

# 0) Idempotent re-setup: best-effort teardown of any previous testbed.
if [ -f "$REPO_ROOT/testbed/teardown_testbed.sh" ]; then
    echo "[setup] running previous teardown (best effort)"
    bash "$REPO_ROOT/testbed/teardown_testbed.sh" || true
fi

# 0.5) Ensure bpffs is mounted in the HOST mount namespace. `ip netns exec`
# children inherit the host mount ns, but a bpffs mounted by og_loader inside
# a private (per-exec) mount ns is destroyed on exit, taking pins with it.
# Idempotent: only mount when findmnt shows nothing on /sys/fs/bpf.
if [ -z "$(findmnt -n /sys/fs/bpf 2>/dev/null || true)" ]; then
    echo "[setup] mounting bpffs on /sys/fs/bpf (host mount ns)"
    mount -t bpf bpf /sys/fs/bpf || echo "[setup] WARNING: mount bpffs failed (continuing; attach verifies)"
fi
echo "[setup] bpffs:"
findmnt /sys/fs/bpf || echo "[setup] WARNING: /sys/fs/bpf not mounted after mount attempt"

# 1) Runtime directories. Everything lives under /tmp/og_testbed.
mkdir -p "$NGINX_DIR" "$CERT_DIR" "$WWW_DIR/assets"

# 1b) Phase 4.5B static asset profiles under the nginx www root
# (idempotent; generated before the nginx start in step 5).
[ -s "$WWW_DIR/assets/medium.bin" ] || head -c 51200 /dev/zero > "$WWW_DIR/assets/medium.bin"
[ -s "$WWW_DIR/assets/large.bin" ] || head -c 262144 /dev/zero > "$WWW_DIR/assets/large.bin"

# 2) Self-signed victim certificate (idempotent).
if [ ! -s "$CERT_DIR/victim.crt" ] || [ ! -s "$CERT_DIR/victim.key" ]; then
    echo "[setup] generating self-signed certificate for 10.10.2.2"
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
        -keyout "$CERT_DIR/victim.key" \
        -out "$CERT_DIR/victim.crt" \
        -subj '/CN=10.10.2.2' \
        -addext 'subjectAltName=IP:10.10.2.2'
fi

# 3) Network namespaces and veth pairs.
ip netns add og_att
ip netns add og_mid
ip netns add og_vic

ip netns exec og_att ip link set lo up
ip netns exec og_mid ip link set lo up
ip netns exec og_vic ip link set lo up

# Attacker <-> middlebox pair. veth_att stays in the host-created pair
# end and is moved into og_att; veth_wan is the og_mid end.
ip link add veth_att type veth peer name veth_wan
ip link set veth_wan netns og_mid
ip link set veth_att netns og_att

# Middlebox <-> victim pair. veth_lan is created in the host then moved
# to og_mid; veth_vic is the og_vic end.
ip link add veth_lan type veth peer name veth_vic
ip link set veth_vic netns og_vic
ip link set veth_lan netns og_mid

ip netns exec og_att ip addr add 10.10.1.2/24 dev veth_att
ip netns exec og_att ip addr add 10.10.1.3/24 dev veth_att

ip netns exec og_mid ip addr add 10.10.1.1/24 dev veth_wan
ip netns exec og_mid ip addr add 10.10.2.1/24 dev veth_lan

ip netns exec og_vic ip addr add 10.10.2.2/24 dev veth_vic

ip netns exec og_att ip link set veth_att up
ip netns exec og_mid ip link set veth_wan up
ip netns exec og_mid ip link set veth_lan up
ip netns exec og_vic ip link set veth_vic up

ip netns exec og_mid sysctl -w net.ipv4.ip_forward=1

ip netns exec og_att ip route add default via 10.10.1.1 dev veth_att
ip netns exec og_vic ip route add default via 10.10.2.1 dev veth_vic

# Disable TX/RX offloads on the middlebox veth ends so generic/SKB XDP
# and traffic shaping see packets promptly. veth may reject some flags,
# so this is strictly best effort.
ip netns exec og_mid ethtool -K veth_wan tx off rx off || echo "[setup] WARNING: ethtool -K veth_wan tx/rx off not accepted (best effort)"
ip netns exec og_mid ethtool -K veth_lan tx off rx off || echo "[setup] WARNING: ethtool -K veth_lan tx/rx off not accepted (best effort)"

# 4) 3G shaping in og_att egress on veth_att. Only source 10.10.1.3
# (the tc-netem "3G user" address) is delayed/lossy; 10.10.1.2 is the
# unshaped attacker/benign source.
ip netns exec og_att tc qdisc del dev veth_att root || true
ip netns exec og_att tc qdisc add dev veth_att root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
ip netns exec og_att tc qdisc add dev veth_att parent 1:2 handle 2: netem delay 120ms 40ms distribution normal loss 3%
ip netns exec og_att tc filter add dev veth_att protocol ip parent 1:0 prio 1 u32 match ip src 10.10.1.3/32 flowid 1:2
echo "[setup] og_att veth_att shaping:"
ip netns exec og_att tc -s qdisc show dev veth_att

# 5) Start victim Nginx inside og_vic (daemon on by default).
ip netns exec og_vic nginx -c "$REPO_ROOT/testbed/nginx_victim.conf" -p /tmp/og_testbed/nginx/
cp /tmp/og_testbed/nginx/nginx.pid /tmp/og_testbed/nginx.pid

# 6) Start TLS C2 victim server inside og_vic, backgrounded so it
# survives this setup script exiting. Note: $! here is the pid of the
# `ip netns exec` process, which execs (via nohup) the Python server in
# the shared PID namespace, so $! is the Python server's pid. Correct.
ip netns exec og_vic nohup /home/usertiendat/.venvs/orthoguard/bin/python "$REPO_ROOT/testbed/tls_c2_server.py" --host 10.10.2.2 --port 9443 --cert /tmp/og_testbed/certs/victim.crt --key /tmp/og_testbed/certs/victim.key --stats /tmp/og_testbed/c2_stats.json >/tmp/og_testbed/c2_server.log 2>&1 </dev/null &
echo $! > /tmp/og_testbed/tls_c2.pid

# 7) Readiness loops, max ~10s each. Fail loudly if not ready.
echo "[setup] waiting for nginx http://10.10.2.2:8080/ inside og_vic ..."
ready=0
for _ in $(seq 1 50); do
    if ip netns exec og_vic curl -s --max-time 2 http://10.10.2.2:8080/ >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.2
done
if [ "$ready" -ne 1 ]; then
    echo "[setup] ERROR: nginx on 10.10.2.2:8080 not ready within ~10s" >&2
    exit 1
fi

echo "[setup] waiting for tls_c2_server inside og_vic ..."
ready=0
for _ in $(seq 1 50); do
    if ip netns exec og_vic ss -ltn 2>/dev/null | grep -q ':9443'; then
        ready=1
        break
    fi
    sleep 0.2
done
if [ "$ready" -ne 1 ]; then
    echo "[setup] ERROR: tls_c2_server on 10.10.2.2:9443 not ready within ~10s" >&2
    exit 1
fi

# 8) Verification block.
echo "[setup] === ip netns list ==="
ip netns list
for ns in og_att og_mid og_vic; do
    echo "[setup] === ip -br addr in $ns ==="
    ip netns exec "$ns" ip -br addr
    echo "[setup] === routes in $ns ==="
    ip netns exec "$ns" ip route
done
echo "[setup] === tc qdisc og_att veth_att ==="
ip netns exec og_att tc -s qdisc show dev veth_att
echo "[setup] === ss -ltnp in og_vic ==="
ip netns exec og_vic ss -ltnp
echo "[setup] === curl -sk https root inside og_vic ==="
ip netns exec og_vic curl -sk --max-time 5 -o /dev/null -w '%{http_code}\n' https://10.10.2.2:8443/
echo "[setup] testbed ready"
