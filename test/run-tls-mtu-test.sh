#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# run-tls-mtu-test.sh — control packets fit in tls-mtu
#
# Two uvpn nodes on a link with an MTU of 1450 that drops fragments, as
# a real IPv6 path did. The handshake carries the post-quantum
# ClientHello and a certificate, so its TLS records span packets.
#
# Each case, over IPv6 and IPv4, with the default tls-mtu (1250) and
# with tls-mtu 1000:
#   1. the tunnel comes up
#   2. neither node sent an IP packet over tls-mtu
#   3. both sent some within 64 bytes of it: the packets are filled
# Also:
#   - tls-mtu 1600 is taken as 1500 (checked as above on a 1500 link)
#   - tls-mtu 400 is refused
#   - over TCP, where a segment may carry several control packets and
#     so has no per-packet size to count, tls-mtu 512 (the smallest
#     chunks) still brings the tunnel up
#
# Runs UNPRIVILEGED, like the other tests (unshare -r -m -n).
#
# Usage:  bash test/run-tls-mtu-test.sh

set -euo pipefail

if [ -z "${UVPN_TEST_UNSHARED:-}" ]; then
    if ! unshare -r -m -n true 2>/dev/null; then
        echo "[tls-mtu] ERROR: cannot create user namespaces (unshare -r -m -n failed)"
        exit 1
    fi
    export UVPN_TEST_UNSHARED=1
    exec unshare -r -m -n bash "$0" "$@"
fi

mount -t tmpfs tmpfs /run

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UVPN="${UVPN_BIN:-$SCRIPT_DIR/../build/uvpn}"
CERTS_DIR="$SCRIPT_DIR/certs"

LIBDCO_BUILD="${LIBDCO_BUILD:-$SCRIPT_DIR/../../libdco/build}"
if [ -d "$LIBDCO_BUILD" ]; then
    export LD_LIBRARY_PATH="$LIBDCO_BUILD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

A_NS="uvpn-mtua"
B_NS="uvpn-mtub"
VPN_PORT=1194
CONNECT_TIMEOUT=20
LINK_MTU=1450
A_VPN=10.99.0.1
B_VPN=10.99.0.2

A_LOG="/tmp/uvpn-tls-mtu-a-$$.log"
B_LOG="/tmp/uvpn-tls-mtu-b-$$.log"
A_PID=""
B_PID=""

stop_nodes() {
    [ -n "$A_PID" ] && kill "$A_PID" 2>/dev/null || true
    [ -n "$B_PID" ] && kill "$B_PID" 2>/dev/null || true
    A_PID="" B_PID=""
    sleep 0.3
    ip netns del "$A_NS" 2>/dev/null || true
    ip netns del "$B_NS" 2>/dev/null || true
}

cleanup() {
    local rc=$?
    stop_nodes
    if [ $rc -eq 0 ]; then
        echo "[tls-mtu] ✓ PASSED"
    else
        echo "[tls-mtu] ✗ FAILED (exit code $rc)"
        echo; echo "=== node A log ==="; cat "$A_LOG" 2>/dev/null || echo "  (empty)"
        echo; echo "=== node B log ==="; cat "$B_LOG" 2>/dev/null || echo "  (empty)"
    fi
    rm -f "$A_LOG" "$B_LOG" "$A_LOG.conf" "$B_LOG.conf"
    exit $rc
}
trap cleanup EXIT

check_prereqs() {
    local ok=1
    [ -x "$UVPN" ] || { echo "[tls-mtu] ERROR: $UVPN not found — run 'ninja -C build' first"; ok=0; }
    for cmd in ip ping nft; do
        command -v "$cmd" >/dev/null 2>&1 || { echo "[tls-mtu] ERROR: '$cmd' not found"; ok=0; }
    done
    [ -c /dev/net/tun ] || { echo "[tls-mtu] ERROR: /dev/net/tun not available"; ok=0; }
    [ "$ok" -eq 1 ]
}

ensure_certs() {
    if [ ! -f "$CERTS_DIR/nodeA.crt" ] || [ ! -f "$CERTS_DIR/tc.key" ]; then
        echo "[tls-mtu] Generating test credentials..."
        bash "$SCRIPT_DIR/gen-certs.sh"
    fi
}

# setup <4|6> <tls-mtu>: the link (MTU $LINK_MTU), and in each node two counters of the
# control packets it sends (before any fragmenting): IP packets over
# tls-mtu ("over") and within 64 bytes of it ("near"); fragments coming
# in are dropped
setup() {
    local fam=$1 mtu=$2 len
    ip netns add "$A_NS"
    ip netns add "$B_NS"
    ip link add vethA netns "$A_NS" mtu "$LINK_MTU" type veth \
        peer name vethB netns "$B_NS" mtu "$LINK_MTU"
    if [ "$fam" = 6 ]; then
        A_XPORT=fd00:0:0:1::1 B_XPORT=fd00:0:0:1::2
        ip -n "$A_NS" addr add "$A_XPORT/64" dev vethA nodad
        ip -n "$B_NS" addr add "$B_XPORT/64" dev vethB nodad
        len="ip6 length"    # the payload: the IP packet less 40
        mtu=$((mtu - 40))
    else
        A_XPORT=192.0.2.1 B_XPORT=192.0.2.2
        ip -n "$A_NS" addr add "$A_XPORT/24" dev vethA
        ip -n "$B_NS" addr add "$B_XPORT/24" dev vethB
        len="ip length"
    fi
    for ns in "$A_NS" "$B_NS"; do
        ip -n "$ns" link set lo up
        ip netns exec "$ns" nft -f - <<EOF
table inet mtu {
    counter over {}
    counter near {}
    chain out {
        type filter hook output priority 0;
        udp dport $VPN_PORT $len > $mtu counter name over
        udp sport $VPN_PORT $len > $mtu counter name over
        udp dport $VPN_PORT $len > $((mtu - 64)) $len <= $mtu counter name near
        udp sport $VPN_PORT $len > $((mtu - 64)) $len <= $mtu counter name near
    }
    chain in {
        type filter hook prerouting priority -500;
        exthdr frag exists drop
        ip frag-off & 0x3fff != 0 drop
    }
}
EOF
    done
    ip -n "$A_NS" link set vethA up
    ip -n "$B_NS" link set vethB up
    sleep 0.5
    ip netns exec "$A_NS" ping -c1 -W2 "$B_XPORT" >/dev/null 2>&1 \
        || { echo "[tls-mtu] ERROR: link failed"; return 1; }
}

# start_node <ns> <vpn> <remote|-> <cert-node> <peer-fp-node> <log> [args]
# ($PROTO: udp, or tcp)
start_node() {
    local ns=$1 vpn=$2 raddr=$3 node=$4 fp=$5 log=$6
    shift 6
    {
        echo "<peer>"
        echo "name node-$fp"
        echo "peer-fingerprint $(cat "$CERTS_DIR/node$fp.fp")"
        [ "$raddr" != "-" ] && echo "remote $raddr $VPN_PORT $PROTO"
        echo "</peer>"
    } > "$log.conf"
    chmod 600 "$log.conf"
    ip netns exec "$ns" "$UVPN" \
        --config "$log.conf" \
        --proto "$PROTO" \
        --port "$VPN_PORT" --dev tun0 \
        --ifconfig "$vpn" \
        --tls-crypt "$CERTS_DIR/tc.key" \
        --cert "$CERTS_DIR/node$node.crt" \
        --key  "$CERTS_DIR/node$node.key" \
        --keepalive 2 10 "$@" \
        >>"$log" 2>&1 &
}

wait_for_tunnel() {
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt "$CONNECT_TIMEOUT" ]; do
        kill -0 "$A_PID" 2>/dev/null || { echo "[tls-mtu] ERROR: node A died"; return 1; }
        kill -0 "$B_PID" 2>/dev/null || { echo "[tls-mtu] ERROR: node B died"; return 1; }
        if ip netns exec "$A_NS" ping -c1 -W1 "$B_VPN" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    echo "[tls-mtu] ERROR: no tunnel in ${CONNECT_TIMEOUT}s"
    return 1
}

counted() {
    ip netns exec "$1" nft list counter inet mtu "$2" |
        sed -n 's/.*packets \([0-9]*\).*/\1/p'
}

# run_case <4|6> <tls-mtu> [uvpn args]: the tunnel comes up, and over
# UDP the size checks
run_case() {
    local fam=$1 mtu=$2
    shift 2
    echo "[tls-mtu] IPv$fam $PROTO, link MTU $LINK_MTU, tls-mtu $mtu${*:+ ($*)}"
    : >"$A_LOG"; : >"$B_LOG"
    setup "$fam" "$mtu"
    start_node "$B_NS" "$B_VPN" "-"         B A "$B_LOG" "$@"; B_PID=$!
    start_node "$A_NS" "$A_VPN" "$B_XPORT"  A B "$A_LOG" "$@"; A_PID=$!
    wait_for_tunnel
    grep -q "key exchange X25519MLKEM768" "$A_LOG" \
        || { echo "[tls-mtu] ERROR: no post-quantum handshake"; return 1; }
    local ns over near
    [ "$PROTO" = tcp ] && { stop_nodes; return 0; }
    for ns in "$A_NS" "$B_NS"; do
        over=$(counted "$ns" over) near=$(counted "$ns" near)
        echo "[tls-mtu]   $ns: $over over tls-mtu, $near within 64 bytes of it"
        [ "$over" = 0 ] || { echo "[tls-mtu] ERROR: a packet over tls-mtu"; return 1; }
        [ "$near" -gt 0 ] || { echo "[tls-mtu] ERROR: no packet near tls-mtu"; return 1; }
    done
    stop_nodes
}

check_prereqs
ensure_certs
stop_nodes
PROTO=udp
run_case 6 1250
run_case 4 1250
run_case 6 1000 --tls-mtu 1000
run_case 4 1000 --tls-mtu 1000

LINK_MTU=1500
run_case 6 1500 --tls-mtu 1600
LINK_MTU=1450

echo "[tls-mtu] tls-mtu 400 is refused"
if out=$(timeout 5 "$UVPN" --dev tun0 --tls-mtu 400 2>&1); then
    echo "[tls-mtu] ERROR: tls-mtu 400 was taken"; exit 1
fi
grep -q "tls-mtu must be at least 512" <<<"$out" \
    || { echo "[tls-mtu] ERROR: no tls-mtu message: $out"; exit 1; }

PROTO=tcp
run_case 6 512 --tls-mtu 512
