#!/usr/bin/env bash
# Manual-mode transfer between two simulated devices, each in its own Linux
# network namespace with its own Chromium and its own copy of the site on
# http://localhost. Unlike two tabs on one machine, the peers only reach each
# other over the simulated network, so ICE behaves as it would between devices.
#
# usage: sudo scripts/e2e/two-hosts.sh <dist dir> <scenario> [file]
# scenarios:
#   lan           same LAN, mDNS works                      -> transfer
#   lan-slow      same LAN, answer handed back after 75 s   -> transfer
#   lan-no-mdns   same LAN, multicast DNS blocked           -> fail (sender shows error)
#   nat           two networks behind NAT                   -> transfer with STUN in the
#                 build (PEERZILLA_ICE_URLS=stun:100.64.1.1:3478), otherwise fail
#
# Needs root, iproute2, iptables, python3, Node with Playwright and, for nat,
# coturn's turnserver (used as a STUN-only server). Linux only.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=scripts/lib.sh
. "$ROOT/scripts/lib.sh"
DIST="$(cd "${1:?dist dir}" && pwd)"
SCENARIO="${2:?scenario}"
FILE="${3:-}"
[ "$(id -u)" = 0 ] || die "needs root (network namespaces)"
for c in ip iptables python3 node; do command -v "$c" >/dev/null || die "missing $c"; done

NS=(pz-a pz-b pz-ra pz-rb pz-i)
drop_namespaces() {
  for n in "${NS[@]}"; do
    ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$n" 2>/dev/null || true
  done
}
drop_namespaces # left over from an interrupted run
work=$(mktemp -d)
trap 'drop_namespaces; rm -rf "$work"' EXIT

veth() { # name-a ns-a name-b ns-b addr-a addr-b
  ip link add "$1" type veth peer name "$3"
  ip link set "$1" netns "$2"; ip link set "$3" netns "$4"
  ip -n "$2" addr add "$5" dev "$1"; ip -n "$4" addr add "$6" dev "$3"
  ip -n "$2" link set "$1" up; ip -n "$4" link set "$3" up
}

for n in "${NS[@]}"; do ip netns add "$n"; ip -n "$n" link set lo up; done
case "$SCENARIO" in
  lan|lan-slow|lan-no-mdns)
    veth va pz-a vb pz-b 10.9.0.1/24 10.9.0.2/24
    # Browsers gather host candidates only on the interface with the default route.
    ip -n pz-a route add default via 10.9.0.254
    ip -n pz-b route add default via 10.9.0.254
    if [ "$SCENARIO" = lan-no-mdns ]; then
      for n in pz-a pz-b; do
        ip netns exec "$n" iptables -A OUTPUT -d 224.0.0.251 -j DROP
        ip netns exec "$n" iptables -A INPUT -p udp --dport 5353 -j DROP
      done
    fi
    ;;
  nat)
    command -v turnserver >/dev/null || die "missing turnserver (coturn)"
    veth ia pz-ra ra pz-i 100.64.1.2/30 100.64.1.1/30
    veth ib pz-rb rb pz-i 100.64.2.2/30 100.64.2.1/30
    veth la pz-a lra pz-ra 192.168.1.10/24 192.168.1.1/24
    veth lb pz-b lrb pz-rb 192.168.2.10/24 192.168.2.1/24
    for n in pz-i pz-ra pz-rb; do ip netns exec "$n" sysctl -qw net.ipv4.ip_forward=1; done
    ip -n pz-ra route add default via 100.64.1.1
    ip -n pz-rb route add default via 100.64.2.1
    ip -n pz-a route add default via 192.168.1.1
    ip -n pz-b route add default via 192.168.2.1
    # Endpoint-independent ("full cone") NAT, as on many home routers. Plain
    # MASQUERADE alone can pin a conflicting conntrack entry during hole punching.
    ip netns exec pz-ra iptables -t nat -A POSTROUTING -o ia -j MASQUERADE
    ip netns exec pz-rb iptables -t nat -A POSTROUTING -o ib -j MASQUERADE
    ip netns exec pz-ra iptables -t nat -A PREROUTING -i ia -p udp -j DNAT --to-destination 192.168.1.10
    ip netns exec pz-rb iptables -t nat -A PREROUTING -i ib -p udp -j DNAT --to-destination 192.168.2.10
    ip netns exec pz-i turnserver --stun-only --listening-ip=100.64.1.1 --listening-ip=100.64.2.1 \
      --listening-port=3478 --no-cli --log-file=stdout >"$work/stun.log" 2>&1 &
    ;;
  *) die "unknown scenario $SCENARIO" ;;
esac

expect=transfer
ice=$(json_field "$DIST/build-info.json" ice_servers)
[ "$SCENARIO" = lan-no-mdns ] && expect=fail
[ "$SCENARIO" = nat ] && [ "${ice:-0}" = 0 ] && expect=fail
delay=0
[ "$SCENARIO" = lan-slow ] && delay=75

if [ -z "$FILE" ]; then FILE="$work/payload.bin"; head -c 3000000 /dev/urandom >"$FILE"; fi
mkdir "$work/x"
for n in pz-a pz-b; do
  ip netns exec "$n" python3 -m http.server 8765 --bind 127.0.0.1 --directory "$DIST" >/dev/null 2>&1 &
done
sleep 1

echo "scenario $SCENARIO, ICE servers in build: ${ice:-0}, expecting: $expect"
export EXPECT=$expect HANDOFF_DELAY_S=$delay
ip netns exec pz-a node "$ROOT/scripts/e2e/peer.js" sender http://localhost:8765/ "$work/x" "$FILE" &
spid=$!
rc=0
ip netns exec pz-b node "$ROOT/scripts/e2e/peer.js" receiver http://localhost:8765/ "$work/x" "$FILE" || rc=1
wait "$spid" || rc=1
[ "$rc" = 0 ] && echo "PASS $SCENARIO" || echo "FAIL $SCENARIO"
exit "$rc"
