#!/usr/bin/env bash
# End-to-end checks: compile testdata/lab for every node, apply it with
# wlnet in a fresh lab, and check transport, identity layer, namespaced
# workloads and policy.
#
# Usage: lab/e2e.sh [routed|wireguard|byo ...]  (default: all three; byo is
#   wireguard over an existing link, wg0, set up as an operator would)
#   KEEP=1 lab/e2e.sh wireguard                 leave the lab up afterwards
#   E2E_JUNIT=e2e.xml lab/e2e.sh                also write a JUnit report (a suite
#                                               per transport, a case per check)
#
# Needs a subordinate uid/gid range (/etc/subuid, /etc/subgid), or root:
# workloads run as real non-root users. As root with a Docker daemon, db's
# namespace is adopted from a real holder container (netns_from) and the
# adoption checks run; otherwise they are skipped and db's namespace is
# created. Exit status 0 if every check passed.

set -euo pipefail

# shellcheck source=lab/lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

# Icmp6InEchos inside a node.
inechos() { lab exec "$1" -- awk '$1 == "Icmp6InEchos" { print $2 }' /proc/net/snmp6; }

TMP=""
cleanup() {
  if [[ ${KEEP:-0} != 1 ]]; then
    [[ ${DOCKER_LAB:-0} == 1 ]] && docker_down
    [[ -n $TMP ]] && pause_down "$TMP"
    lab down >/dev/null 2>&1 || true
    [[ -n $TMP ]] && rm -rf "$TMP"
  else
    echo "KEEP=1: lab left up, files in $TMP (lab.sh down when done)"
  fi
}

run_transport() {
  local mode="$1" n facts
  SUITE="$mode"
  echo "== transport: $mode"
  overlay_lab_up "$mode" "$TMP" || { fail "lab setup ($mode)"; return; }
  facts="$FACTS"

  local hosts="$TMP/$mode/n1/etc/wlnet/hosts"
  addr_of() { awk -v n="$1.wln" '$2 == n { print $1 }' "$hosts"; }

  local -A name_of=()
  local addr name
  while read -r addr name; do name_of[$addr]="$name"; done < <(grep -v '^#' "$hosts")
  local targets=("${!name_of[@]}")

  local src t bad
  for src in "${NODES[@]}"; do
    bad=()
    for t in "${targets[@]}"; do
      lab exec "$src" -- ping -6 -c1 -W2 "$t" >/dev/null 2>&1 || bad+=("${name_of[$t]}")
    done
    if [[ ${#bad[@]} -eq 0 ]]; then pass "$src reaches all ${#targets[@]} overlay addresses"
    else fail "$src cannot reach: ${bad[*]}"; fi
  done

  # Names go in the lab's /etc/hosts, which every node shares. The routed
  # run has overlay.hosts off.
  if [[ $mode == routed ]]; then
    local blocks
    blocks="$(lab exec n1 -- grep -c '^# BEGIN wlnet' /etc/hosts || true)"
    [[ $blocks == 0 ]] && pass "names: not in /etc/hosts with overlay.hosts off" ||
      fail "names: /etc/hosts with overlay.hosts off: ${blocks:-unreadable} block(s)"
  elif [[ $(lab exec n2 -- ip netns exec wln-n2.api getent -s files ahosts web.wln | awk 'NR == 1 { print $1 }') == "$(addr_of web)" ]]; then
    pass "names: web.wln resolves in api's namespace, from /etc/hosts"
  else
    fail "names: web.wln does not resolve in api's namespace"
  fi
  if [[ $mode == wireguard ]]; then
    # Turning overlay.hosts off on a node makes its apply up remove the
    # names; turning it on again puts them back.
    local off on
    sed '/^  hosts: true/d' "$TMP/decl-$mode.yml" >"$TMP/decl-$mode-nohosts.yml"
    overlay_compile "$TMP" "$mode" "$TMP/decl-$mode-nohosts.yml" "$FACTS" "$mode-nohosts" n1
    node_overlay "$TMP" n1 "$TMP/$mode-nohosts/n1" apply up >/dev/null 2>&1 || true
    off="$(lab exec n1 -- grep -c '^# BEGIN wlnet' /etc/hosts || true)"
    node_overlay "$TMP" n1 "$TMP/$mode/n1" apply up >/dev/null 2>&1 || true
    on="$(lab exec n1 -- grep -c '^# BEGIN wlnet' /etc/hosts || true)"
    [[ $off == 0 && $on == 1 ]] && pass "names: taken out of /etc/hosts when switched off, back when on" ||
      fail "names: blocks with the option off/on: $off/$on"
  fi

  for n in "${NODES[@]}"; do
    local node_addr routes
    node_addr="$(addr_of "$n")"
    routes="$(lab exec "$n" -- ip -6 route show proto 47)"
    # One per other node's /64, plus one per namespaced workload's address.
    if [[ $(grep -c '/64 ' <<<"$routes") -eq $(( ${#NODES[@]} - 1 )) ]] &&
       ! grep -qv "src $node_addr" <<<"$routes"; then
      pass "$n: $(( ${#NODES[@]} - 1 )) routes to other nodes, all proto 47 with src $node_addr"
    else
      fail "$n routes:"$'\n'"$routes"
    fi
  done

  local tl=wlnwg; [[ $mode == byo ]] && tl=wg0
  if [[ $mode != routed ]]; then
    for n in "${NODES[@]}"; do
      if lab exec "$n" -- wg show "$tl" latest-handshakes | awk '$2 == 0 { z = 1 } END { exit z }'; then
        pass "$n: handshake with every peer"
      else
        fail "$n: peer without handshake"
      fi
    done
    local mtu payload far
    mtu="$(lab exec n1 -- ip -o link show "$tl" | grep -o 'mtu [0-9]*' | cut -d' ' -f2)"
    payload=$(( mtu - 40 - 8 ))   # IPv6 header, ICMPv6 header
    far="$(addr_of n3)"
    if lab exec n1 -- ping -6 -c1 -W2 -M "do" -s "$payload" "$far" >/dev/null 2>&1 &&
       ! lab exec n1 -- ping -6 -c1 -W2 -M "do" -s $(( payload + 1 )) "$far" >/dev/null 2>&1; then
      pass "MTU $mtu exact: $payload-byte ping passes, $(( payload + 1 )) refused"
    else
      fail "MTU $mtu not exact on n1 -> n3"
    fi
    # Fragmented ICMPv6 from the node's address leaves too.
    if lab exec n1 -- ping -6 -c1 -W2 -s $(( mtu * 2 )) "$far" >/dev/null 2>&1; then
      pass "a fragmented ping from n1's address reaches n3"
    else
      fail "a fragmented ping from n1's address does not reach n3"
    fi
  else
    # Path MTU discovery through the underlay's router: its link to n3's
    # segment shrinks to 1400. Its Packet Too Big comes from an address
    # outside the overlay to an overlay destination, and must still reach n1,
    # which then caches the smaller path MTU.
    local far u3 rdev before pmtu
    far="$(addr_of n3)"
    u3="$(lab exec n3 -- ip -6 -br addr show dev eth0 scope global | awk '{ sub("/.*", "", $3); print $3 }')"
    rdev="$(lab exec router -- ip -6 route get "$u3" | grep -o 'dev [^ ]*' | cut -d' ' -f2)"
    lab exec router -- ip link set "$rdev" mtu 1400
    before="$(counter n1 entry_drops)"
    lab exec n1 -- ping -6 -c1 -W2 -M "do" -s 1452 "$far" >/dev/null 2>&1 || true
    pmtu="$(lab exec n1 -- ip -6 route get "$far" | grep -o 'mtu [0-9]*' | cut -d' ' -f2 || true)"
    lab exec router -- ip link set "$rdev" mtu 1500
    if [[ $pmtu == 1400 && $(counter n1 entry_drops) == "$before" ]]; then
      pass "path MTU: the underlay router's Packet Too Big reaches n1, which caches 1400 towards n3"
    else
      fail "path MTU: n1's cached MTU towards n3 is ${pmtu:-none} (want 1400); entry_drops $before -> $(counter n1 entry_drops)"
    fi
  fi

  # web (uid 1001) and app (uid 1002) run on n1, see testdata/lab/facts.yml.
  local web app n2 got before
  web="$(addr_of web)"; app="$(addr_of app)"; n2="$(addr_of n2)"

  got="$(lab exec n1 -- ip -6 route get "$n2" uid 1001 | grep -o 'src [^ ]*' | cut -d' ' -f2)"
  if [[ $got == "$web" ]] && as_wl n1 1001 ping -6 -c1 -W2 "$n2" >/dev/null 2>&1; then
    pass "web's user, unbound: leaves with web's address and gets replies"
  else
    fail "web's user, unbound: source $got (want $web)"
  fi

  if as_wl n1 1001 ping -6 -c1 -W2 -I "$web" "$n2" >/dev/null 2>&1; then
    pass "web's user may use web's address"
  else
    fail "web's user cannot use web's address"
  fi

  before="$(egress_counter n1)"
  if ! as_wl n1 1002 ping -6 -c1 -W2 -I "$web" "$n2" >/dev/null 2>&1 &&
     [[ $(egress_counter n1) -gt $before ]]; then
    pass "app's user using web's address: dropped (egress_drops)"
  else
    fail "app's user could use web's address"
  fi

  # On the same node it is rewritten to its own: policy is flushed, since
  # app -> app is no flow.
  lab exec n1 -- nft flush chain inet wlnet policy_in
  got="$(as_wl n1 1002 python3 -c "$FREEBIND_RECV_PY" "$app" & sleep 0.5
         as_wl n1 1002 python3 -c "$FREEBIND_SEND_PY" "$web" "$app"; wait)"
  # A connected client (a resolver's way) gets its answer from a UDP server
  # bound to its address, not from [::] without IPV6_PKTINFO.
  local answer
  answer="$(as_wl n1 1002 python3 -c "$UDP_ECHO_PY" "$app" 9300 & sleep 0.5
            as_wl n1 1001 python3 -c "$UDP_ASK_PY" "$app" 9300; wait)"
  overlay_apply "$TMP" "$mode" n1 >/dev/null
  if [[ $got == "$app" ]]; then
    pass "same node: app's user sending from web's address arrives from app's (SNAT on lo by socket owner)"
  else
    fail "same node: app's user sending from web's address arrived as '${got:-nothing}'"
  fi
  if [[ $answer == "answered from $app" ]]; then
    pass "same node: a connected UDP client is answered by a server bound to its address"
  else
    fail "same node: connected UDP client to a server bound to app's address: ${answer:-nothing}"
  fi

  # Forged packets straight to n1's underlay interface, from the lab router
  # standing in for a neighbour on the provider network.
  local n1u6 n1sub n2sub
  n1u6="$(awk -F': ' '/^  n1:/ { f = 1 } f && /underlay6:/ { sub(/\/.*/, "", $2); print $2; exit }' "$facts")"
  n1sub="${web%:*:*:*:*}"; n2sub="${n2%::1}"
  lab exec router -- ip -6 route replace "$n1sub::/64" via "$n1u6"
  forge() {   # forge <source> : one echo request to n1's address; prints delivered|dropped
    lab exec router -- ip -6 addr add "$1/128" dev lo nodad 2>/dev/null || true
    local e0 e1; e0="$(inechos n1)"
    lab exec router -- ping -6 -c1 -W1 -I "$1" "$(addr_of n1)" >/dev/null 2>&1 || true
    e1="$(inechos n1)"
    [[ $e1 -gt $e0 ]] && echo delivered || echo dropped
  }
  if [[ $mode != routed ]]; then
    [[ $(forge "$n2sub::f00") == dropped ]] &&
      pass "forged source of n2's /64 via eth0: dropped" ||
      fail "forged source of n2's /64 via eth0: delivered"
  else
    [[ $(forge "$n1sub::f00") == dropped ]] &&
      pass "forged source of n1's own /64 via eth0: dropped" ||
      fail "forged source of n1's own /64 via eth0: delivered"
    [[ $(forge "$n2sub::f00") == delivered ]] &&
      pass "forged source of n2's /64 via eth0: delivered (routed mode's documented limit)" ||
      fail "forged source of n2's /64 via eth0: unexpectedly dropped (did the limit change?)"
  fi

  # Internet egress is the host's: a workload's per-user table has no route
  # outside the overlay prefix, so the main table decides.
  local outside="fd00:b::1" src
  src="$(lab exec n1 -- ip -6 route get "$outside" uid 1001 | grep -o 'src [^ ]*' | cut -d' ' -f2)"
  if [[ $src == "${n1u6}" ]] && as_wl n1 1001 ping -6 -c1 -W2 "$outside" >/dev/null 2>&1; then
    pass "web's user reaches a non-overlay address through the host's routing, from the node's address"
  else
    fail "web's user to a non-overlay address: source $src (want $n1u6), or no reply"
  fi

  local api ns="wln-n2.api" n1a got
  api="$(addr_of api)"; n1a="$(addr_of n1)"
  inns() { lab exec n2 -- ip netns exec "$ns" "$@"; }

  got="$(inns ip -6 route get "$n1a" | grep -o 'src [^ ]*' | cut -d' ' -f2)"
  if [[ $got == "$api" ]] && inns ping -6 -c1 -W2 "$n1a" >/dev/null 2>&1; then
    pass "api's namespace: unbound traffic leaves with api's address and gets replies"
  else
    fail "api's namespace: source $got (want $api), or no reply"
  fi
  if [[ -z $(inns ip -6 route show default) ]] && ! inns ping -6 -c1 -W1 "$outside" >/dev/null 2>&1; then
    pass "api's namespace: only the overlay is routed via wln0, no default route"
  else
    fail "api's namespace: unexpected default route: $(inns ip -6 route show default)"
  fi

  before="$(counter n2 spoof_drops)"
  inns ip -6 addr add "${api%:*:*:*:*}::bad/128" dev wln0 nodad
  if ! inns ping -6 -c1 -W2 -I "${api%:*:*:*:*}::bad" "$n1a" >/dev/null 2>&1 &&
     [[ $(counter n2 spoof_drops) -gt $before ]]; then
    pass "api's veth: a foreign source address is dropped (spoof_drops)"
  else
    fail "api's veth: a foreign source address got through"
  fi

  # The veth carries only the overlay. A host service on [::] must not be
  # reachable through fe80::1 (policy never sees that traffic), nor the
  # node's other addresses through a default route the namespace's root adds.
  local ul2 cl='
import socket, sys
s = socket.socket(socket.AF_INET6); s.settimeout(2)
try:
    s.connect((sys.argv[1], int(sys.argv[2]), 0, socket.if_nametoindex("wln0") if sys.argv[1].startswith("fe80") else 0)); print("connected")
except OSError as e: print(e)'
  ul2="$(lab exec n2 -- ip -6 -br addr show dev eth0 scope global | awk '{ sub("/.*", "", $3); print $3 }')"
  lab exec n2 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/hostsvc.pid" \
    python3 -c 'import socket; s = socket.socket(socket.AF_INET6); s.bind(("::", 2222)); s.listen(8)
while True: s.accept()[0].close()' >/dev/null 2>&1 &
  wait_listen n2 0 tcp 2222
  before="$(counter n2 outside_drops)"
  local via_ll via_route
  via_ll="$(inns python3 -c "$cl" fe80::1 2222)"
  inns ip -6 route add default via fe80::1 dev wln0 src "$api"
  via_route="$(inns python3 -c "$cl" "$ul2" 2222)"
  inns ip -6 route del default
  kill "$(<"$TMP/hostsvc.pid")" 2>/dev/null || true
  if [[ $via_ll != connected && $via_route != connected && $(counter n2 outside_drops) -gt $before ]]; then
    pass "api's veth carries only the overlay: no host service through fe80::1, no node address through a default route (outside_drops)"
  else
    fail "api reached the host outside the overlay: through fe80::1 $via_ll, through a default route $via_route"
  fi

  # Re-applying must not disturb traffic in either direction, and a peer's
  # WireGuard session must survive it. The ping binds api's address because
  # the foreign one added above is still there when it starts, and would be
  # chosen and dropped.
  local out="$TMP/$mode/n2" log="$TMP/reapply-ping.log" log2="$TMP/reapply-ping-in.log"
  lab exec n2 -- ip netns exec "$ns" ping -6 -c 30 -i 0.05 -W1 -I "$api" "$n1a" >"$log" 2>&1 &
  local pinger=$!
  lab exec n1 -- ping -6 -c 30 -i 0.05 -W1 "$api" >"$log2" 2>&1 &
  local pinger2=$!
  sleep 0.3
  node_overlay "$TMP" n2 "$out" apply up
  wait "$pinger" || true
  wait "$pinger2" || true
  if grep -q ' 0% packet loss' "$log" && grep -q ' 0% packet loss' "$log2" &&
     [[ $(inns ip -6 -o addr show dev wln0 scope global | awk '{ print $4 }' | tr '\n' ' ') == "$api/128 " ]]; then
    pass "re-applying during traffic: no packet lost either way; foreign address removed, api's kept"
  else
    fail "re-applying during traffic: out $(grep -o '[0-9.]*% packet loss' "$log"), in $(grep -o '[0-9.]*% packet loss' "$log2"); addresses: $(inns ip -6 -o addr show dev wln0 scope global | awk '{ print $4 }' | tr '\n' ' ')"
  fi

  # The lab's nodes share /run/netns, so this also checks that another node's
  # namespaces are left alone.
  lab exec n2 -- ip netns add wln-n2.gone
  lab exec n2 -- ip netns add wln-n1.keep
  node_overlay "$TMP" n2 "$out" apply up
  if ! lab exec n2 -- test -e /run/netns/wln-n2.gone &&
     lab exec n2 -- test -e /run/netns/wln-n1.keep && lab exec n2 -- test -e "/run/netns/$ns"; then
    pass "stale namespace of n2 removed; another node's and the planned one kept"
  else
    fail "stale namespace handling"
  fi
  lab exec n2 -- ip netns del wln-n1.keep

  # A service restart (down, then up) must not orphan a running workload.
  # down keeps the name of a namespace a process is in, with a notice, and
  # up wires the same namespace again.
  lab exec n2 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/inapi.pid" \
    ip netns exec "$ns" sleep 120 >/dev/null 2>&1 &
  for _ in $(seq 20); do [[ -s $TMP/inapi.pid ]] && break; sleep 0.1; done
  node_overlay "$TMP" n2 "$out" apply down 2>"$TMP/down.err"
  local kept=no restarted=no
  lab exec n2 -- test -e "/run/netns/$ns" && grep -q "namespace $ns kept" "$TMP/down.err" && kept=yes
  node_overlay "$TMP" n2 "$out" apply up
  lab exec n2 -- nsenter -t "$(<"$TMP/inapi.pid")" -n ping -6 -c1 -W2 "$n1a" >/dev/null 2>&1 && restarted=yes
  kill "$(<"$TMP/inapi.pid")" 2>/dev/null || true
  if [[ $kept == yes && $restarted == yes ]]; then
    pass "down then up (a service restart): api's namespace, a process in it, kept by down and wired again by up"
  else
    fail "down then up: name kept $kept ($(cat "$TMP/down.err")); the process in api's namespace reaches n1: $restarted"
  fi

  lab exec n2 -- sysctl -qw net.ipv6.conf.all.forwarding=0
  if ! node_overlay "$TMP" n2 "$out" apply up 2>"$TMP/fwd.err" &&
     grep -q 'need IPv6 forwarding' "$TMP/fwd.err" &&
     [[ $(lab exec n2 -- cat /proc/sys/net/ipv6/conf/all/forwarding) == 0 ]]; then
    pass "IPv6 forwarding off: apply refuses with the reason and leaves the setting alone"
  else
    fail "IPv6 forwarding off: apply did not refuse cleanly"
  fi
  lab exec n2 -- sysctl -qw net.ipv6.conf.all.forwarding=1

  # Listeners run as their workload: its uid, or in its namespace.
  local cache agent2 agent3
  cache="$(addr_of cache)"; agent2="$(addr_of agent.n2)"; agent3="$(addr_of agent.n3)"
  probe_listen "$TMP/l-web.pid"    n1 1001      tcp "$web"   8080
  probe_listen "$TMP/l-app.pid"    n1 1002      tcp "$app"   3000
  probe_listen "$TMP/l-api.pid"    n2 "ns:$ns"  tcp "$api"   8000
  probe_listen "$TMP/l-cache.pid"  n3 1003      tcp "$cache" 6379
  probe_listen "$TMP/l-cacheu.pid" n3 1003      udp "$cache" 9121
  wait_listen n1 1001 tcp 8080; wait_listen n1 1002 tcp 3000; wait_listen n2 "ns:$ns" tcp 8000
  probe_listen "$TMP/l-agent2.pid" n2 "ns:wln-n2.agent" tcp "$agent2" 9100
  probe_listen "$TMP/l-agent3.pid" n3 "ns:wln-n3.agent" tcp "$agent3" 9100
  wait_listen n3 1003 tcp 6379; wait_listen n3 1003 udp 9121
  wait_listen n2 ns:wln-n2.agent tcp 9100; wait_listen n3 ns:wln-n3.agent tcp 9100

  # app is declared with source: bound, so the probe binds app's address as
  # the application would.
  local desc node who proto dst port want got src ok_n=0 wrong=()
  while read -r desc node who proto dst port want; do
    src=""; [[ $who == 1002 ]] && src="$app"
    if probe "$node" "$who" "$proto" "${!dst}" "$port" "$src"; then got=allow; else got=deny; fi
    if [[ $got == "$want" ]]; then ok_n=$((ok_n + 1)); else wrong+=("$desc: $got, want $want"); fi
  done <<EOF
web->app:http(same-node) n1 1001 tcp app 3000 allow
web->api:http(ns) n1 1001 tcp api 8000 allow
app->cache:redis n1 1002 tcp cache 6379 allow
app->cache:metrics(udp) n1 1002 udp cache 9121 allow
api->cache:redis(from-ns) n2 ns:$ns tcp cache 6379 allow
web->cache:redis n1 1001 tcp cache 6379 deny
web->cache:metrics(udp) n1 1001 udp cache 9121 deny
app->web:http(same-node) n1 1002 tcp web 8080 deny
api->app:http(from-ns) n2 ns:$ns tcp app 3000 deny
cache->api:http n3 1003 tcp api 8000 deny
root@n1->cache:redis n1 root tcp cache 6379 deny
cache->agent.n2:scrape(multi-node) n3 1003 tcp agent2 9100 allow
cache->agent.n3:scrape(multi-node,same-node) n3 1003 tcp agent3 9100 allow
web->agent.n2:scrape n1 1001 tcp agent2 9100 deny
agent.n2->cache:redis(from-ns) n2 ns:wln-n2.agent tcp cache 6379 deny
EOF
  if [[ ${#wrong[@]} -eq 0 ]]; then
    pass "policy: all $ok_n flow checks as declared (7 allowed, 8 denied; tcp, udp, same-node, namespaces, multi-node)"
  else
    fail "policy: ${wrong[*]}"
  fi

  # wlnet check with every server up: nothing to report on n1 and n3. The
  # lab's nodes share the host's systemd, so networkd warnings are ignored.
  local out1 out3 warns
  out1="$(node_check n1 || true)"; out3="$(node_check n3 || true)"
  warns="$(grep WARN <<<"$out1"$'\n'"$out3" | grep -v 'WARN  systemd-networkd:' || true)"
  if [[ -z $warns ]] &&
     grep -q 'web:http (tcp 8080): listening' <<<"$out1" &&
     grep -q 'cache:metrics (udp 9121): listening' <<<"$out3" && grep -q 'agent.n3:scrape (tcp 9100): listening' <<<"$out3"; then
    pass "wlnet check: n1 and n3 healthy (ruleset, peers, listeners by owner, namespaces, no other firewall)"
  else
    fail "wlnet check on a healthy node: $(tr '\n' ' ' <<<"$warns")"
  fi

  # With n1's sender-side policy gone, n3 must still refuse on its own.
  lab exec n1 -- nft flush chain inet wlnet policy_out
  before="$(counter n3 policy_denied)"
  if ! probe n1 1001 tcp "$cache" 6379 && [[ $(counter n3 policy_denied) -gt $before ]]; then
    pass "policy: without the sender's check, the receiver still denies (policy_denied on n3)"
  else
    fail "policy: the receiver let an undeclared flow in"
  fi

  local variant
  for variant in log off; do
    sed -E "s/^  n3: \{ index: 3 \}/  n3: { index: 3, policy: $variant }/" "$TMP/decl-$mode.yml" >"$TMP/decl-$mode-$variant.yml"
    overlay_compile "$TMP" "$mode" "$TMP/decl-$mode-$variant.yml" "$FACTS" "$mode-$variant" n3
    overlay_apply "$TMP" "$mode-$variant" n3 >/dev/null
  done 2>/dev/null
  overlay_apply "$TMP" "$mode-log" n3 >/dev/null
  before="$(counter n3 policy_denied)"
  if probe n1 1001 tcp "$cache" 6379 && [[ $(counter n3 policy_denied) -gt $before ]]; then
    pass "policy mode log: an undeclared flow passes and is counted"
  else
    fail "policy mode log"
  fi
  overlay_apply "$TMP" "$mode-off" n3 >/dev/null
  if probe n1 1001 tcp "$cache" 6379 && ! lab exec n3 -- nft list chain inet wlnet policy_in >/dev/null 2>&1; then
    pass "policy mode off: no policy chains, identity layer only"
  else
    fail "policy mode off"
  fi
  overlay_apply "$TMP" "$mode" n1 n3 >/dev/null

  # Tampering: a flushed table keeps the table but loses every rule. check
  # reports it, and apply up restores the filter with the counters kept.
  # A frame injected on lo is dropped by the identity filter's lo rule.
  inject_lo() {
    lab exec n1 -- python3 -c "$PACKET_PY" lo "$app" "$web" 9121 flushcheck 00:00:00:00:00:00 >/dev/null 2>&1
    sleep 0.3
  }
  local drops
  inject_lo
  drops="$(counter n1 spoof_drops)"
  lab exec n1 -- nft flush table inet wlnet
  if grep -q 'WARN  ruleset: the tables differ from what apply loaded' <<<"$(node_check n1 || true)"; then
    pass "wlnet check: a flushed table is reported"
  else
    fail "wlnet check missed a flushed table"
  fi
  overlay_apply "$TMP" "$mode" n1 >/dev/null
  if [[ $(counter n1 spoof_drops) -ge $drops && $drops -gt 0 ]] && inject_lo &&
     [[ $(counter n1 spoof_drops) -gt $drops ]]; then
    pass "flushed table: apply up restores the identity filter, counters carried over ($drops+)"
  else
    fail "flushed table: not restored (spoof_drops $drops -> $(counter n1 spoof_drops))"
  fi

  # Tampering without touching a rule: one set element in each table gives
  # app's address to another uid. check reports it, and apply up removes it.
  lab exec n1 -- nft add element inet wlnet addr_owner "{ $app . 1005 }"
  lab exec n1 -- nft add element netdev wlnet addr_owner \
    "{ $(python3 -c 'import ipaddress, sys; print(hex(int(ipaddress.IPv6Address(sys.argv[1]))))' "$app") . 1005 }"
  if as_wl n1 1005 ping -6 -c1 -W2 -I "$app" "$n2" >/dev/null 2>&1 &&
     grep -q 'WARN  ruleset: the tables differ from what apply loaded' <<<"$(node_check n1 || true)"; then
    pass "wlnet check: a policy changed by one set element (no rule touched) is reported"
  else
    fail "wlnet check missed an added set element"
  fi
  overlay_apply "$TMP" "$mode" n1 >/dev/null
  if ! as_wl n1 1005 ping -6 -c1 -W2 -I "$app" "$n2" >/dev/null 2>&1 &&
     grep -q 'ok    ruleset: as loaded by apply' <<<"$(node_check n1 || true)"; then
    pass "added set element: apply up takes it back"
  else
    fail "added set element: still in effect after apply up"
  fi

  # A stock nftables.service restart runs "flush ruleset", deleting the
  # overlay's table with everything else. The watcher puts it back, and also
  # restores a table that was only flushed.
  local wpid
  lab exec n1 -- setsid sh -c 'echo $$ >"$1"; shift; exec "$@"' sh "$TMP/watch-n1.pid" \
    "$TMP/wlnet" watch -d "$TMP/$mode/n1/etc/wlnet" -state "$TMP/state/n1" >"$TMP/watch-n1.log" 2>&1 &
  wpid=$!
  sleep 2
  local how restored
  for how in "flush ruleset" "flush table inet wlnet"; do
    lab exec n1 -- nft "$how"
    restored=no
    for _ in $(seq 40); do
      sleep 0.25
      if grep -q 'ok    ruleset: as loaded by apply' <<<"$(node_check n1 || true)"; then restored=yes; break; fi
    done
    if [[ $restored == yes ]] && ! as_wl n1 1002 ping -6 -c1 -W2 -I "$web" "$n2" >/dev/null 2>&1; then
      pass "watch: after nft $how, the overlay's table is back within seconds (anti-spoofing working)"
    else
      fail "watch: after nft $how, table not restored; log: $(tr '\n' ' ' <"$TMP/watch-n1.log")"
    fi
  done

  # The watcher retries a failed apply up. A route wlnet did not add in
  # web's per-user table makes apply up skip web's rule and fail. Once the
  # route is gone, the watcher alone brings web's rule back.
  local wtable="4700" retried=no
  lab exec n1 -- ip -6 route add fd00:dead::/64 dev lo table "$wtable"
  node_overlay "$TMP" n1 "$TMP/$mode/n1" apply up 2>"$TMP/fail-up.err" && retried=no-failure
  lab exec n1 -- ip -6 route del fd00:dead::/64 dev lo table "$wtable"
  if [[ $retried == no ]]; then
    for _ in $(seq 60); do   # the rule back, and the watcher done (its notice comes after)
      sleep 0.25
      lab exec n1 -- ip -6 rule show | grep -q "lookup $wtable" && grep -q 'apply up complete again' "$TMP/watch-n1.log" &&
        { retried=yes; break; }
    done
  fi
  if [[ $retried == yes ]] && grep -q "workload web: routing table $wtable" "$TMP/fail-up.err" &&
     grep -q 'apply up complete again' "$TMP/watch-n1.log"; then
    pass "watch: a failed apply up (a table another tool holds) is retried; web's rule is back once it is free"
  else
    fail "watch: failed apply not retried ($retried); apply: $(cat "$TMP/fail-up.err"); log: $(tr '\n' ' ' <"$TMP/watch-n1.log")"
  fi
  kill -- "-$(<"$TMP/watch-n1.pid")" 2>/dev/null || true
  wait "$wpid" 2>/dev/null || true

  # A ruleset that does not load fails closed. If the loaded table is intact
  # (nft -f is atomic) nothing changes. If it is gone, the node leaves the
  # overlay rather than stay on it unprotected, and rejoins once the filter
  # loads again.
  local broken="$TMP/broken-n1"
  cp -r "$TMP/$mode/n1" "$broken"
  echo "this is not nftables" >>"$broken/etc/wlnet/wlnet.nft"
  if ! node_overlay "$TMP" n1 "$broken" apply up 2>"$TMP/broken.err" &&
     grep -q 'the previous one, intact, stays in force' "$TMP/broken.err" &&
     [[ -n $(lab exec n1 -- ip -6 addr show dev wln0 scope global) ]]; then
    pass "a ruleset that does not load, table intact: the previous filter stays, nothing withdrawn"
  else
    fail "broken ruleset, intact table: $(cat "$TMP/broken.err")"
  fi
  lab exec n1 -- nft flush ruleset
  if ! node_overlay "$TMP" n1 "$broken" apply up 2>"$TMP/broken.err" &&
     grep -q 'withdrew this node from the overlay' "$TMP/broken.err" &&
     [[ -z $(lab exec n1 -- ip -6 addr show dev wln0 scope global) ]] &&
     [[ -z $(lab exec n1 -- ip -6 route show proto 47) ]] &&
     ! lab exec n2 -- ping -6 -c1 -W1 "$web" >/dev/null 2>&1; then
    pass "a ruleset that does not load, table gone: n1 leaves the overlay (fail closed), with the reason"
  else
    fail "broken ruleset, table gone: addresses $(lab exec n1 -- ip -6 -br addr show dev wln0); $(cat "$TMP/broken.err")"
  fi
  overlay_apply "$TMP" "$mode" n1 >/dev/null
  if lab exec n2 -- ping -6 -c1 -W2 "$web" >/dev/null 2>&1 &&
     grep -q 'ok    ruleset: as loaded by apply' <<<"$(node_check n1 || true)"; then
    pass "fail closed: with a ruleset that loads, n1 rejoins"
  else
    fail "fail closed: n1 did not rejoin"
  fi
  rm -rf "$broken"

  # Another firewall on a hook wlnet uses is noted if it can drop (here a
  # rule for an unrelated port), not if it only accepts.
  lab exec n2 -- nft -f - <<<$'table inet other {\n chain input { type filter hook input priority 0; policy accept; tcp dport 9 drop; }\n}\ntable inet quiet {\n chain input { type filter hook input priority 0; policy accept; accept; }\n}'
  out1="$(node_check n2 || true)"
  if grep -q 'note  other firewall: table inet other (input on input: drop or reject rules)' <<<"$out1" &&
     ! grep -q 'inet quiet' <<<"$out1"; then
    pass "wlnet check: another firewall that can drop is noted, an accept-only one is not"
  else
    fail "wlnet check, other firewalls: $(grep firewall <<<"$out1" | tr '\n' ' ')"
  fi
  lab exec n2 -- nft delete table inet other
  lab exec n2 -- nft delete table inet quiet

  # wlnet facts on n1 reports what the lab's facts declare.
  local found want k
  found="$(lab exec n1 -- "$TMP/wlnet" facts -d "$TMP/decl-$mode.yml" -n n1 \
    -key "$TMP/$mode/n1/etc/wlnet/wireguard.key" 2>&1)"
  want=(underlay interface underlay6 gateway6)
  [[ $mode != routed ]] && want+=(wireguard_public_key)
  wrong=()
  if [[ $mode == byo ]]; then
    # An existing link: its key and MTU, no underlay.
    want=(link_mtu wireguard_public_key "no underlay fields")
    grep -qE '^    (underlay|interface|mtu|underlay6|gateway6):' <<<"$found" && wrong+=("underlay fields present")
    grep -qx "    link_mtu: $(lab exec n1 -- ip -o link show wg0 | sed -E 's/.* mtu ([0-9]+) .*/\1/')" <<<"$found" || wrong+=(link_mtu)
    grep -qx "    wireguard_public_key: $(lab exec n1 -- wg show wg0 public-key)" <<<"$found" || wrong+=(wireguard_public_key)
  else
    for k in "${want[@]}"; do
      grep -qF "    $k: $(awk -v k="$k:" '/^  n1:/ { f = 1 } f && $1 == k { print $2; exit }' "$facts")" <<<"$found" ||
        wrong+=("$k")
    done
  fi
  if [[ ${#wrong[@]} -eq 0 ]]; then
    pass "wlnet facts on n1 matches $([[ $mode == byo ]] && echo "the link" || echo "the lab's facts") (${want[*]})"
  else
    fail "wlnet facts on n1: ${wrong[*]} wrong:"$'\n'"$found"
  fi

  local f
  for f in "$TMP"/l-*.pid; do
    if [[ -e $f ]]; then kill "$(<"$f")" 2>/dev/null || true; fi
    rm -f "$f"
  done

  listener_checks
  freebind_checks
  owned_checks

  if [[ ${DOCKER_LAB:-0} == 1 ]]; then docker_checks
  else skip "netns_from: adopting a real Docker container's namespace (needs root and a Docker daemon)"; fi
  if [[ $mode == byo ]]; then byo_checks; fi
}

# pod, a rootless Podman user's namespace (uid $POD_UID). wlnet creates it
# in the user namespace of the user's pause process (pause_up's stand-in),
# and creates it again when the pause process is replaced. The user joins it
# unprivileged, user namespace first, as rootless Podman's runtime does.
# Without a pause process, pod waits.
owned_checks() {
  local out="$TMP/$mode/n2" ns=wln-n2.pod pod pf
  pod="$(addr_of pod)"; pf="$(pause_pidfile "$TMP")"
  owned() {   # pod's namespace is in the current pause process's user namespace
    lab exec n2 -- python3 -c '
import fcntl, os, sys
u = os.fstat(fcntl.ioctl(os.open(sys.argv[1], os.O_RDONLY), 0xb701))   # NS_GET_USERNS
p = os.stat(sys.argv[2])
sys.exit(0 if (u.st_dev, u.st_ino) == (p.st_dev, p.st_ino) else 1)' "/run/netns/$ns" "/proc/$(<"$pf")/ns/user"
  }
  serves() {  # a server the user runs in pod's namespace answers web (a declared flow)
    lab exec n2 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/l-pod.pid" \
      setpriv --reuid "$POD_UID" --regid "$POD_UID" --clear-groups \
      nsenter -t "$(<"$pf")" -U --preserve-credentials --net="/run/wlnet/netns/$ns" \
      python3 -c "$PROBE_PY" listen tcp "$pod" 8080 >/dev/null 2>&1 &
    local ok=1
    wait_listen n2 "ns:$ns" tcp 8080 2>/dev/null && probe n1 1001 tcp "$pod" 8080 && ok=0
    kill "$(<"$TMP/l-pod.pid")" 2>/dev/null || true
    rm -f "$TMP/l-pod.pid"
    return "$ok"
  }

  if owned && serves; then
    pass "pod: its namespace in its user's Podman user namespace; the user joins it unprivileged, and serves web"
  else
    fail "pod: not in its user's Podman user namespace, or not serving"
  fi

  pause_up "$TMP"
  node_overlay "$TMP" n2 "$out" apply up
  if owned && serves; then
    pass "pod: the pause process recreated (podman system migrate, a reboot): apply up creates the namespace again in the new user namespace"
  else
    fail "pod: after the pause process was recreated, not in the new user namespace, or not serving"
  fi

  # The user can write anything to pause.pid. A bad value must only make
  # pod wait, never fail the node's apply. Tried: the user's own shell (in
  # the host's user namespace), and a path instead of a number.
  local shell bogus=ok
  lab exec n2 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/l-shell.pid" \
    setpriv --reuid "$POD_UID" --regid "$POD_UID" --clear-groups sleep 60 >/dev/null 2>&1 &
  for _ in $(seq 20); do [[ -s $TMP/l-shell.pid ]] && break; sleep 0.1; done
  shell="$(<"$TMP/l-shell.pid")"
  pause_down "$TMP"; mkdir -p "$(dirname "$pf")"
  for bad in "$shell" "../../$POD_UID/x"; do
    echo "$bad" >"$pf"
    if ! node_overlay "$TMP" n2 "$out" apply up 2>"$TMP/pod-bad.err" ||
       ! grep -q "waiting: pod" "$TMP/state/n2/incomplete" ||
       ! lab exec n1 -- ping -6 -c1 -W2 "$(addr_of api)" >/dev/null 2>&1; then
      bogus="pause.pid '$bad': $(cat "$TMP/pod-bad.err")"
    fi
  done
  kill "$shell" 2>/dev/null || true
  rm -f "$TMP/l-shell.pid"
  [[ $bogus == ok ]] && pass "pod: a pause.pid naming the user's own shell, or a path, makes pod wait; the rest of n2 is applied" ||
    fail "pod: $bogus"

  # With a process (a container) in pod's namespace, losing pause.pid (a
  # user without lingering logs out) leaves pod wired.
  pause_up "$TMP"
  node_overlay "$TMP" n2 "$out" apply up
  lab exec n2 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/l-inpod.pid" \
    ip netns exec "$ns" sleep 60 >/dev/null 2>&1 &
  for _ in $(seq 20); do [[ -s $TMP/l-inpod.pid ]] && break; sleep 0.1; done
  local pause; pause="$(<"$pf")"
  rm -f "$pf"
  node_overlay "$TMP" n2 "$out" apply up 2>"$TMP/pod-kept.err"
  echo "$pause" >"$pf"   # back, for pause_down to end it
  if grep -q "kept as it is: process" "$TMP/pod-kept.err" &&
     lab exec n1 -- ping -6 -c1 -W2 "$pod" >/dev/null 2>&1; then
    pass "pod: its pause.pid gone (logging out without lingering) while a container is in it: kept wired"
  else
    fail "pod: not kept with a process in it: $(cat "$TMP/pod-kept.err")"
  fi
  kill "$(<"$TMP/l-inpod.pid")" 2>/dev/null || true
  rm -f "$TMP/l-inpod.pid"

  pause_down "$TMP"
  node_overlay "$TMP" n2 "$out" apply up 2>"$TMP/pod-wait.err"
  local waits=no
  grep -q "pod: user dev has no Podman user namespace yet" "$TMP/pod-wait.err" &&
    grep -q "waiting: pod" "$TMP/state/n2/incomplete" &&
    grep -q "pod: user dev has no Podman user namespace" <<<"$(node_check n2 || true)" && waits=yes
  pause_up "$TMP"
  node_overlay "$TMP" n2 "$out" apply up
  if [[ $waits == yes ]] && owned && serves && [[ ! -e $TMP/state/n2/incomplete ]]; then
    pass "pod: without a pause process it waits (notice, recorded for the watcher, reported by check); wired once there is one"
  else
    fail "pod: waiting $waits ($(cat "$TMP/pod-wait.err")); wired again: $(owned && echo yes || echo no)"
  fi
}

# Identity binds sources, not listeners: another uid can listen on a stopped
# workload's address. It fails closed, since its replies leave from the
# wrong uid: dropped at egress for another node, on lo for the same one.
IMPOSTOR_PY='
import socket, sys
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(4); s.settimeout(6)
try:
    c, _ = s.accept(); c.settimeout(3); c.recv(64); c.sendall(b"impostor")
except OSError:
    pass
'
ASK_PY='
import socket, sys
s = socket.socket(socket.AF_INET6); s.settimeout(4); s.bind((sys.argv[3], 0))
try:
    s.connect((sys.argv[1], int(sys.argv[2]))); s.sendall(b"request"); print(s.recv(64).decode())
except OSError:
    print("refused")
'
node_check() { node_overlay "$TMP" "$1" "$TMP/$mode/$1" check; }

# UDP_ECHO_PY ADDR PORT: answer one datagram. UDP_ASK_PY DST PORT: query
# from a connected, unbound socket.
UDP_ECHO_PY='
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2]))); s.settimeout(5)
try:
    d, peer = s.recvfrom(64); s.sendto(d, peer)
except OSError:
    pass
'
UDP_ASK_PY='
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(3); s.connect((sys.argv[1], int(sys.argv[2])))
s.send(b"q")
try:
    s.recv(64); print("answered from", s.getpeername()[0])
except OSError:
    print("no answer")
'
# ROOT_LISTEN_PY tcp|udp ADDR PORT UID: create the socket as root, then
# serve as UID (tcp: accept one, answer pong; udp: answer once).
ROOT_LISTEN_PY='
import os, socket, sys
proto, addr, port, uid = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((addr, port))
if proto == "tcp":
    s.listen(4)
os.setgid(uid); os.setuid(uid); s.settimeout(10)
try:
    if proto == "tcp":
        c, _ = s.accept(); c.settimeout(3); c.recv(64); c.sendall(b"pong")
    else:
        d, peer = s.recvfrom(64); s.sendto(d, peer)
except OSError:
    pass
'
# LISTEN4_PY PORT: listen on 0.0.0.0 only.
LISTEN4_PY='
import socket, sys
s = socket.socket(socket.AF_INET); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1]))); s.listen(4); s.settimeout(10)
try:
    s.accept()
except OSError:
    pass
'

listener_checks() {
  local got before imp out1 srv
  as_wl n1 1005 python3 -c "$IMPOSTOR_PY" "$app" 3000 & imp=$!
  wait_listen n1 1005 tcp 3000
  if grep -q "WARN  app:http (tcp 3000): a listener owned by uid 1005, not app's" <<<"$(node_check n1 || true)"; then
    pass "wlnet check: a listener on a workload's address owned by another uid is reported"
  else
    fail "wlnet check missed the impostor's listener"
  fi
  before="$(counter n1 spoof_drops)"
  got="$(as_wl n1 1001 python3 -c "$ASK_PY" "$app" 3000 "$web")"
  wait "$imp" 2>/dev/null || true
  if [[ $got == refused && $(counter n1 spoof_drops) -gt $before ]]; then
    pass "a client on the same node never hears an impostor on a workload's address (its replies dropped on lo: spoof_drops)"
  else
    fail "same-node impostor: got '$got'"
  fi

  before="$(egress_counter n3)"
  as_wl n3 1005 python3 -c "$IMPOSTOR_PY" "$cache" 6379 & imp=$!
  wait_listen n3 1005 tcp 6379
  got="$(as_wl n1 1002 python3 -c "$ASK_PY" "$cache" 6379 "$app")"
  wait "$imp" 2>/dev/null || true
  if [[ $got == refused && $(egress_counter n3) -gt $before ]]; then
    pass "another node's client never reaches an impostor on a workload's address (its replies dropped: egress_drops)"
  else
    fail "cross-node impostor: client got '$got'"
  fi

  # Root creates the listening socket and the workload's uid serves (socket
  # activation, a root master with workers). Anti-spoofing sees the socket's
  # creator, so the SYN-ACK and every UDP reply leave as root and are
  # dropped. A documented limit, which check reports.
  local proto port want
  for proto in tcp udp; do
    port=6379 want="its SYN-ACKs leave as root and are dropped"
    [[ $proto == udp ]] && port=9121 want="its replies leave as root and are dropped"
    before="$(egress_counter n3)"
    lab exec n3 -- python3 -c "$ROOT_LISTEN_PY" "$proto" "$cache" "$port" 1003 & srv=$!
    wait_listen n3 1003 "$proto" "$port"
    out1="$(node_check n3 || true)"
    if as_wl n1 1002 python3 -c "$PROBE_PY" probe "$proto" "$cache" "$port" "$app"; then got=reached; else got=refused; fi
    kill "$srv" 2>/dev/null || true; wait "$srv" 2>/dev/null || true
    if [[ $got == refused && $(egress_counter n3) -gt $before ]] && grep -qF "$want" <<<"$out1"; then
      pass "documented limit: a $proto socket root created for cache cannot serve another node (egress_drops), and check says so"
    else
      fail "root-created $proto socket: client $got (did the documented limit change?); check: $(grep "($proto $port)" <<<"$out1")"
    fi
  done

  # A server on 0.0.0.0 gets no IPv6 traffic, a common misconfiguration.
  as_wl n1 1001 python3 -c "$LISTEN4_PY" 8080 & srv=$!
  wait_listen n1 1001 tcp 8080
  out1="$(node_check n1 || true)"
  kill "$srv" 2>/dev/null || true; wait "$srv" 2>/dev/null || true
  if grep -q 'WARN  web:http (tcp 8080): listening on IPv4 only; the overlay is IPv6' <<<"$out1"; then
    pass "wlnet check: a server listening on IPv4 only is reported"
  else
    fail "wlnet check, IPv4-only server: $(grep web:http <<<"$out1")"
  fi
}

# With IPV6_FREEBIND any uid can send from an address that is not local,
# no privilege needed: a namespaced workload's address, an unassigned one in
# the node's /64, or another node's workload's. Policy is flushed on both
# ends (as in log or off mode), so only the identity layer decides.
FREEBIND_SEND_PY='
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IPV6, 78, 1)   # IPV6_FREEBIND
try:
    s.bind((sys.argv[1], 0)); s.sendto(b"forged", (sys.argv[2], 9121))
except OSError:
    pass
'
FREEBIND_RECV_PY='
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind((sys.argv[1], 9121)); s.settimeout(3)
try:
    d, peer = s.recvfrom(64); print(peer[0])
except OSError:
    pass
'
freebind_checks() {
  local api src got before
  api="$(addr_of api)"
  lab exec n2 -- nft flush chain inet wlnet policy_out
  lab exec n3 -- nft flush chain inet wlnet policy_in
  for src in "$api" "${api%:*:*:*:*}::dead"; do
    before="$(egress_counter n2)"
    got="$(as_wl n3 1003 python3 -c "$FREEBIND_RECV_PY" "$cache" & sleep 0.5
           as_wl n2 1005 python3 -c "$FREEBIND_SEND_PY" "$src" "$cache"; wait)"
    if [[ -z $got && $(egress_counter n2) -gt $before ]]; then
      pass "another uid on n2 sending from $src (IPV6_FREEBIND, no policy): dropped on n2 (egress_drops)"
    else
      fail "forged source $src from n2: received on n3 as '$got'"
    fi
  done

  # Another node's workload's address. In routed mode nothing on the
  # receiver would stop it (the source is a peer's /64 arriving on the
  # underlay, as a forger's would), so the sending node must.
  lab exec n1 -- nft flush chain inet wlnet policy_in
  before="$(egress_counter n2)"
  got="$(as_wl n1 1001 python3 -c "$FREEBIND_RECV_PY" "$web" & sleep 0.5
         as_wl n2 1005 python3 -c "$FREEBIND_SEND_PY" "$cache" "$web"; wait)"
  if [[ -z $got && $(egress_counter n2) -gt $before ]]; then
    pass "another uid on n2 sending as cache, a workload on n3 (IPV6_FREEBIND, no policy): dropped on n2 (egress_drops)"
  else
    fail "n2 sending as n3's cache: received on n1 as '$got'"
  fi
  overlay_apply "$TMP" "$mode" n1 n2 n3 >/dev/null
}

# db's namespace is its holder container's: adopted, re-adopted after the
# holder restarts, left unwired while it is stopped.
docker_checks() {
  local out="$TMP/$mode/n2" db app web pid
  db="$(addr_of db)"; app="$(addr_of app)"; web="$(addr_of web)"
  apply_n2() { node_overlay "$TMP" n2 "$out" apply up; }
  adopted() {   # /run/netns/wln-n2.db is the holder's current namespace
    pid="$(docker inspect -f '{{.State.Pid}}' "$HOLDER" 2>/dev/null)" && [[ $pid != 0 ]] &&
      [[ $(lab exec n2 -- stat -L -c %i /run/netns/wln-n2.db 2>/dev/null) == "$(stat -L -c %i "/proc/$pid/ns/net")" ]]
  }
  reach_db() { lab exec n1 -- ping -6 -c1 -W2 "$db" >/dev/null 2>&1; }
  # db's server: an app container in the holder's namespace.
  db_app() {
    docker rm -f "$HOLDER-app" >/dev/null 2>&1 || true
    docker run -d --name "$HOLDER-app" --network "container:$HOLDER" "$LAB_IMAGE" \
      httpd -f -p "[::]:5432" >/dev/null
  }
  app_reaches_db() {   # as app's user (a declared flow), retried while the server starts
    for _ in $(seq 10); do probe n1 1002 tcp "$db" 5432 "$app" && return 0; sleep 0.3; done
    return 1
  }

  if adopted && reach_db; then
    pass "netns_from: db's holder container adopted, db reachable"
  else
    fail "netns_from: db's holder not adopted"
  fi

  db_app
  if app_reaches_db && ! probe n1 1001 tcp "$db" 5432 "$web"; then
    pass "an app container joined with --network container: serves db as declared (app allowed, web denied)"
  else
    fail "db's app container: not reached as declared"
  fi

  docker restart -t 0 "$HOLDER" >/dev/null
  apply_n2
  # One veth per namespace in n2's plan, so the old holder's is gone.
  local veths
  veths="$(python3 -c 'import json, sys; print(len(json.load(open(sys.argv[1]))["Namespaces"]))' "$out/etc/wlnet/plan.json")"
  if adopted && reach_db &&
     [[ $(lab exec n2 -- ip -o link show | grep -c ' wlnv') -eq $veths ]]; then
    pass "holder restarted: apply up moves db to its new namespace, the old veth gone"
  else
    fail "holder restarted: not re-adopted"
  fi
  docker restart -t 0 "$HOLDER-app" >/dev/null
  if app_reaches_db; then
    pass "app container restarted into the new namespace: reached again"
  else
    fail "app container after the holder's restart: unreachable"
  fi

  # The watcher re-adopts a restarted holder by itself. When names are
  # installed, they are first removed from the holder's hosts file
  # (rewritten in place, as Docker does), so finding them afterwards proves
  # the watcher's re-apply put them back.
  if [[ $mode != routed ]]; then
    local hp
    hp="$(docker inspect -f '{{.HostsPath}}' "$HOLDER")"
    grep -v -e '\.wln$' -e '^# .*wlnet' "$hp" >"$TMP/holder-hosts"
    cat "$TMP/holder-hosts" >"$hp"
    docker exec "$HOLDER-app" grep -q "	web\.wln$" /etc/hosts &&
      fail "names: still in the app container's /etc/hosts after taking them out"
  fi
  lab exec n2 -- setsid sh -c 'echo $$ >"$1"; shift; exec "$@"' sh "$TMP/watch.pid" \
    "$TMP/wlnet" watch -d "$out/etc/wlnet" -state "$TMP/state/n2" >"$TMP/watch.log" 2>&1 &
  sleep 1
  docker restart -t 0 "$HOLDER" >/dev/null
  for _ in $(seq 30); do adopted && break; sleep 0.3; done
  if adopted && reach_db; then
    pass "watch: a restarted holder is re-adopted without anyone running apply"
  else
    fail "watch: holder not re-adopted; log: $(tr '\n' ' ' <"$TMP/watch.log")"
  fi
  # Docker rewrites the holder's hosts file on start, and the re-apply puts
  # the names back for the app container joining it. The routed run has
  # overlay.hosts off, so there must be no block.
  if [[ $mode == routed ]]; then
    docker exec "$HOLDER-app" grep -q '^# BEGIN wlnet' /etc/hosts &&
      fail "names: a block in the holder's hosts file with overlay.hosts off" ||
      pass "names: none in the holder's hosts file with overlay.hosts off"
  else
    local named=no
    for _ in $(seq 20); do docker exec "$HOLDER-app" grep -q "	web\.wln$" /etc/hosts && { named=yes; break; }; sleep 0.3; done
    [[ $named == yes ]] && pass "names: back in the restarted holder's hosts file, read by the app container joining it" ||
      fail "names: not in the app container's /etc/hosts after the holder's restart"
  fi
  kill -- "-$(<"$TMP/watch.pid")" 2>/dev/null || true
  wait 2>/dev/null || true

  docker stop -t 0 "$HOLDER" >/dev/null
  if apply_n2 2>"$TMP/stopped.err" && grep -q "container $HOLDER is not running" "$TMP/stopped.err" &&
     ! lab exec n2 -- test -e /run/netns/wln-n2.db &&
     ! lab exec n2 -- ip -6 route show proto 47 | grep -q "^$db " &&
     lab exec n1 -- ping -6 -c1 -W2 "$(addr_of api)" >/dev/null 2>&1; then
    pass "holder stopped: apply up leaves db unwired with a notice, the rest wired"
  else
    fail "holder stopped: $(cat "$TMP/stopped.err")"
  fi

  # A holder on Docker's own network, publishing a port: wlnet attaches
  # alongside, and Docker's interface, default route and published port stay.
  local port=$(( 18000 + RANDOM % 1000 ))
  docker rm -f "$HOLDER" "$HOLDER-app" >/dev/null
  docker run -d --name "$HOLDER" -p "127.0.0.1:$port:5432" "$LAB_IMAGE" sleep 1d >/dev/null
  db_app
  apply_n2
  if adopted && reach_db && app_reaches_db && ! probe n1 1001 tcp "$db" 5432 "$web" &&
     lab exec n2 -- ip -n wln-n2.db link show eth0 >/dev/null 2>&1 &&
     [[ -n $(lab exec n2 -- ip -n wln-n2.db -4 route show default) ]] &&
     timeout 3 bash -c "</dev/tcp/127.0.0.1/$port" 2>/dev/null; then
    pass "holder on Docker's network: overlay alongside as declared; Docker's eth0, default route and published port kept"
  else
    fail "holder on Docker's network: $(lab exec n2 -- ip -n wln-n2.db -br addr 2>&1 | tr '\n' ' ')"
  fi

  # Linux accepts a frame for db's ULA arriving on eth0 with any source,
  # past every check on the host. Another container on that Docker network,
  # as root with Docker's default capabilities (CAP_NET_RAW included), writes
  # one to the holder's MAC, first without the namespace's filter, then with.
  docker rm -f "$HOLDER-cotenant" >/dev/null 2>&1 || true
  docker run -d --name "$HOLDER-cotenant" "$LAB_IMAGE" sleep 1d >/dev/null
  local hmac cpid got_un got_f before
  hmac="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.MacAddress}}{{end}}' "$HOLDER")"
  cpid="$(docker inspect -f '{{.State.Pid}}' "$HOLDER-cotenant")"
  cotenant_send() {   # cotenant_send TAG: forged as web, to db's ULA, from the co-tenant's eth0
    nsenter -t "$cpid" -n setpriv --bounding-set "$DOCKER_CAPS" \
      python3 -c "$PACKET_PY" eth0 "$web" "$db" 9121 "$1" "$hmac" >/dev/null 2>&1
  }
  db_hears() {        # db_hears TAG: a datagram TAG reached db's ULA within 2 s
    local f="$TMP/db-hears"
    lab exec n2 -- ip netns exec wln-n2.db timeout 2 python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind((sys.argv[1], 9121)); s.settimeout(2)
try: print(s.recvfrom(64)[0].decode())
except OSError: pass' "$db" >"$f" 2>/dev/null &
    local r=$!; sleep 0.5; cotenant_send "$1"; wait "$r" 2>/dev/null
    grep -qxF "$1" "$f"
  }
  foreign_drops() { lab exec n2 -- ip netns exec wln-n2.db nft list counter inet wlnet_ns foreign_drops | awk '/packets/ { print $2 }'; }
  lab exec n2 -- ip netns exec wln-n2.db nft delete table inet wlnet_ns
  db_hears unfiltered && got_un=yes || got_un=no
  apply_n2
  before="$(foreign_drops)"
  db_hears filtered && got_f=yes || got_f=no
  if [[ $got_un == yes && $got_f == no && $(foreign_drops) -gt $before ]]; then
    pass "a co-tenant on the holder's Docker network forging a source to db's ULA: delivered without the namespace's filter, dropped with it"
  elif [[ $got_un == no && $got_f == no ]]; then
    pass "a co-tenant on the holder's Docker network: not delivered even without the namespace's filter (this host's bridge filtering drops it); the filter is not exercised here"
  else
    fail "a co-tenant on the holder's Docker network: delivered without the filter $got_un, with it $got_f, foreign_drops $(foreign_drops) (before $before)"
  fi
  docker_down
}

# byo: the link belongs to the operator, and wlnet only verifies it.
byo_checks() {
  local out1="$TMP/byo/n1" out3="$TMP/byo/n3" pub3
  if lab exec n1 -- ping -c1 -W2 10.99.0.12 >/dev/null 2>&1; then
    pass "byo: the operator's own traffic on wg0 still flows"
  else
    fail "byo: the operator's IPv4 mesh on wg0 is broken"
  fi

  pub3="$(wg pubkey <"$TMP/n3.key")"
  lab exec n1 -- wg set wg0 peer "$pub3" allowed-ips 10.99.0.13/32
  if ! node_overlay "$TMP" n1 "$out1" apply up 2>"$TMP/byo.err" &&
     grep -q 'wg0 lacks overlay AllowedIPs.*n3:fdca:cf60:e073:3::/64' "$TMP/byo.err"; then
    pass "byo: a peer without its node's /64 makes apply refuse, naming it"
  else
    fail "byo: missing AllowedIPs not caught: $(cat "$TMP/byo.err")"
  fi
  lab exec n1 -- wg set wg0 peer "$pub3" allowed-ips 10.99.0.13/32,fdca:cf60:e073:3::/64
  node_overlay "$TMP" n1 "$out1" apply up

  node_overlay "$TMP" n3 "$out3" apply down
  if lab exec n3 -- wg show wg0 peers | grep -q . &&
     lab exec n3 -- ping -c1 -W2 10.99.0.11 >/dev/null 2>&1 &&
     ! lab exec n3 -- nft list table inet wlnet >/dev/null 2>&1; then
    pass "byo: apply down removes the overlay and leaves wg0 and its peers"
  else
    fail "byo: apply down touched wg0"
  fi
}

main() {
  local modes=("$@")
  [[ ${#modes[@]} -gt 0 ]] || modes=(routed wireguard byo)
  local m t
  for m in "${modes[@]}"; do
    [[ $m == routed || $m == wireguard || $m == byo ]] || { echo "e2e: unknown transport $m" >&2; exit 2; }
  done
  overlay_preflight 2> >(sed 's/^/e2e: /' >&2) || exit 2
  if docker_lab; then DOCKER_LAB=1; fi
  TMP="$(overlay_tmpdir)" || exit 2
  trap cleanup EXIT
  overlay_build "$TMP"

  for m in "${modes[@]}"; do
    lab down >/dev/null 2>&1 || true
    run_transport "$m"
  done

  if [[ -n ${E2E_JUNIT:-} ]]; then junit "$E2E_JUNIT" e2e; fi
  echo
  if [[ $FAILS -eq 0 ]]; then echo "e2e: all checks passed"
  else echo "e2e: $FAILS check(s) failed"; exit 1; fi
}

main "$@"
