#!/usr/bin/env bash
# End-to-end checks: compile testdata/lab for every node, apply it with
# wlnet in a fresh lab, and check transport, identity layer, namespaced
# workloads and policy.
#
# Usage: lab/e2e.sh [routed|wireguard ...]     (default: both)
#   KEEP=1 lab/e2e.sh wireguard                 leave the lab up afterwards
#
# Needs a subordinate uid/gid range (/etc/subuid, /etc/subgid): workloads run
# as real non-root users. Exit status 0 if every check passed.

set -euo pipefail

# shellcheck source=lab/lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

FAILS=0
pass() { printf '  ok    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
as()   { local node="$1" uid="$2"; shift 2; lab exec "$node" -- setpriv --reuid "$uid" --regid "$uid" --clear-groups "$@"; }
# nft named counter / kernel ICMPv6 statistic inside a node
counter() { lab exec "$1" -- nft list counter inet wlnet "$2" | awk '/packets/ { print $2 }'; }
inechos() { lab exec "$1" -- awk '$1 == "Icmp6InEchos" { print $2 }' /proc/net/snmp6; }

TMP=""
cleanup() {
  if [[ ${KEEP:-0} != 1 ]]; then
    lab down >/dev/null 2>&1 || true
    [[ -n $TMP ]] && rm -rf "$TMP"
  else
    echo "KEEP=1: lab left up, files in $TMP (lab.sh down when done)"
  fi
}

run_transport() {
  local mode="$1" n facts
  echo "== transport: $mode"
  overlay_lab_up "$mode" "$TMP" || { fail "lab setup ($mode)"; return; }
  facts="$FACTS"

  local hosts="$TMP/$mode/n1/etc/wlnet/hosts"
  addr_of() { awk -v n="$1.wln" '$2 == n { print $1 }' "$hosts"; }

  local -A name_of=()
  local addr name
  while read -r addr name; do name_of[$addr]="$name"; done < <(grep -v '^#' "$hosts")
  # Docker workloads are skipped: the lab runs no watcher to wire them.
  local targets=() skip
  skip=" $(awk '/kind: docker/ { sub(":", "", $1); print $1 }' "$ROOT/testdata/lab/decl.yml" | tr '\n' ' ') "
  for addr in "${!name_of[@]}"; do
    [[ $skip == *" ${name_of[$addr]%.wln} "* ]] || targets+=("$addr")
  done

  local src t bad
  for src in "${NODES[@]}"; do
    bad=()
    for t in "${targets[@]}"; do
      lab exec "$src" -- ping -6 -c1 -W2 "$t" >/dev/null 2>&1 || bad+=("${name_of[$t]}")
    done
    if [[ ${#bad[@]} -eq 0 ]]; then pass "$src reaches all ${#targets[@]} overlay addresses"
    else fail "$src cannot reach: ${bad[*]}"; fi
  done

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

  if [[ $mode == wireguard ]]; then
    for n in "${NODES[@]}"; do
      if lab exec "$n" -- wg show wlnwg latest-handshakes | awk '$2 == 0 { z = 1 } END { exit z }'; then
        pass "$n: handshake with every peer"
      else
        fail "$n: peer without handshake"
      fi
    done
    local mtu payload far
    mtu="$(lab exec n1 -- ip -o link show wlnwg | grep -o 'mtu [0-9]*' | cut -d' ' -f2)"
    payload=$(( mtu - 40 - 8 ))   # IPv6 header, ICMPv6 header
    far="$(addr_of n3)"
    if lab exec n1 -- ping -6 -c1 -W2 -M do -s "$payload" "$far" >/dev/null 2>&1 &&
       ! lab exec n1 -- ping -6 -c1 -W2 -M do -s $(( payload + 1 )) "$far" >/dev/null 2>&1; then
      pass "MTU $mtu exact: $payload-byte ping passes, $(( payload + 1 )) refused"
    else
      fail "MTU $mtu not exact on n1 -> n3"
    fi
  fi

  # web (uid 1001) and app (uid 1002) run on n1, see testdata/lab/facts.yml.
  local web app n2 got before after
  web="$(addr_of web)"; app="$(addr_of app)"; n2="$(addr_of n2)"

  got="$(lab exec n1 -- ip -6 route get "$n2" uid 1001 | grep -o 'src [^ ]*' | cut -d' ' -f2)"
  if [[ $got == "$web" ]] && as n1 1001 ping -6 -c1 -W2 "$n2" >/dev/null 2>&1; then
    pass "web's user, unbound: leaves with web's address and gets replies"
  else
    fail "web's user, unbound: source $got (want $web)"
  fi

  if as n1 1001 ping -6 -c1 -W2 -I "$web" "$n2" >/dev/null 2>&1; then
    pass "web's user may use web's address"
  else
    fail "web's user cannot use web's address"
  fi

  before="$(counter n1 spoof_drops)"
  if ! as n1 1002 ping -6 -c1 -W2 -I "$web" "$n2" >/dev/null 2>&1 &&
     [[ $(counter n1 spoof_drops) -gt $before ]]; then
    pass "app's user using web's address: dropped (spoof_drops)"
  else
    fail "app's user could use web's address"
  fi

  if as n1 1002 ping -6 -c1 -W2 -I "$web" "$app" >/dev/null 2>&1; then
    pass "same-node traffic exempt from address anti-spoofing"
  else
    fail "same-node traffic dropped"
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
  if [[ $mode == wireguard ]]; then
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

  local pub
  pub="$(awk '/set public_addrs/ { f = 1 } f && /elements/ { print $4; exit }' "$TMP/$mode/n1/etc/wlnet/wlnet.nft")"
  lab exec router -- ip -6 route replace "${pub%:*:*:*:*}::/64" via "$n1u6"
  before="$(counter n1 public_drops)"; local e0; e0="$(inechos n1)"
  lab exec router -- ping -6 -c1 -W1 "$pub" >/dev/null 2>&1 || true
  if [[ $(counter n1 public_drops) -gt $before && $(inechos n1) -eq $e0 ]]; then
    pass "new connection to web's public address: dropped (public_drops)"
  else
    fail "new connection to web's public address: not dropped"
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

  before="$(counter n2 spoof_drops)"
  inns ip -6 addr add "${api%:*:*:*:*}::bad/128" dev eth0 nodad
  if ! inns ping -6 -c1 -W2 -I "${api%:*:*:*:*}::bad" "$n1a" >/dev/null 2>&1 &&
     [[ $(counter n2 spoof_drops) -gt $before ]]; then
    pass "api's veth: a foreign source address is dropped (spoof_drops)"
  else
    fail "api's veth: a foreign source address got through"
  fi

  # Re-applying must leave running workloads alone: addresses are synced (the
  # foreign one above goes, api's stays), not flushed and re-added. The ping
  # uses api's address explicitly: the foreign one is still there when it
  # starts, and packets the kernel sends from it are rightly dropped.
  local out="$TMP/$mode/n2" log="$TMP/reapply-ping.log"
  lab exec n2 -- ip netns exec "$ns" ping -6 -c 30 -i 0.05 -W1 -I "$api" "$n1a" >"$log" 2>&1 &
  local pinger=$!
  sleep 0.3
  lab exec n2 -- env WLNET_ROOT="$out" "$out/etc/wlnet/apply" up
  wait "$pinger" || true
  if grep -q ' 0% packet loss' "$log" &&
     [[ $(inns ip -6 -o addr show dev eth0 scope global | awk '{ print $4 }' | tr '\n' ' ') == "$api/128 " ]]; then
    pass "re-applying during traffic: no packet lost; foreign address removed, api's kept"
  else
    fail "re-applying during traffic: $(grep -o '[0-9.]*% packet loss' "$log"); addresses: $(inns ip -6 -o addr show dev eth0 scope global | awk '{ print $4 }' | tr '\n' ' ')"
  fi

  # The lab's nodes share /run/netns, so this also checks that another node's
  # namespaces are left alone.
  lab exec n2 -- ip netns add wln-n2.gone
  lab exec n2 -- ip netns add wln-n1.keep
  lab exec n2 -- env WLNET_ROOT="$out" "$out/etc/wlnet/apply" up
  if ! lab exec n2 -- test -e /run/netns/wln-n2.gone &&
     lab exec n2 -- test -e /run/netns/wln-n1.keep && lab exec n2 -- test -e "/run/netns/$ns"; then
    pass "stale namespace of n2 removed; another node's and the planned one kept"
  else
    fail "stale namespace handling"
  fi
  lab exec n2 -- ip netns del wln-n1.keep

  lab exec n2 -- sysctl -qw net.ipv6.conf.all.forwarding=0
  if ! lab exec n2 -- env WLNET_ROOT="$out" "$out/etc/wlnet/apply" up 2>"$TMP/fwd.err" &&
     grep -q 'need IPv6 forwarding' "$TMP/fwd.err" &&
     [[ $(lab exec n2 -- cat /proc/sys/net/ipv6/conf/all/forwarding) == 0 ]]; then
    pass "IPv6 forwarding off: apply refuses with the reason and leaves the setting alone"
  else
    fail "IPv6 forwarding off: apply did not refuse cleanly"
  fi
  lab exec n2 -- sysctl -qw net.ipv6.conf.all.forwarding=1
}

main() {
  local modes=("$@")
  [[ ${#modes[@]} -gt 0 ]] || modes=(routed wireguard)
  local m t
  for m in "${modes[@]}"; do
    [[ $m == routed || $m == wireguard ]] || { echo "e2e: unknown transport $m" >&2; exit 2; }
  done
  overlay_preflight 2> >(sed 's/^/e2e: /' >&2) || exit 2
  TMP="$(overlay_tmpdir)" || exit 2
  trap cleanup EXIT
  overlay_build "$TMP"

  for m in "${modes[@]}"; do
    lab down >/dev/null 2>&1 || true
    run_transport "$m"
  done

  echo
  if [[ $FAILS -eq 0 ]]; then echo "e2e: all checks passed"
  else echo "e2e: $FAILS check(s) failed"; exit 1; fi
}

main "$@"
