#!/usr/bin/env bash
# End-to-end check: compile the lab declarations for every node, apply the
# rendered output inside a fresh lab, and check the overlay works. Rootless,
# like the lab itself.
#
# Usage: lab/e2e.sh [routed|wireguard ...]     (default: both)
#   KEEP=1 lab/e2e.sh wireguard                 leave the lab up afterwards
#
# For each transport:
#   1. build bin/wlnet, start a fresh lab (split topology);
#   2. compile testdata/lab for n1..n3 (wireguard: with freshly generated keys);
#   3. apply each node's files the way networkd + wlnet-routes.service
#      would: wln0 and its addresses, wlnwg and its peers, routes.batch;
#      routed: also put every node's provider-routes.txt on the lab router;
#   4. check: every overlay address placed on a node answers from every node;
#      every route is proto 47 with the node's overlay source; wireguard:
#      every peer has a handshake, and the computed MTU is exact (the largest
#      unfragmented ping passes, one byte more is refused).
#
# Exit status: 0 if every check passed.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
SELF="$HERE/$(basename "$0")"
LAB="$HERE/lab.sh"
NODES=(n1 n2 n3)

# --- runs inside a lab node (re-invoked through lab.sh exec) -------------------

# Stand-in for systemd-networkd: wln0 and the addresses of 10-wln0.network.
in_apply_dummy() {
  local out="$1"
  ip link add wln0 type dummy
  ip link set wln0 up
  sed -n 's/^Address=//p' "$out/etc/systemd/network/10-wln0.network" |
    while read -r a; do ip -6 addr add "$a" dev wln0; done
}

# Stand-in for systemd-networkd: wlnwg from 20-wlnwg.netdev.
in_apply_wireguard() {
  local out="$1" key="$2" nd="$1/etc/systemd/network/20-wlnwg.netdev"
  ip link add wlnwg type wireguard
  ip link set wlnwg mtu "$(sed -n 's/^MTUBytes=//p' "$nd")"
  wg set wlnwg private-key "$key" listen-port "$(sed -n 's/^ListenPort=//p' "$nd")"
  # Keys end in '=': take everything after the first '='.
  awk '/^PublicKey=/  { k = substr($0, length("PublicKey=") + 1) }
       /^Endpoint=/   { e = substr($0, length("Endpoint=") + 1) }
       /^AllowedIPs=/ { print k, e, substr($0, length("AllowedIPs=") + 1) }' "$nd" |
    while read -r k e a; do wg set wlnwg peer "$k" endpoint "$e" allowed-ips "$a"; done
  ip link set wlnwg up
}

# Stand-in for wlnet-routes.service.
in_apply_routes() {
  ip -6 route flush proto 47
  ip -6 -batch "$1/etc/wlnet/routes.batch"
}

case "${1:-}" in
  __in) shift; fn="$1"; shift; "in_$fn" "$@"; exit ;;
esac

# --- driver --------------------------------------------------------------------

FAILS=0
pass() { printf '  ok    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
lab()  { "$LAB" "$@"; }
in_node() { local node="$1"; shift; lab exec "$node" -- bash "$SELF" __in "$@"; }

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
  local mode="$1" n out decl="$TMP/decl-$1.yml" facts="$TMP/facts-$1.yml"
  echo "== transport: $mode"

  sed -E "s/^(  mode: )[a-z]+/\\1$mode/" "$ROOT/testdata/lab/decl.yml" >"$decl"
  cp "$ROOT/testdata/lab/facts.yml" "$facts"
  if [[ $mode == wireguard ]]; then
    for n in "${NODES[@]}"; do
      (umask 077; wg genkey >"$TMP/$n.key")
      local pub; pub="$(wg pubkey <"$TMP/$n.key")"
      awk -v node="  $n:" -v pub="$pub" '
        $0 == node { inside = 1 }
        inside && /wireguard_public_key:/ { sub(/:.*/, ": " pub); inside = 0 }
        { print }' "$facts" >"$facts.tmp" && mv "$facts.tmp" "$facts"
    done
  fi

  for n in "${NODES[@]}"; do
    out="$TMP/$mode/$n"
    "$TMP/wlnet" compile -d "$decl" -f "$facts" -n "$n" -o "$out" 2>/dev/null >/dev/null ||
      { "$TMP/wlnet" compile -d "$decl" -f "$facts" -n "$n" -o "$out"; fail "compile $n"; return; }
  done

  LAB_QUIET=1 lab up split >/dev/null 2>&1

  for n in "${NODES[@]}"; do
    out="$TMP/$mode/$n"
    in_node "$n" apply_dummy "$out" || { fail "$n: apply wln0"; return; }
    if [[ $mode == wireguard ]]; then
      in_node "$n" apply_wireguard "$out" "$TMP/$n.key" || { fail "$n: apply wlnwg"; return; }
    fi
    in_node "$n" apply_routes "$out" || { fail "$n: apply routes"; return; }
  done
  if [[ $mode == routed ]]; then
    # The "VPC route table": what every node says its underlay must carry.
    local dst via
    cat "$TMP"/routed/*/etc/wlnet/provider-routes.txt 2>/dev/null | grep -v '^#' |
      awk '{ print $1, $3 }' | sort -u |
      while read -r dst via; do lab exec router -- ip -6 route replace "$dst" via "$via"; done
  fi

  # Every overlay address actually placed on a node (wln0, public egress
  # addresses excluded), named from the hosts fragment.
  local -A name_of=()
  local addr name
  while read -r addr name; do name_of[$addr]="$name"; done \
    < <(grep -v '^#' "$TMP/$mode/n1/etc/wlnet/hosts")
  local targets=()
  for n in "${NODES[@]}"; do
    while read -r addr; do
      addr="${addr%/128}"
      [[ -n ${name_of[$addr]:-} ]] && targets+=("$addr")
    done < <(sed -n 's/^Address=//p' "$TMP/$mode/$n/etc/systemd/network/10-wln0.network")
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
    node_addr="$(awk -v n="$n.wln" '$2 == n { print $1 }' "$TMP/$mode/n1/etc/wlnet/hosts")"
    routes="$(lab exec "$n" -- ip -6 route show proto 47)"
    if [[ $(grep -c . <<<"$routes") -eq $(( ${#NODES[@]} - 1 )) ]] &&
       ! grep -qv "src $node_addr" <<<"$routes"; then
      pass "$n: $(( ${#NODES[@]} - 1 )) overlay routes, proto 47, src $node_addr"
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
    mtu="$(sed -n 's/^MTUBytes=//p' "$TMP/wireguard/n1/etc/systemd/network/20-wlnwg.netdev")"
    payload=$(( mtu - 40 - 8 ))   # IPv6 header, ICMPv6 header
    far="$(awk '$2 == "n3.wln" { print $1 }' "$TMP/wireguard/n1/etc/wlnet/hosts")"
    if lab exec n1 -- ping -6 -c1 -W2 -M do -s "$payload" "$far" >/dev/null 2>&1 &&
       ! lab exec n1 -- ping -6 -c1 -W2 -M do -s $(( payload + 1 )) "$far" >/dev/null 2>&1; then
      pass "MTU $mtu exact: $payload-byte ping passes, $(( payload + 1 )) refused"
    else
      fail "MTU $mtu not exact on n1 -> n3"
    fi
  fi
}

main() {
  local modes=("$@")
  [[ ${#modes[@]} -gt 0 ]] || modes=(routed wireguard)
  local m
  for m in "${modes[@]}"; do
    [[ $m == routed || $m == wireguard ]] || { echo "e2e: unknown transport $m" >&2; exit 2; }
  done
  for t in go wg ip ping; do
    command -v "$t" >/dev/null || { echo "e2e: $t not installed" >&2; exit 2; }
  done
  if lab status >/dev/null 2>&1; then
    echo "e2e: a lab is already running; lab.sh down first (e2e never reuses one)" >&2
    exit 2
  fi

  # Not under /run: the lab mounts its own tmpfs there and would not see it.
  TMP="$(mktemp -d "${E2E_TMP:-/tmp}/overlay-e2e.XXXXXX")"
  [[ $TMP != /run/* ]] || { echo "e2e: E2E_TMP must not be under /run" >&2; exit 2; }
  trap cleanup EXIT

  (cd "$ROOT" && go build -o "$TMP/wlnet" ./cmd/wlnet)

  for m in "${modes[@]}"; do
    lab down >/dev/null 2>&1 || true
    run_transport "$m"
  done

  echo
  if [[ $FAILS -eq 0 ]]; then echo "e2e: all checks passed"
  else echo "e2e: $FAILS check(s) failed"; exit 1; fi
}

main "$@"
