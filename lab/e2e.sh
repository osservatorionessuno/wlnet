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

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
LAB="$HERE/lab.sh"
NODES=(n1 n2 n3)

FAILS=0
pass() { printf '  ok    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
lab()  { "$LAB" "$@"; }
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
    if ! "$TMP/wlnet" compile -d "$decl" -f "$facts" -n "$n" -o "$out" >/dev/null 2>"$TMP/compile.err"; then
      cat "$TMP/compile.err"; fail "compile $n"; return
    fi
    [[ $mode == wireguard ]] && install -m 600 "$TMP/$n.key" "$out/etc/wlnet/wireguard.key"
  done

  LAB_QUIET=1 lab up split >/dev/null 2>&1

  for n in "${NODES[@]}"; do
    out="$TMP/$mode/$n"
    lab exec "$n" -- env WLNET_ROOT="$out" "$out/etc/wlnet/apply" up ||
      { fail "$n: apply up"; return; }
  done
  if [[ $mode == routed ]]; then
    local dst via
    cat "$TMP"/routed/*/etc/wlnet/provider-routes.txt 2>/dev/null | grep -v '^#' |
      awk '{ print $1, $3 }' | sort -u |
      while read -r dst via; do lab exec router -- ip -6 route replace "$dst" via "$via"; done
  fi

  local hosts="$TMP/$mode/n1/etc/wlnet/hosts"
  addr_of() { awk -v n="$1.wln" '$2 == n { print $1 }' "$hosts"; }

  local -A name_of=()
  local addr name
  while read -r addr name; do name_of[$addr]="$name"; done < <(grep -v '^#' "$hosts")
  local targets=()
  for n in "${NODES[@]}"; do
    while read -r addr; do
      addr="${addr%/128}"
      [[ -n ${name_of[$addr]:-} ]] && targets+=("$addr")
    done < <(awk '/^address add/ { print $3 }' "$TMP/$mode/$n/etc/wlnet/addresses.batch")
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
    mtu="$(lab exec n1 -- cat /sys/class/net/wlnwg/mtu)"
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

  # A new connection to web's public egress address.
  local pub
  pub="$(awk '/^# workload web \(public egress\)/ { getline; print $3 }' "$TMP/$mode/n1/etc/wlnet/addresses.batch")"
  pub="${pub%/128}"
  lab exec router -- ip -6 route replace "${pub%:*:*:*:*}::/64" via "$n1u6"
  before="$(counter n1 public_drops)"; local e0; e0="$(inechos n1)"
  lab exec router -- ping -6 -c1 -W1 "$pub" >/dev/null 2>&1 || true
  if [[ $(counter n1 public_drops) -gt $before && $(inechos n1) -eq $e0 ]]; then
    pass "new connection to web's public address: dropped (public_drops)"
  else
    fail "new connection to web's public address: not dropped"
  fi
}

main() {
  local modes=("$@")
  [[ ${#modes[@]} -gt 0 ]] || modes=(routed wireguard)
  local m t
  for m in "${modes[@]}"; do
    [[ $m == routed || $m == wireguard ]] || { echo "e2e: unknown transport $m" >&2; exit 2; }
  done
  for t in go wg ip ping nft setpriv; do
    command -v "$t" >/dev/null || { echo "e2e: $t not installed" >&2; exit 2; }
  done
  grep -qE "^($(id -un)|$(id -u)):" /etc/subuid 2>/dev/null ||
    { echo "e2e: needs a subordinate uid range for $(id -un) in /etc/subuid (workloads run as real users)" >&2; exit 2; }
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
