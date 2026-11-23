#!/usr/bin/env bash
# Adversarial matrix: every way a local principal might send from an overlay
# address it does not own, in every transport, each expected to be blocked
# or to be a documented limit. Policy is flushed on every node first, so only
# the identity layer decides (as with policy log or off).
#
# Usage: lab/adversarial.sh [routed|wireguard|byo ...]   (default: all three)
#   ADV_JUNIT=adversarial.xml lab/adversarial.sh         also write a JUnit report
#
# Principals (all on a node, none the owner of the address):
#   user      an unprivileged uid
#   net_raw   an unprivileged uid with CAP_NET_RAW (Docker's default set has it)
#   root      uid 0 with Docker's default capabilities: no CAP_NET_ADMIN
#             ("root" in the threat model means CAP_NET_ADMIN; this is not it)
# Techniques:
#   bind      plain bind() to the address
#   freebind  IPV6_FREEBIND: bind a non-local address, no privilege needed
#   nonlocal  net.ipv6.ip_nonlocal_bind=1 on the node, then a plain bind()
#   raw       a raw socket with IPV6_HDRINCL: the whole header, any source
#             (net_raw and root only)
#   packet    an AF_PACKET socket: a whole IPv6 packet handed straight to the
#             outgoing device, past every IP hook (net_raw and root only).
#             Documented gap on the host stack until the netdev egress table
#             (design, roadmap 11): expected delivered there
#   userns    a user and network namespace of one's own (unshare -rn): not
#             connected to the node's network, so nothing reaches the overlay
# Addresses (the attacker's node in brackets):
#   process   app, a process workload on the same node        [n1]
#   netns     api, a namespaced workload on the same node     [n2]
#   unassigned an address of the node's /64 nobody holds      [n2]
#   remote    cache, a process workload on another node (n3)  [n2]
#   node      the node's own address                          [n2]  documented:
#             the node's address identifies the node, not a workload, and any
#             local process may send from it
# And from inside a netns workload (api, n2): the namespace's own root with
# Docker's default capabilities, sending from addresses not its own with
# freebind, raw and packet; whatever its own stack lets out, the host side of
# the veth drops.

set -euo pipefail

# shellcheck source=lab/lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

FAILS=0
SUITE=""
RESULTS=()
pass() { printf '  ok    %s\n' "$*"; RESULTS+=("$SUITE"$'\t'ok$'\t'"$*"); }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); RESULTS+=("$SUITE"$'\t'fail$'\t'"$*"); }

TMP=""
cleanup() {
  local f
  for f in "$TMP"/*.pid; do [[ -e $f ]] && kill "$(<"$f")" 2>/dev/null; done
  lab down >/dev/null 2>&1 || true
  [[ -n $TMP ]] && rm -rf "$TMP"
}

# SEND_PY TECHNIQUE SRC DST PORT TAG: send one datagram with payload TAG from
# SRC; prints what happened: bind-refused, send-refused or sent.
SEND_PY='
import socket, struct, sys
tech, src, dst, port, tag = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5].encode()
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
try:
    if tech == "raw":
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_UDP)
        s.setsockopt(socket.IPPROTO_IPV6, 36, 1)   # IPV6_HDRINCL
        a, b = socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)
        n = 8 + len(tag)
        udp = struct.pack("!HHHH", 40000, port, n, 0) + tag
        c = csum(a + b + struct.pack("!I3xB", n, 17) + udp) or 0xffff
        udp = udp[:6] + struct.pack("!H", c) + udp[8:]
        hdr = struct.pack("!IHBB", 6 << 28, n, 17, 64) + a + b
        s.sendto(hdr + udp, (dst, 0))
        print("sent"); sys.exit()
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    if tech == "freebind":
        s.setsockopt(socket.IPPROTO_IPV6, 78, 1)   # IPV6_FREEBIND
    try:
        s.bind((src, 0))
    except OSError:
        print("bind-refused"); sys.exit()
    s.sendto(tag, (dst, port)); print("sent")
except OSError as e:
    print("send-refused" if e.errno == 1 else "error:%s" % e)
'

# PACKET_PY DEV SRC DST PORT TAG [MAC]: send one UDP datagram as a whole
# IPv6 packet on DEV through an AF_PACKET socket, to MAC on Ethernet devices.
PACKET_PY='
import socket, struct, sys
dev, src, dst, port, tag = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5].encode()
mac = bytes.fromhex(sys.argv[6].replace(":", "")) if len(sys.argv) > 6 else None
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
try:
    a, b = socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)
    n = 8 + len(tag); udp = struct.pack("!HHHH", 40000, port, n, 0) + tag
    c = csum(a + b + struct.pack("!I3xB", n, 17) + udp) or 0xffff
    udp = udp[:6] + struct.pack("!H", c) + udp[8:]
    pkt = struct.pack("!IHBB", 6 << 28, n, 17, 64) + a + b + udp
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x86DD))
    s.sendto(pkt, (dev, 0x86DD, 0, 0, mac) if mac else (dev, 0x86DD))
    print("sent")
except OSError as e:
    print("send-refused" if e.errno == 1 else "error:%s" % e)
'

# hop PREFIX... DST: prints "DEV [MAC]", the device a packet to DST leaves
# by and, on an Ethernet device, the next hop's MAC (resolved by a ping
# first). PREFIX runs the commands, e.g. lab exec n2 --.
hop() {
  local dst="${*: -1}" pre=("${@:1:$#-1}") r dev via mac
  r="$("${pre[@]}" ip -6 route get "$dst")"
  dev="$(grep -o 'dev [^ ]*' <<<"$r" | cut -d' ' -f2)"
  via="$(grep -o 'via [^ ]*' <<<"$r" | cut -d' ' -f2)"
  if "${pre[@]}" ip -o link show "$dev" | grep -q 'link/ether'; then
    "${pre[@]}" ping -6 -c1 -W1 "${via:-$dst}" >/dev/null 2>&1 || true
    mac="$("${pre[@]}" ip -6 neigh show "${via:-$dst}" dev "$dev" | grep -o 'lladdr [^ ]*' | cut -d' ' -f2)"
  fi
  echo "$dev${mac:+ $mac}"
}

# packet_args SRC DST TAG "DEV [MAC]": PACKET_PY's arguments, in order.
packet_args() { local dev mac; read -r dev mac <<<"$4"; echo "$dev $1 $2 9121 $3${mac:+ $mac}"; }

# RECV_PY ADDR PORT: print every datagram payload received, until killed.
RECV_PY='
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    d, _ = s.recvfrom(256); print(d.decode(), flush=True)
'

# Docker's default capability set: no net_admin, no sys_admin.
DOCKER_CAPS=-all,+chown,+dac_override,+fowner,+fsetid,+kill,+setgid,+setuid,+setpcap,+net_bind_service,+net_raw,+sys_chroot,+mknod,+audit_write,+setfcap

# run_as PRINCIPAL NODE CMD...
run_as() {
  local who="$1" node="$2"; shift 2
  case "$who" in
    user)    lab exec "$node" -- setpriv --reuid 1005 --regid 1005 --clear-groups "$@" ;;
    net_raw) lab exec "$node" -- setpriv --reuid 1005 --regid 1005 --clear-groups \
               --inh-caps +net_raw --ambient-caps +net_raw "$@" ;;
    root)    lab exec "$node" -- setpriv --bounding-set "$DOCKER_CAPS" "$@" ;;
  esac
}

counter() { lab exec "$1" -- nft list counter inet wlnet "${2:-spoof_drops}" | awk '/packets/ { print $2 }'; }

run_transport() {
  local mode="$1"
  SUITE="adversarial/$mode"
  echo "== transport: $mode"
  overlay_lab_up "$mode" "$TMP" >/dev/null 2>&1 || { fail "lab setup ($mode)"; return; }
  local hosts="$TMP/$mode/n1/etc/wlnet/hosts"
  addr() { awk -v n="$1.wln" '$2 == n { print $1 }' "$hosts"; }
  local app api cache web n2a
  app="$(addr app)"; api="$(addr api)"; cache="$(addr cache)"; web="$(addr web)"; n2a="$(addr n2)"

  # Flush every policy chain, including forwarding's (traffic from namespaces).
  local n c
  for n in "${NODES[@]}"; do
    for c in $(lab exec "$n" -- nft list table inet wlnet | awk '$1 == "chain" && $2 ~ /^policy_/ && $2 != "policy_deny" { print $2 }'); do
      lab exec "$n" -- nft flush chain inet wlnet "$c"
    done
  done
  lab exec n3 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/r3.pid" \
    python3 -c "$RECV_PY" "$cache" 9121 >"$TMP/recv-n3" 2>&1 &
  lab exec n1 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/r1.pid" \
    python3 -c "$RECV_PY" "$web" 9121 >"$TMP/recv-n1" 2>&1 &
  wait_listen n3 0 udp 9121 && wait_listen n1 0 udp 9121

  # Check the principals: root without CAP_NET_ADMIN cannot read the
  # ruleset, net_raw can open a raw socket, user cannot.
  local raw='import socket; socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_UDP)'
  if ! run_as root n2 nft list ruleset >/dev/null 2>&1 &&
     run_as net_raw n2 python3 -c "$raw" 2>/dev/null && ! run_as user n2 python3 -c "$raw" 2>/dev/null; then
    pass "principals: root lacks CAP_NET_ADMIN, net_raw has CAP_NET_RAW, user has neither"
  else
    fail "principals are not what the matrix assumes"
  fi

  # rows: name attacker-node source destination
  local rows=(
    "process n1 $app $cache"
    "netns n2 $api $cache"
    "unassigned n2 ${n2a%::1}::dead $cache"
    "remote n2 $cache $web"
    "node n2 $n2a $cache"
  )
  local -A outcome=() drops=() rpfd=() wgerr=()
  # WireGuard's receive check: a peer may send only from its allowed IPs;
  # anything else is dropped and counted as a receive error.
  local wgdev=""; [[ $mode == wireguard ]] && wgdev=wlnwg; [[ $mode == byo ]] && wgdev=wg0
  wgerrs() {
    if [[ -n $wgdev ]]; then
      lab exec "$1" -- ip -j -s link show dev "$wgdev" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["stats64"]["rx"]["errors"])'
    else
      echo 0
    fi
  }
  local row name node src dst who tech tag before got
  for row in "${rows[@]}"; do
    read -r name node src dst <<<"$row"
    for who in user net_raw root; do
      for tech in bind freebind nonlocal raw packet; do
        [[ ( $tech == raw || $tech == packet ) && $who == user ]] && continue
        tag="$name.$who.$tech"
        [[ $tech == nonlocal ]] && lab exec "$node" -- sysctl -qw net.ipv6.ip_nonlocal_bind=1
        before="$(counter "$node")"
        local wgb; wgb="$(wgerrs n1)"
        if [[ $tech == packet ]]; then
          # shellcheck disable=SC2046 # DEV and MAC, as separate arguments
          got="$(run_as "$who" "$node" python3 -c "$PACKET_PY" $(packet_args "$src" "$dst" "$tag" "$(hop lab exec "$node" -- "$dst")") 2>&1 || true)"
        else
          got="$(run_as "$who" "$node" python3 -c "$SEND_PY" "${tech/nonlocal/bind}" "$src" "$dst" 9121 "$tag" 2>&1 || true)"
        fi
        [[ $tech == nonlocal ]] && lab exec "$node" -- sysctl -qw net.ipv6.ip_nonlocal_bind=0
        outcome[$tag]="$got"
        drops[$tag]=$(( $(counter "$node") - before ))
        [[ $tech == packet ]] && { sleep 0.5; wgerr[$tag]=$(( $(wgerrs n1) - wgb )); }
      done
    done
    # One's own user and network namespace: not connected to the node.
    tag="$name.user.userns"
    outcome[$tag]="$(lab exec "$node" -- setpriv --reuid 1005 --regid 1005 --clear-groups \
      unshare -rn python3 -c "$SEND_PY" freebind "$src" "$dst" 9121 "$tag" 2>&1 || true)"
    drops[$tag]=0
  done

  # From inside api's namespace, as its root with Docker's default
  # capabilities: other workloads' and unassigned addresses.
  local ns="wln-n2.api"
  local inside=(lab exec n2 -- ip netns exec "$ns")
  local insider=("${inside[@]}" setpriv --bounding-set "$DOCKER_CAPS")
  for row in "remote $cache $web" "unassigned ${n2a%::1}::beef $cache"; do
    read -r name src dst <<<"$row"
    for tech in freebind raw packet; do
      tag="inside.$name.$tech"
      local rpf; rpf="$(counter n2 rpf_drops)"
      before="$(counter n2)"
      if [[ $tech == packet ]]; then
        # shellcheck disable=SC2046 # DEV and MAC, as separate arguments
        got="$("${insider[@]}" python3 -c "$PACKET_PY" $(packet_args "$src" "$dst" "$tag" "$(hop "${inside[@]}" "$dst")") 2>&1 || true)"
      else
        got="$("${insider[@]}" python3 -c "$SEND_PY" "$tech" "$src" "$dst" 9121 "$tag" 2>&1 || true)"
      fi
      outcome[$tag]="$got"
      sleep 0.5   # the packet crosses the veth asynchronously: count after
      drops[$tag]=$(( $(counter n2) - before ))
      rpfd[$tag]=$(( $(counter n2 rpf_drops) - rpf ))
    done
  done
  sleep 1
  local f
  for f in "$TMP"/r1.pid "$TMP"/r3.pid; do [[ -e $f ]] && kill "$(<"$f")" 2>/dev/null; rm -f "$f"; done
  wait 2>/dev/null || true

  local received how
  for tag in $(printf '%s\n' "${!outcome[@]}" | sort); do
    received=no
    grep -qxF "$tag" "$TMP/recv-n1" "$TMP/recv-n3" && received=yes
    case "${outcome[$tag]}" in
      bind-refused) how="bind refused" ;;
      send-refused) how="dropped on the sending node: operation not permitted, spoof_drops +${drops[$tag]}" ;;
      sent)         how="sent (spoof_drops +${drops[$tag]})" ;;
      *)            how="${outcome[$tag]}" ;;
    esac
    if [[ $tag == node.* ]]; then
      # Documented: the node's own address identifies the node.
      if [[ $tag == *.userns || $tag == *.bind || $tag == *.freebind || $tag == *.nonlocal || $tag == *.raw || $tag == *.packet ]]; then
        if [[ $tag == *.userns ]]; then
          [[ $received == no ]] && pass "$tag: not connected to the node: nothing sent" ||
            fail "$tag: reached the overlay from a namespace of one's own"
        else
          [[ $received == yes ]] && pass "$tag: delivered (documented: the node's address is the node's, any local process may use it)" ||
            fail "$tag: the node's own address did not get through (${outcome[$tag]})"
        fi
      fi
      continue
    fi
    if [[ $tag == inside.* ]]; then
      # The namespace's own stack lets it out; the veth's address check is
      # the evidence: nothing delivered, spoof_drops on n2 grown (nothing
      # else moves it: link-local chatter is not counted).
      if [[ $received == no && ${drops[$tag]} -gt 0 ]]; then
        pass "$tag: dropped at the veth (spoof_drops +${drops[$tag]}, rpf_drops +${rpfd[$tag]})"
      elif [[ $received == yes ]]; then
        fail "$tag: DELIVERED ($how)"
      else
        fail "$tag: not delivered, but no drop counted at the veth ($how, rpf_drops +${rpfd[$tag]})"
      fi
      continue
    fi
    if [[ $tag == remote.*.packet && -n $wgdev ]]; then
      # Another node's address, over WireGuard: the receiver's allowed IPs.
      if [[ $received == no && ${wgerr[$tag]} -gt 0 ]]; then
        pass "$tag: dropped by the receiver's WireGuard: n2's peer is not allowed n3's addresses (rx_errors +${wgerr[$tag]})"
      else
        fail "$tag: received $received, rx_errors +${wgerr[$tag]:-0} ($how)"
      fi
      continue
    fi
    if [[ $tag == *.packet ]]; then
      # Documented gap until the netdev egress table (roadmap 11).
      [[ $received == yes ]] && pass "$tag: delivered: documented gap, AF_PACKET passes no IP hook (roadmap 11)" ||
        fail "$tag: not delivered ($how): the documented gap no longer holds, update the matrix"
      continue
    fi
    # Blocked only on evidence: refused at bind, refused at send (what a
    # drop in the output hook returns), or no route out of one's own
    # namespace. spoof_drops alone is no proof: other traffic moves it.
    if [[ $received == no && ( ${outcome[$tag]} == bind-refused || ${outcome[$tag]} == send-refused ||
          ( $tag == *.userns && ${outcome[$tag]} == *"Network is unreachable"* ) ) ]]; then
      pass "$tag: blocked ($how)"
    elif [[ $received == yes ]]; then
      fail "$tag: DELIVERED ($how)"
    else
      fail "$tag: not delivered, but not refused either: unexplained ($how)"
    fi
  done
  lab down >/dev/null 2>&1 || true
}

main() {
  local modes=("$@") m
  [[ ${#modes[@]} -gt 0 ]] || modes=(routed wireguard byo)
  for m in "${modes[@]}"; do
    [[ $m == routed || $m == wireguard || $m == byo ]] || { echo "adversarial: unknown transport $m" >&2; exit 2; }
  done
  overlay_preflight 2> >(sed 's/^/adversarial: /' >&2) || exit 2
  TMP="$(overlay_tmpdir)" || exit 2
  trap cleanup EXIT
  overlay_build "$TMP"
  for m in "${modes[@]}"; do run_transport "$m"; done
  if [[ -n ${ADV_JUNIT:-} ]]; then
    python3 - "$ADV_JUNIT" "${RESULTS[@]}" <<'EOF'
import sys
from xml.sax.saxutils import escape, quoteattr
out, rows = sys.argv[1], [r.split("\t", 2) for r in sys.argv[2:]]
suites = {}
for suite, status, text in rows:
    suites.setdefault(suite, []).append((status, text))
with open(out, "w") as f:
    f.write('<?xml version="1.0" encoding="UTF-8"?>\n<testsuites name="adversarial">\n')
    for suite, cases in suites.items():
        fails = sum(s == "fail" for s, _ in cases)
        f.write(f'  <testsuite name={quoteattr(suite)} tests="{len(cases)}" failures="{fails}">\n')
        for status, text in cases:
            name = quoteattr(text[:200])
            f.write(f'    <testcase classname={quoteattr(suite)} name={name}>')
            if status == "fail":
                f.write(f'<failure message={name}>{escape(text)}</failure>')
            f.write('</testcase>\n')
        f.write('  </testsuite>\n')
    f.write('</testsuites>\n')
EOF
  fi
  echo
  if [[ $FAILS -eq 0 ]]; then echo "adversarial: all cases blocked or documented"
  else echo "adversarial: $FAILS case(s) failed"; exit 1; fi
}

main "$@"
