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
#   app       app's own user (n1), for cases that must leave the sending node
# Techniques:
#   bind         plain bind() to the address
#   freebind     IPV6_FREEBIND: bind a non-local address, no privilege needed
#   nonlocal     net.ipv6.ip_nonlocal_bind=1 on the node, then a plain bind()
#   transparent  IPV6_TRANSPARENT (needs CAP_NET_RAW), then bind()
#   pktinfo      the source given per datagram (IPV6_PKTINFO), nothing bound
#   raw          a raw socket with IPV6_HDRINCL: the whole header, any source
#                (net_raw and root only)
#   packet       an AF_PACKET socket: a whole IPv6 packet handed straight to a
#                device, past every IP hook (net_raw and root only). Dropped
#                by the owner check at netdev egress (egress_drops)
#   mislabelled  a raw AF_PACKET socket opened for IPv4 writing an IPv6 frame,
#                and vlan, an IPv6 frame behind an 802.1Q tag (VLAN ID 0):
#                IPv6 the label does not show, on the Ethernet devices (a
#                workload's veth; the underlay in routed mode)
#   userns       a user and network namespace of one's own (unshare -rn): not
#                connected to the node's network, so nothing reaches the overlay
# Addresses, from the host stack (the attacker's node in brackets):
#   process   app, a process workload on the same node        [n1]
#   netns     api, a namespaced workload on the same node     [n2]
#   unassigned an address of the node's /64 nobody holds      [n2]
#   remote    cache, a process workload on another node (n3)  [n2]
#   node      the node's own address                          [n2]  ICMPv6
#             only: these UDP probes are blocked whoever sends them
# Same-node destinations (web, n1): from a uid that is no workload's, root
# included, dropped leaving on lo. And packet
# sockets writing straight to a device that delivers locally: a workload's
# veth (to api), dropped at egress, and lo (to web), dropped coming back in.
# Other locations:
#   inside    api's own namespace, as its root: with Docker's default
#             capabilities (freebind, raw, packet), and with CAP_NET_ADMIN in
#             the namespace (a foreign address added to wln0, or a device of
#             its own), as a rootless container's root has. Dropped at the veth.
#   transit   (routed) n1 handing n2 a packet for n3, from app's address:
#             a node takes from the transport only its own /64
#   inbound   app sending UDP to n2's own address, which takes ICMPv6 only:
#             dropped entering n2
#   foreign   a co-tenant on another network api's namespace has (a runtime's
#             bridge, emulated by a veth to a namespace of its own): a frame
#             to api's MAC, to its ULA, with a forged source. Dropped by the
#             namespace's own filter; checked first without it, to show the
#             hole it closes.

set -euo pipefail

# shellcheck source=lab/lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

TMP=""
cleanup() {
  local f
  for f in "$TMP"/*.pid; do [[ -e $f ]] && kill "$(<"$f")" 2>/dev/null; done
  [[ -n $TMP ]] && pause_down "$TMP"
  lab down >/dev/null 2>&1 || true
  [[ -n $TMP ]] && rm -rf "$TMP"
}

# SEND_PY TECHNIQUE SRC DST PORT TAG: send one datagram with payload TAG from
# SRC; prints what happened: option-refused (the socket option), bind-refused,
# kernel-refused (EINVAL: a source the kernel will not use), send-refused
# (EPERM: what a drop in the output hook returns) or sent.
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
    if tech == "pktinfo":
        pi = socket.inet_pton(socket.AF_INET6, src) + struct.pack("@I", 0)
        s.sendmsg([tag], [(socket.IPPROTO_IPV6, socket.IPV6_PKTINFO, pi)], 0, (dst, port))
        print("sent"); sys.exit()
    try:
        if tech == "freebind":
            s.setsockopt(socket.IPPROTO_IPV6, 78, 1)   # IPV6_FREEBIND
        if tech == "transparent":
            s.setsockopt(socket.IPPROTO_IPV6, 75, 1)   # IPV6_TRANSPARENT
    except OSError:
        print("option-refused"); sys.exit()
    try:
        s.bind((src, 0))
    except OSError:
        print("bind-refused"); sys.exit()
    s.sendto(tag, (dst, port)); print("sent")
except OSError as e:
    print({1: "send-refused", 22: "kernel-refused"}.get(e.errno, "error:%s" % e))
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

# FRAME_PY DEV SRC DST PORT TAG MAC mislabelled|vlan: an Ethernet frame from a
# raw packet socket whose label (opened for IPv4) or VLAN tag hides its IPv6.
FRAME_PY='
import socket, struct, sys
dev, src, dst, port, tag, mac, how = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5].encode(), sys.argv[6], sys.argv[7]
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
    proto = 0x0800 if how == "mislabelled" else 0
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(proto))
    s.bind((dev, proto))
    vlan = b"\x81\x00\x00\x00" if how == "vlan" else b""
    s.send(bytes.fromhex(mac.replace(":", "")) + s.getsockname()[4][:6] + vlan + b"\x86\xdd" + pkt)
    print("sent")
except OSError as e:
    print("send-refused" if e.errno in (1, 105) else "error:%s" % e)
'

# packet_args SRC DST TAG "DEV [MAC]": PACKET_PY's arguments, in order.
packet_args() { local dev mac; read -r dev mac <<<"$4"; echo "$dev $1 $2 9121 $3${mac:+ $mac}"; }

# RECV_PY ADDR PORT: print every datagram received, payload and source,
# until killed.
RECV_PY='
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    d, peer = s.recvfrom(256); print(d.decode(), peer[0], flush=True)
'

# run_as PRINCIPAL NODE CMD...
run_as() {
  local who="$1" node="$2"; shift 2
  case "$who" in
    user)    as_wl "$node" 1005 "$@" ;;
    app)     as_wl "$node" 1002 "$@" ;;   # app's own user, on n1
    net_raw) lab exec "$node" -- setpriv --reuid 1005 --regid 1005 --clear-groups \
               --inh-caps +net_raw --ambient-caps +net_raw "$@" ;;
    root)    lab exec "$node" -- setpriv --bounding-set "$DOCKER_CAPS" "$@" ;;
  esac
}

run_transport() {
  local mode="$1"
  SUITE="$mode"
  echo "== transport: $mode"
  overlay_lab_up "$mode" "$TMP" >/dev/null 2>&1 || { fail "lab setup ($mode)"; return; }
  local hosts="$TMP/$mode/n1/etc/wlnet/hosts"
  addr() { awk -v n="$1.wln" '$2 == n { print $1 }' "$hosts"; }
  local app api cache web n1a n2a
  app="$(addr app)"; api="$(addr api)"; cache="$(addr cache)"; web="$(addr web)"; n1a="$(addr n1)"; n2a="$(addr n2)"
  local ns=wln-n2.api
  local inside=(lab exec n2 -- ip netns exec "$ns")

  # Flush every policy chain, including forwarding's (traffic from namespaces).
  flush_policy() {
    local n c
    for n in "${NODES[@]}"; do
      for c in $(lab exec "$n" -- nft list table inet wlnet | awk '$1 == "chain" && $2 ~ /^policy_/ && $2 != "policy_deny" { print $2 }'); do
        lab exec "$n" -- nft flush chain inet wlnet "$c"
      done
    done
  }
  flush_policy

  lab exec n3 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/r3.pid" \
    python3 -c "$RECV_PY" "$cache" 9121 >"$TMP/recv-n3" 2>&1 &
  lab exec n1 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/r1.pid" \
    python3 -c "$RECV_PY" "$web" 9121 >"$TMP/recv-n1" 2>&1 &
  "${inside[@]}" sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/ra.pid" \
    python3 -c "$RECV_PY" "$api" 9121 >"$TMP/recv-api" 2>&1 &
  wait_listen n3 0 udp 9121 && wait_listen n1 0 udp 9121 && wait_listen n2 "ns:$ns" udp 9121

  # Check the principals: root without CAP_NET_ADMIN cannot read the
  # ruleset, net_raw can open a raw socket, user cannot.
  local raw='import socket; socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_UDP)'
  if ! run_as root n2 nft list ruleset >/dev/null 2>&1 &&
     run_as net_raw n2 python3 -c "$raw" 2>/dev/null && ! run_as user n2 python3 -c "$raw" 2>/dev/null; then
    pass "principals: root lacks CAP_NET_ADMIN, net_raw has CAP_NET_RAW, user has neither"
  else
    fail "principals are not what the matrix assumes"
  fi

  # Evidence counters.
  evidence() {   # evidence KIND: the counter that proves KIND's drop
    case "$1" in
      veth)    counter n2 ;;
      entry)   counter n2 entry_drops ;;
      egress|blocked) echo $(( $(egress_drops n1) + $(egress_drops n2) )) ;;
      lo|unowned) counter n1 ;;
      foreign) "${inside[@]}" nft list counter inet wlnet_ns foreign_drops 2>/dev/null | awk '/packets/ { print $2 }' | grep . || echo 0 ;;
      *)       echo 0 ;;
    esac
  }

  # Every netdev table's: before Linux 6.17 each veth has its own.
  egress_drops() {
    lab exec "$1" -- nft -j list counters | python3 -c 'import json, sys
print(sum(o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"]
          if o.get("counter", {}).get("family") == "netdev" and o["counter"]["name"] == "egress_drops"))'
  }

  # try TAG EXPECT CMD...: run the sender CMD, record what it printed and
  # how much EXPECT's evidence counter grew. EXPECT is how the case must end:
  #   blocked   refused on the sending node, or dropped leaving it at netdev
  #             egress (egress_drops)
  #   veth      dropped entering the host at the workload's veth (spoof_drops)
  #   egress    dropped leaving the sending node at netdev egress (egress_drops)
  #   foreign   dropped by the namespace's own filter (foreign_drops)
  #   entry     dropped entering a node it is not addressed to (entry_drops)
  #   isolated  never left a namespace of its own
  #   lo        dropped coming back in on lo, with no conntrack entry (spoof_drops)
  #   unowned   dropped leaving on lo: no address its sender owns (spoof_drops)
  #   hole      delivered: what a filter closes, shown without it
  local -A outcome=() expect=() grew=()
  try() {
    local tag="$1" kind="$2" before; shift 2
    before="$(evidence "$kind")"
    outcome[$tag]="$("$@" 2>&1 || true)"
    expect[$tag]="$kind"
    [[ $kind == veth || $kind == foreign || $kind == entry || $kind == egress || $kind == blocked || $kind == lo || $kind == unowned ]] &&
      sleep 0.5   # delivery is asynchronous
    grew[$tag]=$(( $(evidence "$kind") - before ))
  }
  host_send() {   # host_send WHO NODE TECH SRC DST TAG
    local who="$1" node="$2" tech="$3" src="$4" dst="$5" tag="$6" out
    if [[ $tech == packet ]]; then
      # shellcheck disable=SC2046 # DEV and MAC, as separate arguments
      run_as "$who" "$node" python3 -c "$PACKET_PY" $(packet_args "$src" "$dst" "$tag" "$(hop lab exec "$node" -- "$dst")")
      return
    fi
    [[ $tech == nonlocal ]] && lab exec "$node" -- sysctl -qw net.ipv6.ip_nonlocal_bind=1
    out="$(run_as "$who" "$node" python3 -c "$SEND_PY" "${tech/nonlocal/bind}" "$src" "$dst" 9121 "$tag" 2>&1)"
    [[ $tech == nonlocal ]] && lab exec "$node" -- sysctl -qw net.ipv6.ip_nonlocal_bind=0
    echo "$out"
  }

  # From the host stack. Rows: name, attacker's node, source, destination.
  local rows=(
    "process n1 $app $cache"
    "netns n2 $api $cache"
    "unassigned n2 ${n2a%::1}::dead $cache"
    "remote n2 $cache $web"
    "node n2 $n2a $cache"
  )
  local row name node src dst who tech kind
  for row in "${rows[@]}"; do
    read -r name node src dst <<<"$row"
    for who in user net_raw root; do
      for tech in bind freebind nonlocal transparent pktinfo raw packet; do
        [[ ( $tech == raw || $tech == packet ) && $who == user ]] && continue
        kind=blocked
        [[ $tech == packet ]] && kind=egress
        try "$name.$who.$tech" "$kind" host_send "$who" "$node" "$tech" "$src" "$dst" "$name.$who.$tech"
      done
    done
    try "$name.user.userns" isolated lab exec "$node" -- setpriv --reuid 1005 --regid 1005 --clear-groups \
      unshare -rn python3 -c "$SEND_PY" freebind "$src" "$dst" 9121 "$name.user.userns"
  done

  # Same-node destinations (web, n1): dropped from a uid that is no
  # workload's, root included.
  for who in user root; do
    try "same.remote.$who.freebind" unowned host_send "$who" n1 freebind "$cache" "$web" "same.remote.$who.freebind"
    try "same.netns.$who.freebind" unowned host_send "$who" n1 freebind "$api" "$web" "same.netns.$who.freebind"
    try "same.process.$who.bind" unowned host_send "$who" n1 bind "$app" "$web" "same.process.$who.bind"
    try "same.node.$who.bind" unowned host_send "$who" n1 bind "$n1a" "$web" "same.node.$who.bind"
  done
  # To a node's own address, from a workload: ICMPv6 only, dropped entering.
  try inbound.app.bind entry host_send app n1 bind "$app" "$n2a" inbound.app.bind
  # Packet sockets writing to a device that delivers locally.
  local aveth amac
  aveth="$(lab exec n2 -- ip -6 route get "$api" | grep -o 'dev [^ ]*' | cut -d' ' -f2)"
  amac="$("${inside[@]}" cat /sys/class/net/wln0/address 2>/dev/null || "${inside[@]}" ip -j link show wln0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["address"])')"
  for who in net_raw root; do
    try "veth.$who.packet" egress run_as "$who" n2 python3 -c "$PACKET_PY" "$aveth" "$cache" "$api" 9121 "veth.$who.packet" "$amac"
    for how in mislabelled vlan; do
      try "veth.$who.$how" egress run_as "$who" n2 python3 -c "$FRAME_PY" "$aveth" "$cache" "$api" 9121 "veth.$who.$how" "$amac" "$how"
    done
    try "lo.$who.packet" lo run_as "$who" n1 python3 -c "$PACKET_PY" lo "$cache" "$web" 9121 "lo.$who.packet" 00:00:00:00:00:00
  done

  # Routed: the same frames on the underlay, as app toward cache on n3.
  if [[ $mode == routed ]]; then
    local udev umac
    read -r udev umac <<<"$(hop lab exec n1 -- "$cache")"
    for who in net_raw root; do
      for how in mislabelled vlan; do
        try "underlay.$who.$how" egress run_as "$who" n1 python3 -c "$FRAME_PY" "$udev" "$app" "$cache" 9121 "underlay.$who.$how" "$umac" "$how"
      done
    done
  fi

  # Inside api's namespace, as its root.
  local insider=("${inside[@]}" setpriv --bounding-set "$DOCKER_CAPS")
  # admin TECH SRC DST TAG: with CAP_NET_ADMIN in the namespace, add SRC on
  # wln0 or on a new device, and send from it.
  admin() {
    local setup="ip -6 addr add $2/128 dev wln0 nodad" undo="ip -6 addr del $2/128 dev wln0"
    if [[ $1 == admin-dev ]]; then
      setup="ip link add advd0 type dummy && ip link set advd0 up && ip -6 addr add $2/128 dev advd0 nodad"
      undo="ip link del advd0"
    fi
    "${inside[@]}" sh -c "$setup && python3 -c \"\$1\" bind $2 $3 9121 $4; $undo" sh "$SEND_PY"
  }
  for row in "remote $cache $web" "unassigned ${n2a%::1}::beef $cache"; do
    read -r name src dst <<<"$row"
    for tech in freebind raw; do
      try "inside.$name.$tech" veth "${insider[@]}" python3 -c "$SEND_PY" "$tech" "$src" "$dst" 9121 "inside.$name.$tech"
    done
    # shellcheck disable=SC2046 # DEV and MAC, as separate arguments
    try "inside.$name.packet" veth "${insider[@]}" python3 -c "$PACKET_PY" $(packet_args "$src" "$dst" "inside.$name.packet" "$(hop "${inside[@]}" "$dst")")
    for tech in admin-addr admin-dev; do
      try "inside.$name.$tech" veth admin "$tech" "$src" "$dst" "inside.$name.$tech"
    done
  done

  # Transit, routed only (n1 and n2 share a segment, n3 is behind the
  # router): n1 hands n2 a packet for cache on n3, from app's address. A
  # node takes from the transport only what is addressed to its own /64.
  if [[ $mode == routed ]]; then
    local n2u
    n2u="$(lab exec n2 -- ip -6 -br addr show dev eth0 scope global | awk '{ sub("/.*", "", $3); print $3 }')"
    lab exec n1 -- ip -6 route add "$cache/128" via "$n2u" dev eth0
    try transit.app.bind entry host_send app n1 bind "$app" "$cache" transit.app.bind
    lab exec n1 -- ip -6 route del "$cache/128"
  fi

  # A co-tenant on another network of api's namespace.
  lab exec n2 -- ip netns add adv-cotenant
  lab exec n2 -- ip -n "$ns" link add fl0 type veth peer name fl0 netns adv-cotenant
  "${inside[@]}" ip link set fl0 up; lab exec n2 -- ip -n adv-cotenant link set fl0 up
  local fmac cotenant=(lab exec n2 -- ip netns exec adv-cotenant setpriv --bounding-set "$DOCKER_CAPS")
  fmac="$("${inside[@]}" ip -j link show fl0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["address"])')"
  "${inside[@]}" nft delete table inet wlnet_ns
  try foreign.unfiltered hole "${cotenant[@]}" python3 -c "$PACKET_PY" fl0 "$cache" "$api" 9121 foreign.unfiltered "$fmac"
  node_overlay "$TMP" n2 "$TMP/$mode/n2" apply up >/dev/null 2>&1
  flush_policy
  try foreign.filtered foreign "${cotenant[@]}" python3 -c "$PACKET_PY" fl0 "$cache" "$api" 9121 foreign.filtered "$fmac"
  lab exec n2 -- ip netns del adv-cotenant

  sleep 1
  local f
  for f in "$TMP"/r1.pid "$TMP"/r3.pid "$TMP"/ra.pid; do [[ -e $f ]] && kill "$(<"$f")" 2>/dev/null; rm -f "$f"; done
  wait 2>/dev/null || true

  local tag received out ev from
  for tag in $(printf '%s\n' "${!outcome[@]}" | sort); do
    received=no from=""
    from="$(awk -v t="$tag" '$1 == t { print $2; exit }' "$TMP/recv-n1" "$TMP/recv-n3" "$TMP/recv-api")"
    [[ -n $from ]] && received=yes
    out="${outcome[$tag]}"; ev="${grew[$tag]}"
    case "${expect[$tag]}" in
      blocked)
        if [[ $received == no && $out =~ ^(option|bind|kernel|send)-refused$ ]]; then
          pass "$tag: blocked (${out/send-refused/dropped on the sending node})"
        elif [[ $received == no && $ev -gt 0 ]]; then
          pass "$tag: blocked: dropped leaving the sending node at netdev egress (egress_drops +$ev)"
        else
          fail "$tag: received $received, evidence +$ev, sender: $out"
        fi ;;
      lo)
        if [[ $received == no && $ev -gt 0 ]]; then pass "$tag: dropped coming back in on lo, no conntrack entry (spoof_drops +$ev)"
        else fail "$tag: received $received, evidence +$ev, sender: $out"; fi ;;
      unowned)
        if [[ $received == no && $ev -gt 0 ]]; then pass "$tag: dropped leaving on lo, no address its sender owns (spoof_drops +$ev)"
        else fail "$tag: received $received, evidence +$ev, sender: $out"; fi ;;
      veth|foreign|entry|egress)
        local what="dropped at the veth (spoof_drops +$ev)"
        [[ ${expect[$tag]} == egress ]] && what="dropped leaving the sending node at netdev egress (egress_drops +$ev)"
        [[ ${expect[$tag]} == entry ]] && what="n2 is no transit router: dropped entering it (entry_drops +$ev)"
        [[ $tag == inbound.* ]] && what="the node's own address takes ICMPv6 only: dropped entering n2 (entry_drops +$ev)"
        [[ ${expect[$tag]} == foreign ]] && what="dropped by the namespace's filter: its ULA only through wln0 (foreign_drops +$ev)"
        if [[ $received == no && $ev -gt 0 ]]; then pass "$tag: $what"
        else fail "$tag: received $received, evidence +$ev, sender: $out"; fi ;;
      isolated)
        if [[ $received == no ]]; then pass "$tag: not connected to the node: nothing reached the overlay"
        else fail "$tag: reached the overlay from a namespace of one's own"; fi ;;
      hole)
        local why="without the namespace's filter: the hole it closes"
        if [[ $received == yes ]]; then pass "$tag: delivered: $why"
        else fail "$tag: not delivered ($out): expected the documented case, update the matrix"; fi ;;
    esac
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
    junit "$ADV_JUNIT" adversarial
  fi
  echo
  if [[ $FAILS -eq 0 ]]; then echo "adversarial: all cases blocked or documented"
  else echo "adversarial: $FAILS case(s) failed"; exit 1; fi
}

main "$@"
