#!/usr/bin/env bash
# wlnet lab: a throwaway multi-node network on your laptop.
#
# Everything lives inside one network and mount namespace held open by a
# background process, in a user namespace of its own when rootless, without
# one as root (which real Docker containers need). Your real network,
# firewall and /run/netns are never touched; `lab down` (or a reboot) removes
# it all. LAB_ID names an instance, so several labs can run side by side.
# LAB_KERNEL (e.g. 6.12.0) is the kernel release wlnet reads in the lab, to
# take an older kernel's paths on this one. The kernel's own behaviour stays
# this one's: a netdev chain outlives its device from 6.17.
#
# Topology ("split", the default):
#
#                      ┌──────── router (the lab's root netns) ────────┐
#                      │  segA 192.168.10.1/24      segB 192.168.20.1/24 │
#                      │       fd00:a::1/64              fd00:b::1/64    │
#                      └───────┬────────────────────────────┬──────────┘
#                    bridge segA                       bridge segB
#                    ┌────┴────┐                            │
#              n1 eth0      n2 eth0                    n3 eth0
#          192.168.10.11  192.168.10.12             192.168.20.13
#          fd00:a::11     fd00:a::12                fd00:b::13
#
# The underlay is dual-stack: IPv4 like most provider networks (WireGuard
# endpoints), IPv6 because the overlay is IPv6-only and routed mode needs an
# IPv6 next hop.
#
# n1 and n2 share an L2 segment; n3 is one routed hop away. So host-gw style
# routing works for n1↔n2 but needs the router to carry the routes for
# n1↔n3, as a VPC route table would, while WireGuard reaches every node.
#
# "flat": all three nodes on segA (192.168.10.11-13, fd00:a::11-13), segB unused.
#
# Usage: lab.sh <command> [args]
#   up [flat|split]          build the lab (default: split)
#   down                     destroy it
#   status                   nodes, addresses, routes
#   exec <node> <cmd...>     run a command in a node (node "router" = lab root)
#   shell <node>             interactive shell in a node
#   check                    ping every node pair over the underlay (IPv4 and IPv6)
#   capture <node> [iface] [tcpdump args...]
#                            tcpdump inside a node (default iface eth0)
#   doctor                   check kernel/tools support for every transport

set -euo pipefail

SELF="$(readlink -f "$0")"
STATE_DIR="${XDG_RUNTIME_DIR:-/tmp}/wlnet-lab-$(id -u)${LAB_ID:+-$LAB_ID}"
AS_ROOT=0; [[ $(id -u) == 0 ]] && AS_ROOT=1
PID_FILE="$STATE_DIR/holder.pid"
TOPO_FILE="$STATE_DIR/topology"

NODES=(n1 n2 n3)

die()  { echo "lab: $*" >&2; exit 1; }
info() { echo "lab: $*" >&2; }

holder_pid() {
  [[ -f $PID_FILE ]] || return 1
  local pid; pid="$(<"$PID_FILE")"
  kill -0 "$pid" 2>/dev/null || return 1
  echo "$pid"
}

# Run a command inside the lab's namespaces (rootless: as uid 0 of its userns).
in_lab() {
  local pid; pid="$(holder_pid)" || die "not running (lab.sh up)"
  if [[ $AS_ROOT == 1 ]]; then nsenter -t "$pid" -n -m -- "$@"
  else nsenter -t "$pid" -U -n -m --preserve-credentials -- "$@"; fi
}

in_node() {
  local node="$1"; shift
  if [[ $node == router ]]; then
    in_lab "$@"
  else
    valid_node "$node"
    # nsenter, not `ip netns exec`: its throwaway mount namespace would hide
    # namespaces the node creates. /sys is not remounted: inspect with ip.
    in_lab nsenter --net="/run/netns/$node" -- "$@"
  fi
}

valid_node() {
  local n
  for n in "${NODES[@]}"; do [[ $n == "$1" ]] && return 0; done
  die "unknown node '$1' (nodes: ${NODES[*]} router)"
}

# node -> "segment addr4/prefix gw4 addr6/prefix gw6"
node_net() {
  local topo="$1" node="$2"
  case "$topo:$node" in
    split:n1|flat:n1) echo "segA 192.168.10.11/24 192.168.10.1 fd00:a::11/64 fd00:a::1" ;;
    split:n2|flat:n2) echo "segA 192.168.10.12/24 192.168.10.1 fd00:a::12/64 fd00:a::1" ;;
    split:n3)         echo "segB 192.168.20.13/24 192.168.20.1 fd00:b::13/64 fd00:b::1" ;;
    flat:n3)          echo "segA 192.168.10.13/24 192.168.10.1 fd00:a::13/64 fd00:a::1" ;;
    *) die "no address for $node in topology $topo" ;;
  esac
}

# Runs inside the lab namespaces. Its trace doubles as a recipe for building
# the topology by hand.
inner_setup() {
  local topo="$1"
  [[ ${LAB_QUIET:-0} == 1 ]] || set -x
  ip link set lo up
  sysctl -qw net.ipv4.ip_forward=1
  sysctl -qw net.ipv6.conf.all.forwarding=1
  # No IPv6 duplicate address detection: otherwise every address, link-local
  # ones included, stays tentative for a second or two and the first packets
  # across the router stall on neighbour discovery.
  sysctl -qw net.ipv6.conf.default.accept_dad=0

  ip link add segA type bridge && ip link set segA up
  ip addr add 192.168.10.1/24 dev segA && ip addr add fd00:a::1/64 dev segA
  ip link add segB type bridge && ip link set segB up
  ip addr add 192.168.20.1/24 dev segB && ip addr add fd00:b::1/64 dev segB

  # Highest gid mapped into the lab (0 without a subordinate range).
  local maxgid
  maxgid="$(awk '{ m = $1 + $3 - 1 } m > x { x = m } END { print x + 0 }' /proc/self/gid_map)"

  local node seg addr gw addr6 gw6
  for node in "${NODES[@]}"; do
    read -r seg addr gw addr6 gw6 <<<"$(node_net "$topo" "$node")"
    ip netns add "$node"
    ip netns exec "$node" sysctl -qw net.ipv6.conf.default.accept_dad=0
    ip -n "$node" link set lo up
    ip link add eth0 netns "$node" type veth peer name "$seg-$node"
    ip link set "$seg-$node" master "$seg" up
    ip -n "$node" addr add "$addr" dev eth0
    ip -n "$node" addr add "$addr6" dev eth0
    ip -n "$node" link set eth0 up
    ip -n "$node" route add default via "$gw"
    ip -n "$node" -6 route add default via "$gw6"
    ip netns exec "$node" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$node" sysctl -qw net.ipv6.conf.all.forwarding=1
    # Unprivileged ping for workload users.
    ip netns exec "$node" sysctl -qw net.ipv4.ping_group_range="0 $maxgid"
  done
  set +x
}

# start:count of the user's first subordinate range, capped to 65535 ids
# (mapped to inner ids 1..count).
subid_range() {
  local line start count
  line="$(grep -E "^($(id -un)|$(id -u)):" "$1" 2>/dev/null | head -1)" || return 1
  [[ -n $line ]] || return 1
  IFS=: read -r _ start count <<<"$line"
  (( count > 65535 )) && count=65535
  echo "$start:$count"
}

cmd_up() {
  local topo="${1:-split}"
  [[ $topo == split || $topo == flat ]] || die "topology must be split or flat"
  if holder_pid >/dev/null; then die "already running ($(<"$TOPO_FILE")); lab.sh down first"; fi
  command -v nsenter >/dev/null || die "nsenter missing (util-linux)"
  mkdir -p "$STATE_DIR"

  # The holder process keeps the namespaces alive. A private tmpfs gives
  # `ip netns` its own /run/netns and wlnet its own /run/wlnet. Rootless, it
  # covers all of /run, since the user cannot create either directory; as
  # root only those two, so the host's Docker socket stays visible.
  # /etc/hosts is a private copy, where the nodes install the overlay's
  # names. With a subordinate uid range, a rootless lab also maps uids
  # 1..65535; without one, only uid 0 exists.
  if [[ $AS_ROOT == 1 ]]; then
    setsid unshare -nm --propagation private \
      sh -c 'mkdir -p /run/netns /run/wlnet && mount -t tmpfs tmpfs /run/netns &&
        mount -t tmpfs tmpfs /run/wlnet && cp /etc/hosts /run/wlnet/hosts &&
        mount --bind /run/wlnet/hosts /etc/hosts && exec sleep infinity' \
      </dev/null >/dev/null 2>&1 &
  else
    local maps=()
    if subid="$(subid_range /etc/subuid)" && subgid="$(subid_range /etc/subgid)"; then
      maps=(--map-users="1:${subid%:*}:${subid#*:}" --map-groups="1:${subgid%:*}:${subgid#*:}")
    else
      info "no /etc/subuid range for $(id -un): only uid 0 in the lab"
    fi
    setsid unshare -rnm --propagation private "${maps[@]}" \
      sh -c 'mount -t tmpfs tmpfs /run && mkdir /run/netns /run/wlnet && cp /etc/hosts /run/hosts &&
        mount --bind /run/hosts /etc/hosts && exec sleep infinity' \
      </dev/null >/dev/null 2>&1 &
  fi
  echo $! >"$PID_FILE"
  echo "$topo" >"$TOPO_FILE"

  for _ in $(seq 50); do
    lab_ready 2>/dev/null && break
    sleep 0.1
  done
  lab_ready || { cmd_down; die "holder did not start (user namespaces disabled?)"; }
  if [[ -n ${LAB_KERNEL:-} ]]; then
    in_lab sh -c 'echo "$1" >/run/wlnet/.osrelease && mount --bind /run/wlnet/.osrelease /proc/sys/kernel/osrelease' \
      sh "$LAB_KERNEL" || { cmd_down; die "cannot set the lab's kernel release"; }
  fi

  in_lab bash "$SELF" __setup "$topo"
  info "up ($topo). Try: lab.sh check | lab.sh shell n1"
}

# The holder execs sleep only once its tmpfs is mounted. setsid, unshare
# and sh each exec the next, so the pid stays the same throughout.
lab_ready() { local pid; pid="$(holder_pid)" && [[ $(</proc/"$pid"/comm) == sleep ]]; }

cmd_down() {
  local pid
  if pid="$(holder_pid)"; then
    kill "$pid"
    info "down"
  else
    info "not running"
  fi
  rm -f "$PID_FILE" "$TOPO_FILE"
}

cmd_status() {
  holder_pid >/dev/null || die "not running"
  echo "topology: $(<"$TOPO_FILE")"
  echo "== router"
  in_lab ip -br addr | grep -vE '^lo |@NONE' | sed 's/^/   /'
  local n
  for n in "${NODES[@]}"; do
    echo "== $n"
    in_node "$n" ip -br addr | grep -vE '^lo |@NONE' | sed 's/^/   /'
    in_node "$n" ip route | sed 's/^/   route: /'
  done
}

cmd_check() {
  local topo; topo="$(<"$TOPO_FILE")" 2>/dev/null || die "not running"
  local src dst addr addr6 fail=0 r4 r6
  printf '%-4s' ""; for dst in "${NODES[@]}"; do printf '%-10s' "$dst"; done; echo "  (v4/v6)"
  for src in "${NODES[@]}"; do
    printf '%-4s' "$src"
    for dst in "${NODES[@]}"; do
      if [[ $src == "$dst" ]]; then printf '%-10s' "-"; continue; fi
      read -r _ addr _ addr6 _ <<<"$(node_net "$topo" "$dst")"
      r4=ok; r6=ok
      in_node "$src" ping -c1 -W1 "${addr%/*}" >/dev/null 2>&1 || { r4=FAIL; fail=$((fail+1)); }
      in_node "$src" ping -6 -c1 -W1 "${addr6%/*}" >/dev/null 2>&1 || { r6=FAIL; fail=$((fail+1)); }
      printf '%-10s' "$r4/$r6"
    done
    echo
  done
  [[ $fail -eq 0 ]]
}

cmd_capture() {
  local node="${1:?node}"; shift
  local iface="eth0"
  if [[ $# -gt 0 && $1 != -* ]]; then iface="$1"; shift; fi
  command -v tcpdump >/dev/null || die "tcpdump not installed"
  in_node "$node" tcpdump -ni "$iface" "$@"
}

cmd_doctor() {
  local t rc=0
  for t in ip nsenter unshare wg nft tcpdump; do
    if command -v "$t" >/dev/null; then printf '  %-8s ok\n' "$t"
    else printf '  %-8s MISSING\n' "$t"; rc=1; fi
  done
  echo "link types (created in a scratch namespace):"
  unshare -rn bash -c '
    try() { local name=$1; shift; if ip link add t0 "$@" 2>/dev/null; then ip link del t0; printf "  %-10s ok\n" "$name"; else printf "  %-10s UNAVAILABLE\n" "$name"; fi; }
    try veth      type veth peer name t1
    try bridge    type bridge
    try dummy     type dummy
    try wireguard type wireguard
  ' || rc=1
  return $rc
}

case "${1:-}" in
  up)      shift; cmd_up "$@" ;;
  down)    cmd_down ;;
  status)  cmd_status ;;
  exec)    shift; node="${1:?node}"; shift; [[ ${1:-} == -- ]] && shift; in_node "$node" "$@" ;;
  shell)   shift; node="${1:?node}"
           in_node "$node" env PS1="[lab:$node] \w# " bash --norc -i ;;
  check)   cmd_check ;;
  capture) shift; cmd_capture "$@" ;;
  doctor)  cmd_doctor ;;
  __setup) shift; inner_setup "$@" ;;
  *)       sed -n '2,/^set -euo/p' "$SELF" | sed '$d; s/^# \{0,1\}//'; exit 1 ;;
esac
