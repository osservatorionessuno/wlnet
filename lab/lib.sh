# shellcheck shell=bash
# Shared by e2e.sh, adversarial.sh and bench.sh: build wlnet, compile
# testdata/lab for every node and bring up a fresh lab with wlnet apply run
# in each node; record the checks' results. Sourced, not executed.

LIB_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$LIB_HERE/.." && pwd)"
LAB="$LIB_HERE/lab.sh"
NODES=(n1 n2 n3)

lab() { "$LAB" "$@"; }

# overlay_preflight: tools and the subordinate uid range the lab needs.
overlay_preflight() {
  local t
  for t in go wg ip ping nft setpriv "$@"; do
    command -v "$t" >/dev/null || { echo "$t not installed" >&2; return 1; }
  done
  [[ $(id -u) == 0 ]] || grep -qE "^($(id -un)|$(id -u)):" /etc/subuid 2>/dev/null ||
    { echo "needs a subordinate uid range for $(id -un) in /etc/subuid (workloads run as real users), or root" >&2; return 1; }
  if lab status >/dev/null 2>&1; then
    echo "a lab is already running; lab.sh down first (never reused)" >&2
    return 1
  fi
}

# overlay_tmpdir: a scratch directory the lab can see (not under /run, where
# the lab mounts its own tmpfs).
overlay_tmpdir() {
  local d
  d="$(mktemp -d "${E2E_TMP:-/tmp}/wlnet-lab.XXXXXX")"
  [[ $d != /run/* ]] || { echo "E2E_TMP must not be under /run" >&2; rm -rf "$d"; return 1; }
  echo "$d"
}

# DOCKER_LAB=1 adopts db's namespace from a real Docker holder container
# (testdata's netns_from), which needs a root lab and a reachable daemon;
# docker_lab tells whether both are there. Otherwise db's namespace is
# created like the others.
HOLDER="wln-lab${LAB_ID:+-$LAB_ID}-db"
LAB_IMAGE="${LAB_IMAGE:-busybox:1.36}"
docker_lab() { [[ $(id -u) == 0 ]] && command -v docker >/dev/null && docker info >/dev/null 2>&1; }
holder_up() {
  docker rm -f "$HOLDER" >/dev/null 2>&1 || true
  docker run -d --name "$HOLDER" --network none "$LAB_IMAGE" sleep 1d >/dev/null
}
docker_down() { docker rm -f "$HOLDER" "$HOLDER-app" "$HOLDER-cotenant" >/dev/null 2>&1 || true; }

# overlay_build <tmp>: build <tmp>/wlnet.
overlay_build() { (cd "$ROOT" && go build -o "$1/wlnet" ./cmd/wlnet); }

# overlay_lab_up <mode> <tmp>: compile testdata/lab in <mode> (routed,
# wireguard, or byo: wireguard over an existing link) into <tmp>/<mode>/<node>,
# start a fresh lab and apply on each node. wireguard and byo get fresh
# keys, byo first sets up wg0 as an operator would, and routed puts every
# node's provider routes on the lab router. Sets FACTS.
overlay_lab_up() {
  local mode="$1" tmp="$2" n out pub dst via
  local decl="$tmp/decl-$mode.yml"
  FACTS="$tmp/facts-$mode.yml"

  if [[ $mode == byo ]]; then
    sed -E "/^transport:/,/^$/ s/^(  mode: )[a-z]+(.*)$/\\1wireguard\\2\\n  link: wg0/" \
      "$ROOT/testdata/lab/decl.yml" >"$decl"
  else
    sed -E "/^transport:/,/^$/ s/^(  mode: )[a-z]+/\\1$mode/" "$ROOT/testdata/lab/decl.yml" >"$decl"
    # The routed run has overlay.hosts off.
    if [[ $mode == routed ]]; then sed -i '/^  hosts: true/d' "$decl"; fi
  fi
  if [[ ${DOCKER_LAB:-0} == 1 ]]; then
    sed -i "s/docker:wln-db-ns/docker:$HOLDER/" "$decl"
  else
    sed -i 's/netns_from: "docker:wln-db-ns" //' "$decl"
  fi
  cp "$ROOT/testdata/lab/facts.yml" "$FACTS"
  if [[ $mode != routed ]]; then
    for n in "${NODES[@]}"; do
      (umask 077; wg genkey >"$tmp/$n.key")
      pub="$(wg pubkey <"$tmp/$n.key")"
      awk -v node="  $n:" -v pub="$pub" '
        $0 == node { inside = 1 }
        inside && /wireguard_public_key:/ { sub(/:.*/, ": " pub); inside = 0 }
        { print }' "$FACTS" >"$FACTS.tmp" && mv "$FACTS.tmp" "$FACTS"
    done
  fi

  overlay_compile "$tmp" "$mode" "$decl" "$FACTS" "$mode" "${NODES[@]}" || return 1

  lab down >/dev/null 2>&1 || true
  LAB_QUIET=1 lab up split >/dev/null 2>&1

  if [[ $mode == byo ]]; then byo_link_up "$tmp" "$mode" || return 1; fi
  if [[ ${DOCKER_LAB:-0} == 1 ]]; then holder_up || return 1; fi
  pause_up "$tmp" || return 1
  overlay_apply "$tmp" "$mode" "${NODES[@]}" || return 1
  if [[ $mode == routed ]]; then
    cat "$tmp"/routed/*/etc/wlnet/provider-routes.txt 2>/dev/null | grep -v '^#' |
      awk '{ print $1, $3 }' | sort -u |
      while read -r dst via; do lab exec router -- ip -6 route replace "$dst" via "$via"; done
  fi
}

# byo_link_up <tmp> <mode>: the operator's own WireGuard mesh on wg0. Node
# nK is 10.99.0.1K, and each peer's AllowedIPs also carry its overlay /64,
# as an operator adopting the overlay would add them.
byo_link_up() {
  local tmp="$1" mode="$2" n m k j sub underlay pub
  for n in "${NODES[@]}"; do
    k="${n#n}"
    lab exec "$n" -- sh -c "ip link add wg0 type wireguard &&
      wg set wg0 private-key $tmp/$n.key listen-port 51820 &&
      ip addr add 10.99.0.1$k/24 dev wg0 && ip link set wg0 mtu 1420 up" || return 1
    for m in "${NODES[@]}"; do
      [[ $m == "$n" ]] && continue
      j="${m#n}"
      pub="$(wg pubkey <"$tmp/$m.key")"
      sub="$(overlay_addr "$tmp" "$mode" "$m")"; sub="${sub%::1}::/64"
      underlay="$(awk -v node="  $m:" '$0 == node { f = 1 } f && /underlay:/ { sub(/\/.*/, "", $2); print $2; exit }' "$FACTS")"
      lab exec "$n" -- wg set wg0 peer "$pub" endpoint "$underlay:51820" \
        allowed-ips "10.99.0.1$j/32,$sub" || return 1
    done
  done
}

# overlay_compile <tmp> <mode> <decl> <facts> <out-tag> <node...>: compile into
# <tmp>/<out-tag>/<node>; in wireguard mode, install <tmp>/<node>.key.
overlay_compile() {
  local tmp="$1" mode="$2" decl="$3" facts="$4" tag="$5" n out
  shift 5
  for n in "$@"; do
    out="$tmp/$tag/$n"
    rm -rf "$out"
    if ! "$tmp/wlnet" compile -d "$decl" -f "$facts" -n "$n" -o "$out" >/dev/null 2>"$tmp/compile.err"; then
      cat "$tmp/compile.err" >&2; echo "compile $n failed" >&2; return 1
    fi
    if [[ $mode == wireguard ]]; then install -m 600 "$tmp/$n.key" "$out/etc/wlnet/wireguard.key"; fi
  done
}

# overlay_apply <tmp> <out-tag> <node...>: run apply up on each node.
overlay_apply() {
  local tmp="$1" tag="$2" n
  shift 2
  for n in "$@"; do
    node_overlay "$tmp" "$n" "$tmp/$tag/$n" apply up || { echo "$n: apply up failed" >&2; return 1; }
  done
}

# node_overlay <tmp> <node> <out> apply|watch [args...]: run wlnet in a node
# on the files compiled into <out>. The state directory is per node, not per
# <out>, because it describes what is loaded in the node.
node_overlay() {
  local tmp="$1" node="$2" out="$3" cmd="$4"
  shift 4
  lab exec "$node" -- "$tmp/wlnet" "$cmd" -d "$out/etc/wlnet" -state "$tmp/state/$node" \
    -run-user "$tmp/run-user" "$@"
}

# pause_up <tmp> stands in for the Podman pause process of the rootless user
# behind testdata's pod workload on n2: a process of that user holding a
# user namespace of its own (unshare -U), its PID written where Podman keeps
# it under <tmp>/run-user (node_overlay's -run-user). pause_down ends it.
POD_UID=1004
pause_pidfile() { echo "$1/run-user/$POD_UID/libpod/tmp/pause.pid"; }
pause_up() {
  local f; f="$(pause_pidfile "$1")"
  pause_down "$1"
  mkdir -p "$(dirname "$f")"
  lab exec n2 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$f" \
    setpriv --reuid "$POD_UID" --regid "$POD_UID" --clear-groups unshare -U -r sleep infinity >/dev/null 2>&1 &
  disown "$!"   # it outlives the caller's jobs: a bare wait must not wait for it
  for _ in $(seq 30); do [[ -s $f ]] && return 0; sleep 0.1; done
  echo "pause_up: the stand-in did not start" >&2; return 1
}
pause_down() {
  local f; f="$(pause_pidfile "$1")"
  # Tests write bogus values here, so a failed kill is not fatal.
  if [[ -s $f ]]; then kill "$(<"$f")" 2>/dev/null || true; fi
  rm -f "$f"
}

# overlay_addr <tmp> <mode> <name>: overlay address of a node or workload.
overlay_addr() { awk -v n="$3.wln" '$2 == n { print $1 }' "$1/$2/n1/etc/wlnet/hosts"; }

# A tiny TCP/UDP listener and prober, passed inline (python3 -c) because
# workload users cannot read files under the developer's home directory.
#   listen tcp|udp ADDR PORT   tcp: accept and close; udp: echo
#   probe  tcp|udp ADDR PORT [SRC]   exit 0 if reached (tcp: connected; udp: echo
#                              back); SRC binds the source, as an application binding its ULA does
PROBE_PY='
import socket, sys
cmd, proto, addr, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
if cmd == "listen":
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    if proto == "tcp":
        s.listen(16)
        while True:
            c, _ = s.accept(); c.close()
    while True:
        data, peer = s.recvfrom(64); s.sendto(data, peer)
s.settimeout(1.5)
if len(sys.argv) > 5:
    s.bind((sys.argv[5], 0))
try:
    if proto == "tcp":
        s.connect((addr, port))
    else:
        s.sendto(b"x", (addr, port)); s.recvfrom(64)
except OSError:
    sys.exit(1)
'

# as_wl <node> <who> <cmd...>: run as a workload: <who> is a uid (process),
# "ns:<netns>" (namespaced) or "root".
as_wl() {
  local node="$1" who="$2"; shift 2
  case "$who" in
    root) lab exec "$node" -- "$@" ;;
    ns:*) lab exec "$node" -- ip netns exec "${who#ns:}" "$@" ;;
    *)    lab exec "$node" -- setpriv --reuid "$who" --regid "$who" --clear-groups "$@" ;;
  esac
}

# Docker's default capability set: no net_admin, no sys_admin.
# shellcheck disable=SC2034 # used by the scripts sourcing this file
DOCKER_CAPS=-all,+chown,+dac_override,+fowner,+fsetid,+kill,+setgid,+setuid,+setpcap,+net_bind_service,+net_raw,+sys_chroot,+mknod,+audit_write,+setfcap

# PACKET_PY DEV SRC DST PORT TAG [MAC]: send one UDP datagram as a whole
# IPv6 packet on DEV through an AF_PACKET socket, to MAC on Ethernet devices.
# shellcheck disable=SC2034 # used by the scripts sourcing this file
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
    # EPERM: dropped at an IP hook; ENOBUFS: dropped at netdev egress.
    print("send-refused" if e.errno in (1, 105) else "error:%s" % e)
'

# probe_listen <pidfile> <node> <who> tcp|udp <addr> <port>: background
# listener. The pidfile is written by the lab's root, not the workload user
# (who cannot write into the test's private directory).
probe_listen() {
  local pidfile="$1" node="$2" who="$3" proto="$4" addr="$5" port="$6" pre=()
  case "$who" in
    root) ;;
    ns:*) pre=(ip netns exec "${who#ns:}") ;;
    *)    pre=(setpriv --reuid "$who" --regid "$who" --clear-groups) ;;
  esac
  lab exec "$node" -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$pidfile" \
    "${pre[@]}" python3 -c "$PROBE_PY" listen "$proto" "$addr" "$port" >/dev/null 2>&1 &
}

# wait_listen <node> <who> tcp|udp <port>: wait up to 5 s for a listener.
wait_listen() {
  local node="$1" who="$2" flag=-Htln
  [[ $3 == udp ]] && flag=-Hlun
  for _ in $(seq 50); do
    if [[ $who == ns:* ]]; then
      lab exec "$node" -- ip netns exec "${who#ns:}" ss "$flag" "sport = :$4" | grep -q . && return 0
    else
      lab exec "$node" -- ss "$flag" "sport = :$4" | grep -q . && return 0
    fi
    sleep 0.1
  done
  echo "nothing listening on $node port $4 after 5 s" >&2
  return 1
}

# probe <node> <who> tcp|udp <addr> <port> [src]: succeeds if reached.
probe() { as_wl "$1" "$2" python3 -c "$PROBE_PY" probe "$3" "$4" "$5" ${6:+"$6"} >/dev/null 2>&1; }

# Check results, printed and kept for the JUnit report. SUITE names the
# group of the checks that follow.
FAILS=0
SUITE=""
RESULTS=()   # suite<TAB>status<TAB>text
pass() { printf '  ok    %s\n' "$*"; RESULTS+=("$SUITE"$'\t'ok$'\t'"$*"); }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); RESULTS+=("$SUITE"$'\t'fail$'\t'"$*"); }
skip() { printf '  skip  %s\n' "$*"; RESULTS+=("$SUITE"$'\t'skip$'\t'"$*"); }

# junit <file> <name>: the results as JUnit XML. A failed check's text
# (which carries the details) is both its name and its failure message.
junit() {
  python3 - "$1" "$2" "${RESULTS[@]}" <<'EOF'
import sys
from xml.sax.saxutils import escape, quoteattr
out, run, rows = sys.argv[1], sys.argv[2], [r.split("\t", 2) for r in sys.argv[3:]]
suites = {}
for suite, status, text in rows:
    suites.setdefault(suite, []).append((status, text))
with open(out, "w") as f:
    f.write(f'<?xml version="1.0" encoding="UTF-8"?>\n<testsuites name={quoteattr(run)}>\n')
    for suite, cases in suites.items():
        fails = sum(s == "fail" for s, _ in cases)
        skips = sum(s == "skip" for s, _ in cases)
        f.write(f'  <testsuite name={quoteattr(suite)} tests="{len(cases)}" failures="{fails}" skipped="{skips}">\n')
        for status, text in cases:
            name = quoteattr(text.split("\n", 1)[0][:200])
            f.write(f'    <testcase classname={quoteattr(run + "." + suite)} name={name}>')
            if status == "fail":
                f.write(f'<failure message={name}>{escape(text)}</failure>')
            elif status == "skip":
                f.write('<skipped/>')
            f.write('</testcase>\n')
        f.write('  </testsuite>\n')
    f.write('</testsuites>\n')
EOF
}

# counter <node> [name]: packets of an nft named counter in a node.
counter() { lab exec "$1" -- nft list counter inet wlnet "${2:-spoof_drops}" | awk '/packets/ { print $2 }'; }
# egress_counter NODE: egress_drops over every netdev table (before Linux
# 6.17 each veth has its own).
egress_counter() {
  lab exec "$1" -- nft -j list counters | python3 -c 'import json, sys
print(sum(o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"]
          if o.get("counter", {}).get("family") == "netdev" and o["counter"]["name"] == "egress_drops"))'
}
