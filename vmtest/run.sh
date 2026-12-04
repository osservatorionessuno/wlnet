#!/usr/bin/env bash
# wlnet on real distributions, deployed the way an operator would and
# checked against what the lab cannot show: the distributions' own
# firewalls, container runtimes, network managers and service managers.
#
#   vmtest/run.sh [wireguard|routed]       (default: wireguard)
#
# Machines: an inventory file named by VMTEST_HOSTS (default: what
# vmtest/vm.sh hosts prints), one line per machine:
#   name ssh-target ssh-port ssh-key underlay-mac underlay4/len underlay6/len
# The first three machines are used; their names become the node names.
# The first needs Docker and Podman, the third Podman (both with pasta).
#
#   - deploy with contrib/ansible (needs ansible-core): the binary and
#     units, wlnet facts, compile per machine, /etc/wlnet placed, the units
#     enabled, and a second deploy that changes nothing;
#   - workloads: a namespaced service on every machine (svc-<name>), a
#     process workload on the second and third (proc-<name>), a Docker holder's
#     namespace on the first (db-<name>), a rootless Podman user's on the
#     first and third (pod-<name>), a rootful Podman container's
#     (rootful-<name>) on the third;
#   - firewalls: wlnet check, every machine reaching every other's overlay
#     address, declared and undeclared flows, first with each machine's
#     firewall as installed, then with the allowances docs/adopting.md gives,
#     and in routed mode that a datagram from a forged overlay source does
#     not reach a machine's underlay address;
#   - the watcher putting the table back after a stock nftables restart;
#   - Docker: the co-tenant check (another container on the holder's
#     bridge forging a source) with bridge filtering off;
#   - rootless Podman, on the first and third: Quadlet's Network=ns: with an
#     image run as a non-root user, pasta attached (and where its process
#     lives), and on the third podman system migrate and how long the
#     watcher takes;
#   - each machine's network manager reapplying the underlay interface
#     (systemd-networkd with and without the setting docs/operations.md
#     gives), and the underlay link going down and up: the overlay's routes
#     and rules kept, or put back by the watcher.
# The first firewall round checks that the defaults block what
# docs/adopting.md and docs/operations.md say they block: a declared flow
# through a firewall as installed is expected to fail, and wlnet check to
# warn about nothing but systemd-networkd. A flow getting through means
# those docs are out of date. A failure is not traced to the firewall:
# the second round, with the allowances, runs the same flows and must
# pass.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="${1:-wireguard}"
[[ $MODE == wireguard || $MODE == routed ]] || { echo "usage: run.sh [wireguard|routed]" >&2; exit 2; }
command -v ansible-playbook >/dev/null || { echo "run: needs ansible-playbook (ansible-core)" >&2; exit 2; }
W="$(mktemp -d "${TMPDIR:-/tmp}/wlnet-vmtest.XXXXXX")"
trap 'rm -rf "$W"' EXIT

section() { printf '== %s  (%d:%02d)\n' "$*" $((SECONDS / 60)) $((SECONDS % 60)); }
pass() { printf '  ok    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
info() { printf '        %s\n' "$*"; }
FAILS=0

if [[ -n ${VMTEST_HOSTS:-} ]]; then cp "$VMTEST_HOSTS" "$W/hosts"
else "$ROOT/vmtest/vm.sh" hosts >"$W/hosts"; fi
declare -A TARGET PORT KEY MAC U4 U6 IFACE
NODES=()
while read -r name target port key mac u4 u6 _; do   # wlnet facts finds underlay6 itself
  [[ -z $name || $name == \#* ]] && continue
  NODES+=("$name"); TARGET[$name]=$target PORT[$name]=$port KEY[$name]=$key
  MAC[$name]=$mac U4[$name]=$u4 U6[$name]=${u6%/*}
done <"$W/hosts"
[[ ${#NODES[@]} -ge 3 ]] || { echo "run: need 3 machines, have ${#NODES[@]}" >&2; exit 2; }
NODES=("${NODES[@]:0:3}")

# One SSH connection per machine, shared by every command. %C is a hash,
# which keeps the socket path short.
SSHOPTS=(-o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
  -o ControlMaster=auto -o "ControlPath=${XDG_RUNTIME_DIR:-/tmp}/wlnet-vmtest-%C" -o ControlPersist=60)
on() {   # on NODE CMD...: as root on NODE; the arguments arrive as given
  local n="$1"; shift
  ssh -q -i "${KEY[$n]}" -p "${PORT[$n]}" "${SSHOPTS[@]}" -o ConnectTimeout=5 -n "${TARGET[$n]}" "cd / && $(printf '%q ' sudo "$@")"
}

section "$MODE on ${NODES[*]}"
for n in "${NODES[@]}"; do
  info "$n: $(on "$n" sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), nft $(nft --version | cut -d" " -f2)"')"
done

section "deploy"
(cd "$ROOT" && CGO_ENABLED=0 go build -o "$W/wlnet" ./cmd/wlnet) || { fail "build"; exit 1; }
for n in "${NODES[@]}"; do
  IFACE[$n]="$(on "$n" ip -o link | grep -i "${MAC[$n]}" | awk -F': ' '{ print $2 }' | cut -d@ -f1)"
  [[ -n ${IFACE[$n]} ]] || { fail "$n: no interface with ${MAC[$n]}"; exit 1; }
  on "$n" sysctl -qw net.ipv6.conf.all.forwarding=1
done
p="${NODES[1]}" D="${NODES[0]}" F="${NODES[2]}"
for n in "$p" "$F"; do on "$n" sh -c 'id procuser >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin procuser'; done

IMG=docker.io/library/busybox:1.36
check_flow() {   # check_flow DESC FROM-NODE FROM-WHO DST PORT allow|deny
  local got; got="$(reach "$2" "$3" "$(addr "$4")" "$5" "$([[ $6 == deny ]] && echo 1 || echo 2)")"
  if [[ ($6 == allow && $got =~ ^[0-9]+$) || ($6 == deny && $got == err*) ]]; then pass "$1: $6"
  else fail "$1: want $6, got $got"; fi
}

section "the runtimes"
# Docker with its IPv6 filtering (ip6tables) on; before Docker 27 that
# needs experimental.
on "$D" sh -c 'c="{\"ipv6\": true, \"fixed-cidr-v6\": \"fd00:d0c::/64\", \"ip6tables\": true, \"experimental\": true}"
  # Restarted too when its chain is gone: a stock nftables restart (the
  # watcher check, below) flushes the rules of Docker, and only Docker restores them.
  if [ "$(cat /etc/docker/daemon.json 2>/dev/null)" != "$c" ] || ! ip6tables -S DOCKER-USER >/dev/null 2>&1; then
    mkdir -p /etc/docker && echo "$c" >/etc/docker/daemon.json && systemctl restart docker || exit 1
  fi
  { docker image inspect '"$IMG"' >/dev/null 2>&1 || docker pull -q '"$IMG"' >/dev/null; } &&
  docker rm -f holder db cotenant >/dev/null 2>&1;
  docker run -d --name holder --restart unless-stopped '"$IMG"' sleep 1d >/dev/null &&
  docker run -d --name db --network container:holder '"$IMG"' httpd -f -p "[::]:8080" >/dev/null' \
  && info "$D: Docker with IPv6 filtering; a holder on Docker's bridge, db in its namespace" \
  || fail "$D: Docker setup"
# A lingering rootless Podman user, its pause process started.
ROOTLESS=("$D" "$F")
for n in "${ROOTLESS[@]}"; do
  on "$n" sh -c 'id poduser >/dev/null 2>&1 || useradd -m poduser; loginctl enable-linger poduser;
    u=$(id -u poduser); for i in $(seq 30); do [ -d /run/user/$u ] && break; sleep 1; done
    p() { runuser -u poduser -- env XDG_RUNTIME_DIR=/run/user/$u podman "$@"; }
    { p image exists '"$IMG"' || p pull -q '"$IMG"' >/dev/null; } && p unshare true &&
    { podman image exists '"$IMG"' || podman pull -q '"$IMG"' >/dev/null; }' \
    && info "$n: rootless user poduser (lingering), its pause process started; busybox pulled" \
    || fail "$n: Podman setup"
done

{
  cat <<EOF
overlay: { prefix: "fd3c:91a7:52e4::/48", domain: wln, hosts: true }
transport: { mode: $MODE$([[ $MODE == routed ]] && echo ", underlay: private") }
policy: { mode: enforce }
nodes:
EOF
  i=1; for n in "${NODES[@]}"; do echo "  $n: { index: $i }"; i=$((i + 1)); done
  echo "workloads:"
  for n in "${NODES[@]}"; do echo "  svc-$n: { node: $n, kind: netns, ports: { http: 8080 } }"; done
  for n in "$p" "$F"; do echo "  proc-$n: { node: $n, kind: process, user: procuser, ports: { http: 8081 } }"; done
  echo "  db-${NODES[0]}: { node: ${NODES[0]}, kind: netns, netns_from: \"docker:holder\", ports: { http: 8080 } }"
  for n in "${ROOTLESS[@]}"; do echo "  pod-$n: { node: $n, kind: netns, user: poduser, ports: { http: 8080 } }"; done
  echo "  rootful-${NODES[2]}: { node: ${NODES[2]}, kind: netns, ports: { http: 8080 } }"
  echo "flows:"
  echo "  - { from: svc-${NODES[1]}, to: [db-${NODES[0]}:http, rootful-${NODES[2]}:http] }"
  echo "  - { from: svc-${NODES[0]}, to: [pod-${NODES[2]}:http] }"
  echo "  - { from: svc-${NODES[1]}, to: [pod-${NODES[0]}:http] }"
  cat <<EOF
  - { from: svc-${NODES[0]}, to: [svc-${NODES[1]}:http] }
  - { from: svc-${NODES[1]}, to: [svc-${NODES[2]}:http] }
  - { from: proc-$p, to: [svc-${NODES[0]}:http] }
  - { from: svc-${NODES[2]}, to: [proc-$p:http] }
  - { from: svc-$p, to: [proc-$p:http] }
  - { from: svc-${NODES[0]}, to: [proc-$F:http] }
EOF
} >"$W/decl.yml"

# contrib/ansible deploys, as an operator would, with inventory names
# that are not the node names; a second deploy must change nothing.
{
  echo "wlnet:"
  echo "  hosts:"
  for n in "${NODES[@]}"; do
    echo "    vm-$n: { wlnet_node: $n, ansible_host: ${TARGET[$n]#*@},$([[ ${TARGET[$n]} == *@* ]] && echo " ansible_user: ${TARGET[$n]%@*},") ansible_port: ${PORT[$n]},"
    echo "          ansible_ssh_private_key_file: ${KEY[$n]}, wlnet_interface: ${IFACE[$n]}, wlnet_underlay: ${U4[$n]} }"
  done
  echo "  vars:"
  echo "    ansible_ssh_common_args: -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
  echo "    ansible_python_interpreter: auto_silent"
} >"$W/inventory.yml"
playbook() {   # playbook NAME: its output in $W/NAME.log
  ANSIBLE_NOCOLOR=1 ANSIBLE_NOCOWS=1 ANSIBLE_PIPELINING=1 \
    ansible-playbook -i "$W/inventory.yml" -e "wlnet_binary=$W/wlnet" "$ROOT/contrib/ansible/$1.yml" >"$W/$1.log" 2>&1
}
if playbook collect-facts; then
  awk -F'"' '/^ok: \[/ { h = $0; sub(/^ok: \[/, "", h); sub(/\].*/, "", h) }
    /# warning: / { for (i = 1; i <= NF; i++) if ($i ~ /^# warning: /) print h ": " substr($i, 12) }' \
    "$W/collect-facts.log" | while read -r l; do info "$l"; done
  pass "collect-facts.yml"
else
  fail "collect-facts.yml: $(grep -E 'FAILED|fatal|ERROR' "$W/collect-facts.log" | head -3)"; exit 1
fi
playbook deploy || fail "deploy.yml: $(grep -E 'FAILED|fatal|ERROR' "$W/deploy.log" | head -3)"
for n in "${NODES[@]}"; do
  if on "$n" systemctl is-active -q wlnet.service wlnet-watch.service; then pass "$n: applied"
  else fail "$n: apply: $(on "$n" journalctl -u wlnet.service -n 5 --no-pager -o cat)"; fi
done
if ! playbook deploy; then
  fail "deploy.yml again: $(grep -E 'FAILED|fatal|ERROR' "$W/deploy.log" | head -3)"
elif grep -E '^\S+ +: ok=' "$W/deploy.log" | grep -qv ' changed=0 '; then
  fail "deploy.yml again changed: $(awk '/^(TASK|RUNNING HANDLER) /{t=$0} /^changed:/{print t, $2}' "$W/deploy.log" | tr '\n' ';')"
else
  pass "deploy.yml again: nothing changed"
fi
on "$F" sh -c 'podman rm -f rootful >/dev/null 2>&1; podman run -d --name rootful --network "ns:/run/netns/wln-$1.rootful-$1" '"$IMG"' httpd -f -p "[::]:8080" >/dev/null' sh "$F" \
  && pass "$F: rootful Podman accepts --network ns: for a namespace wlnet created" || fail "$F: rootful podman run --network ns:"
asuser() {  # asuser NODE CMD...: as poduser, with its session
  local n="$1" u; u="$(on "$1" id -u poduser)"; shift
  on "$n" runuser -u poduser -- env XDG_RUNTIME_DIR="/run/user/$u" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$u/bus" "$@"
}
for n in "${ROOTLESS[@]}"; do
  on "$n" sh -c 'd=/home/poduser/.config/containers/systemd; mkdir -p "$d" && cat >"$d/pod.container" <<EOF
[Container]
Image='"$IMG"'
User=1000
Exec=httpd -f -p [::]:8080
Network=ns:%t/wlnet/wln-$1.pod-$1
[Service]
Restart=on-failure
RestartSec=5
EOF
chown -R poduser: /home/poduser/.config' sh "$n"
  asuser "$n" systemctl --user daemon-reload
  if asuser "$n" systemctl --user start pod.service; then
    pass "$n: Quadlet's Network=ns:%t/wlnet/ starts the rootless container, as a non-root user, in pod-$n's namespace"
  else
    fail "$n: Quadlet: $(asuser "$n" journalctl --user -u pod -n 5 --no-pager -o cat 2>&1)"
  fi
done
"$W/wlnet" hosts -d "$W/decl.yml" >"$W/names"
addr() { awk -v n="$1.wln" '$2 == n { print $1 }' "$W/names"; }

# Names (overlay.hosts): every machine resolves them from /etc/hosts, the
# container joining the Docker holder from the holder's hosts file, and the
# rootless container from its copy of /etc/hosts.
name="svc-${NODES[1]}.wln" want="$(addr "svc-${NODES[1]}")" bad=()
for n in "${NODES[@]}"; do
  [[ $(on "$n" getent ahosts "$name" | awk 'NR == 1 { print $1 }') == "$want" ]] || bad+=("$n")
done
on "$D" docker exec db grep -q "^$want	$name\$" /etc/hosts || bad+=("$D's db container")
for n in "${ROOTLESS[@]}"; do
  asuser "$n" podman exec systemd-pod grep -q "^$want	$name\$" /etc/hosts || bad+=("$n's rootless container")
done
# /etc/hosts is replaced whole and must keep its SELinux label (Fedora enforces it).
[[ $(on "$F" stat -c %C /etc/hosts) == *:net_conf_t:* ]] || bad+=("$F's /etc/hosts label: $(on "$F" stat -c %C /etc/hosts)")
[[ ${#bad[@]} -eq 0 ]] && pass "names: $name resolves on every machine, in the Docker and the rootless Podman container; /etc/hosts keeps its SELinux label" ||
  fail "names: $name not resolved by: ${bad[*]}"

# Servers in every namespace and as the process workload's user. Their PIDs
# go in /run/vmtest-http-*.pid so a rerun stops the old ones.
SERVE_PY='import http.server, socket, sys
class S(http.server.ThreadingHTTPServer): address_family = socket.AF_INET6
S((sys.argv[1], int(sys.argv[2])), http.server.SimpleHTTPRequestHandler).serve_forever()'
serve() {   # serve NODE TAG ADDR PORT CMD-PREFIX...
  local n="$1" tag="$2" a="$3" port="$4"; shift 4
  on "$n" sh -c 'f=/run/vmtest-http-$1.pid; [ -s "$f" ] && kill "$(cat "$f")" 2>/dev/null; shift
    setsid "$@" </dev/null >/dev/null 2>&1 & echo $! >"$f"' sh "$tag" "$@" python3 -c "$SERVE_PY" "$a" "$port"
}
for n in "${NODES[@]}"; do serve "$n" "svc-$n" :: 8080 ip netns exec "wln-$n.svc-$n"; done
for n in "$p" "$F"; do serve "$n" "proc-$n" "$(addr "proc-$n")" 8081 setpriv --reuid=procuser --regid=procuser --clear-groups; done
# On the host's network, for the check that the overlay opens nothing
# else: a UDP listener noting each sender in /run/vmtest-udp-seen. Left
# running like the HTTP servers; a rerun replaces it.
UDP_PY='import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(("::", 9999))
while True:
    d, a = s.recvfrom(64); open("/run/vmtest-udp-seen", "a").write(a[0] + "\n")'
for n in "${NODES[@]}"; do
  on "$n" sh -c 'f=/run/vmtest-udp.pid; [ -s "$f" ] && kill "$(cat "$f")" 2>/dev/null && sleep 0.5
    setsid python3 -c "$1" </dev/null >/dev/null 2>&1 & echo $! >"$f"' sh "$UDP_PY"
done
sleep 1

# reach FROM-NODE FROM-WHO DST PORT [TIMEOUT]: an HTTP request from a
# namespace (ns:NAME) or as a user, timeout 2 s by default. Prints the HTTP
# status or err.
reach() {
  local n="$1" who="$2" dst="$3" port="$4" t="${5:-2}" pre=()
  case "$who" in
    ns:*) pre=(ip netns exec "${who#ns:}") ;;
    *)    pre=(setpriv --reuid="$who" --regid="$who" --clear-groups) ;;
  esac
  on "$n" "${pre[@]}" python3 -c 'import sys, urllib.request, urllib.error
try: print(urllib.request.urlopen("http://[%s]:%s/" % (sys.argv[1], sys.argv[2]), timeout=float(sys.argv[3])).status)
except urllib.error.HTTPError as e: print(e.code)   # an answer: reached
except Exception as e: print("err: %s" % e)' "$dst" "$port" "$t" 2>&1
}

checks() {   # checks 1|2 TITLE: the round's checks
  local round="$1" n m got other
  section "$2"
  for n in "${NODES[@]}"; do
    got="$(on "$n" wlnet check 2>&1)"
    # Round 1 runs without the networkd setting, so its warning is expected.
    other="$(grep WARN <<<"$got" | { [[ $round == 1 ]] && grep -v '^WARN  systemd-networkd:' || cat; })"
    if [[ -n $other ]]; then
      fail "$n: wlnet check:"; while read -r l; do info "$l"; done <<<"$other"
    elif grep -q WARN <<<"$got"; then pass "$n: wlnet check warns only about systemd-networkd, as expected without its setting"
    else pass "$n: wlnet check clean"; fi
  done
  for n in "${NODES[@]}"; do
    local bad=()
    for m in "${NODES[@]}"; do
      [[ $n == "$m" ]] && continue
      on "$n" ping -6 -c1 -W2 "$(addr "$m")" >/dev/null 2>&1 || bad+=("$m")
    done
    [[ ${#bad[@]} -eq 0 ]] && pass "$n reaches every other machine's overlay address" || fail "$n does not reach: ${bad[*]}"
  done
  local a=${NODES[0]} b=${NODES[1]} c=${NODES[2]} desc who dst dn port want fw
  while read -r desc n who dst dn port want; do
    # Round 1: a declared flow is dropped by a firewall as installed at
    # its destination, or at its source when that is a namespace (its
    # traffic is forwarded there; not exercised while every machine has
    # a firewall).
    fw="${FW[$dn]}"; [[ $fw == none && $who == ns:* ]] && fw="${FW[$n]}"
    if [[ $round == 1 && $want == allow && $fw != none ]]; then
      desc+=" $fw as installed"; want=deny
    fi
    check_flow "$desc" "$n" "$who" "$dst" "$port" "$want"
  done <<EOF
svc-$a->svc-$b(declared) $a ns:wln-$a.svc-$a svc-$b $b 8080 allow
svc-$b->svc-$c(declared) $b ns:wln-$b.svc-$b svc-$c $c 8080 allow
proc-$p->svc-$a(declared,process) $p procuser svc-$a $a 8080 allow
svc-$c->proc-$p(declared,to-process) $c ns:wln-$c.svc-$c proc-$p $p 8081 allow
svc-$p->proc-$p(declared,to-process,same-node) $p ns:wln-$p.svc-$p proc-$p $p 8081 allow
svc-$a->proc-$c(declared,to-process) $a ns:wln-$a.svc-$a proc-$c $c 8081 allow
svc-$c->svc-$a(undeclared) $c ns:wln-$c.svc-$c svc-$a $a 8080 deny
svc-$b->db-$a(declared,docker) $b ns:wln-$b.svc-$b db-$a $a 8080 allow
svc-$c->db-$a(undeclared,docker) $c ns:wln-$c.svc-$c db-$a $a 8080 deny
svc-$b->rootful-$c(declared,podman) $b ns:wln-$b.svc-$b rootful-$c $c 8080 allow
svc-$a->pod-$c(declared,rootless) $a ns:wln-$a.svc-$a pod-$c $c 8080 allow
svc-$b->pod-$c(undeclared,rootless) $b ns:wln-$b.svc-$b pod-$c $c 8080 deny
svc-$b->pod-$a(declared,rootless) $b ns:wln-$b.svc-$b pod-$a $a 8080 allow
svc-$c->pod-$a(undeclared,rootless) $c ns:wln-$c.svc-$c pod-$a $a 8080 deny
EOF
  # Routed: a packet from a peer's overlay address to a machine's
  # underlay address passes the overlay's filter (it checks overlay
  # destinations), and anyone on the underlay can forge one. The
  # allowances must not let it in: a one-way datagram shows it, sent by
  # a process workload's user from its own address (the node's carries
  # ICMPv6 only).
  # Controls: the listener answers over loopback, and a counter at the
  # receiver's earliest hook shows the datagram arrived.
  [[ $MODE == routed ]] || return 0
  local send='import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind((sys.argv[2], 0)); s.sendto(b"x", (sys.argv[1], 9999))'
  for n in "${NODES[@]}"; do
    [[ ${FW[$n]} == ufw || ${FW[$n]} == firewalld ]] || continue
    [[ -n ${U6[$n]} ]] || { fail "$n: no underlay6 in the inventory for the forged-source check"; continue; }
    m="$p"; [[ $m == "$n" ]] && m="$F"
    on "$n" sh -c 'rm -f /run/vmtest-udp-seen && python3 -c "$1" ::1 ::1 && sleep 0.5 && test -s /run/vmtest-udp-seen &&
      rm -f /run/vmtest-udp-seen && nft -f - <<EOF
table inet vmtest
delete table inet vmtest
table inet vmtest { chain pre { type filter hook prerouting priority -300; ip6 saddr $2 udp dport 9999 counter; }; }
EOF' sh "$send" "$(addr "proc-$m")" || { fail "$n: the UDP listener or the counter for the forged-source check is not ready"; continue; }
    on "$m" setpriv --reuid=procuser --regid=procuser --clear-groups python3 -c "$send" "${U6[$n]}" "$(addr "proc-$m")" || { fail "$m: could not send the forged-source datagram"; continue; }
    sleep 1
    got="$(on "$n" sh -c 'nft list chain inet vmtest pre | grep -o "packets [0-9]*"; nft delete table inet vmtest; test -s /run/vmtest-udp-seen && echo seen')"
    if [[ $got != *"packets "[1-9]* ]]; then fail "$n (${FW[$n]}): the datagram from $m's overlay address never arrived ($got)"
    elif [[ $got == *seen* ]]; then fail "$n (${FW[$n]}): a datagram from $m's overlay address reached its underlay address"
    else pass "$n (${FW[$n]}): a datagram from $m's overlay address arrives but does not reach its underlay address"; fi
  done
}

# Turns the networkd setting docs/operations.md gives on (1) or off (0).
# networkd reads it on restart, and the overlay is re-applied after.
NETWORKD_CONF=/etc/systemd/networkd.conf.d/wlnet.conf
networkd_keep() {   # networkd_keep NODE 1|0
  on "$1" sh -c 'systemctl is-active -q systemd-networkd || exit 0
    if [ "$2" = 1 ]; then mkdir -p "${1%/*}" && printf "[Network]\nManageForeignRoutes=no\nManageForeignRoutingPolicyRules=no\n" >"$1"
    else rm -f "$1"; fi
    systemctl restart systemd-networkd && sleep 1 && systemctl reload wlnet.service' sh "$NETWORKD_CONF" "$2"
}

# Round 1 starts from each firewall's own defaults, so allowances left by
# earlier runs are undone.
for n in "${NODES[@]}"; do
  networkd_keep "$n" 0
  on "$n" sh -c 'if systemctl is-active -q firewalld; then
      for p in wlnet-in wlnet-fwd; do firewall-cmd -q --permanent --delete-policy "$p" 2>/dev/null; done; firewall-cmd -q --reload
    elif command -v ufw >/dev/null; then ufw --force reset >/dev/null && ufw allow 22/tcp >/dev/null && ufw --force enable >/dev/null; fi
    if command -v ip6tables >/dev/null && ip6tables -S DOCKER-USER >/dev/null 2>&1; then ip6tables -F DOCKER-USER; ip6tables -A DOCKER-USER -j RETURN; fi'
done
# The firewall that drops traffic forwarded to namespaces by default, if
# any: Docker only when its IPv6 filtering set the forwarding policy to
# drop.
declare -A FW
for n in "${NODES[@]}"; do
  FW[$n]="$(on "$n" sh -c 'if systemctl is-active -q firewalld; then echo firewalld
    elif ufw status 2>/dev/null | grep -q "Status: active"; then echo ufw
    elif ip6tables -S FORWARD 2>/dev/null | grep -qx -- "-P FORWARD DROP" &&
      ip6tables -S DOCKER-USER >/dev/null 2>&1; then echo docker; else echo none; fi')"
  [[ ${FW[$n]} =~ ^(firewalld|ufw|docker|none)$ ]] || { fail "firewall detection failed on $n: got '${FW[$n]}'"; exit 1; }
done
checks 1 "round 1: the distributions' firewalls as installed"

section "allowances from docs/adopting.md, the networkd setting from docs/operations.md"
for n in "${NODES[@]}"; do
  networkd_keep "$n" 1
  case "${FW[$n]}" in
    ufw)
      on "$n" sh -c '{ [ "$1" != wireguard ] || ufw allow 51820/udp >/dev/null; } &&
        ufw allow from "$2" to "$2" >/dev/null && ufw route allow from "$2" to "$2" >/dev/null' sh "$MODE" fd3c:91a7:52e4::/48 \
        && info "$n: ufw: the overlay prefix allowed in and routed$([[ $MODE == wireguard ]] && echo "; 51820/udp")" \
        || fail "$n: ufw refused the allowances" ;;
    firewalld)
      # Two policies, to the machine and forwarded, accepting overlay to
      # overlay on any interface, including interfaces created later.
      on "$n" sh -c 'r="rule family=ipv6 source address=$2 destination address=$2 accept"
        for p in wlnet-in:HOST wlnet-fwd:ANY; do
          firewall-cmd -q --permanent --new-policy "${p%:*}" &&
          firewall-cmd -q --permanent --policy "${p%:*}" --add-ingress-zone ANY &&
          firewall-cmd -q --permanent --policy "${p%:*}" --add-egress-zone "${p#*:}" &&
          firewall-cmd -q --permanent --policy "${p%:*}" --add-rich-rule="$r" || exit 1
        done
        { [ "$1" != wireguard ] || firewall-cmd -q --permanent --policy wlnet-in --add-port=51820/udp; } && firewall-cmd -q --reload' sh "$MODE" fd3c:91a7:52e4::/48 \
        && info "$n: firewalld: policies wlnet-in and wlnet-fwd accept overlay to overlay$([[ $MODE == wireguard ]] && echo "; 51820/udp")" \
        || fail "$n: firewalld refused the allowances" ;;
    docker)
      t=wlnwg; [[ $MODE == routed ]] && t="${IFACE[$n]}"
      on "$n" sh -c 'ip6tables -I DOCKER-USER -i "$1" -d "$2" -j ACCEPT &&
        ip6tables -I DOCKER-USER -i wlnv+ -j ACCEPT && ip6tables -I DOCKER-USER -o wlnv+ -j ACCEPT' sh "$t" fd3c:91a7:52e4::/48 \
        && info "$n: docker: DOCKER-USER accepts the overlay in from $t, and wlnv+ both ways" \
        || fail "$n: ip6tables refused the DOCKER-USER allowances" ;;
    none) info "$n: no firewall found" ;;
  esac
done
checks 2 "round 2: with the allowances"

section "the watcher: a stock nftables restart"
d="${NODES[0]}"
if on "$d" test -e /etc/nftables.conf && on "$d" grep -q 'flush ruleset' /etc/nftables.conf; then
  # Pings from another machine every 0.1 s across the restart: the loss
  # measures how long the machine was off the overlay.
  on "${NODES[1]}" ping -6 -n -i 0.1 -c 100 -W 1 "$(addr "$d")" >"$W/ping" 2>&1 &
  sleep 2
  on "$d" systemctl restart nftables
  ok=no
  for _ in $(seq 60); do
    sleep 0.5
    on "$d" nft list table inet wlnet >/dev/null 2>&1 && { ok=yes; break; }
  done
  wait
  [[ $ok == yes ]] || fail "$d: table not restored: $(on "$d" journalctl -u wlnet-watch -n 5 --no-pager -o cat)"
  got="$(grep -o '[0-9]* received' "$W/ping" | cut -d' ' -f1)"
  lost=$((100 - ${got:-0}))
  [[ $lost -le 3 ]] && pass "$d: systemctl restart nftables (flush ruleset): the table is back, $lost of 100 pings lost (0.1 s apart)" ||
    fail "$d: systemctl restart nftables: $lost of 100 pings lost (0.1 s apart): off the overlay for about $((lost / 10)) s"
  [[ $(reach "${NODES[0]}" "ns:wln-${NODES[0]}.svc-${NODES[0]}" "$(addr "svc-${NODES[1]}")" 8080) == 200 ]] &&
    pass "the declared flow works again" || fail "the declared flow after the restart"
else
  info "$d: no stock /etc/nftables.conf with flush ruleset"
fi


section "Docker: a co-tenant on the holder's bridge"
# Another container on the holder's bridge writes a frame to the holder's
# MAC, to db's address, forged as svc-<second>; Docker's default CAP_NET_RAW
# is enough. Sent without the namespace's filter, then with it. Bridge
# filtering is off so nothing on the host drops it first.

# PACKET_PY DEV SRC DST PORT TAG [MAC]: one UDP datagram as a whole IPv6
# packet on DEV through an AF_PACKET socket, to MAC on Ethernet devices.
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
on "$D" sh -c 'docker run -d --name cotenant '"$IMG"' sleep 1d >/dev/null'
hmac="$(on "$D" docker inspect -f '{{range .NetworkSettings.Networks}}{{.MacAddress}}{{end}}' holder)"
cpid="$(on "$D" docker inspect -f '{{.State.Pid}}' cotenant)"
cotenant() {   # cotenant TAG: send, and report whether db heard it, and foreign_drops' growth
  local tag="$1" before after heard
  before="$(on "$D" ip netns exec "wln-$D.db-$D" nft list counter inet wlnet_ns foreign_drops 2>/dev/null | awk '/packets/ { print $2 }')"
  on "$D" sh -c 'ip netns exec "$1" timeout 3 python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind((sys.argv[1], 9999)); s.settimeout(2)
try: print(s.recvfrom(64)[0].decode())
except OSError: pass" "$2" >/tmp/vmtest-heard 2>&1 &
    sleep 0.5; nsenter -t "$3" -n setpriv --bounding-set -all,+chown,+dac_override,+fowner,+fsetid,+kill,+setgid,+setuid,+setpcap,+net_bind_service,+net_raw,+sys_chroot,+mknod,+audit_write,+setfcap \
      python3 -c "$4" eth0 "$5" "$2" 9999 "$6" "$7" >/dev/null 2>&1; wait' sh "wln-$D.db-$D" "$(addr "db-$D")" "$cpid" "$PACKET_PY" \
      "$(addr "svc-${NODES[1]}")" "$tag" "$hmac"
  heard="$(on "$D" cat /tmp/vmtest-heard)"
  after="$(on "$D" ip netns exec "wln-$D.db-$D" nft list counter inet wlnet_ns foreign_drops 2>/dev/null | awk '/packets/ { print $2 }')"
  echo "heard=${heard:-nothing} foreign_drops=+$(( ${after:-0} - ${before:-0} ))"
}
on "$D" sh -c 'modprobe br_netfilter 2>/dev/null; sysctl -qw net.bridge.bridge-nf-call-ip6tables=0'
on "$D" ip netns exec "wln-$D.db-$D" nft delete table inet wlnet_ns
r1="$(cotenant unfiltered)"
on "$D" systemctl reload wlnet.service
r2="$(cotenant filtered)"
info "without the namespace's filter: $r1; with it: $r2"
[[ $r1 == heard=unfiltered* ]] && pass "co-tenant: a forged frame reaches the namespace without its filter" || fail "co-tenant: not delivered even unfiltered ($r1): the check proves nothing"
[[ $r2 == heard=nothing* && $r2 != *foreign_drops=+0* ]] && pass "co-tenant: dropped by the namespace's filter (foreign_drops)" || fail "co-tenant: with the filter: $r2"

section "rootless Podman: pasta, podman system migrate"
# pasta attached as docs/workloads.md gives it; inspected as root.
for n in "${ROOTLESS[@]}"; do
  u="$(on "$n" id -u poduser)"; pause="$(on "$n" cat "/run/user/$u/libpod/tmp/pause.pid")"
  on "$n" sh -c 'runuser -u poduser -- setsid pasta -q --config-net --no-map-gw --userns "/proc/$1/ns/user" --netns "/run/user/$2/wlnet/wln-$3.pod-$3" </dev/null >/dev/null 2>&1 &' sh "$pause" "$u" "$n"
  sleep 2
  ppid="$(on "$n" pgrep -u poduser -f '^pasta ' | head -1)"   # its binary may be pasta.avx2
  if [[ -z $ppid ]]; then
    fail "$n: pasta did not start: $(on "$n" sh -c 'journalctl -k --since -1min | grep DENIED | tail -1')"
    continue
  fi
  pns="$(on "$n" readlink "/proc/$ppid/ns/net")"; hns="$(on "$n" readlink /proc/1/ns/net)"
  [[ $pns == "$hns" ]] && pass "$n: pasta's process stays in the host's network namespace: it does not hold pod-$n's" ||
    fail "$n: pasta's process is not in the host's namespace ($pns)"
  # pasta copies the host's outbound families.
  on "$n" ip netns exec "wln-$n.pod-$n" sh -c 'ip -4 route show default; ip -6 route show default' | grep -q . && pass "$n: pasta gives pod-$n a default route; the overlay's route stays: $(on "$n" ip netns exec "wln-$n.pod-$n" ip -6 route get "$(addr "svc-$D")" | grep -o 'dev [^ ]*')" ||
    fail "$n: pasta: no default route in pod-$n"
done

# podman system migrate starts a new pause process; the watcher must
# re-create the namespace, then the unit starts again.
asuser "$F" podman system migrate >/dev/null 2>&1
asuser "$F" podman unshare true   # the new pause process: from here, the watcher's time
t0=$(date +%s)
ok=no
for _ in $(seq 75); do
  sleep 2
  # wlnet check exits 1 on any warning, so match its output, not its status.
  [[ $(on "$F" wlnet check 2>&1) == *"ok    pod-$F: in user poduser"* ]] && { ok=yes; break; }
done
[[ $ok == yes ]] && pass "after podman system migrate, a new pause process; the watcher re-created pod-$F's namespace within $(( $(date +%s) - t0 )) s" ||
  fail "after migrate: $(on "$F" wlnet check 2>&1 | grep "pod-$F")"
asuser "$F" systemctl --user restart pod.service || true
sleep 2
check_flow "svc-$D->pod-$F after the migrate (the unit restarted)" "$D" "ns:wln-$D.svc-$D" "pod-$F" 8080 allow

section "network managers and the underlay link: the overlay's routing"
counts() { on "$1" sh -c 'echo "routes $(ip -6 route show table all proto 47 | wc -l), rules $(ip -6 rule show | grep -cE "proto (47|wlnet)")"'; }
reapply() {  # reapply NODE: the network manager reconfigures the underlay interface; prints its name
  on "$1" sh -c 'if systemctl is-active -q NetworkManager; then nmcli device reapply "$1" >/dev/null && echo NetworkManager;
    elif systemctl is-active -q systemd-networkd; then networkctl reconfigure "$1" && echo systemd-networkd; else echo none; fi' sh "${IFACE[$1]}"
}
settled() {  # settled NODE WANT: up to 10 s for the counts to be WANT again; prints them
  local got
  for _ in $(seq 20); do got="$(counts "$1")"; [[ $got == "$2" ]] && break; sleep 0.5; done
  echo "$got"
}
# mark NODE prints a journal cursor for the watcher; repairs NODE CURSOR
# counts its routing repairs after that cursor.
mark() { on "$1" journalctl -u wlnet-watch -n 0 --show-cursor -o cat --no-pager | sed -n 's/^-- cursor: //p'; }
repairs() { on "$1" journalctl -u wlnet-watch --after-cursor="$2" -o cat --no-pager | grep -c "routes and rules not what apply left"; }
for n in "${NODES[@]}"; do
  # Configured as the docs say, the manager leaves everything alone and the
  # watcher has nothing to repair.
  before="$(counts "$n")"; c="$(mark "$n")"; mgr="$(reapply "$n")"; sleep 3
  after="$(counts "$n")"; r="$(repairs "$n" "$c")"
  if [[ $before == "$after" && $r == 0 ]]; then pass "$n: $mgr reapplied ${IFACE[$n]}: $after, nothing taken"
  else fail "$n: $mgr reapplied ${IFACE[$n]}: before $before, after $after, $r repair(s) by the watcher"; on "$n" systemctl reload wlnet.service; fi

  # Without the setting, networkd removes the overlay's routes on the
  # underlay (routed: those to the other machines) and its rules, and the
  # watcher must put them back.
  if [[ $mgr == systemd-networkd ]]; then
    if [[ $MODE == routed || $before != *"rules 0" ]]; then
      networkd_keep "$n" 0
      before="$(counts "$n")"; c="$(mark "$n")"; reapply "$n" >/dev/null
      after="$(settled "$n" "$before")"; r="$(repairs "$n" "$c")"
      if [[ $before == "$after" && $r -ge 1 ]]; then pass "$n: without the setting, systemd-networkd took the overlay's routing; the watcher put it back ($r repair(s)): $after"
      else fail "$n: without the setting: before $before, after $after, $r repair(s) by the watcher"; on "$n" systemctl reload wlnet.service; fi
      networkd_keep "$n" 1
    else
      info "$n: without the setting, systemd-networkd would take nothing here (no routes on ${IFACE[$n]}, no rules)"
    fi
  fi

  # The underlay link going down and up. Routed: the kernel drops the routes
  # through it, and once it is up with its address again the waker has the
  # failed apply retried within seconds, where the retry backoff alone would
  # take 10 s or more. WireGuard: the overlay has nothing on the link.
  before="$(counts "$n")"; c="$(mark "$n")"
  on "$n" ip link set "${IFACE[$n]}" down; sleep 2
  during="$(counts "$n")"
  on "$n" ip link set "${IFACE[$n]}" up; t0=$SECONDS
  after="$(settled "$n" "$before")"; took=$((SECONDS - t0)); r="$(repairs "$n" "$c")"
  if [[ $MODE == routed ]]; then
    if [[ $during != "$before" && $after == "$before" && $took -le 5 ]]; then pass "$n: ${IFACE[$n]} down: $during; up again: $after within $took s"
    else fail "$n: ${IFACE[$n]} down and up: before $before, while down $during, after $after, $took s after up"; on "$n" systemctl reload wlnet.service; fi
  elif [[ $during == "$before" && $after == "$before" && $r == 0 ]]; then pass "$n: ${IFACE[$n]} down and up: $after, nothing taken"
  else fail "$n: ${IFACE[$n]} down and up: before $before, while down $during, after $after, $r repair(s)"; on "$n" systemctl reload wlnet.service; fi
done

echo
[[ $FAILS -eq 0 ]] && echo "vmtest: all checks passed" || { echo "vmtest: $FAILS check(s) failed"; exit 1; }
