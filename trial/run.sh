#!/usr/bin/env bash
# The trial on real machines: deploy the overlay the way an operator would,
# then check what the lab cannot show: the distributions' own firewalls,
# network managers and service managers in the path.
#
#   trial/run.sh [wireguard|routed]       (default: wireguard)
#
# Machines: an inventory file named by TRIAL_HOSTS (default: what
# trial/vm.sh hosts prints), one line per machine:
#   name ssh-target ssh-port ssh-key underlay-mac underlay4/len underlay6/len
# The first three machines are used; their names become the node names.
#
# Phase 1, as deployed by hand from the documents:
#   - install the binary and units, wlnet facts, compile per machine,
#     place /etc/wlnet, enable the units;
#   - a namespaced service on every machine (svc-<name>), and a process
#     workload on the second (proc-<name>);
#   - with each distribution's firewall as installed: wlnet check, every
#     machine reaching every other's overlay address, the declared flows,
#     an undeclared one;
#   - the same after the allowances docs/adopting.md prescribes;
#   - the watcher putting the table back after a stock nftables restart.
# Reported, not asserted to pass: the first round is what the trial is for.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="${1:-wireguard}"
[[ $MODE == wireguard || $MODE == routed ]] || { echo "usage: run.sh [wireguard|routed]" >&2; exit 2; }
W="$(mktemp -d "${TMPDIR:-/tmp}/wlnet-trial.XXXXXX")"
trap 'rm -rf "$W"' EXIT

pass() { printf '  ok    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
info() { printf '        %s\n' "$*"; }
FAILS=0

# The inventory.
if [[ -n ${TRIAL_HOSTS:-} ]]; then cp "$TRIAL_HOSTS" "$W/hosts"
else "$ROOT/trial/vm.sh" hosts >"$W/hosts"; fi
declare -A TARGET PORT KEY MAC U4 IFACE
NODES=()
while read -r name target port key mac u4 _; do   # underlay6: wlnet facts finds it
  [[ -z $name || $name == \#* ]] && continue
  NODES+=("$name"); TARGET[$name]=$target PORT[$name]=$port KEY[$name]=$key
  MAC[$name]=$mac U4[$name]=$u4
done <"$W/hosts"
[[ ${#NODES[@]} -ge 3 ]] || { echo "run: need 3 machines, have ${#NODES[@]}" >&2; exit 2; }
NODES=("${NODES[@]:0:3}")

on() {   # on NODE CMD...: as root on NODE; the arguments arrive as given
  local n="$1"; shift
  ssh -q -i "${KEY[$n]}" -p "${PORT[$n]}" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=5 -o LogLevel=ERROR -n "${TARGET[$n]}" "$(printf '%q ' sudo "$@")"
}
put() {  # put NODE LOCAL REMOTE
  scp -q -i "${KEY[$1]}" -P "${PORT[$1]}" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR "$2" "${TARGET[$1]}:$3"
}

echo "== $MODE on ${NODES[*]}"
for n in "${NODES[@]}"; do
  info "$n: $(on "$n" sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), nft $(nft --version | cut -d" " -f2)"')"
done

echo "== deploy"
(cd "$ROOT" && CGO_ENABLED=0 go build -o "$W/wlnet" ./cmd/wlnet) || { fail "build"; exit 1; }
for n in "${NODES[@]}"; do
  put "$n" "$W/wlnet" /tmp/wlnet
  for u in "$ROOT"/dist/systemd/*.service; do put "$n" "$u" "/tmp/${u##*/}"; done
  on "$n" sh -c 'install -m 0755 /tmp/wlnet /usr/bin/wlnet && install -m 0644 /tmp/wlnet*.service /etc/systemd/system/ && systemctl daemon-reload'
  IFACE[$n]="$(on "$n" ip -o link | grep -i "${MAC[$n]}" | awk -F': ' '{ print $2 }' | cut -d@ -f1)"
  [[ -n ${IFACE[$n]} ]] || { fail "$n: no interface with ${MAC[$n]}"; exit 1; }
  on "$n" sysctl -qw net.ipv6.conf.all.forwarding=1
done
p="${NODES[1]}"
on "$p" sh -c 'id trialproc >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin trialproc'

{
  cat <<EOF
overlay: { prefix: "fd3c:91a7:52e4::/48", domain: wln }
transport: { mode: $MODE$([[ $MODE == routed ]] && echo ", underlay: private") }
policy: { mode: enforce }
nodes:
EOF
  i=1; for n in "${NODES[@]}"; do echo "  $n: { index: $i }"; i=$((i + 1)); done
  echo "workloads:"
  for n in "${NODES[@]}"; do echo "  svc-$n: { node: $n, kind: netns, ports: { http: 8080 } }"; done
  echo "  proc-$p: { node: $p, kind: process, user: trialproc, ports: { http: 8081 } }"
  cat <<EOF
flows:
  - { from: svc-${NODES[0]}, to: [svc-${NODES[1]}:http] }
  - { from: svc-${NODES[1]}, to: [svc-${NODES[2]}:http] }
  - { from: proc-$p, to: [svc-${NODES[0]}:http] }
  - { from: svc-${NODES[2]}, to: [proc-$p:http] }
EOF
} >"$W/decl.yml"

echo "nodes:" >"$W/facts.yml"
for n in "${NODES[@]}"; do
  put "$n" "$W/decl.yml" /tmp/decl.yml
  out="$(on "$n" wlnet facts -d /tmp/decl.yml -n "$n" -genkey -interface "${IFACE[$n]}" -underlay "${U4[$n]}" 2>&1)" ||
    { fail "$n: wlnet facts: $out"; exit 1; }
  grep '^# warning' <<<"$out" | sed "s/^# /$n: /" | while read -r l; do info "$l"; done
  sed -n '/^nodes:/,$p' <<<"$out" | tail -n +2 >>"$W/facts.yml"
done

for n in "${NODES[@]}"; do
  (cd "$ROOT" && go run ./cmd/wlnet compile -d "$W/decl.yml" -f "$W/facts.yml" -n "$n" -o "$W/out-$n" >/dev/null) ||
    { fail "$n: compile"; exit 1; }
  tar -C "$W/out-$n" --owner=0 --group=0 -cf "$W/$n.tar" etc
  put "$n" "$W/$n.tar" /tmp/wlnet-files.tar
  on "$n" sh -c 'tar -C / --no-same-owner --no-overwrite-dir -xf /tmp/wlnet-files.tar && systemctl enable -q wlnet.service wlnet-watch.service && systemctl restart wlnet.service wlnet-watch.service' \
    && pass "$n: applied" || fail "$n: apply: $(on "$n" journalctl -u wlnet.service -n 5 --no-pager -o cat)"
done
addr() { awk -v n="$1.wln" '$2 == n { print $1 }' "$W/out-${NODES[0]}/etc/wlnet/hosts"; }

# Servers: in every namespace, and as the process workload's user; their
# PIDs in /run/trial-http-*.pid, so a rerun stops the old ones.
SERVE_PY='import http.server, socket, sys
class S(http.server.ThreadingHTTPServer): address_family = socket.AF_INET6
S((sys.argv[1], int(sys.argv[2])), http.server.SimpleHTTPRequestHandler).serve_forever()'
serve() {   # serve NODE TAG ADDR PORT CMD-PREFIX...
  local n="$1" tag="$2" a="$3" port="$4"; shift 4
  on "$n" sh -c 'f=/run/trial-http-$1.pid; [ -s "$f" ] && kill "$(cat "$f")" 2>/dev/null; shift
    setsid "$@" </dev/null >/dev/null 2>&1 & echo $! >"$f"' sh "$tag" "$@" python3 -c "$SERVE_PY" "$a" "$port"
}
for n in "${NODES[@]}"; do serve "$n" "svc-$n" :: 8080 ip netns exec "wln-$n.svc-$n"; done
serve "$p" "proc-$p" "$(addr "proc-$p")" 8081 setpriv --reuid=trialproc --regid=trialproc --clear-groups
sleep 1

# reach FROM-NODE FROM-WHO DST PORT: an HTTP request from a namespace
# (ns:NAME) or as a user, with a 3 s timeout; prints the HTTP status or err.
reach() {
  local n="$1" who="$2" dst="$3" port="$4" pre=()
  case "$who" in
    ns:*) pre=(ip netns exec "${who#ns:}") ;;
    *)    pre=(setpriv --reuid="$who" --regid="$who" --clear-groups) ;;
  esac
  on "$n" "${pre[@]}" python3 -c 'import sys, urllib.request, urllib.error
try: print(urllib.request.urlopen("http://[%s]:%s/" % (sys.argv[1], sys.argv[2]), timeout=3).status)
except urllib.error.HTTPError as e: print(e.code)   # an answer: reached
except Exception as e: print("err: %s" % e)' "$dst" "$port" 2>&1
}

checks() {   # the round's checks; $1 names the round
  local round="$1" n m got
  echo "== $round"
  for n in "${NODES[@]}"; do
    got="$(on "$n" wlnet check 2>&1)"
    if grep -q WARN <<<"$got"; then
      fail "$n: wlnet check:"; grep WARN <<<"$got" | while read -r l; do info "$l"; done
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
  local a=${NODES[0]} b=${NODES[1]} c=${NODES[2]}
  while read -r desc n who dst port want; do
    got="$(reach "$n" "$who" "$(addr "$dst")" "$port")"
    if [[ ($want == allow && $got =~ ^[0-9]+$) || ($want == deny && $got == err*) ]]; then
      pass "$desc: $want"
    else
      fail "$desc: want $want, got $got"
    fi
  done <<EOF
svc-$a->svc-$b(declared) $a ns:wln-$a.svc-$a svc-$b 8080 allow
svc-$b->svc-$c(declared) $b ns:wln-$b.svc-$b svc-$c 8080 allow
proc-$p->svc-$a(declared,process) $p trialproc svc-$a 8080 allow
svc-$c->proc-$p(declared,to-process) $c ns:wln-$c.svc-$c proc-$p 8081 allow
svc-$c->svc-$a(undeclared) $c ns:wln-$c.svc-$c svc-$a 8080 deny
EOF
}

# Round 1 starts from each firewall's own defaults: earlier runs' allowances
# are undone.
for n in "${NODES[@]}"; do
  on "$n" sh -c 'if systemctl is-active -q firewalld; then
      firewall-cmd -q --permanent --delete-policy=overlay-in 2>/dev/null; firewall-cmd -q --permanent --delete-policy=overlay-out 2>/dev/null
      firewall-cmd -q --reload
    elif command -v ufw >/dev/null; then ufw --force reset >/dev/null && ufw allow 22/tcp >/dev/null && ufw --force enable >/dev/null; fi
    if command -v ip6tables >/dev/null && ip6tables -S DOCKER-USER >/dev/null 2>&1; then ip6tables -F DOCKER-USER; ip6tables -A DOCKER-USER -j RETURN; fi'
done
checks "round 1: the distributions' firewalls as installed"

echo "== allowances from docs/adopting.md"
for n in "${NODES[@]}"; do
  fw="$(on "$n" sh -c 'if systemctl is-active -q firewalld; then echo firewalld; elif ufw status 2>/dev/null | grep -q "Status: active"; then echo ufw; elif systemctl is-active -q docker; then echo docker; else echo none; fi')"
  case "$fw" in
    ufw)
      on "$n" sh -c 'ufw allow 51820/udp >/dev/null && ufw allow in on wlnwg >/dev/null &&
        ufw route allow in on wlnwg >/dev/null && ufw route allow out on wlnwg >/dev/null &&
        ufw route allow in on wlnv+ >/dev/null && ufw route allow out on wlnv+ >/dev/null' \
        && info "$n: ufw: allowed 51820/udp, input on wlnwg, routing to and from wlnwg and wlnv+" \
        || fail "$n: ufw refused the allowances"
      [[ $MODE == routed ]] && on "$n" ufw allow in on "${IFACE[$n]}" to fd3c:91a7:52e4::/48 >/dev/null ;;
    firewalld)
      on "$n" sh -c 'firewall-cmd -q --add-port=51820/udp && firewall-cmd -q --zone=trusted --add-interface=wlnwg &&
        for i in $(ip -o link | grep -o "wlnv[0-9a-f]*" | sort -u); do firewall-cmd -q --zone=trusted --add-interface=$i; done' \
        && info "$n: firewalld: allowed 51820/udp, wlnwg and the wlnv… veths in the trusted zone (runtime only)" \
        || fail "$n: firewalld refused the allowances"
      if [[ $MODE == routed ]]; then
        # The transport is the underlay interface, in another zone: overlay
        # input there, and forwarding between that zone and trusted (a
        # policy: forwarding across zones is denied by default).
        on "$n" sh -c 'set -e; z=$(firewall-cmd --get-zone-of-interface="$1")
          for pol in "overlay-in $z trusted" "overlay-out trusted $z"; do
            set -- $pol
            firewall-cmd -q --permanent --new-policy="$1"
            firewall-cmd -q --permanent --policy="$1" --add-ingress-zone="$2"
            firewall-cmd -q --permanent --policy="$1" --add-egress-zone="$3"
            firewall-cmd -q --permanent --policy="$1" --set-target=ACCEPT
          done
          firewall-cmd -q --reload
          firewall-cmd -q --zone="$z" --add-rich-rule="rule family=ipv6 destination address=fd3c:91a7:52e4::/48 accept"
          for i in $(ip -o link | grep -o "wlnv[0-9a-f]*" | sort -u); do firewall-cmd -q --zone=trusted --add-interface="$i"; done' sh "${IFACE[$n]}" \
          && info "$n: firewalld (routed): overlay input on ${IFACE[$n]}'s zone, policies forwarding it to and from trusted" \
          || fail "$n: firewalld refused the routed allowances"
      fi ;;
    docker)
      on "$n" sh -c 'ip6tables -I DOCKER-USER -i wlnwg -j ACCEPT; ip6tables -I DOCKER-USER -o wlnwg -j ACCEPT;
        ip6tables -I DOCKER-USER -i wlnv+ -j ACCEPT; ip6tables -I DOCKER-USER -o wlnv+ -j ACCEPT' 2>/dev/null \
        && info "$n: docker: DOCKER-USER accepts wlnwg and wlnv+ both ways" \
        || info "$n: docker: no ip6tables DOCKER-USER chain (Docker's IPv6 filtering off?)" ;;
    none) info "$n: no firewall found" ;;
  esac
done
checks "round 2: with the allowances"

echo "== the watcher: a stock nftables restart"
d="${NODES[0]}"
if on "$d" test -e /etc/nftables.conf && on "$d" grep -q 'flush ruleset' /etc/nftables.conf; then
  t0=$(date +%s)
  on "$d" systemctl restart nftables
  ok=no
  for _ in $(seq 30); do
    sleep 1
    on "$d" wlnet check 2>/dev/null | grep -q 'ok    ruleset: as loaded by apply' && { ok=yes; break; }
  done
  [[ $ok == yes ]] && pass "$d: after systemctl restart nftables (flush ruleset), the overlay's table is back within $(( $(date +%s) - t0 )) s" ||
    fail "$d: table not restored: $(on "$d" journalctl -u wlnet-watch -n 5 --no-pager -o cat)"
  [[ $(reach "${NODES[0]}" "ns:wln-${NODES[0]}.svc-${NODES[0]}" "$(addr "svc-${NODES[1]}")" 8080) == 200 ]] &&
    pass "the declared flow works again" || fail "the declared flow after the restart"
else
  info "$d: no stock /etc/nftables.conf with flush ruleset"
fi

echo
[[ $FAILS -eq 0 ]] && echo "trial: all checks passed" || echo "trial: $FAILS check(s) failed (round 1 failures are findings)"
