#!/usr/bin/env bash
# Cost of the identity layer and policy, measured in the lab.
#
# Usage: lab/bench.sh [routed|wireguard ...]       (default: both)
#   DUR=5 REPS=3 lab/bench.sh                       seconds per run, runs per cell (median)
#
# A client on n1 running as web's user (uid 1001) talks to n2's overlay
# address, so every packet takes the whole identity path: per-user routing and
# user anti-spoofing on n1, reverse-path check and entry rule on n2. Every
# variant is what `wlnet compile` renders; the benchmark writes no rules of
# its own:
#
#   none        the identity filter removed (table inet wlnet deleted):
#               the baseline
#   filter      testdata/lab as rendered and applied
#   +100        testdata/lab plus 100 declared process workloads on n1 and 100
#               namespaced workloads on n2, rendered and applied: shows how
#               the filter and the per-user rules scale with workloads
#
# Metrics: TCP throughput and sender CPU (iperf3), request/response rate and
# mean latency (netperf TCP_RR). Lab numbers are relative only: veth pairs on
# one CPU-bound machine, no NIC. Compare variants within a transport.

set -euo pipefail

# shellcheck source=lab/lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

DUR="${DUR:-5}"
REPS="${REPS:-3}"
VARIANTS=(none filter +100)
EXTRA=100

TMP=""
stop_servers() {   # they live in the lab's namespaces and would keep them alive
  local f
  for f in "$TMP"/*.pid; do
    [[ -e $f ]] && kill "$(<"$f")" 2>/dev/null; rm -f "$f"
  done
  return 0
}
cleanup() {
  [[ -n $TMP ]] && stop_servers
  lab down >/dev/null 2>&1 || true
  [[ -n $TMP ]] && rm -rf "$TMP"
}

# --- variants --------------------------------------------------------------------

# testdata/lab plus EXTRA declared workloads: process workloads on n1 (users
# u2001.. with uids 2001..), namespaced ones on n2.
declare_extra() {   # <decl in> <facts in> <decl out> <facts out>
  python3 - "$@" "$EXTRA" <<'EOF'
import sys
decl_in, facts_in, decl_out, facts_out, extra = sys.argv[1:6]
extra = int(extra)
decl = open(decl_in).read()
lines = [f"  b{i:03d}: {{ node: n1, kind: process, user: u{2000 + i}, ports: {{ p: 9000 }} }}" for i in range(1, extra + 1)]
lines += [f"  d{i:03d}: {{ node: n2, kind: docker, ports: {{ p: 9000 }} }}" for i in range(1, extra + 1)]
assert decl.count("\nworkloads:\n") == 1
decl = decl.replace("\nworkloads:\n", "\nworkloads:\n" + "\n".join(lines) + "\n", 1)
open(decl_out, "w").write(decl)
facts = open(facts_in).read()
users = "users: { www-data: 1001, app: 1002 }"
assert facts.count(users) == 1, "n1's users line changed in testdata/lab/facts.yml"
more = ", ".join(f"u{2000 + i}: {2000 + i}" for i in range(1, extra + 1))
facts = facts.replace(users, "users: { www-data: 1001, app: 1002, " + more + " }")
open(facts_out, "w").write(facts)
EOF
}

set_variant() {
  case "$1" in
    none)   lab exec n1 -- nft delete table inet wlnet; lab exec n2 -- nft delete table inet wlnet ;;
    filter) overlay_apply "$TMP" "$MODE" n1 n2 >/dev/null ;;
    +100)   declare_extra "$TMP/decl-$MODE.yml" "$FACTS" "$TMP/decl-$MODE-extra.yml" "$TMP/facts-$MODE-extra.yml"
            overlay_compile "$TMP" "$MODE" "$TMP/decl-$MODE-extra.yml" "$TMP/facts-$MODE-extra.yml" \
              "$MODE-extra" n1 n2
            overlay_apply "$TMP" "$MODE-extra" n1 n2 >/dev/null ;;
  esac
}

as_web() { lab exec n1 -- setpriv --reuid 1001 --regid 1001 --clear-groups "$@"; }

measure() {   # prints: gbps cpu_pct trans_per_s latency_us, or STALL
  # A variant that drops legitimate traffic would leave iperf3/netperf
  # waiting forever: bound every run.
  local json rr limit=$(( DUR + 10 ))
  json="$(as_web timeout "$limit" iperf3 -6 -c "$N2" -t "$DUR" -J)" || { echo STALL; return; }
  rr="$(as_web timeout "$limit" netperf -6 -H "$N2" -l "$DUR" -t TCP_RR -P 0 -- -o THROUGHPUT,MEAN_LATENCY)" ||
    { echo STALL; return; }
  python3 -c '
import json, sys
d = json.loads(sys.argv[1])
gbps = d["end"]["sum_received"]["bits_per_second"] / 1e9
cpu = d["end"]["cpu_utilization_percent"]["host_total"]
tps, lat = sys.argv[2].strip().split(",")
print(f"{gbps:.2f} {cpu:.0f} {float(tps):.0f} {float(lat):.1f}")' "$json" "$rr"
}

median() { sort -n | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] }'; }

bench_transport() {
  MODE="$1"
  overlay_lab_up "$MODE" "$TMP" >/dev/null || { echo "bench: lab setup failed ($MODE)" >&2; exit 1; }
  N2="$(overlay_addr "$TMP" "$MODE" n2)"

  # Servers on n2, in the foreground of a shell that records their PIDs.
  lab exec n2 -- sh -c 'iperf3 -6 -s >/dev/null 2>&1 & echo $! >"$1"; wait' sh "$TMP/iperf3.pid" &
  lab exec n2 -- sh -c 'netserver -6 -D >/dev/null 2>&1 & echo $! >"$1"; wait' sh "$TMP/netserver.pid" &
  sleep 1

  local v r runs gbps cpu tps lat base_gbps="" base_tps=""
  for v in "${VARIANTS[@]}"; do
    set_variant "$v"
    runs=()
    for r in $(seq 1 "$REPS"); do runs+=("$(measure)"); done
    if printf '%s\n' "${runs[@]}" | grep -q STALL; then
      printf '%-10s %-8s %s\n' "$MODE" "$v" "STALL: traffic stopped (the variant drops legitimate packets)"
      continue
    fi
    gbps="$(printf '%s\n' "${runs[@]}" | awk '{ print $1 }' | median)"
    cpu="$(printf '%s\n' "${runs[@]}" | awk '{ print $2 }' | median)"
    tps="$(printf '%s\n' "${runs[@]}" | awk '{ print $3 }' | median)"
    lat="$(printf '%s\n' "${runs[@]}" | awk '{ print $4 }' | median)"
    [[ -n $base_gbps ]] || { base_gbps="$gbps"; base_tps="$tps"; }
    printf '%-10s %-8s %8s %7s  %6s%%  %9s %7s  %6s\n' "$MODE" "$v" "$gbps" \
      "$(awk -v a="$gbps" -v b="$base_gbps" 'BEGIN { printf "%+.1f%%", (a - b) / b * 100 }')" "$cpu" \
      "$tps" "$(awk -v a="$tps" -v b="$base_tps" 'BEGIN { printf "%+.1f%%", (a - b) / b * 100 }')" "$lat"
  done

  stop_servers
  lab down >/dev/null 2>&1 || true
}

main() {
  local modes=("$@") m
  [[ ${#modes[@]} -gt 0 ]] || modes=(routed wireguard)
  for m in "${modes[@]}"; do
    [[ $m == routed || $m == wireguard ]] || { echo "bench: unknown transport $m" >&2; exit 2; }
  done
  overlay_preflight iperf3 netperf netserver python3 2> >(sed 's/^/bench: /' >&2) || exit 2
  TMP="$(overlay_tmpdir)" || exit 2
  trap cleanup EXIT
  trap 'exit 130' INT TERM
  overlay_build "$TMP"

  echo "DUR=${DUR}s REPS=$REPS (median); client: web's user on n1 -> n2; lab numbers are relative"
  printf '%-10s %-8s %8s %7s  %7s  %9s %7s  %7s\n' transport variant "Gbit/s" "vs none" "tx cpu" "RR/s" "vs none" "lat µs"
  for m in "${modes[@]}"; do bench_transport "$m"; done
}

main "$@"
