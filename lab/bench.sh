#!/usr/bin/env bash
# Cost of the identity layer and policy, measured in the lab.
#
# Usage: lab/bench.sh [routed|wireguard ...]       (default: both)
#   DUR=5 REPS=3 lab/bench.sh                       seconds per run, runs per cell (median)
#   BENCH_MD=bench.md lab/bench.sh                  also write the results as a Markdown table
#
# web (uid 1001, n1) talks to a declared `bench` workload (uid 3000, n2), so
# every packet takes the whole path. Variants, all rendered by wlnet:
#
#   none        table inet wlnet deleted (baseline)
#   identity    policy: off
#   policy      policy: enforce
#   +100        policy: enforce, plus 100 workloads per node and 100 flows
#
# TCP_CRR opens a connection per transaction: policy only checks a
# connection's first packet, so that is where its cost shows. Lab numbers are
# relative: veth pairs on one CPU-bound machine, no NIC.

set -euo pipefail

# shellcheck source=lab/lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"

DUR="${DUR:-5}"
REPS="${REPS:-3}"
VARIANTS=(none identity policy +100)
EXTRA=100
BENCH_UID=3000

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

# bench_decl <policy mode> <extra workloads> <tag>: testdata/lab plus the
# bench workload and flow, the given policy mode and optionally EXTRA more
# workloads per node with flows between them; compiled into <tmp>/<tag>.
bench_decl() {
  python3 - "$TMP/decl-$MODE.yml" "$FACTS" "$TMP/decl-$3.yml" "$TMP/facts-$3.yml" "$1" "$2" "$BENCH_UID" <<'EOF'
import sys
decl_in, facts_in, decl_out, facts_out, mode, extra, buid = sys.argv[1:8]
extra, buid = int(extra), int(buid)
decl = open(decl_in).read()
facts = open(facts_in).read()

def once(text, old, new):
    assert text.count(old) == 1, f"testdata/lab changed: {old!r}"
    return text.replace(old, new)

workloads = ['  bench: { node: n2, kind: process, user: u%d, address: "fdca:cf60:e073:2::be:4c",'
             ' ports: { iperf: 5201, netctl: 12865, netdata: 12866 } }' % buid]
flows = ["  - { from: web, to: [bench] }"]
workloads += [f"  b{i:03d}: {{ node: n1, kind: process, user: u{2000 + i}, ports: {{ p: 9000 }} }}" for i in range(1, extra + 1)]
workloads += [f"  d{i:03d}: {{ node: n2, kind: netns, ports: {{ p: 9000 }} }}" for i in range(1, extra + 1)]
flows += [f"  - {{ from: b{i:03d}, to: [d{i:03d}] }}" for i in range(1, extra + 1)]
decl = once(decl, "\nworkloads:\n", "\nworkloads:\n" + "\n".join(workloads) + "\n")
decl = once(decl, "policy:\n  mode: enforce", "policy:\n  mode: " + mode)
decl = decl.rstrip("\n") + "\n" + "\n".join(flows) + "\n"
open(decl_out, "w").write(decl)

n1users = "users: { www-data: 1001, app: 1002 }"
more = "".join(f", u{2000 + i}: {2000 + i}" for i in range(1, extra + 1))
facts = once(facts, n1users, n1users[:-2] + more + " }")
facts = once(facts, "\n  n2:\n", "\n  n2:\n    users: { u%d: %d }\n" % (buid, buid))
open(facts_out, "w").write(facts)
EOF
  overlay_compile "$TMP" "$MODE" "$TMP/decl-$3.yml" "$TMP/facts-$3.yml" "$MODE-$3" n1 n2
}

set_variant() {
  case "$1" in
    none)     overlay_apply "$TMP" "$MODE-identity" n1 n2 >/dev/null
              lab exec n1 -- nft delete table inet wlnet; lab exec n2 -- nft delete table inet wlnet ;;
    identity) overlay_apply "$TMP" "$MODE-identity" n1 n2 >/dev/null ;;
    policy)   overlay_apply "$TMP" "$MODE-policy" n1 n2 >/dev/null ;;
    +100)     overlay_apply "$TMP" "$MODE-extra" n1 n2 >/dev/null ;;
  esac
}

as_web() { lab exec n1 -- setpriv --reuid 1001 --regid 1001 --clear-groups "$@"; }

measure() {   # prints: gbps cpu_pct rr_per_s latency_us crr_per_s, or STALL
  # Bounded: a variant dropping legitimate traffic would hang the tools.
  # netperf's data connections use the declared port 12866, not a random one.
  local json rr crr limit=$(( DUR + 10 ))
  json="$(as_web timeout "$limit" iperf3 -6 -c "$BENCH" -t "$DUR" -J)" || { echo STALL; return; }
  rr="$(as_web timeout "$limit" netperf -6 -H "$BENCH" -p 12865 -l "$DUR" -t TCP_RR -P 0 -- -P ,12866 \
    -o THROUGHPUT,MEAN_LATENCY)" || { echo STALL; return; }
  crr="$(as_web timeout "$limit" netperf -6 -H "$BENCH" -p 12865 -l "$DUR" -t TCP_CRR -P 0 -- -P ,12866 \
    -o THROUGHPUT)" || { echo STALL; return; }
  python3 -c '
import json, sys
d = json.loads(sys.argv[1])
gbps = d["end"]["sum_received"]["bits_per_second"] / 1e9
cpu = d["end"]["cpu_utilization_percent"]["host_total"]
tps, lat = sys.argv[2].strip().split(",")
print(f"{gbps:.2f} {cpu:.0f} {float(tps):.0f} {float(lat):.1f} {float(sys.argv[3]):.0f}")' "$json" "$rr" "$crr"
}

md() { if [[ -n ${BENCH_MD:-} ]]; then echo "$*" >>"$BENCH_MD"; fi; }

pct() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%+.1f%%", (a - b) / b * 100 }'; }
median() { sort -n | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] }'; }

bench_transport() {
  MODE="$1"
  overlay_lab_up "$MODE" "$TMP" >/dev/null || { echo "bench: lab setup failed ($MODE)" >&2; exit 1; }
  bench_decl off 0 identity && bench_decl enforce 0 policy && bench_decl enforce "$EXTRA" extra ||
    { echo "bench: compiling the variants failed ($MODE)" >&2; exit 1; }
  overlay_apply "$TMP" "$MODE-identity" n1 n2 >/dev/null
  BENCH="$(awk '$2 == "bench.wln" { print $1 }' "$TMP/$MODE-identity/n1/etc/wlnet/hosts")"

  # The lab's root writes the pidfiles: the workload user cannot write $TMP.
  local as_bench=(setpriv --reuid "$BENCH_UID" --regid "$BENCH_UID" --clear-groups)
  lab exec n2 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/iperf3.pid" \
    "${as_bench[@]}" iperf3 -6 -s -B "$BENCH" >/dev/null 2>&1 &
  lab exec n2 -- sh -c 'f=$1; shift; "$@" & echo $! >"$f"; wait' sh "$TMP/netserver.pid" \
    "${as_bench[@]}" netserver -6 -L "$BENCH" -p 12865 -D >/dev/null 2>&1 &
  wait_listen n2 "$BENCH_UID" tcp 5201 && wait_listen n2 "$BENCH_UID" tcp 12865 ||
    { echo "bench: servers did not start ($MODE)" >&2; exit 1; }

  local v runs gbps cpu tps lat crr base_gbps="" base_tps="" base_crr=""
  for v in "${VARIANTS[@]}"; do
    set_variant "$v"
    runs=()
    for _ in $(seq 1 "$REPS"); do runs+=("$(measure)"); done
    if printf '%s\n' "${runs[@]}" | grep -q STALL; then
      printf '%-10s %-9s %s\n' "$MODE" "$v" "STALL: traffic stopped (the variant drops legitimate packets)"
      md "| $MODE | $v | STALL: traffic stopped | | | | | | | |"
      continue
    fi
    gbps="$(printf '%s\n' "${runs[@]}" | awk '{ print $1 }' | median)"
    cpu="$(printf '%s\n' "${runs[@]}" | awk '{ print $2 }' | median)"
    tps="$(printf '%s\n' "${runs[@]}" | awk '{ print $3 }' | median)"
    lat="$(printf '%s\n' "${runs[@]}" | awk '{ print $4 }' | median)"
    crr="$(printf '%s\n' "${runs[@]}" | awk '{ print $5 }' | median)"
    [[ -n $base_gbps ]] || { base_gbps="$gbps"; base_tps="$tps"; base_crr="$crr"; }
    printf '%-10s %-9s %8s %7s  %6s%%  %9s %7s  %6s  %8s %7s\n' "$MODE" "$v" "$gbps" \
      "$(pct "$gbps" "$base_gbps")" "$cpu" "$tps" "$(pct "$tps" "$base_tps")" "$lat" "$crr" "$(pct "$crr" "$base_crr")"
    md "| $MODE | $v | $gbps | $(pct "$gbps" "$base_gbps") | $cpu% | $tps | $(pct "$tps" "$base_tps") | $lat | $crr | $(pct "$crr" "$base_crr") |"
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

  echo "DUR=${DUR}s REPS=$REPS (median); client: web's user on n1 -> bench on n2; lab numbers are relative"
  if [[ -n ${BENCH_MD:-} ]]; then
    {
      echo "### Bench: cost of the identity layer and policy"
      echo
      echo "DUR=${DUR}s, REPS=$REPS (median). Lab numbers are relative: compare variants, not machines."
      echo
      echo "| transport | variant | Gbit/s | vs none | tx cpu | RR/s | vs none | lat µs | CRR/s | vs none |"
      echo "|---|---|---|---|---|---|---|---|---|---|"
    } >"$BENCH_MD"
  fi
  printf '%-10s %-9s %8s %7s  %7s  %9s %7s  %6s  %8s %7s\n' transport variant "Gbit/s" "vs none" "tx cpu" \
    "RR/s" "vs none" "lat µs" "CRR/s" "vs none"
  for m in "${modes[@]}"; do bench_transport "$m"; done
}

main "$@"
