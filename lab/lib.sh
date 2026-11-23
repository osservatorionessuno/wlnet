# shellcheck shell=bash
# Shared by e2e.sh and bench.sh: build the overlay, compile testdata/lab for
# every node and bring up a fresh lab with the generated apply script run in
# each node. Sourced, not executed.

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
  grep -qE "^($(id -un)|$(id -u)):" /etc/subuid 2>/dev/null ||
    { echo "needs a subordinate uid range for $(id -un) in /etc/subuid (workloads run as real users)" >&2; return 1; }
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

# overlay_build <tmp>: build <tmp>/wlnet.
overlay_build() { (cd "$ROOT" && go build -o "$1/wlnet" ./cmd/wlnet); }

# overlay_lab_up <mode> <tmp>: compile testdata/lab in <mode> (wireguard: with
# fresh keys) into <tmp>/<mode>/<node>, start a fresh lab and run each node's
# apply script; routed: put every node's provider routes on the lab router.
# Sets FACTS to the facts file used.
overlay_lab_up() {
  local mode="$1" tmp="$2" n out pub dst via
  local decl="$tmp/decl-$mode.yml"
  FACTS="$tmp/facts-$mode.yml"

  sed -E "s/^(  mode: )[a-z]+/\\1$mode/" "$ROOT/testdata/lab/decl.yml" >"$decl"
  cp "$ROOT/testdata/lab/facts.yml" "$FACTS"
  if [[ $mode == wireguard ]]; then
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

  overlay_apply "$tmp" "$mode" "${NODES[@]}" || return 1
  if [[ $mode == routed ]]; then
    cat "$tmp"/routed/*/etc/wlnet/provider-routes.txt 2>/dev/null | grep -v '^#' |
      awk '{ print $1, $3 }' | sort -u |
      while read -r dst via; do lab exec router -- ip -6 route replace "$dst" via "$via"; done
  fi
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
  local tmp="$1" tag="$2" n out
  shift 2
  for n in "$@"; do
    out="$tmp/$tag/$n"
    lab exec "$n" -- env WLNET_ROOT="$out" "$out/etc/wlnet/apply" up ||
      { echo "$n: apply up failed" >&2; return 1; }
  done
}

# overlay_addr <tmp> <mode> <name>: overlay address of a node or workload.
overlay_addr() { awk -v n="$3.wln" '$2 == n { print $1 }' "$1/$2/n1/etc/wlnet/hosts"; }
