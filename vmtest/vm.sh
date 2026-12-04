#!/usr/bin/env bash
# The test machines on this computer: QEMU virtual machines from the
# distributions' own cloud images, rootless (KVM if /dev/kvm is usable).
#
#   vmtest/vm.sh up       download images (checksums verified), start the machines
#   vmtest/vm.sh status   machines, their SSH ports, whether cloud-init finished
#   vmtest/vm.sh ssh NAME [CMD...]
#   vmtest/vm.sh down     stop them and delete their disks (images are kept)
#   vmtest/vm.sh hosts    the inventory vmtest/run.sh reads
#
# Each machine has two interfaces:
#   - "mgmt": QEMU user networking, for SSH (forwarded from 127.0.0.1) and
#     package installs; nothing of the overlay uses it;
#   - "underlay": a segment shared by all machines (a QEMU multicast socket
#     on the loopback), with 192.168.77.1N/24 and fd77::1N/64: what the
#     overlay runs over, a private network as a cloud would give.
#
# State: ${VMTEST_DIR:-~/.cache/wlnet-vmtest}: images/ (kept), run/ (disks,
# seeds, logs, their own SSH key).
set -euo pipefail

DIR="${VMTEST_DIR:-$HOME/.cache/wlnet-vmtest}"
IMAGES="$DIR/images" RUN="$DIR/run"
MCAST="${VMTEST_MCAST:-230.77.0.1:7701}"
SSH_BASE="${VMTEST_SSH_BASE:-2270}"

# name  distro  index  image-url  checksum-url  checksum-kind
MACHINES=(
  "debian debian 1 https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2 https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS sha512"
  "ubuntu ubuntu 2 https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img https://cloud-images.ubuntu.com/noble/current/SHA256SUMS sha256"
  "fedora fedora 3 fedora https://download.fedoraproject.org/pub/fedora/linux/releases/${VMTEST_FEDORA:-45}/Cloud/x86_64/images/ sha256"
)

die() { echo "vm: $*" >&2; exit 1; }
need() { local t; for t in "$@"; do command -v "$t" >/dev/null || die "missing $t"; done; }

# fetch_image NAME URL SUMS KIND: download the image and verify it against
# the distribution's checksum file. Fedora's file name has a build number,
# so it is read from the release's image directory listing.
fetch_image() {
  local name="$1" url="$2" sums="$3" kind="$4" file want got
  mkdir -p "$IMAGES"
  if [[ $url == fedora ]]; then
    local list
    list="$(curl -fsSL "${sums}" | grep -o 'Fedora-Cloud-Base-Generic[^"]*x86_64\.qcow2' | sort -u | tail -1)" ||
      die "fedora: cannot list $sums"
    [[ -n $list ]] || die "fedora: no image in $sums"
    url="$sums$list"
    sums="$(curl -fsSL "$sums" | grep -o 'Fedora-Cloud-[^"]*CHECKSUM' | sort -u | tail -1)"
    sums="${url%/*}/$sums"
  fi
  file="$IMAGES/$name.qcow2"
  [[ -s $file && -s $file.ok ]] && return 0
  echo "vm: $name: downloading ${url##*/}" >&2
  curl -fL --retry 3 -o "$file.part" "$url"
  local base="${url##*/}"
  want="$(curl -fsSL "$sums" | grep -E "[ (*]$base\)?( |$)|^${kind^^} \($base\)" | grep -oE '[0-9a-f]{64,128}' | head -1)"
  [[ -n $want ]] || die "$name: no checksum for $base in $sums"
  got="$("${kind}sum" "$file.part" | cut -d' ' -f1)"
  [[ $got == "$want" ]] || die "$name: checksum mismatch for $base"
  mv "$file.part" "$file"
  echo "$base $kind $got" >"$file.ok"
}

# seed NAME DISTRO INDEX: the cloud-init seed with the machines' key, a sudo
# user, the distro's packages, and the underlay's addresses on the interface
# matched by MAC (interface names differ between distributions).
seed() {
  local name="$1" distro="$2" i="$3" d="$RUN/$1"
  mkdir -p "$d/seed"
  local pkgs extra=""
  case "$distro" in
    debian) pkgs="nftables wireguard-tools iproute2 python3 docker.io podman passt uidmap netcat-openbsd tcpdump"
            extra='  - systemctl enable --now nftables docker' ;;
    ubuntu) pkgs="nftables wireguard-tools iproute2 python3 ufw netcat-openbsd tcpdump"
            extra=$'  - ufw allow 22/tcp\n  - ufw --force enable' ;;
    fedora) pkgs="nftables wireguard-tools iproute python3 firewalld podman passt netcat tcpdump"
            extra='  - systemctl enable --now firewalld' ;;
  esac
  cat >"$d/seed/meta-data" <<EOF
instance-id: vmtest-$name
local-hostname: $name
EOF
  cat >"$d/seed/user-data" <<EOF
#cloud-config
users:
  - name: vmtest
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    ssh_authorized_keys: [ "$(<"$RUN/id_ed25519.pub")" ]
package_update: true
packages: [ ${pkgs// /, } ]
runcmd:
$extra
  - touch /var/lib/vmtest-ready
EOF
  cat >"$d/seed/network-config" <<EOF
version: 2
ethernets:
  mgmt:
    match: { macaddress: "52:54:00:77:0$i:01" }
    dhcp4: true
  underlay:
    match: { macaddress: "52:54:00:77:0$i:02" }
    dhcp4: false
    dhcp6: false
    accept-ra: false
    addresses: [ "192.168.77.1$i/24", "fd77::1$i/64" ]
EOF
  xorriso -as mkisofs -quiet -output "$d/seed.iso" -volid cidata -joliet -rock \
    "$d/seed/user-data" "$d/seed/meta-data" "$d/seed/network-config" 2>/dev/null
}

start() {
  local name="$1" i="$3" d="$RUN/$1" accel=()
  qemu-img create -q -f qcow2 -F qcow2 -b "$IMAGES/$name.qcow2" "$d/disk.qcow2" 12G
  [[ -r /dev/kvm && -w /dev/kvm ]] && accel=(-enable-kvm -cpu host)
  qemu-system-x86_64 "${accel[@]}" -name "vmtest-$name" -m 2048 -smp 2 \
    -drive "file=$d/disk.qcow2,if=virtio" -drive "file=$d/seed.iso,if=virtio,media=cdrom" \
    -netdev "user,id=mgmt,hostfwd=tcp:127.0.0.1:$((SSH_BASE + i))-:22" \
    -device "virtio-net-pci,netdev=mgmt,mac=52:54:00:77:0$i:01" \
    -netdev "socket,id=underlay,mcast=$MCAST,localaddr=127.0.0.1" \
    -device "virtio-net-pci,netdev=underlay,mac=52:54:00:77:0$i:02" \
    -display none -serial "file:$d/console.log" \
    -daemonize -pidfile "$d/qemu.pid"
}

ssh_to() {
  local name="$1"; shift
  local i; i="$(index "$name")"
  ssh -q -i "$RUN/id_ed25519" -p "$((SSH_BASE + i))" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR vmtest@127.0.0.1 "$@"
}
index() { local m; for m in "${MACHINES[@]}"; do read -r n _ i _ <<<"$m"; [[ $n == "$1" ]] && { echo "$i"; return; }; done; die "no machine $1"; }

cmd_up() {
  need qemu-system-x86_64 qemu-img xorriso curl ssh ssh-keygen
  mkdir -p "$RUN"
  [[ -s $RUN/id_ed25519 ]] || ssh-keygen -q -t ed25519 -N '' -C wlnet-vmtest -f "$RUN/id_ed25519"
  local m name distro i url sums kind
  for m in "${MACHINES[@]}"; do
    read -r name distro i url sums kind <<<"$m"
    fetch_image "$name" "$url" "$sums" "$kind"
  done
  for m in "${MACHINES[@]}"; do
    read -r name distro i _ <<<"$m"
    if [[ -s $RUN/$name/qemu.pid ]] && kill -0 "$(<"$RUN/$name/qemu.pid")" 2>/dev/null; then
      echo "vm: $name already running"; continue
    fi
    rm -rf "${RUN:?}/$name"
    seed "$name" "$distro" "$i"
    start "$name" "$distro" "$i"
    echo "vm: $name started (ssh port $((SSH_BASE + i)))"
  done
  echo "vm: waiting for cloud-init (packages; a few minutes)"
  for m in "${MACHINES[@]}"; do
    read -r name _ <<<"$m"
    local t
    for t in $(seq 120); do
      ssh_to "$name" test -e /var/lib/vmtest-ready 2>/dev/null && { echo "vm: $name ready"; break; }
      sleep 5
    done
    ssh_to "$name" test -e /var/lib/vmtest-ready 2>/dev/null || die "$name: not ready after 10 minutes (see $RUN/$name/console.log)"
  done
}

cmd_down() {
  local m name
  for m in "${MACHINES[@]}"; do
    read -r name _ <<<"$m"
    [[ -s $RUN/$name/qemu.pid ]] && kill "$(<"$RUN/$name/qemu.pid")" 2>/dev/null || true
    rm -rf "${RUN:?}/$name"
  done
  echo "vm: down"
}

cmd_status() {
  local m name i state
  for m in "${MACHINES[@]}"; do
    read -r name _ i _ <<<"$m"
    state=stopped
    if [[ -s $RUN/$name/qemu.pid ]] && kill -0 "$(<"$RUN/$name/qemu.pid")" 2>/dev/null; then
      state=running
      ssh_to "$name" test -e /var/lib/vmtest-ready 2>/dev/null && state=ready
    fi
    printf '%-8s %-8s ssh 127.0.0.1:%s\n' "$name" "$state" "$((SSH_BASE + i))"
  done
}

# hosts: one line per machine, "name ssh-target ssh-port ssh-key
# underlay-mac underlay4 underlay6": what vmtest/run.sh needs, and all a
# cloud inventory would have to provide.
cmd_hosts() {
  local m name i
  for m in "${MACHINES[@]}"; do
    read -r name _ i _ <<<"$m"
    echo "$name vmtest@127.0.0.1 $((SSH_BASE + i)) $RUN/id_ed25519 52:54:00:77:0$i:02 192.168.77.1$i/24 fd77::1$i/64"
  done
}

case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
  hosts) cmd_hosts ;;
  ssh) shift; [[ $# -ge 1 ]] || die "usage: vm.sh ssh NAME [CMD...]"; ssh_to "$@" ;;
  *) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
