#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# A throwaway Ubuntu 24.04 VM to install a desk in, on a host with KVM where you
# need no root: QEMU user networking, a software TPM for the ledger key, and an
# operator account with passwordless sudo inside. Everything lives under
# GAS_E2E_VM_DIR; `destroy` removes it.
#
#   vm.sh fetch               the Ubuntu 24.04 cloud image, checked against SHA256SUMS
#   vm.sh seed                cloud-init: the operator account, its ssh key, the packages
#   vm.sh base                the VM's disk, a 100G layer over the image
#   vm.sh start               boot it; ssh on 127.0.0.1:GAS_E2E_VM_PORT
#   vm.sh ssh [CMD...]        a shell or a command in the VM, as the operator
#   vm.sh put DIR             copy DIR into the operator's home in the VM
#   vm.sh stop | destroy
#
# GAS_E2E_VM_LEMONADE_PORT=13305 makes the host's 127.0.0.1:13305 (a Lemonade
# for the selector and local calls) the VM's 127.0.0.1:13305 while an ssh is
# open, as a desk expects it. Needs qemu-system-x86_64, qemu-img, swtpm,
# xorriso, curl and /dev/kvm.
set -euo pipefail
V="${GAS_E2E_VM_DIR:-$HOME/gas-e2e-vm}"
PORT="${GAS_E2E_VM_PORT:-22220}" CPUS="${GAS_E2E_VM_CPUS:-8}" MEM="${GAS_E2E_VM_MEM:-32G}"
LEMONADE_PORT="${GAS_E2E_VM_LEMONADE_PORT:-}"
# Not "gas": that is the installed gateway's account.
VMUSER="${GAS_E2E_VM_USER:-op}"
# swtpm's AppArmor profile lets it keep state only under /tmp and $HOME.
T="${GAS_E2E_VM_TPM_DIR:-/tmp/$USER-gas-e2e-vm}"
IMAGE_URL=https://cloud-images.ubuntu.com/noble/current
IMAGE=noble-server-cloudimg-amd64.img
KEY="$V/keys/vm_ed25519" PID="$V/run/qemu.pid" MON="$V/run/mon.sock"
TPMSOCK="$T/swtpm.sock" TPMPID="$T/swtpm.pid"
cmd="${1:?usage: vm.sh fetch|seed|base|start|ssh|put|stop|destroy}"; shift

running() { [ -f "$PID" ] && kill -0 "$(cat "$PID")" 2> /dev/null; }
need() { local c; for c in "$@"; do command -v "$c" > /dev/null || { echo "vm.sh: needs $c" >&2; exit 2; }; done; }
ssh_vm() {
  ssh -i "$KEY" -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile="$V/run/known_hosts" \
    -o LogLevel=ERROR -o ServerAliveInterval=30 ${LEMONADE_PORT:+-R "$LEMONADE_PORT:127.0.0.1:$LEMONADE_PORT"} \
    "$VMUSER@127.0.0.1" "$@"
}

mkdir -p "$V/img" "$V/keys" "$V/run" "$V/logs"
case "$cmd" in
  fetch)
    need curl sha256sum
    cd "$V/img"
    curl -fsSLO "$IMAGE_URL/SHA256SUMS"
    [ -f "$IMAGE" ] || curl -fSLO "$IMAGE_URL/$IMAGE"
    grep " \*\?$IMAGE\$" SHA256SUMS | sha256sum -c - ;;
  seed)
    need ssh-keygen xorriso
    [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N "" -C gas-e2e-vm -f "$KEY"
    d="$V/run/seed"; rm -rf "$d"; mkdir -p "$d"
    printf 'instance-id: gas-e2e-%s\nlocal-hostname: gas-e2e\n' "$(date +%s)" > "$d/meta-data"
    cat > "$d/user-data" << EOF
#cloud-config
users:
  - name: $VMUSER
    groups: [sudo, kvm]
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys: ["$(cat "$KEY.pub")"]
ssh_pwauth: false
package_update: true
packages: [git, curl, python3, python3-venv, build-essential, pkg-config, bubblewrap, tmux, jq, sqlite3, nftables, unzip, chrony]
write_files:
  - path: /etc/nftables.conf
    content: |
      #!/usr/sbin/nft -f
      flush ruleset
      # The host's loopback services are not the VM's: it opens no connection
      # to the host (10.0.2.2); replies to the forwarded ssh port still pass.
      table inet hostblock {
        chain out {
          type filter hook output priority 0;
          ct state established,related accept
          ip daddr 10.0.2.2 drop
        }
      }
runcmd:
  - [systemctl, enable, --now, nftables]
EOF
    xorriso -as mkisofs -quiet -output "$V/img/seed.iso" -volid cidata -joliet -rock "$d/user-data" "$d/meta-data"
    echo "seed: $V/img/seed.iso" ;;
  base)
    need qemu-img
    [ -f "$V/img/$IMAGE" ] || { echo "vm.sh: run fetch first" >&2; exit 2; }
    [ -f "$V/img/base.qcow2" ] || qemu-img create -q -f qcow2 -F qcow2 -b "$V/img/$IMAGE" "$V/img/base.qcow2" 100G
    echo "disk: $V/img/base.qcow2" ;;
  start)
    need qemu-system-x86_64 swtpm
    [ -w /dev/kvm ] || { echo "vm.sh: /dev/kvm is not writable by $USER (the kvm group)" >&2; exit 2; }
    if running; then echo "already running (pid $(cat "$PID"))"; exit 0; fi
    rm -f "$V/run/known_hosts"
    mkdir -p "$T/tpm" && chmod 700 "$T"
    if ! { [ -f "$TPMPID" ] && kill -0 "$(cat "$TPMPID")" 2> /dev/null; }; then
      swtpm socket --tpm2 --tpmstate "dir=$T/tpm" --ctrl "type=unixio,path=$TPMSOCK" \
        --pid "file=$TPMPID" --log "file=$T/swtpm.log,level=1" --daemon
    fi
    qemu-system-x86_64 -name gas-e2e -machine q35,accel=kvm -cpu host -smp "$CPUS" -m "$MEM" \
      -drive "file=$V/img/base.qcow2,if=virtio,format=qcow2" \
      -drive "file=$V/img/seed.iso,if=virtio,media=cdrom,readonly=on" \
      -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device virtio-net-pci,netdev=n0 \
      -chardev "socket,id=chrtpm,path=$TPMSOCK" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
      -display none -serial "file:$V/logs/serial.log" -monitor "unix:$MON,server,nowait" \
      -daemonize -pidfile "$PID"
    for _ in $(seq 1 120); do ssh_vm -o ConnectTimeout=2 true 2> /dev/null && break; sleep 2; done
    ssh_vm cloud-init status --wait > /dev/null
    echo "started (pid $(cat "$PID")); vm.sh ssh" ;;
  ssh) ssh_vm "$@" ;;
  put)
    src="${1:?put DIR}"
    tar -C "$(dirname "$src")" -cf - "$(basename "$src")" | ssh_vm tar -xf - ;;
  stop)
    running || { echo "not running"; exit 0; }
    printf 'system_powerdown\n' | timeout 5 python3 -c 'import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.stdin.buffer.read())' "$MON" || true
    for _ in $(seq 1 60); do running || break; sleep 1; done
    if running; then kill "$(cat "$PID")"; fi
    rm -f "$PID"
    if [ -f "$TPMPID" ]; then kill "$(cat "$TPMPID")" 2> /dev/null || true; rm -f "$TPMPID"; fi
    echo "stopped" ;;
  destroy)
    "$0" stop
    rm -rf "$V" "$T"
    echo "removed $V and $T" ;;
  *) echo "vm.sh: unknown command $cmd" >&2; exit 2 ;;
esac
