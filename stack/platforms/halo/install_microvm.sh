#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_microvm.sh — produce the session microVM artifacts (Firecracker,
# a guest kernel AXIS can enforce on, the rootfs with this AXIS build), build
# sandbox-helper, and boot a sandbox end to end. Idempotent; artifacts land in
# $MICROVM_ARTIFACTS, nothing is installed on the host.
#
#   bash stack/platforms/halo/install_microvm.sh
#
# Needs: /dev/kvm read/write, bubblewrap (/usr/bin/bwrap) for the VMM jail,
# and docker or podman for the kernel and rootfs builds (no root). On Ubuntu
# 24.04, bwrap also needs an AppArmor profile, loaded once as root
# (bwrap_userns.sh says so, and --install loads it).
#
# A release (env.sh's GAS_PREBUILT) brings the kernel, rootfs, Firecracker and
# sandbox-helper as CI built them: it needs no docker and builds nothing, and
# refuses when this tree's sandbox sources or axis are not the ones they were
# built from.
set -euo pipefail

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HALO_DIR/env.sh"
source "$HALO_DIR/versions.env"
source "$HALO_DIR/prebuilt.sh"
SBX="$(cd "$HALO_DIR/../../isolation_sandbox" && pwd)"
OUT="$MICROVM_ARTIFACTS"
say(){ printf '\n\033[1;36m[microvm]\033[0m %s\n' "$*"; }

missing=()
[ -r /dev/kvm ] && [ -w /dev/kvm ] || missing+=("/dev/kvm read/write (add the user to the kvm group)")
if [ -x "${BWRAP:-/usr/bin/bwrap}" ]; then
  bw="$(bash "$HALO_DIR/bwrap_userns.sh" 2>&1)" || missing+=("$bw")
else missing+=("bubblewrap (apt install bubblewrap)"); fi
[ -n "$GAS_PREBUILT" ] || command -v docker >/dev/null || missing+=("docker or podman-docker")
command -v axis >/dev/null || missing+=("axis (run ./install.sh first)")
if [ "${#missing[@]}" -gt 0 ]; then
  printf 'FATAL: missing for the microVM:\n' >&2; printf '  - %s\n' "${missing[@]}" >&2; exit 2
fi
mkdir -p "$OUT"

# docker builds the kernel and rootfs in containers that bind-mount this tree
# (guest/kernel-config.fragment) and the artifacts directory (build-kernel.sh
# mounts $OUT as /out, for container-root writes). A docker daemon that runs
# as root usually cannot use an NFS path (root is mapped to nobody), and the
# build stops with "mkdir ...: permission denied". Rootless podman works as the
# user. A warning, not a refusal: an export that does not squash root works.
# $OUT defaults to $HALO_TOOLS/microvm, and HALO_TOOLS to ~/halo-toolchain,
# which is in the home directory.
source "$HALO_DIR/netfs.sh"
if [ -z "$GAS_PREBUILT" ] && ! docker --version 2>/dev/null | grep -qi podman; then
  for dir in "$SBX" "$OUT"; do
    if fs="$(netfs_type "$dir")"; then
      say "warning: $dir is on a network filesystem ($fs). docker's daemon usually cannot bind-mount it, and the kernel build then stops with 'mkdir ...: permission denied'. If it does, clone to local disk (for example /scratch/\$USER), set HALO_TOOLS (or MICROVM_ARTIFACTS) to a local directory, and run ./install.sh again."
    fi
  done
fi

# The rootfs Containerfile names its base by short name (ubuntu:24.04). Docker
# finds it on Docker Hub; podman only through a search registry, and stock
# Ubuntu 24.04 configures none. Then these builds, and only they, get docker.io.
if [ -z "$GAS_PREBUILT" ] && docker --version 2>/dev/null | grep -qi podman && [ -z "${CONTAINERS_REGISTRIES_CONF:-}" ] \
  && ! grep -qsE '^[[:space:]]*unqualified-search-registries[[:space:]]*=[[:space:]]*\[[[:space:]]*"' \
    /etc/containers/registries.conf /etc/containers/registries.conf.d/*.conf \
    "$HOME/.config/containers/registries.conf" "$HOME/.config/containers/registries.conf.d/"*.conf; then
  export CONTAINERS_REGISTRIES_CONF="$OUT/registries.conf"
  printf 'unqualified-search-registries = ["docker.io"]\n' >"$CONTAINERS_REGISTRIES_CONF"
  say "podman has no search registry: these builds look up short image names on docker.io ($CONTAINERS_REGISTRIES_CONF)"
fi

axis_dir="$(dirname "$(command -v axis)")"
want="$(microvm_inputs "$axis_dir/axis" "$SBX")"
if [ -n "$GAS_PREBUILT" ]; then
  pre="$GAS_PREBUILT/microvm"
  prebuilt_verify "$GAS_PREBUILT" || exit 1
  # The rootfs carries axis and the runner, and the helper speaks the runner's
  # protocol: all three must be what this tree builds.
  [ "$want" = "$(cat "$pre/rootfs.inputs")" ] || {
    echo "FATAL: this tree's sandbox sources or axis are not the ones the release's rootfs and sandbox-helper" >&2
    echo "  were built from. Install from the release as packed, or build from a clone of GAS." >&2
    exit 1
  }
  say "release: Firecracker, guest kernel $(cat "$pre/vmlinux.tag") and rootfs from $pre (no build)"
  install -m 0755 "$pre/firecracker" "$OUT/firecracker"
  cp "$pre/vmlinux" "$pre/vmlinux.config" "$pre/vmlinux.tag" "$OUT/"
  if ! rootfs_reusable "$OUT" "$GAS_PREBUILT"; then
    cp --sparse=always "$pre/rootfs.ext4" "$OUT/rootfs.ext4"
    cp "$pre/rootfs.ext4.sha256" "$OUT/rootfs.ext4.sha256"
  fi
  printf '%s\n' "$want" > "$OUT/rootfs.inputs"
else
  # fetch-firecracker.sh also writes a CI kernel without Landlock; keep only
  # the VMM from it.
  if [ "$("$OUT/firecracker" --version 2>/dev/null | head -1 | awk '{print $2}')" != "$FC_VERSION" ]; then
    say "fetching Firecracker $FC_VERSION"
    tmp="$(mktemp -d "${TMPDIR:-/tmp}/fc.XXXXXX")"
    FC_VERSION="$FC_VERSION" bash "$SBX/guest/fetch-firecracker.sh" "$tmp" >/dev/null
    install -m 0755 "$tmp/firecracker" "$OUT/firecracker"
    rm -rf "$tmp"
  else say "Firecracker $FC_VERSION present"; fi

  if [ ! -s "$OUT/vmlinux" ] || ! grep -qx 'CONFIG_SECURITY_LANDLOCK=y' "$OUT/vmlinux.config" 2>/dev/null \
     || [ "$(cat "$OUT/vmlinux.tag" 2>/dev/null)" != "$GUEST_KERNEL_TAG" ]; then
    say "building guest kernel $GUEST_KERNEL_TAG in a container (5-30 min)"
    SERIES="$GUEST_KERNEL_SERIES" KERNEL_TAG="$GUEST_KERNEL_TAG" FC_VERSION="$GUEST_KERNEL_FC_CONFIG" \
      bash "$SBX/guest/build-kernel.sh" "$OUT"
  else say "guest kernel $(cat "$OUT/vmlinux.tag") present"; fi

  # Rebuild the rootfs when AXIS or the guest sources change.
  if [ ! -s "$OUT/rootfs.ext4" ] || [ "$(cat "$OUT/rootfs.inputs" 2>/dev/null)" != "$want" ]; then
    say "building rootfs with $(axis --version 2>/dev/null) (5-10 min)"
    AXIS_DIR="$axis_dir" bash "$SBX/guest/build-rootfs.sh" "$OUT"
    printf '%s\n' "$want" > "$OUT/rootfs.inputs"
  else say "rootfs present ($(cut -d' ' -f1 "$OUT/rootfs.ext4.sha256"))"; fi
fi
sha256sum "$OUT/vmlinux" | cut -d' ' -f1 > "$OUT/vmlinux.sha256"

# axis-channel and libaxis_channel.so: the gateway's channel, for HARNESS_IN_VM=1.
# A release has them, and sandbox-helper, in target/release already.
if [ -z "$GAS_PREBUILT" ]; then
  say "building sandbox-helper and axis-channel"
  cargo build -q --release --manifest-path "$SBX/Cargo.toml" --bin sandbox-helper --bin axis-channel
fi

# The read-only harness drive for HARNESS_IN_VM=1, packed from this host's
# claude and node: the helper's backend.harness_source.
if command -v claude >/dev/null; then
  say "packing the Claude harness tree"
  bash "$HALO_DIR/../../scripts/pack_claude_harness_tree.sh" "$OUT/claude-harness" >/dev/null
  say "harness tree $OUT/claude-harness (helper backend.harness_source; CLAUDE_HARNESS_TREE for halo_claude_harness_vm_e2e.sh)"
else
  say "no claude on PATH: no harness tree, so the session VM has no claude to start"
fi

# The read-only skills drive: the same set and pin GAS's launcher uses.
if [ -n "${GAS_SKILLS_DIR:-}" ] && [ -n "${GAS_SKILLS_DIGEST:-}" ]; then
  say "skill set for the helper: backend.skills_source $GAS_SKILLS_DIR, backend.skills_digest $GAS_SKILLS_DIGEST"
fi
# The developer's own skills (GAS_DEVELOPER_SKILLS=on) go on the same drive,
# under /skills/.developer, packed per session from the set the gateway sends.
if [ "${GAS_DEVELOPER_SKILLS:-off}" = on ]; then
  say "developer skills for the helper: backend.developer_skills true"
fi

say "boot smoke test (5 calls in a Firecracker sandbox)"
# The helper's unix sockets live under TMPDIR and must stay under 108 bytes.
TMPDIR=/tmp ARTIFACTS="$OUT" N=5 HELPER_BIN_DIR="${GAS_PREBUILT:+$SBX/target/release}" bash "$SBX/scripts/e2e-firecracker.sh"
say "DONE. ARTIFACTS=$OUT"
