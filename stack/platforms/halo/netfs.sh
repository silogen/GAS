#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Is a directory on a network filesystem? Sourced by start_defenseclaw.sh and
# install_microvm.sh; netfs.test.js runs it alone.
#
#   . netfs.sh && netfs_type <path>
#
# Prints the filesystem type and returns 0 when <path>, or its nearest
# existing parent, is on NFS or SMB. Prints nothing and returns 1 when it is
# not, and also when the type cannot be read: the callers only warn, and a
# warning must not stop an install that would have worked.

netfs_type(){
  local d="$1" fs
  while [ ! -d "$d" ] && [ "$d" != / ] && [ "$d" != . ]; do d="$(dirname "$d")"; done
  fs="$(stat -f -c %T -- "$d" 2>/dev/null)" || return 1
  case "$fs" in
    nfs|nfs4|cifs|smb|smb2) printf '%s\n' "$fs"; return 0 ;;
  esac
  return 1
}

# netfs_warn_docker_mounts SAY DIR...: the docker builds in install_microvm.sh
# bind-mount the checkout and the artifacts directory. docker's daemon, which
# usually runs as root, cannot use an NFS path (root is mapped to nobody), and
# the kernel build then stops with "mkdir ...: permission denied". Rootless
# podman works as the user, and a release builds nothing, so neither is told.
# A warning, not a refusal: an export that does not squash root works. SAY is
# the command that prints it.
netfs_warn_docker_mounts(){
  local say="$1" dir fs; shift
  [ -z "${GAS_PREBUILT:-}" ] || return 0
  ! docker --version 2>/dev/null | grep -qi podman || return 0
  for dir in "$@"; do
    if fs="$(netfs_type "$dir")"; then
      "$say" "warning: $dir is on a network filesystem ($fs). docker's daemon usually cannot bind-mount it, and the kernel build then stops with 'mkdir ...: permission denied'. If it does, clone to local disk (for example /scratch/\$USER), set HALO_TOOLS (or MICROVM_ARTIFACTS) to a local directory, and run ./install.sh again."
    fi
  done
}

# netfs_show_warnings OUTPUT: print the "warning:" lines of a
# start_defenseclaw.sh run to stderr. Callers capture that script's output and
# show it only when the start fails, but its warnings (DEFENSECLAW_HOME on a
# network filesystem) matter most when the start works: a slow audit store then
# answers after GAS's limit later, and every command is refused as
# guard_unavailable with nothing pointing at the directory.
netfs_show_warnings(){
  printf '%s\n' "$1" | grep '^warning:' >&2 || true
}
