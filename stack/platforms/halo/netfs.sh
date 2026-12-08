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
