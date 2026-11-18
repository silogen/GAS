#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# bwrap_userns.sh — can bubblewrap build the session microVM's VMM jail here?
# Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor and
# loads no profile for bwrap, so the jail fails until one is loaded. Loading
# it takes root once; bwrap then runs as any user, without sudo.
#
#   bash stack/platforms/halo/bwrap_userns.sh             check; on failure, says why and what fixes it
#   sudo bash stack/platforms/halo/bwrap_userns.sh --install
#                                                         when the check fails because of that restriction,
#                                                         install and load apparmor/bwrap-userns-restrict
#
# BWRAP overrides /usr/bin/bwrap for the check. Exit 0: bwrap works (after
# --install: now works); 1: it does not; 2: usage, or --install without root;
# 3 (the check alone): it does not, and --install fixes that.
set -uo pipefail

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BWRAP="${BWRAP:-/usr/bin/bwrap}"
PROFILE_SRC="$HALO_DIR/apparmor/bwrap-userns-restrict"
PROFILE_DST=/etc/apparmor.d/bwrap-userns-restrict
RESTRICT=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
FIX="sudo bash stack/platforms/halo/bwrap_userns.sh --install"

install=0
case "${1:-}" in
  "") ;;
  --install) install=1 ;;
  -h|--help) sed -n '6,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
esac

# The namespaces the helper's jail asks for (backend.rs jail_args). Root is
# exempt from the restriction, so under sudo the check runs as the user who
# ran sudo, or nobody.
probe() {
  local as=() u
  if [ "$(id -u)" = 0 ]; then
    u="${SUDO_USER:-}"; { [ -n "$u" ] && [ "$u" != root ]; } || u=nobody
    as=(setpriv --reuid="$(id -u "$u")" --regid="$(id -g "$u")" --clear-groups --)
  fi
  ${as[@]+"${as[@]}"} "$BWRAP" --unshare-all --unshare-user --unshare-cgroup --die-with-parent \
    --new-session --clearenv --cap-drop ALL --ro-bind / / --dev /dev --proc /proc --chdir / \
    -- /bin/true 2>&1
}

restricted() { [ "$(cat "$RESTRICT" 2>/dev/null)" = 1 ]; }

[ -x "$BWRAP" ] || { echo "no bubblewrap at $BWRAP (sudo apt-get install -y bubblewrap)" >&2; exit 1; }
if out="$(probe)"; then
  echo "bubblewrap can build the VMM jail ($BWRAP)"
  exit 0
fi
out="$(printf '%s' "$out" | head -1)"
if ! restricted; then
  echo "bubblewrap cannot build the VMM jail, and not because of AppArmor's user namespace restriction: $out" >&2
  exit 1
fi
if [ "$install" = 0 ]; then
  echo "bubblewrap cannot build the VMM jail: AppArmor restricts unprivileged user namespaces here and no profile lets bwrap create one ($out). Once, as root: $FIX" >&2
  exit 3
fi

[ "$(id -u)" = 0 ] || { echo "--install loads an AppArmor profile, which needs root: $FIX" >&2; exit 2; }
[ "$BWRAP" = /usr/bin/bwrap ] || { echo "the profile is for /usr/bin/bwrap, not BWRAP=$BWRAP" >&2; exit 2; }
command -v apparmor_parser >/dev/null || { echo "no apparmor_parser (sudo apt-get install -y apparmor)" >&2; exit 1; }
# Another profile for /usr/bin/bwrap is loaded rather than joined by this one.
other="$(grep -lsE '^[[:space:]]*profile[[:space:]]+[^[:space:]]+[[:space:]]+/usr/bin/bwrap([[:space:]]|$)' /etc/apparmor.d/* \
  | grep -vxF "$PROFILE_DST" | head -1)"
if [ -n "$other" ]; then
  echo "$other already has a profile for /usr/bin/bwrap; load it instead of adding a second: sudo apparmor_parser -r $other" >&2
  exit 1
fi
if [ -e "$PROFILE_DST" ] && ! grep -qF 'bwrap_userns.sh --install' "$PROFILE_DST"; then
  echo "keeping $PROFILE_DST, which is not GAS's, and loading it"
else
  install -m 0644 -o root -g root "$PROFILE_SRC" "$PROFILE_DST"
  echo "installed $PROFILE_DST"
fi
apparmor_parser -r "$PROFILE_DST" || { echo "apparmor_parser could not load $PROFILE_DST" >&2; exit 1; }
if out="$(probe)"; then
  echo "bubblewrap can build the VMM jail ($BWRAP), as any user, without sudo"
  exit 0
fi
echo "loaded $PROFILE_DST, but bubblewrap still cannot build the VMM jail: $(printf '%s' "$out" | head -1)" >&2
exit 1
