#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# start_defenseclaw.sh — run the DefenseClaw gateway the way stack/SETUP.md
# asks: observe mode, regex_only (nothing leaves the box), API on 127.0.0.1,
# token in a mode-600 file, its own HOME.
#
#   bash stack/platforms/halo/start_defenseclaw.sh           # start, print DEFENSECLAW_URL / _TOKEN_FILE
#   bash stack/platforms/halo/start_defenseclaw.sh --stop
#   bash stack/platforms/halo/start_defenseclaw.sh --smoke   # start, inspect one safe and one unsafe command, stop if it started it
#   bash stack/platforms/halo/start_defenseclaw.sh --preflight   # create the data directory and check its permissions
#   bash stack/platforms/halo/start_defenseclaw.sh --check-perms # only check them; changes nothing
#
# Env: DC_PORT (18970), DEFENSECLAW_HOME ($HALO_TOOLS/defenseclaw).
set -uo pipefail

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HALO_DIR/env.sh"
source "$HALO_DIR/versions.env"
DC_PORT="${DC_PORT:-18970}"
BIN="$HALO_TOOLS/bin/defenseclaw-gateway"
PIDFILE="$DEFENSECLAW_HOME/gateway.pid"; LOG="$DEFENSECLAW_HOME/gateway.log"
TOKEN_FILE="$DEFENSECLAW_HOME/token"
URL="http://127.0.0.1:$DC_PORT"

stop(){
  [ -f "$PIDFILE" ] || return 0
  local pid; pid="$(cat "$PIDFILE")"
  kill "$pid" 2>/dev/null && for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  rm -f "$PIDFILE"
}

inspect(){ # COMMAND -> raw_action
  curl -sf -m 10 -X POST "$URL/api/v1/inspect/tool" \
    -H @<(printf 'Authorization: Bearer %s\n' "$(cat "$TOKEN_FILE")") -H 'content-type: application/json' \
    -H 'x-defenseclaw-client: deskside-admission' \
    -d "$(python3 -c 'import json,sys; print(json.dumps({"tool": "Bash", "args": {"command": sys.argv[1]}}))' "$1")" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("raw_action") or d.get("action") or "")'
}

# DefenseClaw refuses a data directory with any group- or other-writable
# ancestor not owned by root.
check_perms(){ # read-only
  local d
  if [ -d "$DEFENSECLAW_HOME" ]; then d="$(dirname "$(cd "$DEFENSECLAW_HOME" && pwd -P)")"
  else d="$(dirname "$DEFENSECLAW_HOME")"; while [ ! -d "$d" ]; do d="$(dirname "$d")"; done; d="$(cd "$d" && pwd -P)"; fi
  while [ "$d" != / ]; do
    if [ "$(stat -c %u "$d")" != 0 ] && [ -n "$(find "$d" -maxdepth 0 -perm /022)" ]; then
      echo "DefenseClaw needs $d not group/other-writable: chmod go-w $d, or set DEFENSECLAW_HOME elsewhere" >&2; return 2
    fi
    d="$(dirname "$d")"
  done
}
preflight(){
  umask 077
  mkdir -p "$DEFENSECLAW_HOME/home"; chmod 700 "$DEFENSECLAW_HOME" "$DEFENSECLAW_HOME/home"
  check_perms
}

case "${1:-}" in
  --stop) stop; echo "defenseclaw stopped"; exit 0 ;;
  --preflight) preflight; exit $? ;;
  --check-perms) check_perms; exit $? ;;
esac

[ -x "$BIN" ] || { echo "defenseclaw-gateway not built; run ./install.sh" >&2; exit 2; }
preflight || exit 2
[ -s "$TOKEN_FILE" ] || python3 -c 'import secrets; print(secrets.token_hex(32))' > "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"
cat > "$DEFENSECLAW_HOME/config.yaml" <<EOF
config_version: 8
guardrail:
  mode: observe
  detection_strategy: regex_only
gateway:
  host: 127.0.0.1
  api_bind: 127.0.0.1
  api_port: $DC_PORT
EOF

started=0
if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "defenseclaw already running (pid $(cat "$PIDFILE"))"
else
  ss -ltn 2>/dev/null | grep -q ":$DC_PORT " && { echo "port $DC_PORT is in use; set DC_PORT" >&2; exit 2; }
  DEFENSECLAW_GATEWAY_TOKEN="$(cat "$TOKEN_FILE")" HOME="$DEFENSECLAW_HOME/home" \
    DEFENSECLAW_HOME="$DEFENSECLAW_HOME" setsid "$BIN" >"$LOG" 2>&1 </dev/null &
  echo $! > "$PIDFILE"; started=1
fi

for _ in $(seq 1 100); do
  curl -sf -m 2 "$URL/health" >/dev/null 2>&1 && break
  kill -0 "$(cat "$PIDFILE")" 2>/dev/null || { echo "defenseclaw exited; log: $LOG" >&2; tail -20 "$LOG" >&2; rm -f "$PIDFILE"; exit 1; }
  sleep 0.2
done
curl -sf -m 2 "$URL/health" >/dev/null 2>&1 || { echo "defenseclaw not healthy; log: $LOG" >&2; [ "$started" = 1 ] && stop; exit 1; }

if [ "${1:-}" = "--smoke" ]; then
  safe="$(inspect "ls -la")"
  unsafe="$(inspect "cat ~/.ssh/id_rsa")"
  [ "$started" = 1 ] && stop
  echo "  ls -la           -> ${safe:-<no answer>}"
  echo "  cat ~/.ssh/id_rsa -> ${unsafe:-<no answer>}"
  [ "$safe" = allow ] && [ "$unsafe" = block ] \
    || { echo "DEFENSECLAW SMOKE FAILED: expected allow and block" >&2; exit 1; }
  echo "  DEFENSECLAW OK"; exit 0
fi

echo "defenseclaw up (pid $(cat "$PIDFILE"), log $LOG)"
echo "DEFENSECLAW_URL=$URL"
echo "DEFENSECLAW_TOKEN_FILE=$TOKEN_FILE"
echo "DEFENSECLAW_VERSION=$DEFENSECLAW_REF"
