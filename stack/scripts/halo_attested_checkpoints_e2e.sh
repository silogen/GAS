#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# halo_attested_checkpoints_e2e.sh — attested ledger checkpoints on a real
# TPM (witness/README.md, Attested checkpoints), on a desk installed by
# tests/developer_journeys/env/install-desk.sh services: the installed
# services (production), its e2e witness on 127.0.0.1:13470, and the
# attestation key enrolled and confirmed (its attest-enroll step).
#
#   run           production   the broker runs GAS_PROFILE=production with
#                              GAS_ATTEST=tpm; its last measurement in the
#                              ledger is what PCR 15 holds now; the witness
#                              holds an AK for this ledger
#                 turn         one real turn: run.sh --only J3 --runs 1
#                 cosign       a broker restart: its stop and start
#                              checkpoints are cosigned attested, at the PCR
#                              value the TPM reports, under the pins
#                 tamper       one line added to an installed gateway file,
#                              then a restart: the witness refuses the start
#                              checkpoint (measurement_unpinned), the desk
#                              records the refusal, nothing more is cosigned
#                 restore      the file put back, a restart: still refused,
#                              since PCR 15 keeps the tampered start until a
#                              reboot
#                 verify       ledger_checkpoint.mjs verify: attested runs up
#                              to the last cosigned checkpoint, then
#                              not_witnessed; --require-attested fails
#   after-reboot  after the reboot `run` asks for: a new PCR 15, start 1
#                 measured, every checkpoint since cosigned attested,
#                 and those `run` left refused cosigned as unattested
#
#   sudo -v
#   bash scripts/halo_attested_checkpoints_e2e.sh run --desk <desk.env> [--journeys <dir>] [--results <dir>]
#   sudo reboot
#   bash scripts/halo_attested_checkpoints_e2e.sh after-reboot
#
# `run` leaves the desk refusing every checkpoint until it reboots: that is
# the behaviour under test. It restarts gas-broker, and so gas-gateway, three
# times; use a desk no one else is working on.
#
# Exit status: 0 every check passed, 1 a check failed, 2 it could not run.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
INSTALLED=/opt/gas/stack
NODE=/opt/gas/bin/node
DB=/var/lib/gas-broker/audit.db
WITNESS_STATE="${GAS_E2E_WITNESS_STATE:-/var/lib/gas-witness}"
WITNESS_NODE=/opt/gas-witness/bin/node
WITNESS_ADMIN=/opt/gas-witness/stack/witness/witness-admin.mjs
PCR="${GAS_ATTEST_PCR:-15}"
TAMPER_FILE="${GAS_E2E_TAMPER_FILE:-gateway/web_fetch.js}"
WAIT_S="${GAS_E2E_WAIT_S:-180}"

usage() {
  cat << EOF
Usage: $0 run --desk <desk.env> [--journeys <dir>] [--results <dir>]
       $0 after-reboot
EOF
}

mode="${1:-}"
[ "$#" -gt 0 ] && shift
desk="" journeys="" results=""
while [ "$#" -gt 0 ]; do
  case "$1" in
  --desk) desk="${2:?--desk needs a file}"; shift 2 ;;
  --journeys) journeys="${2:?--journeys needs a directory}"; shift 2 ;;
  --results) results="${2:?--results needs a directory}"; shift 2 ;;
  -h | --help) usage; exit 0 ;;
  *) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
  esac
done
case "$mode" in
run) [ -n "$desk" ] || { echo "run needs --desk <desk.env> for the real turn" >&2; exit 2; } ;;
after-reboot) ;;
*) usage >&2; exit 2 ;;
esac

sudo -n true 2> /dev/null || { echo "SKIP: needs sudo -n (run sudo -v first)"; exit 2; }
for f in "$NODE" "$WITNESS_NODE" "$WITNESS_ADMIN" "$INSTALLED/scripts/ledger_checkpoint.mjs"; do
  sudo test -e "$f" || { echo "SKIP: $f is missing: not a desk install-desk.sh installed"; exit 2; }
done
command -v tpm2_pcrread > /dev/null || { echo "SKIP: no tpm2_pcrread"; exit 2; }
sudo test -f /etc/gas/attest-ak.pub || { echo "SKIP: no /etc/gas/attest-ak.pub: install with --attest-key"; exit 2; }
systemctl is-active --quiet gas-e2e-witness || { echo "SKIP: gas-e2e-witness is not running"; exit 2; }

D="$(mktemp -d "${TMPDIR:-/tmp}/attest-e2e.XXXXXX")"
fails=0
pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; fails=$((fails + 1)); }
check() { # DESCRIPTION CMD...
  local what="$1"
  shift
  if "$@"; then pass "$what"; else fail "$what"; fi
}

# JSON on stdin; the expression sees it as `o`.
js() {
  "$NODE" -e 'const o = JSON.parse(require("fs").readFileSync(0, "utf8")); const r = (0, eval)("(o) => " + process.argv[1])(o); process.stdout.write(typeof r === "string" ? r : JSON.stringify(r));' "$1"
}
print_runs() { # VERIFY_JSON_FILE
  # shellcheck disable=SC2016 # a JavaScript template literal
  js 'o.attestation.runs.map((r) => `  ${r.from}-${r.to} ${r.verdict}${r.reason ? " (" + r.reason + ")" : ""}${r.generation ? " start " + r.generation : ""}`).join("\n")' < "$1"
  echo
}
broker_env() { sudo sed -n "s/^$1=//p" /etc/gas/broker.env | tail -n 1; }
W() { sudo -u witness env WITNESS_STATE_DIR="$WITNESS_STATE" "$WITNESS_NODE" "$WITNESS_ADMIN" "$@"; }
ledger() { # ARGS...: ledger_checkpoint.mjs as the broker's account, the ledger read-only
  sudo -u gas-broker env AUDIT_DB="$DB" LEDGER_WITNESS_URL="$(broker_env LEDGER_WITNESS_URL)" \
    LEDGER_WITNESS_PUBKEY_FILE="$(broker_env LEDGER_WITNESS_PUBKEY_FILE)" "$NODE" "$INSTALLED/scripts/ledger_checkpoint.mjs" "$@"
}
events() { # AFTER_ID NAME...: the broker's rows of those events after that id, as JSON lines
  local after="$1"
  shift
  sudo -u gas-broker sh -c 'cd "$1" && shift && exec "$@"' _ "$INSTALLED" "$NODE" -e '
    const Database = require("better-sqlite3");
    const [db, after, ...names] = process.argv.slice(1);
    const d = new Database(db, { readonly: true, fileMustExist: true });
    const rows = d.prepare(`SELECT id, event, data FROM events WHERE id > ? AND event IN (${names.map(() => "?").join(",")}) ORDER BY id`).all(Number(after), ...names);
    for (const r of rows) console.log(JSON.stringify({ id: r.id, event: r.event, ...JSON.parse(r.data || "{}") }));' "$DB" "$after" "$@"
}
cosigned_pcr() { # SEQ: the PCR value in the witness's cosignature the desk kept for that checkpoint
  sudo -u gas-broker sh -c 'cd "$1" && shift && exec "$@"' _ "$INSTALLED" "$NODE" -e '
    const Database = require("better-sqlite3");
    const d = new Database(process.argv[1], { readonly: true, fileMustExist: true });
    const row = d.prepare("SELECT witness FROM ledger_checkpoints WHERE seq = ?").get(Number(process.argv[2]));
    console.log(JSON.parse(row?.witness ?? "null")?.statement?.attestation?.pcr_value ?? "");' "$DB" "$1"
}
last_event_id() {
  sudo -u gas-broker sh -c 'cd "$1" && shift && exec "$@"' _ "$INSTALLED" "$NODE" -e '
    const Database = require("better-sqlite3");
    const d = new Database(process.argv[1], { readonly: true, fileMustExist: true });
    console.log(d.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM events").get().m);' "$DB"
}
pcr_now() {
  sudo tpm2_pcrread "sha256:$PCR" -o "$D/pcr.bin" > /dev/null && xxd -p -c 64 "$D/pcr.bin"
}
witness_row() { W list | js "o.find((l) => l.ledger_id === '$LEDGER_ID') ?? null"; }
broker_up() {
  local i
  for ((i = 0; i < WAIT_S; i++)); do
    systemctl is-active --quiet gas-broker && return 0
    sleep 1
  done
  return 1
}
restart_broker() {
  sudo systemctl restart gas-broker && broker_up
}
# Wait until the witness holds a checkpoint past SEQ (0 on timeout).
witness_past() {
  local seq="$1" i got
  for ((i = 0; i < WAIT_S; i++)); do
    got="$(witness_row | js 'o?.last_seq ?? 0')"
    [ "${got:-0}" -gt "$seq" ] && { echo "$got"; return 0; }
    sleep 1
  done
  echo 0
  return 1
}
alarm_since() { # SINCE ALARM: wait for the witness to raise it for this ledger
  local since="$1" alarm="$2" i
  for ((i = 0; i < WAIT_S; i++)); do
    [ "$(W alarms --ledger "$LEDGER_ID" --since "$since" | js "o.filter((a) => a.alarm === '$alarm').length")" -gt 0 ] && return 0
    sleep 1
  done
  return 1
}

LEDGER_ID="$(ledger status | js 'o.ledger_id ?? ""')"
[ -n "$LEDGER_ID" ] || { echo "SKIP: the broker's ledger has no id yet"; exit 2; }
echo "ledger $LEDGER_ID, PCR $PCR, evidence in $D"

last_measured() { events 0 broker.attestation.measured broker.attestation.unattested | tail -n 1; }

if [ "$mode" = after-reboot ]; then
  echo "== after-reboot"
  broker_up || { echo "SKIP: gas-broker is not running"; exit 2; }
  m="$(last_measured)"
  echo "$m" > "$D/after-reboot-measured.json"
  check "the broker measured start 1 of this boot" test "$(echo "$m" | js 'o.event + " " + o.gen')" = "broker.attestation.measured 1"
  check "PCR $PCR is what that measurement left" test "$(echo "$m" | js 'o.pcr_value')" = "$(pcr_now)"
  local_seq="$(ledger status | js 'o.last_checkpoint?.seq ?? 0')"
  got="$(witness_past "$((local_seq - 1))")"
  check "the witness caught up with the desk's checkpoints (through $local_seq)" test "$got" -ge "$local_seq"
  check "its last cosignature is attested" test "$(witness_row | js 'o?.last_attestation')" = attested
  ledger verify > "$D/verify-after-reboot.json"
  check "the verifier's last run is attested" test "$(js 'o.attestation.runs.at(-1).verdict' < "$D/verify-after-reboot.json")" = attested
  check "those made before the reboot are not" test "$(js '/earlier boot/.test(o.attestation.runs.at(-2)?.reason ?? "")' < "$D/verify-after-reboot.json")" = true
  print_runs "$D/verify-after-reboot.json"
  [ "$fails" = 0 ] && echo "after-reboot: all checks passed" || echo "after-reboot: $fails failed"
  [ "$fails" = 0 ]
  exit $?
fi

# --- run -------------------------------------------------------------------

[ -n "$journeys" ] || for j in "$STACK/../tests/developer_journeys" "$HOME/developer_journeys"; do
  [ -x "$j/run.sh" ] && { journeys="$j"; break; }
done
[ -x "$journeys/run.sh" ] || { echo "SKIP: no developer journeys (set --journeys)"; exit 2; }
sudo test -f "$INSTALLED/$TAMPER_FILE" || { echo "SKIP: $INSTALLED/$TAMPER_FILE is missing"; exit 2; }

restore() {
  if sudo test -f "$D/tamper.orig"; then
    sudo cp -p "$D/tamper.orig" "$INSTALLED/$TAMPER_FILE" && sudo rm -f "$D/tamper.orig"
  fi
}
trap restore EXIT

echo "== production"
pid="$(systemctl show -p MainPID --value gas-broker)"
if ! broker_up || [ "${pid:-0}" = 0 ]; then echo "SKIP: gas-broker is not running"; exit 2; fi
check "the broker runs GAS_PROFILE=production" sudo sh -c "tr '\\0' '\\n' < /proc/$pid/environ | grep -qx GAS_PROFILE=production"
check "with GAS_ATTEST=tpm" sudo sh -c "tr '\\0' '\\n' < /proc/$pid/environ | grep -qx GAS_ATTEST=tpm"
m="$(last_measured)"
echo "$m" > "$D/start-measured.json"
check "its last attestation event is a measurement, not unattested" test "$(echo "$m" | js 'o.event')" = broker.attestation.measured
check "PCR $PCR is what it measured" test "$(echo "$m" | js 'o.pcr_value')" = "$(pcr_now)"
W show --ledger "$LEDGER_ID" > "$D/witness-show.json"
trust="$(js 'o.ledger?.attestation?.ak?.trust ?? ""' < "$D/witness-show.json")"
check "the witness holds an AK for this ledger ($trust)" test -n "$trust"
check "and the pins it judges by" test "$(js 'Boolean(o.ledger?.attestation?.pins?.code?.length)' < "$D/witness-show.json")" = true

echo "== turn"
turn_from="$(last_event_id)"
if bash "$journeys/run.sh" --desk "$desk" --only J3 --runs 1 ${results:+--results "$results/journey"} > "$D/journey.log" 2>&1; then
  pass "one real turn (run.sh --only J3 --runs 1)"
else
  fail "one real turn (run.sh --only J3 --runs 1; see $D/journey.log)"
fi
check "the turn wrote rows to the ledger" test "$(last_event_id)" -gt "$turn_from"

echo "== cosign"
before="$(witness_row | js 'o?.last_seq ?? 0')"
gen_before="$(echo "$m" | js 'o.gen')"
restart_broker || fail "gas-broker restarted"
s1="$(witness_past "$((before + 1))")"
check "the stop and start checkpoints are cosigned ($before -> $s1)" test "$s1" -gt "$((before + 1))"
check "attested" test "$(witness_row | js 'o?.last_attestation')" = attested
ledger verify > "$D/verify-cosign.json"
last_run="$(js 'o.attestation.runs.find((r) => r.verdict === "attested" && r.to === '"$s1"') ?? null' < "$D/verify-cosign.json")"
check "the verifier: attested through $s1" test "$last_run" != null
check "at start $((gen_before + 1))" test "$(echo "$last_run" | js 'o.generation')" = "$((gen_before + 1))"
check "the witness cosigned the PCR value the TPM reports" test "$(cosigned_pcr "$s1")" = "$(pcr_now)"
check "measurements the witness pinned" test "$(js 'o.ledger.attestation.pins.code.includes('"$(echo "$last_run" | js 'JSON.stringify(o.measurements.code)')"')' < "$D/witness-show.json")" = true

echo "== tamper"
orig_sum="$(sudo sha256sum "$INSTALLED/$TAMPER_FILE" | cut -d' ' -f1)"
sudo cp -p "$INSTALLED/$TAMPER_FILE" "$D/tamper.orig"
echo "// halo_attested_checkpoints_e2e: changed after the release was pinned" | sudo tee -a "$INSTALLED/$TAMPER_FILE" > /dev/null
t0="$(date +%s)"
from="$(last_event_id)"
restart_broker || fail "gas-broker restarted with the changed file"
check "the witness refuses its start checkpoint (measurement_unpinned)" alarm_since "$t0" measurement_unpinned
sleep 5
check "the desk records the refusal" test "$(events "$from" axis.ledger.witness_refused | head -n 1 | js 'o.alarm')" = measurement_unpinned
check "the broker measured the changed code" test "$(events "$from" broker.attestation.measured | head -n 1 | js 'o.components.code')" != "$(echo "$m" | js 'o.components.code')"
check "nothing after it is cosigned (witness still at $s1)" test "$(witness_row | js 'o?.last_seq')" = "$s1"

echo "== restore"
restore
check "the file is back as it was" test "$(sudo sha256sum "$INSTALLED/$TAMPER_FILE" | cut -d' ' -f1)" = "$orig_sum"
t1="$(date +%s)"
restart_broker || fail "gas-broker restarted after the file was put back"
check "still refused after the restart: PCR $PCR keeps the changed start" alarm_since "$t1" measurement_unpinned
sleep 5
check "nothing more is cosigned (witness still at $s1)" test "$(witness_row | js 'o?.last_seq')" = "$s1"

echo "== verify"
ledger verify > "$D/verify.json"
plain=$?
ledger verify --require-attested > "$D/verify-strict.json"
strict=$?
print_runs "$D/verify.json"
check "verify passes: every kept cosignature verifies ($(js 'o.problems.join("; ") || "no problems"' < "$D/verify.json"))" test "$plain" = 0
check "the last attested run ends at $s1" test "$(js 'o.attestation.runs.filter((r) => r.verdict === "attested").at(-1).to' < "$D/verify.json")" = "$s1"
check "then not_witnessed" test "$(js 'o.attestation.runs.at(-1).verdict' < "$D/verify.json")" = not_witnessed
check "--require-attested fails on the checkpoints not witnessed" test "$strict:$(js 'o.problems.some((p) => p.endsWith("not witnessed, so not attested"))' < "$D/verify-strict.json")" = 1:true

echo
echo "PCR $PCR keeps the changed start: this desk's checkpoints are refused until it reboots."
echo "Reboot it, then: bash $0 after-reboot"
[ "$fails" = 0 ] && echo "run: all checks passed" || echo "run: $fails failed"
[ "$fails" = 0 ]
