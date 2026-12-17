#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_collector.sh — the Splunk OpenTelemetry Collector between the ledger
# and Splunk, and a service that sends it each of the ledger's commits as spans
# as it lands (needs sudo). Idempotent; --remove takes both out.
#
#   Splunk Observability Cloud:
#     sudo COLLECTOR_TARGET=o11y SPLUNK_REALM=us1 SPLUNK_TOKEN_FILE=<file> bash stack/platforms/halo/install_collector.sh
#   Splunk Agent Observability:
#     sudo COLLECTOR_TARGET=ao SPLUNK_AO_CONSOLE_URL=https://ao.example SPLUNK_TOKEN_FILE=<key file> \
#          SPLUNK_AO_PROJECT=<project> SPLUNK_AO_AGENT_STREAM=<stream> bash stack/platforms/halo/install_collector.sh
#   Any OTLP/HTTP receiver, without a key (a local Tempo, for a check):
#     sudo COLLECTOR_TARGET=otlp COLLECTOR_OTLP_URL=http://127.0.0.1:3903/v1/traces bash stack/platforms/halo/install_collector.sh
#   sudo bash stack/platforms/halo/install_collector.sh --remove
#
# The HEC copy of the ledger (splunk/ship_ledger.mjs) is off unless
# GAS_SPLUNK_HEC names a route, with SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN_FILE
# for Splunk's HEC:
#   GAS_SPLUNK_HEC=collector  through this collector: its splunk_hec receiver
#                             on 127.0.0.1:COLLECTOR_HEC_PORT, passed through
#                             to Splunk; each row goes as a string, so its
#                             bytes arrive as written
#   GAS_SPLUNK_HEC=direct     straight to Splunk, the token in /etc/gas/ship-hec
#                             for gas-broker; with SPLUNK_HEC_ACK=1 (the
#                             default) a row counts as shipped once Splunk has
#                             indexed it
#   GAS_SPLUNK_HEC=off        (default) no HEC copy; a rerun with off takes an
#                             installed one out, its watermarks kept
# Through the collector a row counts as shipped once Splunk answered 200: its
# HEC exporter has no indexer acknowledgement. SPLUNK_SHIP_LAYERS=authority
# sends only the authority rows and the authority log.
#
# Creates:
#   user  gas-otelcol (no login) runs the collector
#   /usr/local/lib/gas-otelcol/otelcol-<version>  the release binary, sha256
#                                       pinned in versions.env; outside /opt/gas,
#                                       which a desk upgrade replaces whole
#   /etc/gas/otelcol/collector.yaml     root:gas-otelcol 0640
#   /etc/gas/otelcol/splunk.token       root:gas-otelcol 0640, the key without its line end
#   systemd units gas-otelcol.service and gas-ship-otlp.service (a reinstall
#   removes the gas-ship-otlp.timer of earlier versions)
#   with GAS_SPLUNK_HEC: gas-ship-hec.service and gas-ship-hec.timer, and Splunk's
#   HEC token in /etc/gas/otelcol/hec.token (collector) or
#   /etc/gas/ship-hec/hec.token, root:gas-broker 0640 (direct)
#
# The collector listens on 127.0.0.1:COLLECTOR_PORT (OTLP/HTTP) only.
# gas-ship-otlp runs splunk/ship_otlp.mjs --follow from this checkout as
# gas-broker, the ledger's owner, with SPLUNK_AO_VIA_COLLECTOR=1: it sends each
# commit within a fraction of a second (shared/ledger_follow.js), the key stays
# with the collector, and the watermark stays beside the ledger. The HEC copy
# still runs every SHIP_INTERVAL.
#
# The collector passes each request through: no queue, no batching and no
# retry of its own, so its receiver answers only once Splunk has. ship_otlp's
# watermark then moves only for spans Splunk took, and a failure is the
# shipper's to retry from there. With the collector's default queue it would
# answer as soon as a span is queued, and a restart during a Splunk outage
# would lose what was queued while the watermark says sent.
#
# The token is written without its line end: the collector's ${file:...}
# keeps it, and Go refuses a header value that ends in one.
#
# Settings: COLLECTOR_PORT (4318), COLLECTOR_HEALTH_PORT (13133),
# COLLECTOR_METRICS_PORT (8888), SHIP_INTERVAL (30s, the HEC copy), SPLUNK_AO_SPANS (genai),
# SPLUNK_AO_LAYERS (all), AUDIT_DB (/var/lib/gas-broker/audit.db), NODE (the
# node on PATH); for HEC: GAS_SPLUNK_HEC (off), SPLUNK_HEC_URL,
# SPLUNK_HEC_TOKEN_FILE, SPLUNK_INDEX (axis), SPLUNK_SHIP_LAYERS (all),
# SPLUNK_HEC_ACK (1, direct only), COLLECTOR_HEC_PORT (8088).
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HALO_DIR/../.." && pwd)"
source "$HALO_DIR/versions.env"
say(){ printf '\n\033[1;36m[collector]\033[0m %s\n' "$*"; }
die(){ echo "FATAL: $*" >&2; exit 2; }

OPT=/usr/local/lib/gas-otelcol
OLD_OPT=/opt/gas/otelcol
ETC=/etc/gas/otelcol
HEC_ETC=/etc/gas/ship-hec
UNITS=/etc/systemd/system

remove_hec(){
  systemctl disable --now gas-ship-hec.timer gas-ship-hec.service 2>/dev/null || true
  rm -f "$UNITS/gas-ship-hec.timer" "$UNITS/gas-ship-hec.service" "$ETC/hec.token"
  rm -rf "$HEC_ETC"
}
if [ "${1:-}" = "--remove" ]; then
  remove_hec
  systemctl disable --now gas-ship-otlp.timer gas-ship-otlp.service gas-otelcol.service 2>/dev/null || true
  rm -f "$UNITS/gas-ship-otlp.timer" "$UNITS/gas-ship-otlp.service" "$UNITS/gas-otelcol.service"
  systemctl daemon-reload
  rm -rf "$ETC" "$OPT" "$OLD_OPT"
  echo "removed the collector and the timers; the watermarks beside the ledger are kept, so a reinstall resumes from them"
  exit 0
fi

PORT="${COLLECTOR_PORT:-4318}"
HEALTH_PORT="${COLLECTOR_HEALTH_PORT:-13133}"
METRICS_PORT="${COLLECTOR_METRICS_PORT:-8888}"
INTERVAL="${SHIP_INTERVAL:-30s}"
SPANS="${SPLUNK_AO_SPANS:-genai}"
LAYERS="${SPLUNK_AO_LAYERS:-all}"
DB="${AUDIT_DB:-/var/lib/gas-broker/audit.db}"
NODE="${NODE:-$(command -v node || true)}"
TARGET="${COLLECTOR_TARGET:-}"

url_ok(){ [[ "$1" =~ ^https?://[^[:space:]\"\'\$\{\}]+$ ]]; }
word_ok(){ [[ "$1" =~ ^[A-Za-z0-9._-]+$ ]]; }
token_file(){
  [ -n "${SPLUNK_TOKEN_FILE:-}" ] && [ -r "$SPLUNK_TOKEN_FILE" ] || die "set SPLUNK_TOKEN_FILE to a readable file holding the key"
  [ -n "$(tr -d '\r\n' < "$SPLUNK_TOKEN_FILE")" ] || die "$SPLUNK_TOKEN_FILE is empty"
}
case "$TARGET" in
  o11y)
    word_ok "${SPLUNK_REALM:-}" || die "set SPLUNK_REALM (e.g. us1)"
    token_file
    ENDPOINT="https://ingest.$SPLUNK_REALM.observability.splunkcloud.com/v2/trace/otlp"
    HEADERS="      X-SF-Token: \${file:$ETC/splunk.token}" ;;
  ao)
    url_ok "${SPLUNK_AO_CONSOLE_URL:-}" || die "set SPLUNK_AO_CONSOLE_URL to an http(s) URL"
    word_ok "${SPLUNK_AO_PROJECT:-}" || die "set SPLUNK_AO_PROJECT (letters, digits, . _ -)"
    word_ok "${SPLUNK_AO_AGENT_STREAM:-}" || die "set SPLUNK_AO_AGENT_STREAM (letters, digits, . _ -)"
    token_file
    ENDPOINT="${SPLUNK_AO_CONSOLE_URL%/}/otel/v1/traces"
    HEADERS="      Splunk-AO-API-Key: \${file:$ETC/splunk.token}
      project: $SPLUNK_AO_PROJECT
      logstream: $SPLUNK_AO_AGENT_STREAM" ;;
  otlp)
    url_ok "${COLLECTOR_OTLP_URL:-}" || die "set COLLECTOR_OTLP_URL to an http(s) traces URL"
    ENDPOINT="$COLLECTOR_OTLP_URL"
    HEADERS="" ;;
  *) die "set COLLECTOR_TARGET to o11y, ao or otlp (see the head of $0)" ;;
esac
case "$SPANS" in genai|all) ;; *) die "SPLUNK_AO_SPANS is genai or all" ;; esac
word_ok "${LAYERS//,/}" || die "SPLUNK_AO_LAYERS is a comma-separated list of layers"
[[ "$INTERVAL" =~ ^[0-9]+(s|min)$ ]] || die "SHIP_INTERVAL is like 30s or 5min"

HEC="${GAS_SPLUNK_HEC:-off}"
HEC_PORT="${COLLECTOR_HEC_PORT:-8088}"
HEC_INDEX="${SPLUNK_INDEX:-axis}"
HEC_LAYERS="${SPLUNK_SHIP_LAYERS:-all}"
HEC_ACK="${SPLUNK_HEC_ACK:-1}"
case "$HEC" in
  off) ;;
  collector|direct)
    url_ok "${SPLUNK_HEC_URL:-}" || die "GAS_SPLUNK_HEC=$HEC needs SPLUNK_HEC_URL, Splunk's HEC (https://splunk.example:8088)"
    HEC_BASE="${SPLUNK_HEC_URL%%/services/collector*}"; HEC_BASE="${HEC_BASE%/}"
    [ -n "${SPLUNK_HEC_TOKEN_FILE:-}" ] && [ -r "$SPLUNK_HEC_TOKEN_FILE" ] || die "GAS_SPLUNK_HEC=$HEC needs SPLUNK_HEC_TOKEN_FILE, a readable file holding Splunk's HEC token"
    [ -n "$(tr -d '\r\n' < "$SPLUNK_HEC_TOKEN_FILE")" ] || die "$SPLUNK_HEC_TOKEN_FILE is empty"
    word_ok "$HEC_INDEX" || die "SPLUNK_INDEX is an index name (letters, digits, . _ -)"
    word_ok "${HEC_LAYERS//,/}" || die "SPLUNK_SHIP_LAYERS is a comma-separated list of layers"
    case "$HEC_ACK" in 0|1) ;; *) die "SPLUNK_HEC_ACK is 0 or 1" ;; esac ;;
  *) die "GAS_SPLUNK_HEC is off, collector or direct" ;;
esac

id gas-broker >/dev/null 2>&1 || die "no gas-broker user: install the broker first (install_broker.sh or install_service_accounts.sh)"
[ -f "$DB" ] || die "no ledger at $DB (set AUDIT_DB)"
[ -n "$NODE" ] && [ -x "$NODE" ] || die "no node: set NODE to the node binary gas-broker should run"
sudo -u gas-broker test -x "$NODE" || die "gas-broker cannot run $NODE: set NODE to one outside a private home"
sudo -u gas-broker test -r "$STACK/splunk/ship_otlp.mjs" || die "gas-broker cannot read $STACK: install from a checkout outside a private home"
# The shipper opens the ledger with this checkout's better-sqlite3, built for
# one node ABI: a node of another refuses it at every tick, not here.
(cd "$STACK" && sudo -u gas-broker "$NODE" --input-type=module -e '
  import Database from "better-sqlite3";
  new Database(process.argv[1], { readonly: true, fileMustExist: true }).close();
' "$DB") >/dev/null 2>&1 \
  || die "gas-broker cannot open $DB with $NODE ($("$NODE" --version 2>/dev/null), ABI $("$NODE" -p process.versions.modules 2>/dev/null)) and $STACK's better-sqlite3: set NODE to the node its node_modules were built with, outside a private home"
ports=("$PORT" "$HEALTH_PORT" "$METRICS_PORT")
[ "$HEC" = collector ] && ports+=("$HEC_PORT")
for p in "${ports[@]}"; do
  if [ -n "$(ss -ltnH "sport = :$p" 2>/dev/null)" ] && ! systemctl is-active -q gas-otelcol.service; then
    die "port $p is in use (set COLLECTOR_PORT, COLLECTOR_HEALTH_PORT, COLLECTOR_METRICS_PORT or COLLECTOR_HEC_PORT)"
  fi
done

say "Splunk OpenTelemetry Collector $OTELCOL_VERSION"
case "$(uname -m)" in
  x86_64) asset=otelcol_linux_amd64; want="$OTELCOL_SHA256_AMD64" ;;
  aarch64|arm64) asset=otelcol_linux_arm64; want="$OTELCOL_SHA256_ARM64" ;;
  *) die "no collector release for $(uname -m)" ;;
esac
BIN="$OPT/otelcol-$OTELCOL_VERSION"
install -d -o root -g root -m 0755 "$OPT"
if [ ! -x "$BIN" ] || [ "$(sha256sum "$BIN" | cut -d' ' -f1)" != "$want" ]; then
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --retry 3 -o "$tmp/$asset" "$OTELCOL_RELEASES/download/v$OTELCOL_VERSION/$asset"
  got="$(sha256sum "$tmp/$asset" | cut -d' ' -f1)"
  [ "$got" = "$want" ] || die "$asset sha256 $got, versions.env pins $want"
  install -o root -g root -m 0755 "$tmp/$asset" "$BIN"
fi
"$BIN" --version | head -1

say "configuration ($TARGET: $ENDPOINT)"
id gas-otelcol >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin gas-otelcol
install -d -o root -g gas-otelcol -m 0750 "$ETC"
if [ "$TARGET" != otlp ]; then
  tmpk="$(mktemp)"
  tr -d '\r\n' < "$SPLUNK_TOKEN_FILE" > "$tmpk"
  install -o root -g gas-otelcol -m 0640 "$tmpk" "$ETC/splunk.token"
  rm -f "$tmpk"
else
  rm -f "$ETC/splunk.token"
fi
# $1 dir, $2 group: Splunk's HEC token there, without its line end
hec_token(){
  install -d -o root -g "$2" -m 0750 "$1"
  local t; t="$(mktemp)"
  tr -d '\r\n' < "$SPLUNK_HEC_TOKEN_FILE" > "$t"
  install -o root -g "$2" -m 0640 "$t" "$1/hec.token"
  rm -f "$t"
}
HEC_EXT="" HEC_RECEIVER="" HEC_EXPORTER="" HEC_PIPELINE=""
case "$HEC" in
  off) remove_hec ;;
  direct)
    rm -f "$ETC/hec.token"
    hec_token "$HEC_ETC" gas-broker ;;
  collector)
    rm -rf "$HEC_ETC"
    hec_token "$ETC" gas-otelcol
    HEC_EXT="  ack:"
    HEC_RECEIVER="  splunk_hec:
    endpoint: 127.0.0.1:$HEC_PORT
    ack:
      extension: ack"
    HEC_EXPORTER="  splunk_hec/splunk:
    endpoint: \"$HEC_BASE/services/collector/event\"
    token: \${file:$ETC/hec.token}
    sending_queue:
      enabled: false
    retry_on_failure:
      enabled: false"
    HEC_PIPELINE="    logs:
      receivers: [splunk_hec]
      exporters: [splunk_hec/splunk]" ;;
esac
conf="$(mktemp)"
cat > "$conf" <<EOF
# Written by install_collector.sh; rerun it to change this.
extensions:
  health_check:
    endpoint: 127.0.0.1:$HEALTH_PORT
${HEC_EXT:+$HEC_EXT
}
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:$PORT
${HEC_RECEIVER:+$HEC_RECEIVER
}
exporters:
${HEC_EXPORTER:+$HEC_EXPORTER
}
  otlp_http/splunk:
    traces_endpoint: "$ENDPOINT"
${HEADERS:+    headers:
$HEADERS
}    # Pass-through: the receiver answers only once this exporter has (see install_collector.sh).
    sending_queue:
      enabled: false
    retry_on_failure:
      enabled: false

service:
  telemetry:
    logs:
      level: info
    metrics:
      readers:
        - pull:
            exporter:
              prometheus:
                host: 127.0.0.1
                port: $METRICS_PORT
  extensions: [health_check${HEC_EXT:+, ack}]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [otlp_http/splunk]
${HEC_PIPELINE}
EOF
install -o root -g gas-otelcol -m 0640 "$conf" "$ETC/collector.yaml"
rm -f "$conf"

cat > "$UNITS/gas-otelcol.service" <<EOF
[Unit]
Description=GAS OpenTelemetry Collector (the ledger's spans to Splunk)
After=network-online.target
Wants=network-online.target

[Service]
User=gas-otelcol
Group=gas-otelcol
UMask=0077
ExecStart=$BIN --config=$ETC/collector.yaml --feature-gates=-splunk.opamp.enabled
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
EOF
cat > "$UNITS/gas-ship-otlp.service" <<EOF
[Unit]
Description=GAS: send the ledger's new rows to the collector as spans
After=gas-otelcol.service gas-broker.service
Wants=gas-otelcol.service

[Service]
Type=simple
User=gas-broker
Group=gas-broker
UMask=0077
Environment=AUDIT_DB=$DB
Environment=SPLUNK_AO_OTLP_URL=http://127.0.0.1:$PORT/v1/traces
Environment=SPLUNK_AO_VIA_COLLECTOR=1
Environment=SPLUNK_AO_SPANS=$SPANS
Environment=SPLUNK_AO_LAYERS=$LAYERS
ExecStart=$NODE $STACK/splunk/ship_otlp.mjs --follow
Restart=always
RestartSec=5s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ReadWritePaths=$(dirname "$DB")

[Install]
WantedBy=multi-user.target
EOF
systemctl disable --now gas-ship-otlp.timer 2>/dev/null || true
rm -f "$UNITS/gas-ship-otlp.timer"
if [ "$HEC" != off ]; then
  if [ "$HEC" = collector ]; then
    HEC_ENV="Environment=SPLUNK_HEC_URL=http://127.0.0.1:$HEC_PORT
Environment=SPLUNK_HEC_VIA_COLLECTOR=1
Environment=SPLUNK_HEC_ACK=1"
  else
    HEC_ENV="Environment=SPLUNK_HEC_URL=$HEC_BASE
Environment=SPLUNK_HEC_TOKEN_FILE=$HEC_ETC/hec.token
Environment=SPLUNK_HEC_ACK=$HEC_ACK"
  fi
  cat > "$UNITS/gas-ship-hec.service" <<EOF
[Unit]
Description=GAS: send the ledger's new rows to Splunk HEC ($HEC)
After=gas-otelcol.service gas-broker.service
${HEC_EXT:+Wants=gas-otelcol.service
}
[Service]
Type=oneshot
User=gas-broker
Group=gas-broker
UMask=0077
Environment=AUDIT_DB=$DB
$HEC_ENV
Environment=SPLUNK_INDEX=$HEC_INDEX
Environment=SPLUNK_SHIP_LAYERS=$HEC_LAYERS
ExecStart=$NODE $STACK/splunk/ship_ledger.mjs
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ReadWritePaths=$(dirname "$DB")
EOF
  cat > "$UNITS/gas-ship-hec.timer" <<EOF
[Unit]
Description=GAS: send the ledger's new rows to Splunk HEC every $INTERVAL

[Timer]
OnActiveSec=15s
OnUnitInactiveSec=$INTERVAL
AccuracySec=1s
Unit=gas-ship-hec.service

[Install]
WantedBy=timers.target
EOF
fi

say "start"
systemctl daemon-reload
systemctl enable gas-otelcol.service >/dev/null
systemctl restart gas-otelcol.service
for _ in $(seq 1 30); do curl -fsS -m 2 "http://127.0.0.1:$HEALTH_PORT/" >/dev/null 2>&1 && break; sleep 1; done
curl -fsS -m 2 "http://127.0.0.1:$HEALTH_PORT/" >/dev/null 2>&1 \
  || { journalctl -u gas-otelcol.service -n 30 --no-pager; die "the collector did not become healthy"; }
rm -rf "$OLD_OPT"
WM="$DB.splunk-ao-shipped"
[ -f "$WM" ] && echo "watermark $WM: $(cat "$WM") (ship_otlp refuses another span set or layers than it names)"
systemctl enable gas-ship-otlp.service >/dev/null
systemctl restart gas-ship-otlp.service
sleep 2
journalctl -u gas-ship-otlp.service -n 3 --no-pager -o cat
if [ "$HEC" != off ]; then
  [ -f "$DB.splunk-shipped" ] && echo "HEC watermark $DB.splunk-shipped: $(cat "$DB.splunk-shipped")"
  systemctl start gas-ship-hec.service || true
  journalctl -u gas-ship-hec.service -n 3 --no-pager -o cat
  systemctl enable --now gas-ship-hec.timer >/dev/null
fi
echo
echo "collector:  127.0.0.1:$PORT -> $ENDPOINT   (journalctl -u gas-otelcol)"
echo "shipper:    each commit as it lands, as gas-broker, spans $SPANS, layers $LAYERS   (journalctl -u gas-ship-otlp)"
case "$HEC" in
  collector) echo "HEC:        every $INTERVAL, layers $HEC_LAYERS: 127.0.0.1:$HEC_PORT -> $HEC_BASE (index $HEC_INDEX; journalctl -u gas-ship-hec)" ;;
  direct)    echo "HEC:        every $INTERVAL, layers $HEC_LAYERS: straight to $HEC_BASE (index $HEC_INDEX, ack $HEC_ACK; journalctl -u gas-ship-hec)" ;;
  off)       echo "HEC:        off (GAS_SPLUNK_HEC=collector or direct turns it on)" ;;
esac
echo "counters:   curl -s 127.0.0.1:$METRICS_PORT/metrics | grep -E '^otelcol_(receiver_accepted|exporter_sent|exporter_send_failed)_(spans|log_records)'"
