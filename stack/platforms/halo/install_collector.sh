#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_collector.sh — the Splunk OpenTelemetry Collector between the ledger
# and Splunk, and a timer that sends it the ledger's new rows as spans (needs
# sudo). Idempotent; --remove takes both out.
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
# Creates:
#   user  gas-otelcol (no login) runs the collector
#   /opt/gas/otelcol/otelcol-<version>  the release binary, sha256 pinned in versions.env
#   /etc/gas/otelcol/collector.yaml     root:gas-otelcol 0640
#   /etc/gas/otelcol/splunk.token       root:gas-otelcol 0640, the key without its line end
#   systemd units gas-otelcol.service, gas-ship-otlp.service and gas-ship-otlp.timer
#
# The collector listens on 127.0.0.1:COLLECTOR_PORT (OTLP/HTTP) only.
# gas-ship-otlp runs splunk/ship_otlp.mjs from this checkout every
# SHIP_INTERVAL as gas-broker, the ledger's owner, with
# SPLUNK_AO_VIA_COLLECTOR=1: the key stays with the collector, and the
# watermark stays beside the ledger.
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
# COLLECTOR_METRICS_PORT (8888), SHIP_INTERVAL (30s), SPLUNK_AO_SPANS (genai),
# SPLUNK_AO_LAYERS (all), AUDIT_DB (/var/lib/gas-broker/audit.db), NODE (the
# node on PATH).
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HALO_DIR/../.." && pwd)"
source "$HALO_DIR/versions.env"
say(){ printf '\n\033[1;36m[collector]\033[0m %s\n' "$*"; }
die(){ echo "FATAL: $*" >&2; exit 2; }

OPT=/opt/gas/otelcol
ETC=/etc/gas/otelcol
UNITS=/etc/systemd/system

if [ "${1:-}" = "--remove" ]; then
  systemctl disable --now gas-ship-otlp.timer gas-ship-otlp.service gas-otelcol.service 2>/dev/null || true
  rm -f "$UNITS/gas-ship-otlp.timer" "$UNITS/gas-ship-otlp.service" "$UNITS/gas-otelcol.service"
  systemctl daemon-reload
  rm -rf "$ETC" "$OPT"
  echo "removed the collector and the timer; the watermark beside the ledger is kept, so a reinstall resumes from it"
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
      agentstream: $SPLUNK_AO_AGENT_STREAM" ;;
  otlp)
    url_ok "${COLLECTOR_OTLP_URL:-}" || die "set COLLECTOR_OTLP_URL to an http(s) traces URL"
    ENDPOINT="$COLLECTOR_OTLP_URL"
    HEADERS="" ;;
  *) die "set COLLECTOR_TARGET to o11y, ao or otlp (see the head of $0)" ;;
esac
case "$SPANS" in genai|all) ;; *) die "SPLUNK_AO_SPANS is genai or all" ;; esac
word_ok "${LAYERS//,/}" || die "SPLUNK_AO_LAYERS is a comma-separated list of layers"
[[ "$INTERVAL" =~ ^[0-9]+(s|min)$ ]] || die "SHIP_INTERVAL is like 30s or 5min"

id gas-broker >/dev/null 2>&1 || die "no gas-broker user: install the broker first (install_broker.sh or install_service_accounts.sh)"
[ -f "$DB" ] || die "no ledger at $DB (set AUDIT_DB)"
[ -n "$NODE" ] && [ -x "$NODE" ] || die "no node: set NODE to the node binary gas-broker should run"
sudo -u gas-broker test -x "$NODE" || die "gas-broker cannot run $NODE: set NODE to one outside a private home"
sudo -u gas-broker test -r "$STACK/splunk/ship_otlp.mjs" || die "gas-broker cannot read $STACK: install from a checkout outside a private home"
for p in "$PORT" "$HEALTH_PORT" "$METRICS_PORT"; do
  if [ -n "$(ss -ltnH "sport = :$p" 2>/dev/null)" ] && ! systemctl is-active -q gas-otelcol.service; then
    die "port $p is in use (set COLLECTOR_PORT, COLLECTOR_HEALTH_PORT or COLLECTOR_METRICS_PORT)"
  fi
done

say "Splunk OpenTelemetry Collector $OTELCOL_VERSION"
case "$(uname -m)" in
  x86_64) asset=otelcol_linux_amd64; want="$OTELCOL_SHA256_AMD64" ;;
  aarch64|arm64) asset=otelcol_linux_arm64; want="$OTELCOL_SHA256_ARM64" ;;
  *) die "no collector release for $(uname -m)" ;;
esac
BIN="$OPT/otelcol-$OTELCOL_VERSION"
install -d -o root -g root -m 0755 /opt/gas "$OPT"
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
conf="$(mktemp)"
cat > "$conf" <<EOF
# Written by install_collector.sh; rerun it to change this.
extensions:
  health_check:
    endpoint: 127.0.0.1:$HEALTH_PORT

receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:$PORT

exporters:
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
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [otlp_http/splunk]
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
Type=oneshot
User=gas-broker
Group=gas-broker
UMask=0077
Environment=AUDIT_DB=$DB
Environment=SPLUNK_AO_OTLP_URL=http://127.0.0.1:$PORT/v1/traces
Environment=SPLUNK_AO_VIA_COLLECTOR=1
Environment=SPLUNK_AO_SPANS=$SPANS
Environment=SPLUNK_AO_LAYERS=$LAYERS
ExecStart=$NODE $STACK/splunk/ship_otlp.mjs
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ReadWritePaths=$(dirname "$DB")
EOF
cat > "$UNITS/gas-ship-otlp.timer" <<EOF
[Unit]
Description=GAS: send the ledger's new rows to the collector every $INTERVAL

[Timer]
OnActiveSec=10s
OnUnitInactiveSec=$INTERVAL
AccuracySec=1s
Unit=gas-ship-otlp.service

[Install]
WantedBy=timers.target
EOF

say "start"
systemctl daemon-reload
systemctl enable gas-otelcol.service >/dev/null
systemctl restart gas-otelcol.service
for _ in $(seq 1 30); do curl -fsS -m 2 "http://127.0.0.1:$HEALTH_PORT/" >/dev/null 2>&1 && break; sleep 1; done
curl -fsS -m 2 "http://127.0.0.1:$HEALTH_PORT/" >/dev/null 2>&1 \
  || { journalctl -u gas-otelcol.service -n 30 --no-pager; die "the collector did not become healthy"; }
WM="$DB.splunk-ao-shipped"
[ -f "$WM" ] && echo "watermark $WM: $(cat "$WM") (ship_otlp refuses another span set or layers than it names)"
systemctl start gas-ship-otlp.service || true
journalctl -u gas-ship-otlp.service -n 3 --no-pager -o cat
systemctl enable --now gas-ship-otlp.timer >/dev/null
echo
echo "collector:  127.0.0.1:$PORT -> $ENDPOINT   (journalctl -u gas-otelcol)"
echo "shipper:    every $INTERVAL as gas-broker, spans $SPANS, layers $LAYERS   (journalctl -u gas-ship-otlp)"
echo "counters:   curl -s 127.0.0.1:$METRICS_PORT/metrics | grep -E '^otelcol_(receiver_accepted|exporter_sent|exporter_send_failed)_spans'"
