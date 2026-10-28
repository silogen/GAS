#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# run.sh — interleaved comparison of the gateway's execution paths on the
# SWE-bench session-shape trace (inputs/trace.jsonl): host AXIS per call, a
# rootless podman container baseline, the helper's oci backend (runc), and a
# per-session Firecracker microVM (cold boot and snapshot restore) with AXIS
# per call inside.
#
#   AXIS_BIN=<axis> AXIS_POLICY=<policy> ARTIFACTS=<firecracker, vmlinux, rootfs.ext4> \
#     AXIS_DIR=<dir with axis, axis-seccomp-launcher, axis-netns-helper> \
#     [RUNS=3] [CONCURRENCY=4] [ARMS="…"] [OUT_DIR=results/<stamp>] bash run.sh
#
# AXIS_POLICY is the policy every arm runs a call under (the sandbox arms send
# it with each call).
#
# AXIS_DIR feeds the container image (guest/Containerfile --target guest),
# the same AXIS and runner as the rootfs in ARTIFACTS.
# Needs /dev/kvm r/w, cargo, node, python3, podman.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SBX="$(cd "$HERE/../../stack/isolation_sandbox" && pwd)"
AXIS_BIN="${AXIS_BIN:?set AXIS_BIN}"
AXIS_POLICY="${AXIS_POLICY:?set AXIS_POLICY}"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to a dir with firecracker, vmlinux, rootfs.ext4}"
AXIS_DIR="${AXIS_DIR:?set AXIS_DIR (container image build context)}"
RUNS="${RUNS:-3}"
CONCURRENCY="${CONCURRENCY:-4}"
VCPUS="${VCPUS:-2}"
MEM_MIB="${MEM_MIB:-1024}"
TRACE="$HERE/inputs/trace.jsonl"
OUT_DIR="${OUT_DIR:-$HERE/results/$(date -u +%Y%m%dT%H%M%SZ)}"
IMAGE="localhost/session-sandbox-guest:replay"
default_arms="bare_host_axis container_exec session_container session_microvm session_microvm_snapshot"
read -r -a ARMS <<< "${ARMS:-$default_arms}"
want_arm() { [[ " ${ARMS[*]} " == *" $1 "* ]]; }
# podman is needed only by the container arms.
need_podman=0
if want_arm container_exec || want_arm session_container; then need_podman=1; fi

[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible" >&2; exit 1; }
want="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["trace_sha256"])' "$HERE/inputs/trace-manifest.json")"
[ "$(sha256sum "$TRACE" | cut -d' ' -f1)" = "$want" ] || { echo "trace sha256 mismatch" >&2; exit 1; }

cargo build --release -q --manifest-path "$SBX/Cargo.toml" --bin sandbox-helper >&2
BIN="$(cargo metadata --manifest-path "$SBX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
if [ "$need_podman" = 1 ]; then
  podman build -q --file "$SBX/guest/Containerfile" --build-context "axis=$AXIS_DIR" \
    --target guest -t "$IMAGE" "$SBX" > /dev/null < /dev/null
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/session-replay.XXXXXX")"
helper_pids=()
cleanup() {
  for pid in "${helper_pids[@]}"; do kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null; done
  # Container arms leave files owned by subordinate uids in the state roots.
  if [ "$need_podman" = 1 ]; then podman unshare rm -rf "$work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
mkdir -p "$OUT_DIR" "$work/audit.state"

# One helper per sandbox arm, all driven through the same SessionSandboxExecutor.
start_helper() {
  local name="$1" profile="$2" backend="$3"
  cat > "$work/$name.json" <<EOF
{
  "control_socket": "$work/$name.sock",
  "state_dir": "$work/$name-state",
  "export_root": "$work/$name-export",
  "workspace_roots": ["$work/audit.state"],
  "require_enforcement": true,
  "profile": "$profile",
  "backend": $backend
}
EOF
  RUST_LOG="${RUST_LOG:-warn}" "$BIN/sandbox-helper" --config "$work/$name.json" 2>"$OUT_DIR/$name.log" &
  local pid=$!
  helper_pids+=("$pid")
  # A snapshot helper builds its template before it listens: a cold boot plus
  # writing the guest's memory, which takes seconds under nested KVM.
  for _ in $(seq 1 1200); do
    [ -S "$work/$name.sock" ] && return
    kill -0 "$pid" 2>/dev/null || { echo "$name exited; see $OUT_DIR/$name.log" >&2; exit 1; }
    sleep 0.1
  done
  echo "$name did not start within 120 s" >&2; exit 1
}
# Each Firecracker is confined with bubblewrap (the helper's default); JAIL=0 turns that off.
jail="$(printf ', "jail": {"bwrap": "%s"}' "$(command -v bwrap)")"
if [ "${JAIL:-1}" = 0 ]; then jail=', "jail": {"enabled": false}'; fi
# HUGE_PAGES=transparent backs guest memory with THP (Firecracker 1.17 or later).
huge=""
if [ -n "${HUGE_PAGES:-}" ]; then huge="$(printf ', "huge_pages": "%s"' "$HUGE_PAGES")"; fi
firecracker() {
  printf '{"kind": "firecracker", "firecracker_bin": "%s", "kernel": "%s", "rootfs": "%s",
    "vcpus": %s, "mem_mib": %s, "workspace_size_mib": 2048, "snapshot_template": %s%s%s}' \
    "$ARTIFACTS/firecracker" "$ARTIFACTS/vmlinux" "$ARTIFACTS/rootfs.ext4" "$VCPUS" "$MEM_MIB" "$1" "$jail" "$huge"
}
oci() {
  printf '{"kind": "oci", "engine": "%s", "image": "%s", "vcpus": %s, "mem_mib": %s}' \
    "$(command -v podman)" "$IMAGE" "$VCPUS" "$MEM_MIB"
}
declare -A SOCKET=(
  [session_microvm]="$work/helper.sock" [session_microvm_snapshot]="$work/helper-snapshot.sock"
  [session_container]="$work/helper-container.sock"
)
if want_arm session_microvm; then start_helper helper high_assurance "$(firecracker false)"; fi
if want_arm session_microvm_snapshot; then start_helper helper-snapshot high_assurance "$(firecracker true)"; fi
if want_arm session_container; then start_helper helper-container standard "$(oci)"; fi

{
  echo "utc_started=$(date -u +%FT%TZ)"
  echo "kernel=$(uname -sr)"
  echo "cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')"
  echo "memavailable=$(grep MemAvailable /proc/meminfo | awk '{print $2" kB"}')"
  echo "loadavg=$(cat /proc/loadavg)"
  echo "runs=$RUNS concurrency=$CONCURRENCY vcpus=$VCPUS mem_mib=$MEM_MIB jail=${JAIL:-1} huge_pages=${HUGE_PAGES:-none} arms=${ARMS[*]}"
  echo "node=$(node --version)"
  if [ "$need_podman" = 1 ]; then
    echo "podman=$(podman --version) image=$(podman image inspect -f '{{.Id}}' "$IMAGE")"
  fi
  echo "axis=$("$AXIS_BIN" --version 2>&1 | head -1) sha256=$(sha256sum "$AXIS_BIN" | cut -d' ' -f1)"
  echo "axis_policy=$(basename "$AXIS_POLICY") sha256=$(sha256sum "$AXIS_POLICY" | cut -d' ' -f1)"
  echo "guest_axis sha256=$(sha256sum "$AXIS_DIR/axis" | cut -d' ' -f1)"
  echo "firecracker=$("$ARTIFACTS/firecracker" --version | head -1)"
  for f in vmlinux rootfs.ext4; do echo "$f sha256=$(sha256sum "$(readlink -f "$ARTIFACTS/$f")" | cut -d' ' -f1)"; done
  echo "sandbox_helper sha256=$(sha256sum "$BIN/sandbox-helper" | cut -d' ' -f1)"
  echo "trace sha256=$want"
} > "$OUT_DIR/environment.txt"

# Rotate arm order per run to spread ordering effects.
for run in $(seq 1 "$RUNS"); do
  for i in "${!ARMS[@]}"; do
    arm="${ARMS[$(( (i + run - 1) % ${#ARMS[@]} ))]}"
    socket="${SOCKET[$arm]:-}"
    echo "# run $run: $arm" >&2
    node "$HERE/replay.mjs" --arm "$arm" --run "$run" --trace "$TRACE" --root "$work/audit.state" \
      --out-dir "$OUT_DIR/runs" --concurrency "$CONCURRENCY" --socket "$socket" --image "$IMAGE" --mem-mib "$MEM_MIB" \
      --axis-bin "$AXIS_BIN" --axis-policy "$AXIS_POLICY"
  done
done

[ "$RUNS" -gt 0 ] && python3 - "$OUT_DIR" "$RUNS" "${ARMS[@]}" <<'PY'
import json, statistics, sys, pathlib
out, runs, arms = pathlib.Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]
keys = ["wall_s", "throughput_calls_s", "startup_p50_ms", "startup_p95_ms", "first_tool_p50_ms",
        "first_tool_p95_ms", "steady_p50_ms", "steady_p95_ms", "steady_p99_ms", "end_p50_ms", "end_p95_ms"]
summary = {"aggregation": "median of per-run metrics", "runs_per_arm": runs, "arms": {}}
for arm in arms:
    per = [json.loads(p.read_text()) for p in sorted(out.glob(f"runs/{arm}-*.json"))]
    assert len(per) == runs and all(r["errors"] == 0 for r in per), arm
    summary["arms"][arm] = {k: round(statistics.median(r[k] or 0 for r in per), 3) for k in keys}
    summary["arms"][arm]["tool_calls_per_run"] = per[0]["tool_calls"]
    summary["arms"][arm]["errors"] = 0
bare = summary["arms"].get("bare_host_axis")
for arm, m in summary["arms"].items():
    for k in ("steady_p50", "steady_p95"):
        m[f"{k}_delta_vs_bare_ms"] = round(m[f"{k}_ms"] - bare[f"{k}_ms"], 3) if bare else None
(out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
cols = keys + ["steady_p50_delta_vs_bare_ms", "steady_p95_delta_vs_bare_ms", "errors"]
lines = ["arm," + ",".join(cols)] + [arm + "," + ",".join(str(m[c]) for c in cols) for arm, m in summary["arms"].items()]
(out / "comparison.csv").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
PY

echo "# results in $OUT_DIR" >&2
