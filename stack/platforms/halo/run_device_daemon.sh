#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# run_device_daemon.sh — the node device sampler (gateway/device_daemon.js)
# with the same environment as an interactive shell (env.sh: Node, AUDIT_DB).
# Started by the gas-device-sampler user service (install_service.sh).
set -uo pipefail
HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$HALO_DIR/env.sh" >/dev/null 2>&1
exec node "$HALO_DIR/../../gateway/device_daemon.js"
