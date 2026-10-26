#!/bin/sh
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# gas-policy.service (install_service_accounts.sh): DefenseClaw as gas-policy,
# its API token from the unit's credential rather than a file it can rewrite.
set -eu
DEFENSECLAW_GATEWAY_TOKEN="$(cat "$CREDENTIALS_DIRECTORY/token")"
export DEFENSECLAW_GATEWAY_TOKEN
exec /opt/gas/bin/defenseclaw-gateway
