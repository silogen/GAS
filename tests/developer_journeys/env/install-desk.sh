#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck disable=SC2016  # the bash -c bodies expand in their own shell

# Install a desk for the journeys from a release package, the way README.md and
# stack/SETUP.md (Protected services) say, on a machine you may change: run it
# as an operator with sudo, in a VM from env/vm.sh or on a host of your own.
#
#   install-desk.sh toolchain PACKAGE_DIR VERSION
#       get-gas.sh --from PACKAGE_DIR --version VERSION, the AppArmor profile,
#       install.sh, install.sh --check. The tree lands in ~/gas-VERSION.
#   install-desk.sh services TREE [--catalog interactive|production] [-- INSTALLER_ARGS...]
#       Accounts dev1, dev2, approver1 and witness; a witness on 127.0.0.1:13470
#       (a real desk's runs on a host IT controls); the ledger key and the
#       attestation key; a test authority pair over the catalog it installs;
#       install_service_accounts.sh with the approver; the ledger enrolled, what
#       it may run pinned and its AK confirmed; probe_service_accounts.sh.
#       INSTALLER_ARGS go to install_service_accounts.sh as they are, such as
#       --github-app-* and --publish-* for J10, or --env KEY=VALUE.
#       The selector's answers are taken from a lemonade system account's uid
#       (GAS_E2E_SELECTOR_UID for another): one GAS_E2E_VM_LEMONADE_PORT's ssh
#       forward holds is the operator's, a login account, which is refused.
#
# Each step's output is in ~/gas-e2e-desk/<step>.log, and steps.tsv has its exit
# code and seconds. The model route and its key go into /etc/gas/gateway.env
# afterwards, by hand (README.md); nothing here takes a secret.
set -u
L="$HOME/gas-e2e-desk"; mkdir -p "$L"
step() { # NAME CMD...
  local name="$1" t0 rc; shift
  t0=$(date +%s); echo "== $name"
  ( "$@" ) > "$L/$name.log" 2>&1; rc=$?
  printf '%s\t%s\t%s\n' "$name" "$rc" "$(( $(date +%s) - t0 ))" | tee -a "$L/steps.tsv"
  [ "$rc" -eq 0 ] || { echo "stopped at $name: $L/$name.log" >&2; exit 1; }
}
cmd="${1:?usage: install-desk.sh toolchain PACKAGE_DIR VERSION | services TREE [--catalog C] [-- ARGS...]}"; shift

case "$cmd" in
  toolchain)
    pkg="${1:?PACKAGE_DIR}" version="${2:?VERSION}"
    G="$HOME/gas-$version"
    step toolchain-unpack bash "$pkg/get-gas.sh" --from "$pkg" --version "$version" --no-install
    # README: the bubblewrap AppArmor profile before install.sh, or the microVM is skipped.
    step toolchain-apparmor bash -c "cd '$G' && sudo bash stack/platforms/halo/bwrap_userns.sh --install"
    step toolchain-install bash -c "cd '$G' && ./install.sh"
    step toolchain-check bash -c "cd '$G' && ./install.sh --check"
    echo "tree: $G" ;;
  services)
    G="${1:?TREE}"; shift
    catalog=interactive
    while [ $# -gt 0 ]; do
      case "$1" in
        --catalog) catalog="${2:?--catalog interactive|production}"; shift 2 ;;
        --) shift; break ;;
        *) echo "install-desk.sh: unknown option $1" >&2; exit 2 ;;
      esac
    done
    case "$catalog" in
      interactive) catalog_file=catalog/interactive.catalog.json ;;
      production) catalog_file=catalog/deskside.catalog.json ;;
      *) echo "install-desk.sh: --catalog is interactive or production" >&2; exit 2 ;;
    esac
    cd "$G" || exit 2
    # The witness step replaces /opt/gas-witness; never one this script did not install.
    if [ -e /opt/gas-witness ] && [ ! -f /etc/systemd/system/gas-e2e-witness.service ]; then
      echo "install-desk.sh: /opt/gas-witness is not a witness this script installed; use a machine you may change" >&2; exit 2
    fi
    # shellcheck disable=SC1091
    source stack/platforms/halo/env.sh || exit 2
    N="$(command -v node)" A="$HOME/gas-authority-test"
    step accounts bash -c 'for u in dev1 dev2 approver1 witness; do id "$u" > /dev/null 2>&1 || sudo useradd -m -s /bin/bash "$u"; done'
    # The account Lemonade's package runs it as: production takes the selector's
    # answers only from the uid serving its port (SETUP.md, Who serves the selector).
    step selector-account bash -c 'id lemonade > /dev/null 2>&1 || sudo useradd --system --no-create-home -s /usr/sbin/nologin lemonade'
    # install.sh started the operator's own DefenseClaw; the installed services run their own.
    step defenseclaw-stop bash stack/platforms/halo/start_defenseclaw.sh --stop
    step witness bash -c '
      sudo rm -rf /opt/gas-witness && sudo mkdir -p /opt/gas-witness/bin
      sudo cp -a stack /opt/gas-witness/stack && sudo install -m 0755 "'"$N"'" /opt/gas-witness/bin/node
      sudo install -d -o witness -g witness -m 0700 /var/lib/gas-witness
      sudo -u witness env WITNESS_STATE_DIR=/var/lib/gas-witness /opt/gas-witness/bin/node /opt/gas-witness/stack/witness/witness-admin.mjs init
      printf "%s\n" "[Unit]" "Description=GAS e2e witness (stands in for the one IT runs)" "[Service]" "User=witness" \
        "Environment=WITNESS_STATE_DIR=/var/lib/gas-witness WITNESS_BIND=127.0.0.1 WITNESS_PORT=13470" \
        "ExecStart=/opt/gas-witness/bin/node /opt/gas-witness/stack/witness/witnessd.mjs" "Restart=on-failure" \
        "[Install]" "WantedBy=multi-user.target" | sudo tee /etc/systemd/system/gas-e2e-witness.service > /dev/null
      sudo systemctl daemon-reload && sudo systemctl enable --now gas-e2e-witness.service
      sudo cp /var/lib/gas-witness/witness-key.pub.pem "$HOME/witness-key.pub.pem"'
    step ledger-key bash -c 'mkdir -p "$HOME/ledger-key" && sudo bash stack/platforms/halo/install_ledger_key.sh "$USER" --dir "$HOME/ledger-key"'
    step attest-key bash -c 'mkdir -p "$HOME/attest-key" && sudo bash stack/platforms/halo/install_attestation_key.sh "$USER" --dir "$HOME/attest-key"'
    # With --publish-*, the installer pins the catalog's publish row and checks
    # the authority pair against that copy; pin the same copy to sign it.
    sign_catalog="$PWD/stack/$catalog_file" pub_repo="" pub_id="" pub_ref="" a=("$@")
    for ((i = 0; i < ${#a[@]}; i++)); do
      case "${a[i]}" in
        --publish-repo) pub_repo="${a[i + 1]:-}" ;;
        --publish-repository-id) pub_id="${a[i + 1]:-}" ;;
        --publish-ref) pub_ref="${a[i + 1]:-}" ;;
      esac
    done
    if [ -n "$pub_repo$pub_id$pub_ref" ]; then
      sign_catalog="$L/pinned.catalog.json"
      step pin-catalog "$N" --input-type=module -e "
        import { writeFileSync } from 'node:fs';
        import { loadCatalogFile, pinGithubDest } from '$PWD/stack/shared/catalog.js';
        const [src, out, repo, repository_id, ref] = process.argv.slice(1);
        writeFileSync(out, JSON.stringify(pinGithubDest(loadCatalogFile(src), { repo, repository_id, ref }), null, 2) + '\n');" \
        "$PWD/stack/$catalog_file" "$sign_catalog" "$pub_repo" "$pub_id" "$pub_ref"
    fi
    # A test pair, signed over the catalog this install keeps: SETUP.md's command
    # signs the production one (J1-5).
    step authority bash -c "cd stack && '$N' scripts/sign_authority_manifest.mjs --new-key '$A' &&
      AXIS_POLICY_DIR=platforms/halo AXIS_CATALOG='$sign_catalog' '$N' scripts/sign_authority_manifest.mjs \
        --key '$A/authority-signing-key.pem' --key-id gas-authority-test --version 1 --out '$A/authority.manifest.json'"
    # PATH names node too: sudo drops ~/.nvm from it, and the installer's harness
    # step needs node (J1-4).
    step services sudo env PATH="$(dirname "$N"):$PATH" NODE="$N" \
      bash stack/platforms/halo/install_service_accounts.sh \
      --desk-user dev1 --desk-user dev2 --approver approver1 --catalog "$catalog" \
      --ledger-key "$HOME/ledger-key" --attest-key "$HOME/attest-key" \
      --witness-url http://127.0.0.1:13470 --witness-pubkey "$HOME/witness-key.pub.pem" \
      --authority-manifest "$A/authority.manifest.json" --authority-anchors "$A/authority-anchors.json" \
      --env AXIS_SELECTOR_MODEL="${GAS_E2E_SELECTOR_MODEL:-Qwen3-Coder-30B-A3B-Instruct-GGUF}" \
      --env AXIS_SELECTOR_UID="${GAS_E2E_SELECTOR_UID:-$(id -u lemonade)}" "$@"
    step enroll bash -c 'id=$(sudo -u gas-broker env AUDIT_DB=/var/lib/gas-broker/audit.db /opt/gas/bin/node /opt/gas/stack/scripts/ledger_checkpoint.mjs id) &&
      sudo -u witness env WITNESS_STATE_DIR=/var/lib/gas-witness /opt/gas-witness/bin/node /opt/gas-witness/stack/witness/witness-admin.mjs \
        enroll --ledger "$id" --pubkey /etc/gas/ledger-key.pub.pem --desk "$(hostname)" --owner dev1 --by gas-e2e'
    # What the desk may run, then its AK: the credential only this TPM opens shows
    # the AK is in it. Without the TPM maker's CA certificates here, the witness
    # records the AK as owner-pinned (witness/README.md).
    step attest-enroll bash -c 'id=$(sudo -u gas-broker env AUDIT_DB=/var/lib/gas-broker/audit.db /opt/gas/bin/node /opt/gas/stack/scripts/ledger_checkpoint.mjs id) &&
      W() { sudo -u witness env WITNESS_STATE_DIR=/var/lib/gas-witness /opt/gas-witness/bin/node /opt/gas-witness/stack/witness/witness-admin.mjs "$@"; } &&
      t=$(mktemp -d) && chmod 0755 "$t" &&
      "'"$N"'" stack/scripts/attestation_pins.mjs > "$t/pins.json" && cp "'"$A"'/authority-anchors.json" "$t/" && chmod 0644 "$t"/* &&
      W pin --ledger "$id" --pins "$t/pins.json" --anchors "$t/authority-anchors.json" --by gas-e2e &&
      W enroll-ak --ledger "$id" --ak-pub /etc/gas/attest-ak.pub --ek-pub /etc/gas/attest-ek.pub --by gas-e2e --out /var/lib/gas-witness/attest-ak.credential &&
      sudo cp /var/lib/gas-witness/attest-ak.credential "$t/cred" &&
      sudo bash stack/platforms/halo/install_attestation_key.sh --activate "$t/cred" > "$t/activated" &&
      W confirm-ak --ledger "$id" --secret "$(sed -n "s/^secret: //p" "$t/activated")" --by gas-e2e; rc=$?; rm -rf "$t"; exit "$rc"'
    step units bash -c 'for u in gas-broker gas-sandbox gas-policy gas-cred gas-gateway gas-approver gas-e2e-witness; do printf "%-16s %s\n" "$u" "$(systemctl is-active "$u")"; done'
    step probe sudo -iu dev1 bash /opt/gas/stack/platforms/halo/probe_service_accounts.sh
    echo "desk installed; the accounts' groups apply at their next login. Next: the model route in /etc/gas/gateway.env, then run.sh --check" ;;
  *) echo "install-desk.sh: unknown command $cmd" >&2; exit 2 ;;
esac
