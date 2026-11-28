# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash
# shellcheck disable=SC2034  # J_* are read by run.sh

J_ID=J3
J_TITLE="Bring the project in"
J_ABOUT="gas claude --new-work --project DIR brings the checkout into a new work: the agent sees its files and its .git, with the latest commit (stack/SETUP.md, Your checkout in and out of the session); axis.project_in records the copy (stack/TELEMETRY_CONTRACT.md 3.9.2). One gateway is one session and a session takes one work (stack/SETUP.md, Who the session is for), so a second --new-work while this one runs is refused, with a non-zero exit."

J3_PROMPT="List every file in this project, hidden ones included, and print the latest commit with git log -1 --oneline."

j_cells() { echo "project 12"; }

second_work_refused() {
  local s="$E2E_SESSION-2"
  sudo -n -iu "$GAS_E2E_DESK_USER" tmux -L "$E2E_TMUX" new-session -d -s "$s" -x 170 -y 50 \
    "cd '$E2E_PROJECT' && gas claude --new-work --project '$E2E_PROJECT'; echo EXITED rc=\$?; sleep 600"
  e2e_on_cleanup "stop the terminal session $s" td_stop "$s"
  td_wait_for "$s" "EXITED rc=" 120 || return 1
  td_capture "$s" "$E2E_RUN_DIR/tty-second-work.txt"
  ! grep -q "EXITED rc=0" "$E2E_RUN_DIR/tty-second-work.txt"
}

j_run() { # CELL DELAY
  [ -n "${GAS_E2E_APPROVER:-}" ] && e2e_approver "$2"
  local head; head="$(as_dev git -C "$E2E_PROJECT" rev-parse --short=7 HEAD)"
  e2e_work_start || { e2e_check J3/work-starts "gas claude --new-work starts Claude Code at its prompt" false; return; }
  e2e_say "$J3_PROMPT"
  e2e_check J3/second-work-refused "a second gas claude --new-work is refused with a non-zero exit" second_work_refused
  e2e_collect
  e2e_check J3/project-in "axis.project_in records the copy" l_ge project_in 1
  e2e_check J3/agent-sees-files "the agent lists the project's files, CLAUDE.md and tests/test_prices.py among them" \
    bash -c "grep -q CLAUDE.md '$E2E_RUN_DIR/tty-1.txt' && grep -q test_prices.py '$E2E_RUN_DIR/tty-1.txt'"
  e2e_check J3/agent-sees-git "the agent prints the latest commit ($head)" screen_has 1 "$head"
  e2e_note J3/refusal-text "" "what the second --new-work told the developer" "runs/$E2E_RUN/tty-second-work.txt"
}
