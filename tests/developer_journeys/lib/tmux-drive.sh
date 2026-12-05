# shellcheck shell=bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# tmux-drive.sh: drive an interactive program (Claude Code) through tmux. Source it, then call the td_* functions.
#   td_start SESSION COLS ROWS CMD      start CMD in a detached session of that size
#   td_send SESSION TEXT                type TEXT literally, then Enter
#   td_keys SESSION KEY...              send keys (Down, Enter, Escape, C-c, C-l)
#   td_wait_for SESSION PATTERN MAXS    wait until PATTERN is on screen (grep -E); 1 on timeout
#   td_wait_idle SESSION MINS MAXS      wait until the screen stops showing "esc to interrupt" (5 checks, 5 s apart);
#                                       1 at the cap
#   Both return 2 once the pane cannot be read (the program exited and tmux removed the session).
#   td_capture SESSION FILE [LINES]     save the screen with LINES of scrollback (default 400)
#   td_resize SESSION COLS ROWS
#   td_stop SESSION                     kill the session (only sessions this run started)
# Set TD_BUSY to change the busy marker.

TD_BUSY=${TD_BUSY:-esc to interrupt}

td_start() { tmux new-session -d -x "$2" -y "$3" -s "$1" "$4"; }
td_send() { tmux send-keys -t "$1" -l -- "$2"; sleep 1; tmux send-keys -t "$1" Enter; }
td_keys() { local s=$1; shift; tmux send-keys -t "$s" "$@"; }
td_capture() { tmux capture-pane -p -S "-${3:-400}" -t "$1" > "$2"; }
td_resize() { tmux resize-window -t "$1" -x "$2" -y "$3"; }
td_stop() { tmux kill-session -t "$1" 2>/dev/null; }

td_wait_for() {
  local s=$1 pat=$2 max=${3:-60} i=0 screen
  while [ "$i" -lt "$max" ]; do
    screen=$(tmux capture-pane -p -t "$s" 2>/dev/null) || { echo "gone: $s"; return 2; }
    printf '%s\n' "$screen" | grep -qE -- "$pat" && return 0
    sleep 1; i=$((i + 1))
  done
  return 1
}

td_wait_idle() {
  local s=$1 min=${2:-40} max=${3:-300} t0 el same=0 screen
  t0=$(date +%s)
  while true; do
    sleep 5; el=$(( $(date +%s) - t0 ))
    screen=$(tmux capture-pane -p -t "$s" 2>/dev/null) || { echo "gone +${el}s"; return 2; }
    if printf '%s\n' "$screen" | grep -q -- "$TD_BUSY"; then same=0; else same=$((same + 1)); fi
    if [ "$el" -ge "$min" ] && [ "$same" -ge 5 ]; then echo "idle +${el}s"; return 0; fi
    if [ "$el" -ge "$max" ]; then echo "cap +${el}s"; return 1; fi
  done
}
