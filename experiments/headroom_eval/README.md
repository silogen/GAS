<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Headroom and a repeated-read cache: reference, not for merge

What was tried in [REFM-1309](https://amd.atlassian.net/browse/REFM-1309) to make each model call of a coding agent cheaper under GAS, kept so it can be picked up again. It saved little on coding work, so none of it is proposed for `main`. The bug fixes found on the way went to #291, #292 and #293.

This branch is `main` plus two things:

- **A repeated-read cache** for the gateway's `read` tool (`stack/gateway/tool_plane/read_cache.js`, wired in `stack/gateway/unified_server.js`), off unless `GAS_READ_CACHE` is set.
- **This folder**: scripts and data to measure what [Headroom](https://github.com/headroomlabs-ai/headroom) saves on Claude Code sessions, and whether it keeps what explains a failure.

## The repeated-read cache

A model rarely reads the same range twice, but often reads another range of a file it has read. So the cache works on lines:

- `GAS_READ_CACHE=tokens`: every read runs as always. Lines the model was already sent, with the same text at the same number, are left out of what it gets, as one note per run of them.
- `GAS_READ_CACHE=skip`: a read whose every line the turn's lease already got, with no `write`, `edit` or `run` since, is answered from those lines without running (`axis.toolcall.cached`).
- `GAS_READ_CACHE=both`: `skip`, then `tokens`.

It never reads more than the model asks for, so ingress screening sees the same content as without it. A whole-file read would make DefenseClaw screen content the model never asked for.

Measured on 8 SWE-bench Verified tasks through Claude Code: of 240 `mcp__axis__read` calls, 125 went back to a file already read, but only 13 asked for the same range again. With `both`, it left out 40 lines and skipped 1 read over 4 tasks on host AXIS, and 107 lines and 2 reads in the session microVM.

Before using it further:

- `tokens` assumes the model still holds what it was sent. A harness that drops old tool results (compaction) can lose those lines.
- `skip` assumes only `write`, `edit` and `run` change the workspace. Native file tools (`GAS_NATIVE_FILE_TOOLS=staged`) write through their own path, which the cache doesn't see.
- The tests are `stack/gateway/tool_plane/read_cache.test.js` and the `GAS_READ_CACHE=both` case in `stack/gateway/unified_file_tools.test.js`.

## Measuring Headroom

Run the Python scripts with Headroom's own Python. The results here are from `headroom-ai` 0.45.0.

- `replay.py` replays Claude Code transcripts (`~/.claude/projects/**/*.jsonl`) through `headroom.compress()` offline, as its proxy runs in cache mode, under Claude Code's tool names and under GAS's (`mcp__axis__read`, `mcp__axis__run`, ...). `replay_report.py` sums its output.
- `fidelity.py` sends each log in `corpus/` to Headroom proxies with five settings, as an `mcp__axis__run` result under three command lines, and checks which of the log's needles (`corpus/<log>.needles`, one regex per line for what explains the failure) survive.
- `make_corpus.sh` builds the corpus: failing pytest runs of SWE-bench tasks and failing container builds. The committed corpus is what the results used.
- `probe_log.py` sends one log to a running proxy.

What the results show (`results/`):

- `replay-summary.txt`: on 126 real Claude Code sessions, cache mode saves 2.0% of message tokens under Claude Code's tool names and 1.4% under GAS's. Bash output is the only real target. Headroom passes `Read`, `Grep` and `Glob` byte-exact by design, and matches tools by the last part of the name, so `mcp__axis__read` is excluded too. Its Bash handling keys on the name `Bash`, and MCP results under 4,000 characters pass verbatim.
- `replay-mcp2000-summary.txt`: the same with `HEADROOM_MCP_RESULT_MIN_CHARS=2000`, 1.6% under GAS's names.
- `fidelity.json`: across 11 failing logs, 5 settings and 3 commands each, Headroom kept every needle. It marks failing output `protected:error_output` and mostly leaves it alone. So it also saves almost nothing there: only one log, in token mode, compressed by more than 5%. It picks its compressor from the command text, and that log compressed 20% under `pytest -v` and 0% under `python -m pytest -v` or `make test`.

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
