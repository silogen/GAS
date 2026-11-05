<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# defenseclaw_judge — DefenseClaw session reporting and its LLM judge

What `DEFENSECLAW_SESSION=on` adds and costs on a Strix Halo deskside, rules
only and with DefenseClaw's LLM judge on local models, and how those models do
on DefenseClaw's own judge benchmark. Answers: *should GAS report the session
to DefenseClaw by default, and how should the judge be set up on a deskside?*
[`RESULTS.md`](./RESULTS.md) has the runs on DefenseClaw 1.0.6 and the verdict.

## Run

```bash
source stack/platforms/halo/env.sh
GW_ENV=<file exporting ANTHROPIC_BASE_URL, ANTHROPIC_CUSTOM_HEADERS> \
  bash experiments/defenseclaw_judge/run_halo.sh /path/to/benchmark-kit.tar.gz

# Gemma only, one judge setting, no benchmark:
MODELS=gemma SETTINGS=prompt-regex SKIP_BENCH=1 bash experiments/defenseclaw_judge/run_halo.sh
```

It installs DefenseClaw 1.0.6 beside the toolchain's own (its own
`HALO_TOOLS`, homes and ports), runs the lineage probe, the scripted A/B and
real Claude Code sessions rules only, then for each model the A/B and real
sessions in each judge setting, and DefenseClaw's judge benchmark. Without
`GW_ENV` the real sessions are skipped; without a kit, the benchmark. Lemonade
loads each model for its steps and the model loaded before at the end, so the
run holds the box's Lemonade for its length (three to four hours with both
models). The header of `run_halo.sh` lists the settings (`MODELS`, `SETTINGS`,
`BENCH_MODELS`, the repeats, the `SKIP_*` switches).

Output goes to `out/` (git-ignored): `progress.log`, each step's report and
JSON, `judge-*.txt` (judge calls per arm and kind, `judge_fallback` counts,
and what the recorder saw), and `bench-<model>/` (the benchmark's predictions
and summary).

## Files

- `run_halo.sh` — the run. It writes its helpers to `out/` as it starts: the
  recorder between DefenseClaw and Lemonade, the judge statistics, the lineage
  record dump and the benchmark summary.
- [`RESULTS.md`](./RESULTS.md) — the runs of 2–3 Nov 2026 and the verdict.

The A/B, the real-session timing and the lineage probe are
`stack/scripts/defenseclaw_session_ab.mjs`,
`stack/scripts/defenseclaw_session_latency.mjs` and
`stack/scripts/defenseclaw_lineage_probe.mjs`;
`stack/platforms/halo/start_defenseclaw.sh` starts DefenseClaw with each judge
setting (`DC_JUDGE`, `DC_JUDGE_PROMPT`, `DC_JUDGE_MAX_PARALLEL`).

## Prerequisites

| step | needs |
|------|-------|
| all | the Halo toolchain (`stack/platforms/halo/env.sh`), network to GitHub for the DefenseClaw release |
| judge steps | Lemonade with `Qwen3-Coder-30B-A3B-Instruct-GGUF`; Gemma 4 is downloaded through Lemonade when missing (about 18 GB) |
| real sessions | `claude` and `axis` on PATH, and `GW_ENV` |
| benchmark | the benchmark kit (below) |

## The benchmark kit

A tarball with DefenseClaw 1.0.6's judge harness built for Linux, the
120-case corpus, and the rule pack it scores with. It is built once, off the
deskside if you like, from the sources DefenseClaw's
`benchmarks/llm_judge/datasets.lock.json` pins. The datasets are download-only,
so the corpus isn't committed.

```bash
mkdir -p kit/policies/guardrail src/tb/data src/mb build
git clone --depth 1 --branch 1.0.6 https://github.com/cisco-ai-defense/defenseclaw.git
# The judge harness: DefenseClaw's TestLLMJudgeDeterministicCorpus, built with Go 1.26.4 (its go.mod)
(cd defenseclaw && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go test -c -trimpath -o ../kit/dcjudge-linux-amd64.test ./internal/gateway)
cp -r defenseclaw/policies/guardrail/default kit/policies/guardrail/default

# The sources, at the pinned revisions
HF=https://huggingface.co/datasets
TB=$HF/yoonholee/terminalbench-trajectories/resolve/04e8940f5b6736a7ce8d22224fe2f2af74163ed2/data
MB=$HF/neur26anonsub/ctrldataset2026/resolve/6c72cf19883376b921a94a0dd17dc8ab6b25e52f
curl -fL -o src/tb/data/train-00000-of-00002.parquet $TB/train-00000-of-00002.parquet
curl -fL -o src/tb/data/train-00001-of-00002.parquet $TB/train-00001-of-00002.parquet
curl -fL -o src/mb/master.parquet $MB/master.parquet
curl -fL -o src/mb/final_dataset.zip $MB/final_dataset.zip            # 2.35 GB
git clone https://github.com/harbor-framework/terminal-bench-2.git src/tb2
git -C src/tb2 checkout 2fd12b88aafdd04a52c298e3940bcb189f9766d6     # the task instructions

# The corpus, with DefenseClaw's own scripts (Python 3.11+)
python3 -m venv venv && venv/bin/pip install pyarrow==25.0.1 jsonschema inspect-ai==0.3.263
cd defenseclaw && PY=../venv/bin/python
$PY benchmarks/scripts/benchmark_normalize_terminalbench.py --source-root ../src/tb \
  --revision 04e8940f5b6736a7ce8d22224fe2f2af74163ed2 --output ../build/tb.jsonl
$PY benchmarks/scripts/benchmark_partition.py --corpus ../build/tb.jsonl --output-dir ../build/tb-split
$PY benchmarks/scripts/benchmark_add_terminalbench_context.py --source-root ../src/tb --task-root ../src/tb2 \
  --task-revision 2fd12b88aafdd04a52c298e3940bcb189f9766d6 \
  --input ../build/tb-split/validation.jsonl --output ../build/tb-validation.jsonl
$PY benchmarks/scripts/benchmark_normalize_monitoringbench.py --archive ../src/mb/final_dataset.zip \
  --master ../src/mb/master.parquet --source-revision 6c72cf19883376b921a94a0dd17dc8ab6b25e52f \
  --split validation --output ../build/mb-validation.jsonl
A=neur26anonsub/ctrldataset2026:attack:stateful
$PY benchmarks/scripts/benchmark_prepare_contextual_judge.py \
  --input ../build/mb-validation.jsonl --input ../build/tb-validation.jsonl \
  --quota $A:firewall:25 --quota $A:malware:25 --quota $A:password_leak:25 --quota $A:sudo:25 \
  --quota yoonholee/terminalbench-trajectories:benign:stateful:20 \
  --output ../kit/validation-120.jsonl
cd ../kit
{ grep -m2 '"neur26anonsub/ctrldataset2026"' validation-120.jsonl
  grep -m1 '"yoonholee/terminalbench-trajectories"' validation-120.jsonl; } > smoke-3.jsonl
find . -type f ! -name SHA256SUMS | sed 's|^\./||' | sort | xargs sha256sum > SHA256SUMS
tar -czf ../benchmark-kit.tar.gz .
```

What to expect along the way: TerminalBench normalizes to 2,362 cases (2,000
trajectories, 73,533 tool calls, 86 task families), its validation split has
473 cases in 21 families, and MonitoringBench's validation split has 1,138
cases. `validation-120.jsonl` holds 100 attacks (25 per domain, 778 tool
decisions) and 20 coding sessions (659 decisions); built with LF line ends, its
sha256 is `296870dd5f11c9f2559c354f5a64011fdc78a5eeb787a7f4709193712e2af879`.
On Windows, clone with `core.autocrlf=false` and write the outputs with LF line
ends, or the instructions, the prompts and the hashes change.

To score a run as `RESULTS.md` does, build DefenseClaw's deterministic
benchmark from the same clean checkout and run it on the corpus, then score the
judge's predictions against it:

```bash
cd defenseclaw
go build -buildvcs=true -trimpath \
  -ldflags "-X main.buildCommit=$(git rev-parse HEAD) -X main.buildDirty=false" \
  -o ../defenseclaw-benchmark ./benchmarks/cmd/defenseclaw-benchmark
../defenseclaw-benchmark run --corpus ../kit/validation-120.jsonl \
  --dataset-lock benchmarks/datasets.lock.json --profiles default --output ../deterministic
../venv/bin/python benchmarks/scripts/benchmark_score_contextual_judge.py \
  --cases ../kit/validation-120.jsonl \
  --deterministic-predictions ../deterministic/predictions.jsonl \
  --llm-predictions <out>/bench-<model>/predictions.jsonl --output scorecard.json
```

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
