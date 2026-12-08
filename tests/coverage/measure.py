# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Run unit tests and calculate coverage from each tool's fresh reports."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path


# Files that are not product code (see "Exclusions" in README.md); the JavaScript
# runner reads the same list.
EXCLUDED = json.loads(Path(__file__).with_name("exclusions.json").read_text())["files"]


def run(command, cwd, log, **env):
    with log.open("w") as stream:
        result = subprocess.run(command, cwd=cwd, env={**os.environ, **env}, stdout=stream, stderr=subprocess.STDOUT)
    return result.returncode


def rust_lcov(report, workspace):
    members = tomllib.loads((workspace / "Cargo.toml").read_text())["workspace"]["members"]
    areas = {Path(path).name: {"lines": [0, 0], "branches": [0, 0]} for path in members}
    for record in report.read_text().split("end_of_record"):
        fields = dict(line.split(":", 1) for line in record.splitlines() if ":" in line)
        if "SF" not in fields:
            continue
        path = (workspace / fields["SF"]).resolve()
        if not path.is_relative_to(workspace):
            continue
        parts = path.relative_to(workspace).parts
        if len(parts) < 4 or parts[0] != "crates" or parts[2] != "src" or path.suffix != ".rs":
            continue
        if (Path("stack/isolation_sandbox") / path.relative_to(workspace)).as_posix() in EXCLUDED:
            continue
        for metric, keys in [("lines", ("LH", "LF")), ("branches", ("BRH", "BRF"))]:
            areas[parts[1]][metric] = [n + int(fields.get(k, 0)) for n, k in zip(areas[parts[1]][metric], keys)]
    if any(not m["lines"][1] for m in areas.values()) or not any(m["branches"][1] for m in areas.values()):
        raise ValueError(f"{report}: missing crate lines or no Rust branch instrumentation")
    return areas


def rust(checkout, out, toolchain):
    mirror = out / "rust-source"
    relative = Path("stack/isolation_sandbox")
    workspace = mirror / relative
    shutil.copytree(checkout / relative, workspace, ignore=shutil.ignore_patterns("target", "node_modules", "artifacts"))
    fixtures = ["stack/shared/refused_paths.vectors.json", "experiments/windows_native/ovmm/guest/testdata/term_filter_golden.txt"]
    fixtures.extend(f"stack/platforms/halo/axis-policy-{stem}.{ext}" for stem in ("readonly", "execlocal") for ext in ("yaml", "digest"))
    for name in fixtures:
        (mirror / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(checkout / name, mirror / name)
    for source in workspace.glob("crates/*/src/**/*.rs"):
        text = source.read_text()
        pattern = r"^( *)#\[cfg\(test\)\]\n(?=(?: *#\[[^\n]*\]\n)* *(?:mod\s|(?:async )?fn\s))"
        # Exclude inline test items in the scratch build, without changing the checkout.
        updated = re.sub(pattern, r"\g<0>\1#[coverage(off)]\n", text, flags=re.MULTILINE)
        if updated != text:
            source.write_text(updated)
    env = dict(CARGO_TARGET_DIR=str(out / "rust-target"), RUSTUP_AUTO_INSTALL="0", RUSTC_BOOTSTRAP="1",
               RUSTFLAGS="-Zcrate-attr=feature(coverage_attribute)", GAS_REQUIRE_USERNS="1")
    command = ["cargo", f"+{toolchain}", "llvm-cov"]
    code = run([*command, "--workspace", "--locked", "--offline", "--branch", "--no-fail-fast", "--no-report"],
               workspace, out / "rust-tests.log", **env)
    report = out / "rust.lcov"
    export = run([*command, "report", "--lcov", "--output-path", str(report)], workspace, out / "rust-export.log", **env)
    if export:
        raise RuntimeError(f"LLVM coverage export failed; see {out / 'rust-export.log'}")
    return rust_lcov(report, workspace), [{"suite": "rust", "exit": code}]


def python(checkout, out):
    report = out / "python.json"
    code = run([sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "tests",
                "--cov=logdates", "--cov-branch", f"--cov-report=json:{report}"],
               checkout / "stack/demos/github_push/logdates", out / "python-tests.log",
               COVERAGE_FILE=str(out / ".coverage"), PYTHONDONTWRITEBYTECODE="1")
    data = json.loads(report.read_text())
    counts = data["totals"]
    if not data["meta"]["branch_coverage"] or not counts["num_statements"]:
        raise ValueError(f"{report}: missing Python line or branch coverage")
    return {"logdates": {"lines": [counts["covered_lines"], counts["num_statements"]],
                         "branches": [counts["covered_branches"], counts["num_branches"]]}}, [{"suite": "python", "exit": code}]


def javascript(checkout, out, tools):
    runner = Path(__file__).with_name("measure-js.mjs").resolve()
    if run(["node", str(runner), str(checkout), str(tools), str(out)], checkout, out / "node-tests.log"):
        raise RuntimeError(f"Node coverage collection failed; see {out / 'node-tests.log'}")
    data = json.loads((out / "node.json").read_text())
    return data["areas"], data["statuses"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--istanbul", type=Path, required=True, help="directory containing the Istanbul installation")
    parser.add_argument("--rust-toolchain", default="stable")
    args = parser.parse_args()
    checkout = args.checkout.resolve(strict=True)
    artifacts = checkout / "artifacts"
    artifacts.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="unit-coverage-", dir=artifacts))
    print(f"Coverage artifacts: {out}", flush=True)
    areas, statuses = {}, []
    for measure, options in [(javascript, [args.istanbul.resolve()]), (rust, [args.rust_toolchain]), (python, [])]:
        rows, results = measure(checkout, out, *options)
        areas.update(rows)
        statuses.extend(results)
    for name, row in sorted(areas.items()):
        lines, branches = row["lines"], row["branches"]
        hit, total = lines[0] + branches[0], lines[1] + branches[1]
        if not total or any(not 0 <= a <= b for a, b in (lines, branches)):
            raise ValueError(f"{name}: invalid counts {row}")
        percent = row["combined_percent"] = 100 * hit / total
        print(f"{name:32} lines {lines[0]}/{lines[1]}, branches {branches[0]}/{branches[1]}: {percent:.2f}%")
    for name in sorted(EXCLUDED):
        print(f"excluded: {name}" + ("" if (checkout / name).is_file() else " (not in this checkout)"))
    for status in statuses:
        print(f"{status['suite']}: test exit {status['exit']}" + (f" ({status['signal']})" if status.get("signal") else ""))
    (out / "coverage.json").write_text(json.dumps({"checkout": str(checkout), "areas": areas, "tests": statuses}, indent=2) + "\n")
    return int(any(status["exit"] != 0 for status in statuses))


if __name__ == "__main__":
    sys.exit(main())
