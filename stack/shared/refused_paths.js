// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Paths GAS never syncs, the same rule as the sandbox's (sandbox-protocol's
// paths.rs; both are tested against refused_paths.vectors.json): files that
// make host tools execute code. Everything in a `.git` directory but
// objects, refs, logs, the index and HEAD-like files (so no hooks, config,
// `commondir` or modules), a `.git` file (a `gitdir:` redirect), direnv,
// agent or editor configs that start commands, the registry hop's virtual
// environments (`.venv`, `.venv-*`), whose `.pth` files an editor would run,
// `node_modules` directories, whose code host `node`, `npm test` and editors
// run, and Python bytecode (`__pycache__`, `*.pyc`, `*.pyo`): host Python runs an
// unchecked hash-based `.pyc` in place of the source beside it, and a lone
// `mod.pyc` where no `mod.py` is. The gateway refuses a native write to one at
// the hold, so it never appears in the view announced.

const GIT_DATA = ["HEAD", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "COMMIT_EDITMSG", "description", "index", "packed-refs", "objects", "refs", "logs"];
const TOOL_CONFIG_DIRS = [".claude", ".cursor", ".codex", ".gemini", ".devcontainer", ".vscode", ".idea"];

// A case-insensitive workspace opens `.VSCODE` as `.vscode`; a casefolded one
// also opens a Kelvin sign as `k` and a long s as `s`. Upper- then
// lowercasing folds all three.
const fold = (name) => name.toUpperCase().toLowerCase();
const FOLDED_GIT_DATA = new Set(GIT_DATA.map(fold));

/** `path` relative to a lease, `/`-separated. */
export function isRefusedPath(path) {
  const parts = String(path)
    .split("/")
    .filter((part) => part && part !== "." && part !== "..")
    .map(fold);
  const last = parts.at(-1);
  if (
    last &&
    ([".envrc", ".mcp.json", ".mise.toml"].includes(last) ||
      [".code-workspace", ".run.xml", ".pyc", ".pyo"].some((suffix) => last.endsWith(suffix)))
  ) {
    return true;
  }
  if (parts.some((part) => TOOL_CONFIG_DIRS.includes(part) || part === ".venv" || part.startsWith(".venv-") || part === "node_modules" || part === "__pycache__")) return true;
  return parts.some((part, i) => part === ".git" && i + 1 < parts.length && !FOLDED_GIT_DATA.has(parts[i + 1]));
}

/** A regular file named `.git` is a `gitdir:` redirect to a directory the
 *  sandbox chose. */
export function isRefusedFile(path) {
  const name = String(path).split("/").filter(Boolean).at(-1) ?? "";
  return fold(name) === ".git";
}
