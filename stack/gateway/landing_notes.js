// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What the agent changed that did not reach the developer's checkout, told
// to the model in its next tool result and to the developer's terminal, once
// each, so neither takes an edit for landed that did not.
//
//   skipped(labels, dir)  a sync-back into `dir` and its skipped entries
//                    ("path (why)", the helper's
//                    export.rs): a file GAS never brings out of the session
//                    (.envrc, .mcp.json, an editor's config, a `.git` file), a
//                    link, or a file in the way of a directory. Not what GAS
//                    keeps in the session by design and nobody asks for in the
//                    checkout: virtual environments, node_modules, bytecode,
//                    the internals of `.git`, and the harness's own .claude.
//                    Nor one `dir` has: the agent's edit to a host file GAS
//                    never brings back is not told.
//   offered(files)   the outgoing manifest lists a regular replacement:
//                    retire the old skip, without assuming the pull landed it.
//   kept(conflicts)  a pull's kept files ({ path, reason }, project_door.js
//                    landed): the pull did not apply the agent's change.
//   tell(text)       `text` with what the model has not been told yet.
//   unlanded()       the files no sync-back brought back, for the session door.
//
// At most MAX_NAMED files are named in a session, each with its control
// characters shown as "?" and at most MAX_SHOWN characters of it.

import { lstatSync } from "node:fs";
import { join } from "node:path";

const QUIET_DIRS = new Set([".git", ".claude", "node_modules", "__pycache__"]);
const fold = (name) => name.toUpperCase().toLowerCase();
const MAX_NAMED = 50;
const MAX_SHOWN = 240;

// The sandbox names the files, so a name may hold a newline that would forge a
// line of the note, or an escape sequence for the developer's terminal.
const shown = (text) => {
  const s = String(text).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, "?");
  return s.length > MAX_SHOWN ? `${s.slice(0, MAX_SHOWN)}...` : s;
};

/** A skipped entry GAS keeps in the session by design: nobody is told. */
function quiet(path) {
  // A refused directory is labelled by itself (src/__pycache__), or by a file under it.
  const parts = path.split("/").filter(Boolean).map(fold);
  if (parts.some((p) => QUIET_DIRS.has(p) || p === ".venv" || p.startsWith(".venv-"))) return true;
  const last = parts.at(-1) ?? "";
  return last.endsWith(".pyc") || last.endsWith(".pyo");
}

const WHY = {
  refused: "GAS never brings it out of the session",
  symlink: "it is a link, and GAS brings back regular files only",
  conflict: "a file and a directory of that name were in each other's way",
};

/** "path (why)" → { path, why }, or null for one nobody is told of. */
export function skippedEntry(label) {
  const m = /^([\s\S]*) \(([^()]+)\)$/.exec(String(label ?? ""));
  if (!m) return null;
  const path = m[1].replace(/^\.\//, "");
  if (!path || quiet(path)) return null;
  const kind = m[2].toLowerCase();
  return { path, why: WHY[kind] ?? `GAS did not bring it back (${m[2]})` };
}

const KEPT_WHY = {
  changed_in_checkout: "the developer changed it in their checkout",
  exists_in_checkout: "the developer has their own file there",
  deleted_in_checkout: "the developer deleted it in their checkout",
};

// A sync-back lists every refused file in the sandbox, changed or not, and
// keeps the host's: one the host lease has came from the host.
function onHost(dir, path) {
  try {
    lstatSync(join(dir, path));
    return true;
  } catch {
    return false;
  }
}

export function createLandingNotes() {
  // Keep retired entries as null to preserve the per-session cap. Match
  // exact paths; sanitize only when rendering a model or terminal message.
  const notLanded = new Map();
  const told = new Set();

  function add(path, reason, kind) {
    const why = shown(reason);
    if (notLanded.get(path)?.why === why || (!notLanded.has(path) && notLanded.size >= MAX_NAMED)) return;
    notLanded.set(path, { why, kind });
    told.delete(path);
  }

  return {
    skipped(labels, dir = null) {
      for (const label of Array.isArray(labels) ? labels : []) {
        const e = skippedEntry(label);
        if (e && !(dir && onHost(dir, e.path))) add(e.path, e.why, "skipped");
      }
    },
    offered(files) {
      for (const [path, note] of notLanded) {
        if (note?.kind === "skipped" && Object.hasOwn(files, path)) {
          notLanded.set(path, null);
          told.delete(path);
        }
      }
    },
    kept(conflicts) {
      for (const c of Array.isArray(conflicts) ? conflicts : []) {
        const why = KEPT_WHY[c.reason] ?? `the developer's checkout kept its own (${c.reason})`;
        add(c.path, `${why}, so your change was not applied`, "kept");
      }
    },
    tell(text) {
      const fresh = [...notLanded].filter(([path, note]) => note && !told.has(path));
      if (!fresh.length || typeof text !== "string") return text;
      for (const [path] of fresh) told.add(path);
      const lines = fresh.map(([path, { why }]) => `- ${shown(path)}: ${why}`);
      return `${text}${text && !text.endsWith("\n") ? "\n" : ""}[GAS: not in the developer's checkout; tell them, and do not say these changes landed:\n${lines.join("\n")}]\n`;
    },
    // The developer's terminal already says each kept file (keptLine).
    unlanded() {
      return [...notLanded].filter(([, e]) => e?.kind === "skipped").map(([path, { why }]) => ({ path: shown(path), why }));
    },
  };
}
