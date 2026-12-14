// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A work's top-level .gitignore, as the staging reads it (shared/turn_staging.js):
// blank lines and # comments, ! to take a path back, a trailing / for
// directories only, a leading or inner / to anchor at the work's root, and
// *, ?, ** and [...] as git has them. As in git, the last rule that matches
// decides, nothing inside an ignored directory is taken back, and a path the
// work already holds is never ignored. Nested .gitignore files and
// .git/info/exclude are not read.

/** Rules from a .gitignore's text. */
export function parseGitignore(text) {
  const rules = [];
  for (const raw of String(text ?? "").split(/\r?\n/)) {
    let line = raw.replace(/(?<!\\)\s+$/, "");
    if (!line || line.startsWith("#")) continue;
    let negate = false;
    if (line.startsWith("!")) {
      negate = true;
      line = line.slice(1);
    } else if (line.startsWith("\\!") || line.startsWith("\\#")) {
      line = line.slice(1);
    }
    let dirOnly = false;
    if (line.endsWith("/")) {
      dirOnly = true;
      line = line.replace(/\/+$/, "");
    }
    if (!line) continue;
    const anchored = line.includes("/");
    if (line.startsWith("/")) line = line.slice(1);
    const body = globToRegex(line);
    if (body === null) continue;
    rules.push({ negate, dirOnly, re: new RegExp(anchored ? `^${body}$` : `^(?:.*/)?${body}$`) });
  }
  return rules;
}

function globToRegex(glob) {
  let out = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        const atStart = i === 0 || glob[i - 1] === "/";
        const atEnd = i + 2 === glob.length || glob[i + 2] === "/";
        if (atStart && atEnd) {
          if (i + 2 === glob.length) out += ".*";
          else {
            out += "(?:.*/)?";
            i += 1;
          }
          i += 1;
          continue;
        }
        i += 1;
      }
      out += "[^/]*";
    } else if (c === "?") {
      out += "[^/]";
    } else if (c === "[") {
      const end = glob.indexOf("]", i + 2);
      if (end < 0) return null;
      let cls = glob.slice(i + 1, end);
      if (cls.startsWith("!")) cls = `^${cls.slice(1)}`;
      out += `[${cls.replace(/\\/g, "\\\\")}]`;
      i = end;
    } else if (c === "\\" && i + 1 < glob.length) {
      out += escapeRe(glob[++i]);
    } else {
      out += escapeRe(c);
    }
  }
  return out;
}

const escapeRe = (c) => c.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

/**
 * What `rules` ignore, never a path in `held` (the work's files, by relative
 * path) or a directory above one.
 * @returns {{ ignores(rel: string, isDir?: boolean): boolean }}
 */
export function ignoreMatcher(rules, held = []) {
  const keep = new Set();
  for (const rel of held) {
    keep.add(rel);
    for (let i = rel.indexOf("/"); i >= 0; i = rel.indexOf("/", i + 1)) keep.add(rel.slice(0, i));
  }
  const hit = (path, isDir) => {
    let out = false;
    for (const r of rules) if ((!r.dirOnly || isDir) && r.re.test(path)) out = !r.negate;
    return out;
  };
  return {
    ignores(rel, isDir = false) {
      if (!rules.length || keep.has(rel)) return false;
      const parts = rel.split("/");
      for (let i = 1; i < parts.length; i++) {
        const dir = parts.slice(0, i).join("/");
        if (hit(dir, true)) return true;
      }
      return hit(rel, isDir);
    },
  };
}
