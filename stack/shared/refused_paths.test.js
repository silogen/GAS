// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { isRefusedFile, isRefusedPath } from "./refused_paths.js";

const vectors = JSON.parse(readFileSync(new URL("./refused_paths.vectors.json", import.meta.url), "utf8"));

test("the paths GAS never syncs are the sandbox's: the shared vectors", () => {
  for (const path of vectors.refused) assert.equal(isRefusedPath(path), true, path);
  for (const path of vectors.allowed) assert.equal(isRefusedPath(path), false, path);
});

test("a .git file is a gitdir redirect, a .git directory's data is not refused", () => {
  assert.equal(isRefusedFile("sub/.git"), true);
  assert.equal(isRefusedFile("sub/.GIT"), true);
  assert.equal(isRefusedFile("sub/.gitignore"), false);
  assert.equal(isRefusedPath(".git"), false, "the directory itself, as the sandbox walks into it");
});
