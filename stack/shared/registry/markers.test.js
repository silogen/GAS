// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { evaluateMarker, guestEnvironment } from "./markers.js";

const env = guestEnvironment({ version: [3, 12, 3], machine: "x86_64" });

test("markers, for the session sandbox's CPython 3.12 on Linux", () => {
  assert.equal(evaluateMarker('python_version < "3.11"', env), false);
  assert.equal(evaluateMarker('python_version >= "3.8"', env), true);
  assert.equal(evaluateMarker('python_full_version >= "3.12.1" and sys_platform == "linux"', env), true);
  assert.equal(evaluateMarker('sys_platform == "win32" or platform_machine == "x86_64"', env), true);
  assert.equal(evaluateMarker('(os_name == "nt" or os_name == "posix") and implementation_name == "cpython"', env), true);
  assert.equal(evaluateMarker('platform_system != "Windows"', env), true);
  assert.equal(evaluateMarker('"linux" in sys_platform', env), true);
  assert.equal(evaluateMarker('platform_python_implementation == "PyPy"', env), false);
  assert.equal(evaluateMarker('os.name == "posix"', env), true, "the old dotted names");
  assert.equal(evaluateMarker('"3.13" > python_version', env), true, "the variable may be on the right");
  assert.equal(evaluateMarker("", env), true);
});

test("extra holds only for the extras asked for", () => {
  assert.equal(evaluateMarker('extra == "socks"', env), false);
  assert.equal(evaluateMarker('extra == "socks"', env, { extras: ["Socks"] }), true);
  assert.equal(evaluateMarker('python_version >= "3" and extra != "tests"', env), true);
});

test("markers that do not parse are refused", () => {
  for (const m of ['python_version >> "3"', 'unknown_var == "x"', 'python_version == "3.12" and', 'python_version == "3.12")', "os_name == posix", 'extra < "a"']) {
    assert.throws(() => evaluateMarker(m, env), undefined, m);
  }
});
