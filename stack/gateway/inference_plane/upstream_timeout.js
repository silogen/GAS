// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Upstream idle timeout for the inference plane.
//
// Node's built-in fetch (undici) aborts an upstream that sends no bytes for
// 300 s (headersTimeout / bodyTimeout). A CPU-only local model (e.g. Lemonade in
// WSL2, where there is no GPU backend) can spend longer than that on prompt
// prefill before the first SSE byte, so the proxy would drop the request and the
// agent would retry it from scratch forever.
//
//   UPSTREAM_TIMEOUT_MS   unset: keep Node's default; N: both timeouts = N ms;
//                         0: no limit. Needs the optional `undici` dependency
//                         (same major as Node's bundled copy).

export async function applyUpstreamTimeout(env = process.env, log = (m) => process.stderr.write(`${m}\n`)) {
  const raw = env.UPSTREAM_TIMEOUT_MS;
  if (raw == null || String(raw).trim() === "") return null;
  const ms = Number(raw);
  if (!Number.isInteger(ms) || ms < 0) {
    log(`[inference] UPSTREAM_TIMEOUT_MS=${raw} is not a non-negative integer; keeping the default`);
    return null;
  }
  let undici;
  try {
    undici = await import("undici");
  } catch {
    log("[inference] UPSTREAM_TIMEOUT_MS is set but the optional 'undici' package is missing; keeping the default");
    return null;
  }
  undici.setGlobalDispatcher(new undici.Agent({ headersTimeout: ms, bodyTimeout: ms }));
  return ms;
}
