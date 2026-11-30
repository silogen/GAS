// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The registry hop's only way out: HTTPS GETs to the hosts a catalog
// registry row names. Every redirect is checked again, a response is capped
// in size and time and hashed as it streams, and nothing comes from the
// environment: no proxy, no credentials, no cookies.

import { createHash } from "node:crypto";
import { closeSync, openSync, renameSync, rmSync, writeSync } from "node:fs";

import { refuse } from "./refusal.js";

const ADDRESS = /^\[|^\d+\.\d+\.\d+\.\d+$/;
const baseName = (u) => u.pathname.split("/").filter(Boolean).pop() || u.host;

export function createRegistryFetcher({ hosts, fetchImpl = globalThis.fetch, maxRedirects = 5 }) {
  const named = new Set(hosts.map((h) => String(h).toLowerCase()));

  function check(url) {
    let u;
    try {
      u = new URL(url);
    } catch {
      throw refuse("not_a_url", `not a URL: ${url}`);
    }
    if (u.protocol !== "https:") throw refuse("not_https", `the registry hop fetches over HTTPS only: ${u.origin}`);
    if (u.username || u.password) throw refuse("credentials_in_url", `a URL with credentials in it, for ${u.hostname}`);
    if (ADDRESS.test(u.hostname)) throw refuse("address_not_name", `${u.host} is an address, not a name the catalog gives`);
    if (!named.has(u.host.toLowerCase())) throw refuse("host_not_named", `${u.host} is not a host the catalog names for this registry`);
    return u;
  }

  const failure = (signal, u, e, timeoutMs) =>
    signal.aborted
      ? refuse("timeout", `${u.host} did not answer within ${timeoutMs} ms`)
      : refuse("network", `${u.host}: ${e?.cause?.code || e?.message || e}`);

  /**
   * GET `url`. With `toFile`, the body streams to `<toFile>.part`, which is
   * renamed to `toFile` once it is complete and matches `sha256` (hex) or
   * `sha512` (base64, as npm records it); without, the body is returned.
   * Returns { url, bytes, sha256, sha512, body }.
   */
  async function get(url, { accept = null, maxBytes, timeoutMs, toFile = null, sha256 = null, sha512 = null }) {
    const signal = AbortSignal.timeout(timeoutMs);
    let target = check(url);
    let res;
    for (let redirects = 0; ; redirects++) {
      try {
        res = await fetchImpl(target.href, {
          method: "GET",
          redirect: "manual",
          credentials: "omit",
          signal,
          headers: accept ? { accept } : {},
        });
      } catch (e) {
        throw failure(signal, target, e, timeoutMs);
      }
      if (res.status < 300 || res.status >= 400) break;
      const location = res.headers.get("location");
      await res.body?.cancel().catch(() => {});
      if (!location) throw refuse("http_status", `${target.host} answered ${res.status} with nowhere to go`, { status: res.status });
      if (redirects >= maxRedirects) throw refuse("too_many_redirects", `more than ${maxRedirects} redirects, from ${new URL(url).host}`);
      target = check(new URL(location, target).href);
    }
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      throw refuse("http_status", `${target.host}${target.pathname} answered ${res.status}`, { status: res.status });
    }
    const hash = createHash("sha256");
    const hash512 = createHash("sha512");
    const part = toFile ? `${toFile}.part` : null;
    const fd = part ? openSync(part, "w", 0o600) : null;
    const chunks = [];
    let bytes = 0;
    try {
      for await (const chunk of res.body ?? []) {
        bytes += chunk.length;
        if (bytes > maxBytes) throw refuse("too_large", `${baseName(target)} is larger than ${maxBytes} bytes`);
        hash.update(chunk);
        hash512.update(chunk);
        if (fd === null) chunks.push(chunk);
        else writeSync(fd, chunk);
      }
    } catch (e) {
      if (fd !== null) {
        closeSync(fd);
        rmSync(part, { force: true });
      }
      throw e?.reason ? e : failure(signal, target, e, timeoutMs);
    }
    if (fd !== null) closeSync(fd);
    const got = hash.digest("hex");
    const got512 = hash512.digest("base64");
    if (sha256 && got !== sha256) {
      if (part) rmSync(part, { force: true });
      throw refuse("hash_mismatch", `${baseName(target)}: sha256 ${got}, not the ${sha256} it should have`, { got, expected: sha256 });
    }
    if (sha512 && got512 !== sha512) {
      if (part) rmSync(part, { force: true });
      throw refuse("hash_mismatch", `${baseName(target)}: sha512 ${got512}, not the ${sha512} it should have`, { got: got512, expected: sha512 });
    }
    if (part) renameSync(part, toFile);
    return { url: target.href, bytes, sha256: got, sha512: got512, body: fd === null ? Buffer.concat(chunks) : null };
  }

  return { get, check };
}
