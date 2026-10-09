#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo: git HTTPS through the credential proxy. The dest hostname the proxy
// sees is literal github.com (insteadOf /tls/github.com). No host allowlist.
// Negative host uses the same git -c argv. Do not use bare --force-with-lease.

import { execFileSync, spawn } from "node:child_process";
import { chmodSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";

import { issueTicketHttp, revokeTicketHttp } from "../shared/credential_proxy.js";
import { GITHUB_CREDENTIAL_HANDLE } from "../shared/effect_grant.js";

const STACK = resolve(fileURLToPath(new URL("..", import.meta.url)));

function fail(msg) {
  console.error(`FAIL ${msg}`);
  process.exit(1);
}

function startProxy(secret) {
  const child = spawn(process.execPath, [join(STACK, "scripts/credential_proxy_server.mjs")], {
    env: { PATH: process.env.PATH, GITHUB_PAT: secret },
    stdio: ["ignore", "pipe", "pipe"],
  });
  return new Promise((resolveReady, reject) => {
    let ready = false;
    const timer = setTimeout(() => {
      if (!ready) {
        child.kill();
        reject(new Error("proxy start timeout"));
      }
    }, 10_000);
    const chunks = [];
    child.stdout.on("data", (c) => {
      chunks.push(c);
      const text = Buffer.concat(chunks).toString("utf8");
      const url = text.match(/PROXY_READY (\S+)/);
      const sock = text.match(/TICKET_SOCK (\S+)/);
      if (url && sock && !ready) {
        ready = true;
        clearTimeout(timer);
        resolveReady({ url: url[1], ticketSock: sock[1], child });
      }
    });
    child.stderr.on("data", (c) => process.stderr.write(c));
    child.on("exit", (code) => {
      if (!ready) {
        clearTimeout(timer);
        reject(new Error(`proxy exit ${code}`));
      }
    });
  });
}

function gitThroughProxy(proxyUrl, ticket, remote) {
  const askpass = join(tmpdir(), `gas-askpass-${randomUUID()}`);
  writeFileSync(askpass, "#!/bin/sh\nprintf '%s' \"$EGRESS_ASKPASS_TOKEN\"\n", { mode: 0o700 });
  try {
    chmodSync(askpass, 0o700);
  } catch {
    /* Windows */
  }
  const url = String(proxyUrl).replace(/\/$/, "");
  try {
    const stdout = execFileSync(
      "git",
      [
        "-c",
        "credential.helper=",
        "-c",
        "http.proxy=",
        "-c",
        "https.proxy=",
        "-c",
        `url.${url}/tls/.insteadOf=https://`,
        "ls-remote",
        remote,
      ],
      {
        encoding: "utf8",
        timeout: 60_000,
        env: {
          PATH: process.env.PATH,
          GIT_TERMINAL_PROMPT: "0",
          GIT_ASKPASS: askpass,
          EGRESS_ASKPASS_TOKEN: ticket,
        },
      },
    );
    return { code: 0, stdout: stdout || "", stderr: "" };
  } catch (err) {
    return {
      code: typeof err.status === "number" ? err.status : 1,
      stdout: String(err.stdout || ""),
      stderr: String(err.stderr || err.message || ""),
    };
  } finally {
    try {
      unlinkSync(askpass);
    } catch {
      /* gone */
    }
  }
}

const PROXY_SECRET = "proxy-only-pat";
const proxy = await startProxy(PROXY_SECRET);
process.on("exit", () => {
  try {
    proxy.child.kill();
  } catch {
    /* already gone */
  }
});

const issued = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE);
if (!issued.ok) fail(`ticket mint ${issued.reason}`);

const github = gitThroughProxy(proxy.url, issued.ticket, "https://github.com/octocat/Hello-World.git");
const other = gitThroughProxy(proxy.url, issued.ticket, "https://example.com/not-a-repo.git");
await revokeTicketHttp(proxy.ticketSock, issued.ticket);

const otherText = `${other.stdout}\n${other.stderr}`;
if (!/403/.test(otherText) && other.code === 0) {
  fail(`non-github.com must not succeed through handleProxy: ${otherText}`);
}
if (!/403/.test(otherText)) {
  fail(`non-github.com must 403 on the same /tls/ handler: ${otherText}`);
}

const githubText = `${github.stdout}\n${github.stderr}`;
if (/error: 403/.test(githubText) && github.code !== 0 && !/github\.com/.test(githubText)) {
  fail(`github.com hop looked like the host refuse: ${githubText}`);
}
if (github.code === 0) {
  if (!/refs\//.test(github.stdout)) fail(`github.com ls-remote empty: ${github.stdout}`);
} else if (!/401|auth|unable to access|Could not resolve|failed/i.test(githubText)) {
  fail(`github.com hop did not leave the proxy: ${githubText}`);
}

proxy.child.kill();
console.log("PASS credential-proxy-http github.com-forward example.com-403");
console.log(`github_exit ${github.code}`);
console.log(`other_exit ${other.code}`);
