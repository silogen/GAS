#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo: GitHub App installation token through the credential proxy.
// Row 1 fail-closed: PAT-only and env PEM must exit before listen.
// Catalog dest fetch must succeed. GITHUB_APP_SCOPE_DENY_REMOTE must be a
// second private repo on the same installation, omitted from repository_ids
// (a repo the App is not installed on is the installation boundary, which
// exists with or without repository_ids). Public repos are invalid negatives.
// Invalidation: POST /invalidate-installation-token then fetch again with a
// ticket — 401 on the ticketed hop remints once. Anonymous git 401 must not
// mint. Dest hostname the proxy sees is literal github.com.

import { execFileSync, spawn } from "node:child_process";
import { chmodSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";

import {
  invalidateInstallationTokenHttp,
  issueTicketHttp,
  revokeTicketHttp,
} from "../shared/credential_proxy.js";
import { GITHUB_CREDENTIAL_HANDLE } from "../shared/effect_grant.js";
import { defaultCatalogPath } from "../shared/catalog.js";
import { parseRepositoryId } from "../shared/github_app_token.js";

const STACK = resolve(fileURLToPath(new URL("..", import.meta.url)));

function fail(msg) {
  console.error(`FAIL ${msg}`);
  process.exit(1);
}

function spawnProxy(env) {
  const child = spawn(process.execPath, [join(STACK, "scripts/credential_proxy_server.mjs")], {
    env: { PATH: process.env.PATH, GAS_LAYOUT: "user", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  return new Promise((resolveReady, reject) => {
    let ready = false;
    const chunks = [];
    const errChunks = [];
    const timer = setTimeout(() => {
      if (!ready) {
        child.kill();
        reject(new Error("proxy start timeout"));
      }
    }, 15_000);
    child.stdout.on("data", (c) => {
      chunks.push(c);
      const text = Buffer.concat(chunks).toString("utf8");
      const url = text.match(/PROXY_READY (\S+)/);
      const sock = text.match(/TICKET_SOCK (\S+)/);
      if (url && sock && !ready) {
        ready = true;
        clearTimeout(timer);
        resolveReady({
          url: url[1],
          ticketSock: sock[1],
          child,
          stdout: text,
          stderr: Buffer.concat(errChunks).toString("utf8"),
        });
      }
    });
    child.stderr.on("data", (c) => {
      errChunks.push(c);
      process.stderr.write(c);
    });
    child.on("exit", (code) => {
      if (!ready) {
        clearTimeout(timer);
        resolveReady({
          url: "",
          ticketSock: "",
          child: null,
          code,
          stdout: Buffer.concat(chunks).toString("utf8"),
          stderr: Buffer.concat(errChunks).toString("utf8"),
        });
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

const patOnly = await spawnProxy({ GITHUB_PAT: "ghp_must_not_start" });
if (patOnly.child) {
  patOnly.child.kill();
  fail("PAT-only proxy listened");
}
if (/PROXY_READY/.test(patOnly.stdout)) fail("PAT-only printed PROXY_READY");
if (`${patOnly.stdout}\n${patOnly.stderr}`.includes("ghp_must_not_start")) {
  fail("PAT leaked on fail-closed start");
}
if (!/github_app_config/.test(patOnly.stderr)) fail("fail-closed reason missing");

const pemOnly = await spawnProxy({ GITHUB_APP_PRIVATE_KEY: "pem_must_not_start" });
if (pemOnly.child) {
  pemOnly.child.kill();
  fail("env-PEM proxy listened");
}
if (/PROXY_READY/.test(pemOnly.stdout)) fail("env-PEM printed PROXY_READY");
if (`${pemOnly.stdout}\n${pemOnly.stderr}`.includes("pem_must_not_start")) {
  fail("env PEM leaked on fail-closed start");
}
if (!/github_app_config/.test(pemOnly.stderr)) fail("env-PEM fail-closed reason missing");

const appId = String(process.env.GITHUB_APP_ID || "").trim();
const installationId = String(process.env.GITHUB_APP_INSTALLATION_ID || "").trim();
const pemFile = String(process.env.GITHUB_APP_PRIVATE_KEY_FILE || "").trim();
const destRepo = String(process.env.GITHUB_APP_DEST_REPO || "").trim();
const destId = parseRepositoryId(process.env.GITHUB_APP_DEST_REPOSITORY_ID);
const destRef = String(process.env.GITHUB_APP_DEST_REF || "main").trim();
const denyRemote = String(process.env.GITHUB_APP_SCOPE_DENY_REMOTE || "").trim();
if (!appId || !installationId || !pemFile || !destRepo || destId == null || !denyRemote) {
  console.log("PASS credential-proxy-http fail-closed env-pem-refused");
  console.log(
    "SKIP live hop: need GITHUB_APP_ID, GITHUB_APP_INSTALLATION_ID, GITHUB_APP_PRIVATE_KEY_FILE, GITHUB_APP_DEST_REPO, GITHUB_APP_DEST_REPOSITORY_ID, GITHUB_APP_SCOPE_DENY_REMOTE",
  );
  process.exit(0);
}

const catalog = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
const pub = catalog.rows.find((row) => row.label === "Publish");
if (!pub) fail("catalog Publish row");
pub.egress = [
  {
    audience: "github",
    scopes: ["repo.push"],
    repo: destRepo,
    remote: "origin",
    ref: destRef,
    repository_id: destId,
  },
];
const catalogPath = join(tmpdir(), `gas-app-catalog-${randomUUID()}.json`);
writeFileSync(catalogPath, JSON.stringify(catalog));

const proxy = await spawnProxy({
  GITHUB_APP_ID: appId,
  GITHUB_APP_INSTALLATION_ID: installationId,
  GITHUB_APP_PRIVATE_KEY_FILE: pemFile,
  CATALOG_PATH: catalogPath,
});
if (!proxy.child) fail(`App proxy did not start: ${proxy.stderr}`);
process.on("exit", () => {
  try {
    proxy.child.kill();
    unlinkSync(catalogPath);
  } catch {
    /* already gone */
  }
});

const issued = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE);
if (!issued.ok) fail(`ticket mint ${issued.reason}`);

const destRemote = `https://github.com/${destRepo}.git`;
const github = gitThroughProxy(proxy.url, issued.ticket, destRemote);
const deny = gitThroughProxy(proxy.url, issued.ticket, denyRemote);
const other = gitThroughProxy(proxy.url, issued.ticket, "https://example.com/not-a-repo.git");

const otherText = `${other.stdout}\n${other.stderr}`;
if (!/403/.test(otherText) && other.code === 0) {
  fail(`non-github.com must not succeed through handleProxy: ${otherText}`);
}
if (!/403/.test(otherText)) {
  fail(`non-github.com must 403 on the same /tls/ handler: ${otherText}`);
}

const githubText = `${github.stdout}\n${github.stderr}`;
if (github.code !== 0 || !/refs\//.test(github.stdout)) {
  fail(`catalog dest fetch failed: ${githubText}`);
}

const denyText = `${deny.stdout}\n${deny.stderr}`;
if (deny.code === 0) fail(`scope-deny remote succeeded (use a private non-install repo): ${denyText}`);
if (!/not found|404/i.test(denyText)) {
  fail(`scope-deny expected 404/not found, got: ${denyText}`);
}

const invalidated = await invalidateInstallationTokenHttp(proxy.ticketSock);
if (!invalidated.ok) fail(`invalidate-installation-token ${invalidated.reason}`);
const reminted = gitThroughProxy(proxy.url, issued.ticket, destRemote);
const remintText = `${reminted.stdout}\n${reminted.stderr}`;
if (reminted.code !== 0 || !/refs\//.test(reminted.stdout)) {
  fail(`invalidation remint (standing in for expiry) failed: ${remintText}`);
}

await revokeTicketHttp(proxy.ticketSock, issued.ticket);
proxy.child.kill();
try {
  unlinkSync(catalogPath);
} catch {
  /* gone */
}
console.log("PASS credential-proxy-http fail-closed env-pem-refused catalog-dest 404-scope-deny invalidation-remint");
console.log(`github_exit ${github.code}`);
console.log(`deny_exit ${deny.code}`);
console.log(`remint_exit ${reminted.code}`);
console.log(`other_exit ${other.code}`);
