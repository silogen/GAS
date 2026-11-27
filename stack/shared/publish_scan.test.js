// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  MAX_FINDINGS,
  PUBLISH_SCAN_VERSION,
  SCAN_RULE,
  describeFindings,
  isSecretFile,
  scanFile,
  scanPublish,
} from "./publish_scan.js";

// Assembled at run time, so no literal in this file has a credential's shape
// for the repository's secret scanning to flag.
const cat = (...parts) => parts.join("");
const FAKE = {
  aws_access_key: cat("AK", "IA", "Z7Q2X9L4", "M3N8P6R1"),
  github_token: cat("gh", "p_", "A1b2C3d4E5f6G7h8I9j0", "K1l2M3n4O5p6Q7r8"),
  github_pat: cat("github", "_pat_", "11ABCDEFG0abcdefghij", "klmnopqrstuv"),
  anthropic_key: cat("sk-", "ant-", "api03-Zx9Yw8Vu7Ts6", "Rq5Po4Nm3Lk2"),
  openai_key: cat("sk-", "Ab12Cd34Ef56Gh78", "Ij90Kl12Mn34Op56"),
  slack_token: cat("xo", "xb-", "1234567890-", "abcdefghijKLMN"),
};
const RANDOM = cat("q8Zt3Lm9", "Xv2Rw7Nb", "5Kc1Hd4");
const PEM = (kind) => cat("-----BEGIN ", kind, " KEY-----");

const at = (findings) => findings.map(({ rule, line }) => `${rule}@${line}`);

test("each provider key shape is found on its line", () => {
  for (const [rule, value] of Object.entries(FAKE)) {
    const found = scanFile("src/config.js", `// settings\nconst x = "${value}";\n`);
    assert.deepEqual(found, [{ rule, path: "src/config.js", line: 2 }], rule);
  }
  const asia = cat("AS", "IA", "Z7Q2X9L4", "M3N8P6R1");
  assert.deepEqual(scanFile("src/config.js", `// settings\n${asia}\n`), [
    { rule: "aws_access_key", path: "src/config.js", line: 2 },
  ]);
});

test("an AWS secret access key is found after its name, however the name and separator are written", () => {
  const secret = cat("q8Zt3Lm9", "Xv2R/7Nb", "5Kc1Hd4P", "aB3cD6eF", "9Gh2Jk8L");
  const found = [
    `aws_secret_access_key ${secret}`,
    `aws_secret_access_key${secret}`,
    `AWS_SECRET_ACCESS_KEY${secret}`,
    `aws_secret_access_key = ${secret}`,
    `AWS_SECRET_ACCESS_KEY=${secret}`,
    `  secret_access_key: ${secret}`,
    `TF_VAR_aws_secret_access_key=${secret}`,
    `PROD_AWS_SECRET_ACCESS_KEY ${secret}`,
    `--aws-secret-access-key ${secret}`,
    `"SecretAccessKey": "${secret}",`,
    `<SecretAccessKey>${secret}</SecretAccessKey>`,
  ];
  for (const line of found) {
    const rules = scanFile("notes.txt", `# keys\n${line}\n`).map((f) => `${f.rule}@${f.line}`);
    assert.ok(rules.includes("aws_secret_access_key@2"), line);
  }
  const notFound = [
    secret,
    `aws_secret_access_key = ${secret}${secret}`,
    `aws_secret_access_key${secret}${secret}`,
    // An identifier that goes on in letters after the name is not a key.
    cat("getSecretAccessKey", "FromTheEnvironmentOrTheSharedProfileName"),
    "AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}",
    `aws_secret_access_key = os.environ["AWS_SECRET_ACCESS_KEY"]`,
    // No "access", and a name and value on different lines, are not this shape.
    `AWS_SECRET_KEY ${secret}`,
    `aws_secret_access_key\n${secret}`,
  ];
  for (const line of notFound) {
    assert.ok(!scanFile("notes.txt", `${line}\n`).some((f) => f.rule === "aws_secret_access_key"), line);
  }
});

test("a secret-access-key name followed by a long run of spaces does not stall the scan", () => {
  const spaces = " ".repeat(50_000);
  const secret = cat("q8Zt3Lm9", "Xv2R/7Nb", "5Kc1Hd4P", "aB3cD6eF", "9Gh2Jk8L");
  // A pattern that backtracks takes seconds here and a linear one a few ms: the
  // fastest of up to three runs is timed, so a pause of the host's is not.
  let elapsed = Infinity;
  for (let run = 0; run < 3 && elapsed >= 100; run++) {
    const started = performance.now();
    const bare = scanFile("notes.txt", `aws_secret_access_key${spaces}\n`);
    const held = scanFile("notes.txt", `aws_secret_access_key${spaces}${secret}\n`);
    elapsed = Math.min(elapsed, performance.now() - started);
    assert.ok(!bare.some((f) => f.rule === "aws_secret_access_key"));
    assert.ok(held.some((f) => f.rule === "aws_secret_access_key"));
  }
  assert.ok(elapsed < 100, `scan took ${elapsed.toFixed(1)} ms`);
});

test("private keys are found; public keys and certificates are not", () => {
  for (const kind of ["RSA PRIVATE", "OPENSSH PRIVATE", "EC PRIVATE", "PRIVATE", "ENCRYPTED PRIVATE"]) {
    assert.deepEqual(at(scanFile("k.txt", `x\n${PEM(kind)}\nMIIB\n`)), [`${SCAN_RULE.privateKey}@2`], kind);
  }
  assert.deepEqual(at(scanFile("k.asc", cat("-----BEGIN PGP ", "PRIVATE KEY BLOCK-----\n"))), [`${SCAN_RULE.privateKey}@1`]);
  for (const header of [PEM("PUBLIC"), "-----BEGIN CERTIFICATE-----", cat("-----BEGIN PGP ", "PUBLIC KEY BLOCK-----")]) {
    assert.deepEqual(scanFile("ca.pem", `${header}\nMIIB\n`), [], header);
  }
});

test("a random password in a URL is found; defaults and references are not", () => {
  const url = (pw) => `DATABASE_URL=postgres://app:${pw}@db.internal:5432/prod\n`;
  assert.deepEqual(at(scanFile("app.cfg", url(cat("Zq7Lm2", "Xv9Rt4")))), [`${SCAN_RULE.urlPassword}@1`]);
  assert.deepEqual(scanFile("compose.yml", url("postgres")), []);
  assert.deepEqual(scanFile("compose.yml", url("${DB_PASSWORD}")), []);
  assert.deepEqual(scanFile("README.md", "see https://example.com/docs/a:b\n"), []);
});

test("a random value assigned to a secret name is found in each syntax", () => {
  const cases = [
    `API_KEY=${RANDOM}`,
    `SECRET_KEY_BASE=${RANDOM}`,
    `aws_secret_access_key = ${RANDOM}${RANDOM}`,
    `{"client_secret": "${RANDOM}"}`,
    `password: ${RANDOM}`,
    `self.api_key = '${RANDOM}'`,
    `token := "${RANDOM}"`,
    `const githubToken = \`${RANDOM}\`;`,
    `'auth_token' => '${RANDOM}',`,
  ];
  for (const line of cases) {
    assert.deepEqual(at(scanFile("app.cfg", `# app\n${line}\n`)), [`${SCAN_RULE.secretAssignment}@2`], line);
  }
});

test("names, values and lock files that only look like secrets are not findings", () => {
  const integrity = `sha512-${createHash("sha512").update("pkg").digest("base64")}`;
  const sum = `h1:${createHash("sha256").update("mod").digest("base64")}`;
  const hex = createHash("sha256").update("crate").digest("hex");
  const cases = [
    "max_tokens: 4096",
    `tokenizer = "bert-base-uncased-v2-20261028"`,
    `token_count = 12345678901234567890abcd`,
    "apiKey = process.env.API_KEY",
    `password: "test-password-1234567890"`,
    `api_key = "aaaaaaaaaaaaaaaaaaaaaaaaa1"`,
    `api_key = "your-api-key-goes-here-123"`,
    `"integrity": "${integrity}"`,
    `github.com/acme/mod v1.2.3 ${sum}`,
    `checksum = "${hex}"`,
    `commit: ${"a1b2c3d4e5".repeat(4)}`,
    "id: 123e4567-e89b-12d3-a456-426614174000",
    "export GITHUB_TOKEN=$GITHUB_TOKEN",
  ];
  for (const line of cases) assert.deepEqual(scanFile("package-lock.json", `${line}\n`), [], line);
});

test("secret file names and directories are findings; templates and public keys are not", () => {
  const held = [
    ".env",
    "config/.env.local",
    ".envrc",
    ".ssh/config",
    "home/.aws/credentials",
    ".kube/config",
    ".gnupg/pubring.kbx",
    "deploy/id_ed25519",
    "keys/id_rsa",
    "certs/client.p12",
    "certs/server.key",
    "putty/me.ppk",
    "app/keystore.jks",
    ".docker/config.json",
    ".git-credentials",
    ".netrc",
    "credentials.json",
  ];
  for (const path of held) {
    assert.equal(isSecretFile(path), true, path);
    assert.deepEqual(scanFile(path, "x = 1\n"), [{ rule: SCAN_RULE.secretFile, path, line: null }], path);
  }
  for (const path of [".env.example", ".env.sample", "docs/env.md", "keys/id_rsa.pub", ".docker/Dockerfile", "certs/ca.pem", "src/key.js", "monkey.key.txt"]) {
    assert.equal(isSecretFile(path), false, path);
  }
});

test("a binary file is read as bytes: a key inside it is found, noise is not", () => {
  let seed = 12345;
  const noise = Buffer.alloc(64 * 1024);
  for (let i = 0; i < noise.length; i += 1) {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    noise[i] = seed & 0xff;
  }
  assert.deepEqual(scanFile("asset.bin", noise), []);
  const planted = Buffer.concat([noise.subarray(0, 1000), Buffer.from(` ${FAKE.aws_access_key} `), noise.subarray(1000)]);
  assert.deepEqual(
    scanFile("asset.bin", planted).map((f) => f.rule),
    ["aws_access_key"],
  );
});

test("a file too large to scan is a finding, not a skip", () => {
  assert.deepEqual(scanFile("big.bin", Buffer.alloc(11), { maxBytes: 10 }), [
    { rule: SCAN_RULE.tooLarge, path: "big.bin", line: null },
  ]);
});

test("the same bytes get the same verdict, and no finding carries the match", () => {
  const files = [
    { path: "a.js", bytes: Buffer.from(`const x = "${FAKE.github_token}";\nAPI_KEY=${RANDOM}\n`) },
    { path: ".env", bytes: Buffer.from(`OPENAI=${FAKE.openai_key}\n`) },
  ];
  const first = scanPublish(files);
  assert.deepEqual(scanPublish(files), first);
  assert.equal(first.version, PUBLISH_SCAN_VERSION);
  assert.equal(first.files, 2);
  assert.deepEqual(at(first.findings), ["github_token@1", "secret_assignment@2", "secret_file@null", "openai_key@1"]);
  const text = JSON.stringify(first);
  for (const secret of [FAKE.github_token, FAKE.openai_key, RANDOM]) assert.equal(text.includes(secret), false);
});

test("findings are capped, the total is not; the agent is told where, not which rule", () => {
  const files = Array.from({ length: MAX_FINDINGS + 5 }, (_, i) => ({ path: `f${i}.txt`, bytes: Buffer.from(`${FAKE.slack_token}\n`) }));
  const scan = scanPublish(files);
  assert.equal(scan.findings.length, MAX_FINDINGS);
  assert.equal(scan.findings_total, MAX_FINDINGS + 5);
  const where = describeFindings(scan);
  assert.match(where, /^f0\.txt line 1, f1\.txt line 1, /);
  assert.match(where, / and 5 more$/);
  assert.equal(where.includes("slack"), false);
  assert.equal(describeFindings(scanPublish([{ path: ".env", bytes: Buffer.from("A=1\n") }])), ".env");
  assert.equal(scanPublish([{ path: "notes.md", bytes: Buffer.from("all clear\n") }]).findings_total, 0);
});
