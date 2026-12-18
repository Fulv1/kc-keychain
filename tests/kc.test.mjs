import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { computeSha8, inspectJwt, refreshJwtDynamicFields } from "../dist/core/jwt.js";
import { assertSafeKeystoreId } from "../dist/core/keystore.js";
import {
  checkRevealAllowed,
  parseExecArgs,
  quoteFish,
  quotePosixSh,
  quotePowerShell,
  writeFileAtomic0600,
} from "../dist/core/vault.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const KC_CLI = path.join(REPO_ROOT, "dist", "cli.js");

function makeTestJwt(expEpochSec) {
  const hdr = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify({ sub: "svc-audit", iss: "https://idp.example", exp: expEpochSec, iat: 1700000000 })).toString("base64url");
  return `${hdr}.${body}.synthetic_signature_bytes`;
}

test("strict keystore identifier allowlist blocks quotes, newlines, and option injection", () => {
  assert.equal(assertSafeKeystoreId("mac-env"), "mac-env");
  assert.equal(assertSafeKeystoreId("profile-01:API_KEY"), "profile-01:API_KEY");
  assert.equal(assertSafeKeystoreId("ipam.example.net"), "ipam.example.net");

  assert.throws(() => assertSafeKeystoreId('-w'), /Invalid keystore/);
  assert.throws(() => assertSafeKeystoreId('bad"quote'), /Invalid keystore/);
  assert.throws(() => assertSafeKeystoreId("bad\nnewline"), /Invalid keystore/);
  assert.throws(() => assertSafeKeystoreId("bad space"), /Invalid keystore/);
});

test("POSIX sh quoting preserves single quotes, backslashes, dollar signs, and spaces", () => {
  const raw = `a'b"c$HOME\\d e`;
  const quoted = quotePosixSh(raw);
  const out = execFileSync("/bin/sh", ["-c", `X=${quoted}; printf '%s' "$X"`], { encoding: "utf8" });
  assert.equal(out, raw);
});

test("fish quoting escapes backslashes and single quotes without variable expansion", () => {
  const raw = `x'y\\z$USER`;
  const quoted = quoteFish(raw);
  assert.ok(quoted.startsWith("'") && quoted.endswith === undefined);
  if (fs.existsSync("/opt/homebrew/bin/fish")) {
    const out = execFileSync("/opt/homebrew/bin/fish", ["-c", `set -l X ${quoted}; printf '%s' "$X"`], {
      encoding: "utf8",
    });
    assert.equal(out, raw);
  }
});

test("PowerShell single-quote escaping doubles embedded apostrophes", () => {
  assert.equal(quotePowerShell("pa'ss$env:PATH"), "'pa''ss$env:PATH'");
});

test("parseExecArgs supports direct variables and DST=SRC aliasing", () => {
  const res = parseExecArgs(["API_KEY", "DST_KEY=SRC_KEY", "--", "node", "-v"]);
  assert.deepEqual(res.pairs, [
    ["API_KEY", "API_KEY"],
    ["DST_KEY", "SRC_KEY"],
  ]);
  assert.deepEqual(res.command, ["node", "-v"]);
});

test("parseExecArgs rejects missing separator, missing command, and malformed names", () => {
  assert.throws(() => parseExecArgs(["API_KEY", "env"]), /Usage/);
  assert.throws(() => parseExecArgs(["API_KEY", "--"]), /Usage/);
  assert.throws(() => parseExecArgs(["bad-dash", "--", "true"]), /Invalid variable/);
});

test("reveal guard blocks non-interactive pipes, dumb terminals, and CI runners", () => {
  assert.equal(checkRevealAllowed("TOK", { env: {}, stdinTty: false, stdoutTty: true }).ok, false);
  assert.equal(checkRevealAllowed("TOK", { env: { TERM: "dumb" }, stdinTty: true, stdoutTty: true }).ok, false);
  const ci = checkRevealAllowed("TOK", { env: { GITHUB_ACTIONS: "true" }, stdinTty: true, stdoutTty: true });
  assert.equal(ci.ok, false);
  assert.match(ci.reason || "", /GITHUB_ACTIONS/);
  assert.equal(checkRevealAllowed("TOK", { env: {}, stdinTty: true, stdoutTty: true }).ok, true);
});

test("JWT metadata decodes claims and recomputes dynamic expiry status without re-decrypting", () => {
  const baseNow = 1_800_000_000_000;
  const expSec = Math.floor(baseNow / 1000) + 86400 * 30;
  const jwt = inspectJwt(makeTestJwt(expSec), baseNow);
  assert.equal(jwt.isJwt, true);
  assert.equal(jwt.status, "valid");
  assert.equal(jwt.daysLeft, 30);

  // Advance clock 25 days -> expiring_soon (5d left) without touching raw token
  const soon = refreshJwtDynamicFields(jwt, baseNow + 86400 * 25 * 1000);
  assert.equal(soon.status, "expiring_soon");
  assert.equal(soon.daysLeft, 5);

  // Advance clock 35 days -> expired
  const expired = refreshJwtDynamicFields(jwt, baseNow + 86400 * 35 * 1000);
  assert.equal(expired.status, "expired");
});

test("writeFileAtomic0600 enforces 0600 permissions on disk", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kc-atomic-"));
  try {
    const f = path.join(tmpDir, "audit-meta.json");
    writeFileAtomic0600(f, '{"ok":true}\n');
    const mode = fs.statSync(f).mode & 0o777;
    assert.equal(mode, 0o600);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("macOS Keychain integration: set-stdin, zero-decryption status, exec aliasing, rename, delete", { skip: os.platform() !== "darwin" }, () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kc-int-"));
  const svc = "kc-unit-test-ephemeral-v2";
  const env = {
    ...process.env,
    KC_SERVICE: svc,
    KC_CONFIG_DIR: tmpDir,
    KC_RAYCAST_DIR: path.join(tmpDir, "raycast-scripts"),
    KC_ACTOR: "sec-tester",
  };
  const runKc = (args, input) =>
    spawnSync(process.execPath, [KC_CLI, ...args], { input, encoding: "utf8", env });

  try {
    const secret = `s3cr3t!Val'With"Quotes=42`;
    const rSet = runKc(["set-stdin", "TEST_ALPHA", "--mcp-only"], secret);
    assert.equal(rSet.status, 0, rSet.stderr);
    assert.ok(!rSet.stdout.includes(secret));
    assert.ok(rSet.stdout.includes(computeSha8(secret)));

    // Status uses cached non-secret fingerprint + batched metadata check
    const rSt = runKc(["status"]);
    assert.equal(rSt.status, 0);
    assert.match(rSt.stdout, /TEST_ALPHA/);
    assert.match(rSt.stdout, /mcp-only/);
    assert.match(rSt.stdout, /sec-tester \(kc-stdin\)/);
    assert.ok(!rSt.stdout.includes(secret));

    // mcp-only variable must never leak into `kc env sh`
    const rEnv = runKc(["env", "sh"]);
    assert.ok(!rEnv.stdout.includes("TEST_ALPHA"));

    // `kc exec` injects aliased variable in child RAM
    const rExec = runKc([
      "exec",
      "INJECTED_VAR=TEST_ALPHA",
      "--",
      process.execPath,
      "-e",
      `process.stdout.write(String(process.env.INJECTED_VAR === ${JSON.stringify(secret)}))`,
    ]);
    assert.equal(rExec.status, 0, rExec.stderr);
    assert.equal(rExec.stdout, "true");

    // Rename preserves value and scope
    assert.equal(runKc(["rename", "TEST_ALPHA", "TEST_BETA"]).status, 0);
    assert.equal(runKc(["delete", "TEST_BETA"]).status, 0);
  } finally {
    for (const k of ["TEST_ALPHA", "TEST_BETA"]) {
      spawnSync("/usr/bin/security", ["delete-generic-password", "-s", svc, "-a", k]);
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("macOS Keychain integration: sync_on_set with create:true, pending detection, and kc sync", { skip: os.platform() !== "darwin" }, () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kc-sync-"));
  const svc = "kc-unit-test-ephemeral-v2";
  const tgtSvc = "kc-unit-test-target-v2";
  const env = { ...process.env, KC_SERVICE: svc, KC_CONFIG_DIR: tmpDir };
  const runKc = (args, input) =>
    spawnSync(process.execPath, [KC_CLI, ...args], { input, encoding: "utf8", env });

  try {
    fs.writeFileSync(
      path.join(tmpDir, "local-integrations.json"),
      JSON.stringify({
        extra_keychain_views: [{ service: tgtSvc, accounts: ["p1:TEST_KEY", "p2:TEST_KEY"] }],
        sync_on_set: {
          TEST_KEY: [
            { service: tgtSvc, account: "p1:TEST_KEY", create: true },
            { service: tgtSvc, account: "p2:TEST_KEY" },
          ],
        },
      }),
    );

    const secret = "sync-value-v200";
    const rSet = runKc(["set-stdin", "TEST_KEY", "--mcp-only"], secret);
    assert.equal(rSet.status, 0, rSet.stderr);
    assert.match(rSet.stdout, /p1:TEST_KEY/);

    const stBefore = JSON.parse(runKc(["status", "--json"]).stdout);
    assert.equal(stBefore.pendingSync.length, 1);
    assert.equal(stBefore.pendingSync[0].targetAccount, "p2:TEST_KEY");

    const rSync = runKc(["sync", "TEST_KEY"]);
    assert.equal(rSync.status, 0, rSync.stderr);
    assert.match(rSync.stdout, /1 created, 0 updated, 1 unchanged/);
    assert.ok(!rSync.stdout.includes(secret));
  } finally {
    spawnSync("/usr/bin/security", ["delete-generic-password", "-s", svc, "-a", "TEST_KEY"]);
    spawnSync("/usr/bin/security", ["delete-generic-password", "-s", tgtSvc, "-a", "p1:TEST_KEY"]);
    spawnSync("/usr/bin/security", ["delete-generic-password", "-s", tgtSvc, "-a", "p2:TEST_KEY"]);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Raycast Script Command dropdown sync populates variable names without secret values", { skip: os.platform() !== "darwin" }, () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kc-rc-"));
  const rcDir = path.join(tmpDir, "scripts");
  fs.mkdirSync(rcDir, { recursive: true });
  const sample = path.join(rcDir, "kc-copy.sh");
  fs.writeFileSync(
    sample,
    '#!/bin/bash\n# kc-managed-dropdown\n# @raycast.argument1 {"type": "dropdown", "placeholder": "Select", "data": []}\n',
  );
  const svc = "kc-unit-test-ephemeral-v2";
  const env = { ...process.env, KC_SERVICE: svc, KC_CONFIG_DIR: tmpDir, KC_RAYCAST_DIR: rcDir };

  try {
    const secret = "never-in-dropdown-99";
    spawnSync(process.execPath, [KC_CLI, "set-stdin", "TEST_RC", "--mcp-only"], {
      input: secret,
      encoding: "utf8",
      env,
    });
    const updated = fs.readFileSync(sample, "utf8");
    assert.match(updated, /TEST_RC \(mcp-only\)/);
    assert.ok(!updated.includes(secret));
  } finally {
    spawnSync("/usr/bin/security", ["delete-generic-password", "-s", svc, "-a", "TEST_RC"]);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("bin/kc launcher resolves relative and absolute symlinks cleanly (Homebrew / npm global)", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kc-sym-"));
  try {
    const linkPath = path.join(tmpDir, "kc");
    fs.symlinkSync(path.join(REPO_ROOT, "bin", "kc"), linkPath);
    const out = execFileSync(linkPath, ["version"], { encoding: "utf8" }).trim();
    assert.equal(out, "2.0.0");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("macOS Keychain integration: multi-line and UTF-8 secrets survive set-stdin, exec, and env sh", { skip: os.platform() !== "darwin" }, () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kc-ml-"));
  const svc = "kc-unit-test-ephemeral-v2";
  const env = { ...process.env, KC_SERVICE: svc, KC_CONFIG_DIR: tmpDir };
  const secret = "-----BEGIN TEST-----\nCaf\u00e9_\"Quote\"\\Back=99\n-----END TEST-----";
  const hexApiKey = "deadbeef0123456789abcdefdeadbeef0123456789abcdef0123456789abcdef";

  try {
    const rHex = spawnSync(process.execPath, [KC_CLI, "set-stdin", "TEST_HEX", "--mcp-only"], {
      input: hexApiKey,
      encoding: "utf8",
      env,
    });
    assert.equal(rHex.status, 0, rHex.stderr);
    const rHexExec = spawnSync(
      process.execPath,
      [KC_CLI, "exec", "TEST_HEX", "--", process.execPath, "-e", `process.stdout.write(process.env.TEST_HEX)`],
      { encoding: "utf8", env },
    );
    assert.equal(rHexExec.stdout, hexApiKey, "64-char hex API keys must not be double-decoded");

    const rSet = spawnSync(process.execPath, [KC_CLI, "set-stdin", "TEST_ML"], {
      input: secret,
      encoding: "utf8",
      env,
    });
    assert.equal(rSet.status, 0, rSet.stderr);

    const rExec = spawnSync(
      process.execPath,
      [
        KC_CLI,
        "exec",
        "TEST_ML",
        "--",
        process.execPath,
        "-e",
        `process.stdout.write(String(process.env.TEST_ML === ${JSON.stringify(secret)}))`,
      ],
      { encoding: "utf8", env },
    );
    assert.equal(rExec.stdout, "true");

    const envSh = spawnSync(process.execPath, [KC_CLI, "env", "sh"], { encoding: "utf8", env }).stdout;
    const shEval = execFileSync("/bin/sh", ["-c", `${envSh}\nprintf '%s' "$TEST_ML"`], { encoding: "utf8" });
    assert.equal(shEval, secret);
  } finally {
    spawnSync("/usr/bin/security", ["delete-generic-password", "-s", svc, "-a", "TEST_ML"]);
    spawnSync("/usr/bin/security", ["delete-generic-password", "-s", svc, "-a", "TEST_HEX"]);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
