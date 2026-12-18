import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { keystoreGetAsync } from "./core/keystore.js";
import {
  buildCliCommand,
  buildMcpJsonEntry,
  buildRaycastMcpArgs,
  checkRevealAllowed,
  copySecretConcealedAsync,
  deleteSecretAsync,
  ensureVaultFiles,
  getKcBinPath,
  listVaultStateAsync,
  parseExecArgs,
  quoteFish,
  quotePosixSh,
  quotePowerShell,
  readNameList,
  renameSecretAsync,
  resolveVaultConfig,
  saveSecretAsync,
  syncGuiEnvironmentAsync,
  syncLinkedTargetsAsync,
  syncRaycastScriptDropdowns,
} from "./core/vault.js";

export const KC_VERSION = "2.1.0";

const HELP_TEXT = `kc ${KC_VERSION} - Zero-plaintext OS Keystore secret manager and process injector

Commands:
  kc [status|list|check] [--json]       List stored secrets (length + sha256[:8] only, zero decryption)
  kc set <NAME> [--mcp-only]            Prompt (hidden) and store a secret in OS Keystore
  kc set-stdin <NAME> [--mcp-only]      Read secret from stdin and store in OS Keystore
  kc copy <NAME> [--no-clear]           Copy secret to clipboard (ConcealedType, auto-clears in 45s)
  kc reveal <NAME>                      Display secret on screen (interactive human TTY only)
  kc rename <OLD> <NEW>                 Rename a Keystore secret in-place
  kc delete <NAME>                      Delete secret from Keystore, launchctl, and registry
  kc exec <VAR|DST=SRC>... -- <cmd>...  Run <cmd> with Keystore secrets injected in RAM only
  kc env [sh|fish|pwsh]                 Emit shell exports for zsh, bash, fish, or PowerShell
  kc sync [NAME...] [--json]            Copy secrets to targets declared in sync_on_set (creates missing)
  kc sync-gui                           Sync shell+gui secrets into macOS launchctl environment
  kc sync-raycast [dir]                 Refresh Raycast Script Command dropdown lists
  kc snippet <NAME> [--copy]            Show (or copy) zero-plaintext MCP / CLI templates
  kc version                            Print kc version
  kc help                               Show this help message
`;

function promptHiddenLine(promptText: string): Promise<string> {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new Error("kc set requires an interactive terminal (use `kc set-stdin <NAME>` for pipes)."));
      return;
    }
    process.stderr.write(promptText);
    const stdin = process.stdin;
    const wasRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    let buf = "";
    const cleanup = () => {
      stdin.setRawMode(Boolean(wasRaw));
      stdin.pause();
      stdin.removeListener("data", onData);
    };
    const onData = (ch: string) => {
      for (const c of ch) {
        if (c === "\r" || c === "\n" || c === "\u0004") {
          cleanup();
          process.stderr.write("\n");
          resolve(buf);
          return;
        }
        if (c === "\u0003") {
          cleanup();
          process.stderr.write("\n");
          reject(new Error("Aborted."));
          return;
        }
        if (c === "\u007f" || c === "\b") {
          buf = buf.slice(0, -1);
        } else {
          buf += c;
        }
      }
    };
    stdin.on("data", onData);
  });
}

function readAllStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk: string) => { data += chunk; });
    process.stdin.on("end", () => resolve(data.replace(/\r?\n$/, "")));
    process.stdin.on("error", reject);
  });
}

async function cmdStatus(asJson: boolean): Promise<number> {
  const state = await listVaultStateAsync();
  if (asJson) {
    process.stdout.write(`${JSON.stringify(state, null, 2)}\n`);
    return 0;
  }

  console.log(
    `${"VARIABLE".padEnd(30)} ${"SCOPE".padEnd(14)} ${"STATE".padEnd(10)} ${"LEN".padStart(5)}  ${"SHA256[:8]".padEnd(10)} ${"UPDATED (UTC)".padEnd(17)} BY`,
  );
  console.log("-".repeat(110));
  for (const it of state.items) {
    const scopeStr = it.scope === "external" ? `ext:${it.label}` : it.scope;
    const stateStr = it.present ? "present" : "MISSING";
    const lenStr = it.present ? String(it.length) : "-";
    const shaStr = it.present ? it.sha8 : "-";
    const updAt = it.updatedAt || "-";
    const updBy = it.updatedBy || "-";
    console.log(
      `${it.name.padEnd(30)} ${scopeStr.padEnd(14)} ${stateStr.padEnd(10)} ${lenStr.padStart(5)}  ${shaStr.padEnd(10)} ${updAt.padEnd(17)} ${updBy}`,
    );
  }

  if (state.pendingSync.length > 0) {
    console.log("\nPending sync_on_set targets (run `kc sync` to create/update):");
    for (const p of state.pendingSync) {
      console.log(`  ${p.sourceName} -> ${p.targetService}/${p.targetAccount} (${p.reason})`);
    }
  }
  if (state.staleViews.length > 0) {
    console.log("\nStale extra_keychain_views entries (absent from Keystore):");
    for (const s of state.staleViews) {
      console.log(`  ${s.service}/${s.account} (${s.label})`);
    }
  }
  return 0;
}

async function cmdEnv(flavor: string): Promise<number> {
  const cfg = resolveVaultConfig();
  ensureVaultFiles(cfg);
  const shellFile = path.join(cfg.configDir, "shell-exports.txt");
  const names = readNameList(shellFile);
  const entries = await Promise.all(
    names.map(async (name) => {
      const val = await keystoreGetAsync(cfg.service, name);
      return [name, val] as const;
    }),
  );

  for (const [name, val] of entries) {
    if (val === null) continue;
    if (flavor === "fish") {
      process.stdout.write(`set -gx ${name} ${quoteFish(val)};\n`);
    } else if (flavor === "pwsh" || flavor === "powershell") {
      process.stdout.write(`$env:${name} = ${quotePowerShell(val)}\n`);
    } else {
      process.stdout.write(`export ${name}=${quotePosixSh(val)}\n`);
    }
  }
  return 0;
}

async function cmdExec(rest: string[]): Promise<number> {
  const cfg = resolveVaultConfig();
  const { pairs, command } = parseExecArgs(rest);
  const resolved = await Promise.all(
    pairs.map(async ([dst, src]) => {
      const val = await keystoreGetAsync(cfg.service, src);
      return [dst, src, val] as const;
    }),
  );

  const injected: NodeJS.ProcessEnv = { ...process.env };
  for (const [dst, src, val] of resolved) {
    if (val === null) {
      process.stderr.write(`kc exec: secret '${src}' not found in Keystore (service '${cfg.service}').\n`);
      return 1;
    }
    injected[dst] = val;
  }

  const exe = command[0];
  if (!exe) return 1;
  return new Promise<number>((resolve) => {
    const child = spawn(exe, command.slice(1), {
      stdio: "inherit",
      env: injected,
    });
    const forward = (sig: NodeJS.Signals) => {
      try {
        child.kill(sig);
      } catch {
        // ignore
      }
    };
    process.on("SIGINT", () => forward("SIGINT"));
    process.on("SIGTERM", () => forward("SIGTERM"));
    child.on("error", (err) => {
      process.stderr.write(`kc exec: failed to launch '${exe}': ${err.message}\n`);
      resolve(127);
    });
    child.on("exit", (code, signal) => {
      if (signal) resolve(128);
      else resolve(code ?? 0);
    });
  });
}

async function cmdReveal(name: string): Promise<number> {
  const gate = checkRevealAllowed(name);
  if (!gate.ok) {
    process.stderr.write(`kc reveal: ${gate.reason}\n`);
    return 1;
  }
  const cfg = resolveVaultConfig();
  const val = await keystoreGetAsync(cfg.service, name);
  if (val === null) {
    process.stderr.write(`kc: '${name}' not found in Keystore (service '${cfg.service}').\n`);
    return 1;
  }

  const ttyReadPath = process.platform === "win32" ? "CONIN$" : "/dev/tty";
  const ttyWritePath = process.platform === "win32" ? "CONOUT$" : "/dev/tty";
  let ttyIn: fs.ReadStream | undefined;
  let ttyOut: fs.WriteStream | undefined;
  try {
    const fdIn = fs.openSync(ttyReadPath, "r");
    const fdOut = fs.openSync(ttyWritePath, "w");
    ttyIn = fs.createReadStream("", { fd: fdIn });
    ttyOut = fs.createWriteStream("", { fd: fdOut });
  } catch {
    process.stderr.write(`kc reveal: interactive console (${ttyReadPath}) unavailable.\n`);
    return 1;
  }

  await new Promise<void>((resolve) => {
    const rl = readline.createInterface({ input: ttyIn!, output: ttyOut! });
    rl.question(`Press Enter to reveal '${name}' on this terminal (Ctrl+C to cancel)... `, () => {
      rl.close();
      resolve();
    });
  });

  ttyOut.write(`${val}\n`);
  ttyIn.destroy();
  ttyOut.end();
  return 0;
}

export async function runCli(argv = process.argv.slice(2)): Promise<number> {
  const asJson = argv.includes("--json");
  const args = argv.filter((a) => a !== "--json");
  const cmd = args[0] || "status";

  try {
    if (cmd === "help" || cmd === "-h" || cmd === "--help") {
      process.stdout.write(HELP_TEXT);
      return 0;
    }
    if (cmd === "version" || cmd === "-v" || cmd === "--version") {
      console.log(KC_VERSION);
      return 0;
    }
    if (cmd === "status" || cmd === "list" || cmd === "check") {
      return await cmdStatus(asJson);
    }
    if (cmd === "exec") {
      // Preserve raw argv after `exec` without stripping `--json` if passed to the child command!
      const execIdx = argv.indexOf("exec");
      return await cmdExec(argv.slice(execIdx + 1));
    }
    if (cmd === "env") {
      return await cmdEnv(args[1] || "sh");
    }
    if (cmd === "set" || cmd === "set-stdin") {
      const mcpOnly = args.includes("--mcp-only");
      const keepScope = !mcpOnly && !args.includes("--shell");
      const pos = args.slice(1).filter((a) => !a.startsWith("--"));
      const name = pos[0];
      if (!name) throw new Error(`Usage: kc ${cmd} <NAME> [--mcp-only]`);
      const value =
        cmd === "set"
          ? await promptHiddenLine(`Enter secret value for ${name} (hidden): `)
          : await readAllStdin();
      const res = await saveSecretAsync(name, value, {
        scope: mcpOnly ? "mcp-only" : "shell+gui",
        keepExistingScope: keepScope,
        source: cmd === "set" ? "kc-cli" : "kc-stdin",
      });
      if (asJson) {
        console.log(JSON.stringify({ ok: true, ...res }));
      } else {
        const extra = res.synced.length > 0 ? ` (+ synced ${res.synced.join(", ")})` : "";
        console.log(`OK ${res.name} stored in Keystore [${res.scope}] (${res.length} chars, sha256[:8]=${res.sha8})${extra}`);
      }
      return 0;
    }
    if (cmd === "copy") {
      const noClear = args.includes("--no-clear");
      const name = args.slice(1).find((a) => !a.startsWith("--"));
      if (!name) throw new Error("Usage: kc copy <NAME> [--no-clear]");
      const cfg = resolveVaultConfig();
      const val = await keystoreGetAsync(cfg.service, name);
      if (val === null) {
        process.stderr.write(`kc: '${name}' not found in Keystore (service '${cfg.service}').\n`);
        return 1;
      }
      await copySecretConcealedAsync(val, noClear ? 0 : 45);
      console.log(
        `Copied ${name} to concealed clipboard (${val.length} chars${noClear ? "" : ", auto-wipes in 45s"}).`,
      );
      return 0;
    }
    if (cmd === "reveal") {
      const name = args[1];
      if (!name) throw new Error("Usage: kc reveal <NAME>");
      return await cmdReveal(name);
    }
    if (cmd === "rename") {
      const oldName = args[1];
      const newName = args[2];
      if (!oldName || !newName) throw new Error("Usage: kc rename <OLD_NAME> <NEW_NAME>");
      const res = await renameSecretAsync(oldName, newName, "kc-cli");
      console.log(`Renamed ${oldName} -> ${newName} [${res.scope}] (sha256[:8]=${res.sha8})`);
      return 0;
    }
    if (cmd === "delete" || cmd === "rm") {
      const name = args[1];
      if (!name) throw new Error("Usage: kc delete <NAME>");
      const removed = await deleteSecretAsync(name);
      console.log(removed ? `Deleted ${name} from Keystore and registry.` : `Removed ${name} from registry (was absent from Keystore).`);
      return 0;
    }
    if (cmd === "sync") {
      const names = args.slice(1).filter((a) => !a.startsWith("--"));
      const summary = await syncLinkedTargetsAsync(names.length > 0 ? names : undefined, "kc-sync");
      if (asJson) {
        console.log(JSON.stringify(summary));
      } else {
        for (const l of summary.lines) console.log(l);
      }
      return summary.ok ? 0 : 1;
    }
    if (cmd === "sync-gui") {
      const n = await syncGuiEnvironmentAsync();
      console.log(`Synced ${n} shell+gui variable(s) into launchctl.`);
      return 0;
    }
    if (cmd === "sync-raycast") {
      const n = syncRaycastScriptDropdowns(resolveVaultConfig(), args[1]);
      console.log(`Refreshed ${n} Raycast Script Command file(s).`);
      return 0;
    }
    if (cmd === "snippet") {
      const copyFlag = args.includes("--copy");
      const name = args.slice(1).find((a) => !a.startsWith("--"));
      if (!name) throw new Error("Usage: kc snippet <NAME> [--copy]");
      const jsonBlock = buildMcpJsonEntry(name);
      if (copyFlag) {
        await copySecretConcealedAsync(jsonBlock, 0);
        console.log(`Copied zero-plaintext MCP JSON snippet for ${name} to clipboard.`);
      } else {
        console.log(`# 1. CLI / Script:\n${buildCliCommand(name)}\n`);
        console.log(`# 2. Raycast MCP UI:\nCommand: ${getKcBinPath()}\nArguments: ${buildRaycastMcpArgs(name)}\n`);
        console.log(`# 3. MCP JSON:\n${jsonBlock}`);
      }
      return 0;
    }

    process.stderr.write(`kc: unknown command '${cmd}'. Run 'kc help' for usage.\n`);
    return 2;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (asJson) {
      console.log(JSON.stringify({ ok: false, error: msg }));
    } else {
      process.stderr.write(`kc: ${msg}\n`);
    }
    return 1;
  }
}

const isMain = (() => {
  try {
    const entry = process.argv[1];
    return Boolean(entry && fs.realpathSync(entry).endsWith(path.join("dist", "cli.js")));
  } catch {
    return false;
  }
})();

if (isMain) {
  runCli().then((code) => process.exit(code));
}
