import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type SecretScope = "shell+gui" | "mcp-only" | "external";

export interface JwtInfo {
  isJwt: boolean;
  expDate?: string;
  iatDate?: string;
  daysLeft?: number;
  status?: "valid" | "expiring_soon" | "expired";
  issuer?: string;
  subject?: string;
}

export interface SecretItem {
  id: string;
  name: string;
  service: string;
  label: string;
  scope: SecretScope;
  present: boolean;
  length: number;
  sha8: string;
  jwt: JwtInfo;
  updatedAt?: string;
  updatedBy?: string;
  createdAt?: string;
  lastAction?: string;
  readOnlyExternal: boolean;
}

interface AuditEntry {
  updated_at?: string;
  updated_by?: string;
  action?: string;
}

interface LocalIntegrations {
  extra_keychain_views?: Array<{
    service: string;
    accounts: string[];
    label?: string;
  }>;
  sync_on_set?: Record<string, Array<{ service: string; account: string }>>;
}

export const SERVICE = process.env.KC_SERVICE || "mac-env";
export const HOME = os.homedir();
export const CFG_DIR = process.env.KC_CONFIG_DIR || path.join(HOME, ".config", "mac-env");
export const SHELL_LIST = path.join(CFG_DIR, "shell-exports.txt");
export const MCP_LIST = path.join(CFG_DIR, "mcp-only.txt");
export const AUDIT_FILE = path.join(CFG_DIR, "audit-meta.json");
export const INTEGRATIONS_FILE = path.join(CFG_DIR, "local-integrations.json");
export const KC_BIN_PATH = path.join(HOME, ".local", "bin", "kc");
export const VALID_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function ensureConfigDir(): void {
  fs.mkdirSync(CFG_DIR, { recursive: true, mode: 0o700 });
  if (!fs.existsSync(SHELL_LIST)) {
    fs.writeFileSync(
      SHELL_LIST,
      `# Secrets auto-exported in zsh, bash, fish & launchctl (service: ${SERVICE})\n`,
      { mode: 0o600 },
    );
  }
  if (!fs.existsSync(MCP_LIST)) {
    fs.writeFileSync(
      MCP_LIST,
      `# Secrets kept in Keychain only - injected on demand via kc exec (service: ${SERVICE})\n`,
      { mode: 0o600 },
    );
  }
}

export function readNameList(filePath: string): string[] {
  if (!fs.existsSync(filePath)) return [];
  const out: string[] = [];
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  for (const raw of lines) {
    const s = raw.trim();
    if (s && !s.startsWith("#") && VALID_NAME_RE.test(s) && !out.includes(s)) {
      out.push(s);
    }
  }
  return out;
}

function addNameToList(filePath: string, name: string): void {
  const cur = readNameList(filePath);
  if (!cur.includes(name)) {
    fs.appendFileSync(filePath, `${name}\n`, { mode: 0o600 });
    fs.chmodSync(filePath, 0o600);
  }
}

function removeNameFromList(filePath: string, name: string): void {
  if (!fs.existsSync(filePath)) return;
  const kept = fs
    .readFileSync(filePath, "utf8")
    .split(/\r?\n/)
    .filter((l) => l.trim() !== name);
  fs.writeFileSync(filePath, kept.join("\n").replace(/\n*$/, "\n"), { mode: 0o600 });
  fs.chmodSync(filePath, 0o600);
}

function loadIntegrations(): LocalIntegrations {
  if (!fs.existsSync(INTEGRATIONS_FILE)) return {};
  try {
    return JSON.parse(fs.readFileSync(INTEGRATIONS_FILE, "utf8")) as LocalIntegrations;
  } catch {
    return {};
  }
}

export function kcGetRaw(service: string, account: string): string | null {
  const r = spawnSync(
    "/usr/bin/security",
    ["find-generic-password", "-s", service, "-a", account, "-w"],
    { encoding: "utf8" },
  );
  if (r.status !== 0 || typeof r.stdout !== "string") return null;
  return r.stdout.replace(/\r?\n$/, "");
}

export function kcSetRaw(service: string, account: string, value: string): void {
  const hex = Buffer.from(value, "utf8").toString("hex");
  const label = `${service}:${account}`;
  const cmd = `add-generic-password -s "${service}" -a "${account}" -l "${label}" -X ${hex} -U\n`;
  const r = spawnSync("/usr/bin/security", ["-i"], {
    input: cmd,
    encoding: "utf8",
  });
  if (r.status !== 0) {
    throw new Error(`Keychain write failed: ${(r.stderr || "").trim()}`);
  }
}

export function kcDeleteRaw(service: string, account: string): boolean {
  const r = spawnSync(
    "/usr/bin/security",
    ["delete-generic-password", "-s", service, "-a", account],
    { encoding: "utf8" },
  );
  return r.status === 0;
}

function kcGetDates(service: string, account: string): { cdat?: string; mdat?: string } {
  const r = spawnSync("/usr/bin/security", ["find-generic-password", "-s", service, "-a", account], {
    encoding: "utf8",
  });
  if (r.status !== 0 || typeof r.stdout !== "string") return {};
  const parseTag = (tag: string): string | undefined => {
    const m = r.stdout.match(new RegExp(`"${tag}"<timedate>=.*?"(\\d{4})(\\d{2})(\\d{2})(\\d{2})(\\d{2})\\d{2}Z`));
    return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}` : undefined;
  };
  return { cdat: parseTag("cdat"), mdat: parseTag("mdat") };
}

function loadAuditMap(): Record<string, AuditEntry> {
  if (!fs.existsSync(AUDIT_FILE)) return {};
  try {
    return JSON.parse(fs.readFileSync(AUDIT_FILE, "utf8")) as Record<string, AuditEntry>;
  } catch {
    return {};
  }
}

function saveAuditEntry(name: string, action: string): void {
  ensureConfigDir();
  const data = loadAuditMap();
  const username = process.env.KC_ACTOR || os.userInfo().username;
  const nowUtc = new Date().toISOString().slice(0, 16).replace("T", " ");
  data[name] = {
    updated_at: nowUtc,
    updated_by: `${username} (raycast)`,
    action,
  };
  const tmp = `${AUDIT_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, AUDIT_FILE);
}

function removeAuditEntry(name: string): void {
  if (!fs.existsSync(AUDIT_FILE)) return;
  const data = loadAuditMap();
  if (name in data) {
    delete data[name];
    const tmp = `${AUDIT_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, AUDIT_FILE);
  }
}

export function computeSha8(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex").slice(0, 8);
}

export function inspectJwt(value: string): JwtInfo {
  const parts = value.split(".");
  if (parts.length !== 3 || !value.startsWith("eyJ")) {
    return { isJwt: false };
  }
  try {
    const payloadRaw = Buffer.from(parts[1], "base64url").toString("utf8");
    const payload = JSON.parse(payloadRaw) as Record<string, unknown>;
    const exp = typeof payload.exp === "number" ? payload.exp : undefined;
    const iat = typeof payload.iat === "number" ? payload.iat : undefined;
    const issuer = typeof payload.iss === "string" ? payload.iss : undefined;
    const subject = typeof payload.sub === "string" ? payload.sub : undefined;
    if (!exp) {
      return {
        isJwt: true,
        iatDate: iat ? new Date(iat * 1000).toISOString().slice(0, 10) : undefined,
        status: "valid",
        issuer,
        subject,
      };
    }
    const expMs = exp * 1000;
    const daysLeft = Math.ceil((expMs - Date.now()) / 86_400_000);
    const expDate = new Date(expMs).toISOString().slice(0, 10);
    const iatDate = iat ? new Date(iat * 1000).toISOString().slice(0, 10) : undefined;
    let status: JwtInfo["status"] = "valid";
    if (expMs <= Date.now()) status = "expired";
    else if (daysLeft <= 14) status = "expiring_soon";
    return { isJwt: true, expDate, iatDate, daysLeft, status, issuer, subject };
  } catch {
    return { isJwt: false };
  }
}

export function listAllSecrets(): SecretItem[] {
  ensureConfigDir();
  const shellNames = readNameList(SHELL_LIST);
  const mcpNames = readNameList(MCP_LIST).filter((n) => !shellNames.includes(n));
  const auditMap = loadAuditMap();
  const fallbackUser = os.userInfo().username;
  const items: SecretItem[] = [];

  const buildMeta = (service: string, name: string) => {
    const rec = service === SERVICE ? auditMap[name] : undefined;
    const dates = kcGetDates(service, name);
    return {
      createdAt: dates.cdat,
      updatedAt: rec?.updated_at || dates.mdat,
      updatedBy: rec?.updated_by || (dates.mdat ? fallbackUser : undefined),
      lastAction: rec?.action,
    };
  };

  for (const name of [...shellNames].sort()) {
    const val = kcGetRaw(SERVICE, name);
    const meta = val !== null ? buildMeta(SERVICE, name) : {};
    items.push({
      id: `mac-env:${name}`,
      name,
      service: SERVICE,
      label: SERVICE,
      scope: "shell+gui",
      present: val !== null,
      length: val ? val.length : 0,
      sha8: val ? computeSha8(val) : "-",
      jwt: val ? inspectJwt(val) : { isJwt: false },
      ...meta,
      readOnlyExternal: false,
    });
  }

  for (const name of [...mcpNames].sort()) {
    const val = kcGetRaw(SERVICE, name);
    const meta = val !== null ? buildMeta(SERVICE, name) : {};
    items.push({
      id: `mac-env:${name}`,
      name,
      service: SERVICE,
      label: SERVICE,
      scope: "mcp-only",
      present: val !== null,
      length: val ? val.length : 0,
      sha8: val ? computeSha8(val) : "-",
      jwt: val ? inspectJwt(val) : { isJwt: false },
      ...meta,
      readOnlyExternal: false,
    });
  }

  const integ = loadIntegrations();
  for (const view of integ.extra_keychain_views || []) {
    const lbl = view.label || view.service;
    for (const acct of view.accounts || []) {
      const val = kcGetRaw(view.service, acct);
      if (val !== null) {
        const meta = buildMeta(view.service, acct);
        items.push({
          id: `${view.service}:${acct}`,
          name: acct,
          service: view.service,
          label: lbl,
          scope: "external",
          present: true,
          length: val.length,
          sha8: computeSha8(val),
          jwt: inspectJwt(val),
          ...meta,
          readOnlyExternal: true,
        });
      }
    }
  }

  return items;
}

export function saveSecret(name: string, value: string, scope: "shell+gui" | "mcp-only"): { sha8: string; synced: string[] } {
  ensureConfigDir();
  const cleanName = name.trim();
  if (!VALID_NAME_RE.test(cleanName)) {
    throw new Error("Variable name must use letters, digits, and underscores only (e.g. OPENAI_API_KEY).");
  }
  if (!value) {
    throw new Error("Secret value cannot be empty.");
  }

  const existed = kcGetRaw(SERVICE, cleanName) !== null;
  kcSetRaw(SERVICE, cleanName, value);
  saveAuditEntry(cleanName, existed ? "rotated" : "created");

  if (scope === "mcp-only") {
    removeNameFromList(SHELL_LIST, cleanName);
    addNameToList(MCP_LIST, cleanName);
    spawnSync("/bin/launchctl", ["unsetenv", cleanName]);
  } else {
    removeNameFromList(MCP_LIST, cleanName);
    addNameToList(SHELL_LIST, cleanName);
    spawnSync("/bin/launchctl", ["setenv", cleanName, value]);
  }

  const integ = loadIntegrations();
  const synced: string[] = [];
  for (const target of integ.sync_on_set?.[cleanName] || []) {
    if (kcGetRaw(target.service, target.account) !== null) {
      kcSetRaw(target.service, target.account, value);
      synced.push(`${target.service}/${target.account}`);
    }
  }

  if (fs.existsSync(KC_BIN_PATH)) {
    spawnSync(KC_BIN_PATH, ["sync-raycast"]);
  }

  return { sha8: computeSha8(value), synced };
}

export function toggleSecretScope(name: string, currentScope: "shell+gui" | "mcp-only"): "shell+gui" | "mcp-only" {
  ensureConfigDir();
  const val = kcGetRaw(SERVICE, name);
  if (val === null) {
    throw new Error(`Secret '${name}' is missing in Keychain.`);
  }
  const nextScope = currentScope === "shell+gui" ? "mcp-only" : "shell+gui";
  if (nextScope === "mcp-only") {
    removeNameFromList(SHELL_LIST, name);
    addNameToList(MCP_LIST, name);
    spawnSync("/bin/launchctl", ["unsetenv", name]);
  } else {
    removeNameFromList(MCP_LIST, name);
    addNameToList(SHELL_LIST, name);
    spawnSync("/bin/launchctl", ["setenv", name, val]);
  }
  saveAuditEntry(name, `scope -> ${nextScope}`);
  if (fs.existsSync(KC_BIN_PATH)) {
    spawnSync(KC_BIN_PATH, ["sync-raycast"]);
  }
  return nextScope;
}

export function deleteSecret(name: string): void {
  kcDeleteRaw(SERVICE, name);
  removeNameFromList(SHELL_LIST, name);
  removeNameFromList(MCP_LIST, name);
  removeAuditEntry(name);
  spawnSync("/bin/launchctl", ["unsetenv", name]);
  if (fs.existsSync(KC_BIN_PATH)) {
    spawnSync(KC_BIN_PATH, ["sync-raycast"]);
  }
}

export function isKcCliInstalled(): boolean {
  return fs.existsSync(KC_BIN_PATH);
}

export function buildRaycastMcpArgs(name: string, bin = "/opt/homebrew/bin/npx", pkg = "some-mcp-server"): string {
  const args = bin.endsWith("npx") ? ["exec", name, "--", bin, "-y", pkg] : ["exec", name, "--", bin, pkg];
  return JSON.stringify(args);
}

export function buildMcpJsonEntry(name: string): string {
  const entry = {
    command: KC_BIN_PATH,
    args: ["exec", name, "--", "/opt/homebrew/bin/npx", "-y", "some-mcp-server"],
  };
  return JSON.stringify(entry, null, 2);
}

export function buildCliCommand(name: string): string {
  return `kc exec ${name} -- your-command`;
}
