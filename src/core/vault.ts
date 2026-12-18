import { execFile, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { JwtInfo, computeSha8, inspectJwt, refreshJwtDynamicFields } from "./jwt.js";
import {
  assertSafeKeystoreId,
  detectKeystorePlatform,
  keystoreBatchMetadataAsync,
  keystoreDeleteAsync,
  keystoreGetAsync,
  keystoreSetAsync,
} from "./keystore.js";

export type SecretScope = "shell+gui" | "mcp-only" | "external";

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

export interface PendingSyncItem {
  sourceName: string;
  targetService: string;
  targetAccount: string;
  reason: "source missing" | "target not created yet";
}

export interface StaleViewItem {
  service: string;
  account: string;
  label: string;
}

export interface VaultState {
  service: string;
  configDir: string;
  items: SecretItem[];
  pendingSync: PendingSyncItem[];
  staleViews: StaleViewItem[];
}

export interface SyncTargetSpec {
  service: string;
  account: string;
  create?: boolean;
}

export interface LocalIntegrations {
  extra_keychain_views?: Array<{
    service: string;
    accounts: string[];
    label?: string;
  }>;
  sync_on_set?: Record<string, SyncTargetSpec[]>;
}

interface AuditRecord {
  updated_at?: string;
  updated_by?: string;
  action?: string;
  cached_mdat?: string;
  length?: number;
  sha8?: string;
  jwt?: JwtInfo;
}

export interface VaultConfig {
  service: string;
  configDir: string;
  raycastScriptsDir: string;
  actor?: string;
}

export const VALID_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

const NON_INTERACTIVE_ENV_MARKERS = [
  "CI",
  "GITHUB_ACTIONS",
  "GITLAB_CI",
  "JENKINS_URL",
  "BUILDKITE",
  "TF_BUILD",
  "NONINTERACTIVE",
] as const;

export function resolveVaultConfig(overrides?: Partial<VaultConfig>): VaultConfig {
  const home = os.homedir();
  const service = overrides?.service || process.env.KC_SERVICE || "mac-env";
  const configDir = overrides?.configDir || process.env.KC_CONFIG_DIR || path.join(home, ".config", "mac-env");
  const raycastScriptsDir =
    overrides?.raycastScriptsDir || process.env.KC_RAYCAST_DIR || path.join(home, ".Raycast", "Scripts-Dir");
  const actor = overrides?.actor || process.env.KC_ACTOR;
  assertSafeKeystoreId(service, "service");
  return { service, configDir, raycastScriptsDir, actor };
}

export function getKcBinPath(): string {
  return path.join(os.homedir(), ".local", "bin", "kc");
}

export function isKcCliInstalled(): boolean {
  try {
    fs.accessSync(getKcBinPath(), fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function writeFileAtomic0600(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const suffix = `${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  const tmpPath = `${filePath}.tmp.${suffix}`;
  const fd = fs.openSync(tmpPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
  try {
    fs.writeFileSync(fd, content, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, filePath);
}

function getVaultPaths(cfg: VaultConfig) {
  return {
    shellList: path.join(cfg.configDir, "shell-exports.txt"),
    mcpList: path.join(cfg.configDir, "mcp-only.txt"),
    auditFile: path.join(cfg.configDir, "audit-meta.json"),
    integrationsFile: path.join(cfg.configDir, "local-integrations.json"),
  };
}

export function ensureVaultFiles(cfg = resolveVaultConfig()): void {
  fs.mkdirSync(cfg.configDir, { recursive: true, mode: 0o700 });
  const p = getVaultPaths(cfg);
  if (!fs.existsSync(p.shellList)) {
    writeFileAtomic0600(
      p.shellList,
      `# Secrets auto-exported in zsh, bash, fish & launchctl (service: ${cfg.service})\n`,
    );
  }
  if (!fs.existsSync(p.mcpList)) {
    writeFileAtomic0600(
      p.mcpList,
      `# Secrets kept in OS Keystore only - injected on demand via kc exec (service: ${cfg.service})\n`,
    );
  }
}

export function readNameList(filePath: string): string[] {
  if (!fs.existsSync(filePath)) return [];
  const out: string[] = [];
  for (const raw of fs.readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const s = raw.trim();
    if (s && !s.startsWith("#") && VALID_VAR_NAME_RE.test(s) && !out.includes(s)) {
      out.push(s);
    }
  }
  return out;
}

function addNameToList(filePath: string, headerComment: string, name: string): void {
  const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf8") : `${headerComment}\n`;
  const cur = readNameList(filePath);
  if (cur.includes(name)) return;
  const normalized = existing.endsWith("\n") ? existing : `${existing}\n`;
  writeFileAtomic0600(filePath, `${normalized}${name}\n`);
}

function removeNameFromList(filePath: string, name: string): void {
  if (!fs.existsSync(filePath)) return;
  const kept = fs
    .readFileSync(filePath, "utf8")
    .split(/\r?\n/)
    .filter((l) => l.trim() !== name);
  writeFileAtomic0600(filePath, `${kept.join("\n").replace(/\n*$/, "")}\n`);
}

function loadAuditMap(auditFile: string): Record<string, AuditRecord> {
  if (!fs.existsSync(auditFile)) return {};
  try {
    return JSON.parse(fs.readFileSync(auditFile, "utf8")) as Record<string, AuditRecord>;
  } catch {
    return {};
  }
}

function saveAuditMap(auditFile: string, map: Record<string, AuditRecord>): void {
  writeFileAtomic0600(auditFile, `${JSON.stringify(map, null, 2)}\n`);
}

export function loadIntegrations(cfg = resolveVaultConfig()): LocalIntegrations {
  const { integrationsFile } = getVaultPaths(cfg);
  if (!fs.existsSync(integrationsFile)) return {};
  try {
    return JSON.parse(fs.readFileSync(integrationsFile, "utf8")) as LocalIntegrations;
  } catch {
    return {};
  }
}

function auditRecordKey(service: string, account: string, primaryService: string): string {
  return service === primaryService ? account : `${service}/${account}`;
}

function formatActor(cfg: VaultConfig, source: string): string {
  const user = cfg.actor || os.userInfo().username;
  return `${user} (${source})`;
}

function nowUtcMinute(): string {
  return new Date().toISOString().slice(0, 16).replace("T", " ");
}

/**
 * Zero-decryption fast inventory:
 * 1) Queries existence + cdat/mdat of every registered and linked item in ONE
 *    batched `security -i` subprocess (~24 ms, no `-w` flag).
 * 2) Reuses non-secret `{ length, sha8, jwt }` fingerprints from `audit-meta.json`
 *    whenever `cached_mdat === meta.mdat`.
 * 3) Only reads `-w` for newly discovered items or items modified outside `kc`
 *    (`cached_mdat !== meta.mdat`), then caches their non-secret fingerprint.
 */
export async function listVaultStateAsync(cfg = resolveVaultConfig()): Promise<VaultState> {
  ensureVaultFiles(cfg);
  const paths = getVaultPaths(cfg);
  const shellNames = readNameList(paths.shellList).sort();
  const shellSet = new Set(shellNames);
  const mcpNames = readNameList(paths.mcpList)
    .filter((n) => !shellSet.has(n))
    .sort();
  const integrations = loadIntegrations(cfg);
  const auditMap = loadAuditMap(paths.auditFile);
  let auditDirty = false;

  const queryMap = new Map<string, { service: string; account: string }>();
  const addQuery = (service: string, account: string) => {
    try {
      assertSafeKeystoreId(service, "service");
      assertSafeKeystoreId(account, "account");
      queryMap.set(`${service}\u0000${account}`, { service, account });
    } catch {
      // skip malformed external entry
    }
  };

  for (const n of shellNames) addQuery(cfg.service, n);
  for (const n of mcpNames) addQuery(cfg.service, n);
  for (const view of integrations.extra_keychain_views || []) {
    for (const acct of view.accounts || []) addQuery(view.service, acct);
  }
  for (const [srcName, targets] of Object.entries(integrations.sync_on_set || {})) {
    addQuery(cfg.service, srcName);
    for (const t of targets || []) {
      if (t.service && t.account) addQuery(t.service, t.account);
    }
  }

  const metaByKey = await keystoreBatchMetadataAsync([...queryMap.values()]);
  const fallbackUser = os.userInfo().username;

  async function resolveFingerprint(service: string, account: string) {
    const mKey = `${service}\u0000${account}`;
    const meta = metaByKey.get(mKey) ?? { exists: false };
    const aKey = auditRecordKey(service, account, cfg.service);
    const rec = auditMap[aKey];
    if (!meta.exists) {
      return {
        present: false,
        length: 0,
        sha8: "-",
        jwt: { isJwt: false } as JwtInfo,
        createdAt: undefined,
        updatedAt: rec?.updated_at,
        updatedBy: rec?.updated_by,
        lastAction: rec?.action,
      };
    }

    const cacheHit =
      rec !== undefined &&
      typeof rec.sha8 === "string" &&
      typeof rec.length === "number" &&
      rec.jwt !== undefined &&
      (meta.mdat === undefined || rec.cached_mdat === meta.mdat);

    let length = rec?.length ?? 0;
    let sha8 = rec?.sha8 ?? "-";
    let jwt: JwtInfo = rec?.jwt ? refreshJwtDynamicFields(rec.jwt) : { isJwt: false };

    if (!cacheHit) {
      const rawVal = await keystoreGetAsync(service, account);
      if (rawVal !== null) {
        length = rawVal.length;
        sha8 = computeSha8(rawVal);
        jwt = inspectJwt(rawVal);
        auditMap[aKey] = {
          ...rec,
          cached_mdat: meta.mdat,
          length,
          sha8,
          jwt,
        };
        auditDirty = true;
      }
    }

    return {
      present: true,
      length,
      sha8,
      jwt,
      createdAt: meta.cdat,
      updatedAt: rec?.updated_at || meta.mdat,
      updatedBy: rec?.updated_by || (meta.mdat ? fallbackUser : undefined),
      lastAction: rec?.action,
    };
  }

  const items: SecretItem[] = [];
  for (const name of shellNames) {
    const fp = await resolveFingerprint(cfg.service, name);
    items.push({
      id: `${cfg.service}:${name}`,
      name,
      service: cfg.service,
      label: cfg.service,
      scope: "shell+gui",
      readOnlyExternal: false,
      ...fp,
    });
  }
  for (const name of mcpNames) {
    const fp = await resolveFingerprint(cfg.service, name);
    items.push({
      id: `${cfg.service}:${name}`,
      name,
      service: cfg.service,
      label: cfg.service,
      scope: "mcp-only",
      readOnlyExternal: false,
      ...fp,
    });
  }

  const staleViews: StaleViewItem[] = [];
  for (const view of integrations.extra_keychain_views || []) {
    const lbl = view.label || view.service;
    for (const acct of view.accounts || []) {
      const mKey = `${view.service}\u0000${acct}`;
      const meta = metaByKey.get(mKey);
      if (!meta?.exists) {
        staleViews.push({ service: view.service, account: acct, label: lbl });
        continue;
      }
      const fp = await resolveFingerprint(view.service, acct);
      items.push({
        id: `${view.service}:${acct}`,
        name: acct,
        service: view.service,
        label: lbl,
        scope: "external",
        readOnlyExternal: true,
        ...fp,
      });
    }
  }

  const pendingSync: PendingSyncItem[] = [];
  for (const [srcName, targets] of Object.entries(integrations.sync_on_set || {})) {
    const srcExists = metaByKey.get(`${cfg.service}\u0000${srcName}`)?.exists ?? false;
    for (const t of targets || []) {
      if (!t.service || !t.account) continue;
      if (!srcExists) {
        pendingSync.push({
          sourceName: srcName,
          targetService: t.service,
          targetAccount: t.account,
          reason: "source missing",
        });
      } else if (!(metaByKey.get(`${t.service}\u0000${t.account}`)?.exists ?? false)) {
        pendingSync.push({
          sourceName: srcName,
          targetService: t.service,
          targetAccount: t.account,
          reason: "target not created yet",
        });
      }
    }
  }

  if (auditDirty) {
    saveAuditMap(paths.auditFile, auditMap);
  }

  return {
    service: cfg.service,
    configDir: cfg.configDir,
    items,
    pendingSync,
    staleViews,
  };
}

function launchctlSetOrUnset(action: "setenv" | "unsetenv", name: string, value?: string): Promise<void> {
  if (detectKeystorePlatform() !== "darwin") return Promise.resolve();
  const args = action === "setenv" && value !== undefined ? ["setenv", name, value] : ["unsetenv", name];
  return new Promise((resolve) => {
    execFile("/bin/launchctl", args, () => resolve());
  });
}

export async function saveSecretAsync(
  name: string,
  value: string,
  options?: {
    scope?: "shell+gui" | "mcp-only";
    keepExistingScope?: boolean;
    source?: string;
    cfg?: VaultConfig;
  },
): Promise<{ name: string; scope: "shell+gui" | "mcp-only"; length: number; sha8: string; synced: string[] }> {
  const cfg = options?.cfg ?? resolveVaultConfig();
  ensureVaultFiles(cfg);
  const cleanName = name.trim();
  if (!VALID_VAR_NAME_RE.test(cleanName)) {
    throw new Error(`Invalid variable name "${cleanName}". Use letters, digits, and underscores only.`);
  }
  if (!value) {
    throw new Error("Secret value cannot be empty.");
  }

  const paths = getVaultPaths(cfg);
  const existingShell = readNameList(paths.shellList).includes(cleanName);
  const existingMcp = readNameList(paths.mcpList).includes(cleanName);
  const metaCheck = await keystoreBatchMetadataAsync([{ service: cfg.service, account: cleanName }]);
  const existed = metaCheck.get(`${cfg.service}\u0000${cleanName}`)?.exists ?? false;

  await keystoreSetAsync(cfg.service, cleanName, value);

  let finalScope: "shell+gui" | "mcp-only";
  if (options?.scope === "mcp-only" || (options?.keepExistingScope && existingMcp && !existingShell)) {
    removeNameFromList(paths.shellList, cleanName);
    addNameToList(paths.mcpList, `# Secrets kept in OS Keystore only - injected on demand via kc exec (service: ${cfg.service})`, cleanName);
    await launchctlSetOrUnset("unsetenv", cleanName);
    finalScope = "mcp-only";
  } else {
    removeNameFromList(paths.mcpList, cleanName);
    addNameToList(paths.shellList, `# Secrets auto-exported in zsh, bash, fish & launchctl (service: ${cfg.service})`, cleanName);
    await launchctlSetOrUnset("setenv", cleanName, value);
    finalScope = "shell+gui";
  }

  const postMeta = await keystoreBatchMetadataAsync([{ service: cfg.service, account: cleanName }]);
  const newMdat = postMeta.get(`${cfg.service}\u0000${cleanName}`)?.mdat;
  const sha8 = computeSha8(value);
  const jwt = inspectJwt(value);

  const auditMap = loadAuditMap(paths.auditFile);
  auditMap[cleanName] = {
    updated_at: nowUtcMinute(),
    updated_by: formatActor(cfg, options?.source || "kc-cli"),
    action: existed ? "rotated" : "created",
    cached_mdat: newMdat,
    length: value.length,
    sha8,
    jwt,
  };

  const integrations = loadIntegrations(cfg);
  const targets = integrations.sync_on_set?.[cleanName] || [];
  const synced: string[] = [];
  if (targets.length > 0) {
    const targetMeta = await keystoreBatchMetadataAsync(
      targets.filter((t) => t.service && t.account).map((t) => ({ service: t.service, account: t.account })),
    );
    for (const t of targets) {
      if (!t.service || !t.account) continue;
      const tExists = targetMeta.get(`${t.service}\u0000${t.account}`)?.exists ?? false;
      if (t.create || tExists) {
        await keystoreSetAsync(t.service, t.account, value);
        const refreshed = await keystoreBatchMetadataAsync([{ service: t.service, account: t.account }]);
        auditMap[auditRecordKey(t.service, t.account, cfg.service)] = {
          updated_at: nowUtcMinute(),
          updated_by: formatActor(cfg, options?.source || "kc-cli"),
          action: tExists ? "synced" : "created",
          cached_mdat: refreshed.get(`${t.service}\u0000${t.account}`)?.mdat,
          length: value.length,
          sha8,
          jwt,
        };
        synced.push(`${t.service}/${t.account}`);
      }
    }
  }

  saveAuditMap(paths.auditFile, auditMap);
  syncRaycastScriptDropdowns(cfg);
  return { name: cleanName, scope: finalScope, length: value.length, sha8, synced };
}

export async function deleteSecretAsync(name: string, cfg = resolveVaultConfig()): Promise<boolean> {
  ensureVaultFiles(cfg);
  const cleanName = name.trim();
  const paths = getVaultPaths(cfg);
  const removed = await keystoreDeleteAsync(cfg.service, cleanName);
  removeNameFromList(paths.shellList, cleanName);
  removeNameFromList(paths.mcpList, cleanName);
  await launchctlSetOrUnset("unsetenv", cleanName);

  const auditMap = loadAuditMap(paths.auditFile);
  if (cleanName in auditMap) {
    delete auditMap[cleanName];
    saveAuditMap(paths.auditFile, auditMap);
  }
  syncRaycastScriptDropdowns(cfg);
  return removed;
}

export async function renameSecretAsync(oldName: string, newName: string, source = "kc-cli", cfg = resolveVaultConfig()): Promise<{ scope: "shell+gui" | "mcp-only"; sha8: string }> {
  if (!VALID_VAR_NAME_RE.test(newName)) {
    throw new Error(`Invalid target variable name "${newName}".`);
  }
  const val = await keystoreGetAsync(cfg.service, oldName);
  if (val === null) {
    throw new Error(`Secret "${oldName}" not found in service "${cfg.service}".`);
  }
  const paths = getVaultPaths(cfg);
  const isMcp = readNameList(paths.mcpList).includes(oldName) && !readNameList(paths.shellList).includes(oldName);
  const saved = await saveSecretAsync(newName, val, { scope: isMcp ? "mcp-only" : "shell+gui", source, cfg });
  await deleteSecretAsync(oldName, cfg);
  return { scope: saved.scope, sha8: saved.sha8 };
}

export async function toggleSecretScopeAsync(
  name: string,
  currentScope: "shell+gui" | "mcp-only",
  source = "raycast",
  cfg = resolveVaultConfig(),
): Promise<"shell+gui" | "mcp-only"> {
  ensureVaultFiles(cfg);
  const val = await keystoreGetAsync(cfg.service, name);
  if (val === null) {
    throw new Error(`Secret "${name}" not found in Keychain.`);
  }
  const paths = getVaultPaths(cfg);
  const nextScope = currentScope === "shell+gui" ? "mcp-only" : "shell+gui";
  if (nextScope === "mcp-only") {
    removeNameFromList(paths.shellList, name);
    addNameToList(paths.mcpList, `# Secrets kept in OS Keystore only - injected on demand via kc exec (service: ${cfg.service})`, name);
    await launchctlSetOrUnset("unsetenv", name);
  } else {
    removeNameFromList(paths.mcpList, name);
    addNameToList(paths.shellList, `# Secrets auto-exported in zsh, bash, fish & launchctl (service: ${cfg.service})`, name);
    await launchctlSetOrUnset("setenv", name, val);
  }
  const auditMap = loadAuditMap(paths.auditFile);
  auditMap[name] = {
    ...auditMap[name],
    updated_at: nowUtcMinute(),
    updated_by: formatActor(cfg, source),
    action: `scope->${nextScope}`,
  };
  saveAuditMap(paths.auditFile, auditMap);
  syncRaycastScriptDropdowns(cfg);
  return nextScope;
}

export interface SyncTargetsSummary {
  ok: boolean;
  created: number;
  updated: number;
  unchanged: number;
  failed: number;
  lines: string[];
}

export async function syncLinkedTargetsAsync(
  filterNames?: string[],
  source = "kc-sync",
  cfg = resolveVaultConfig(),
): Promise<SyncTargetsSummary> {
  ensureVaultFiles(cfg);
  const integrations = loadIntegrations(cfg);
  const rawPlan = integrations.sync_on_set || {};
  const planEntries = filterNames && filterNames.length > 0
    ? filterNames.map((n) => [n, rawPlan[n] || []] as const)
    : Object.entries(rawPlan);

  if (planEntries.length === 0) {
    return {
      ok: true,
      created: 0,
      updated: 0,
      unchanged: 0,
      failed: 0,
      lines: ["kc sync: nothing declared in sync_on_set (local-integrations.json)."],
    };
  }

  const paths = getVaultPaths(cfg);
  const auditMap = loadAuditMap(paths.auditFile);
  let created = 0;
  let updated = 0;
  let unchanged = 0;
  let failed = 0;
  const lines: string[] = [];

  for (const [name, targets] of planEntries) {
    const val = await keystoreGetAsync(cfg.service, name);
    if (val === null) {
      lines.push(`  ${name}: not in Keystore (service '${cfg.service}'), skipped`);
      failed += 1;
      continue;
    }
    if (!targets || targets.length === 0) {
      lines.push(`  ${name}: no target declared`);
      continue;
    }
    const digest = computeSha8(val);
    const jwt = inspectJwt(val);
    for (const t of targets) {
      if (!t.service || !t.account) continue;
      try {
        const cur = await keystoreGetAsync(t.service, t.account);
        if (cur === val) {
          unchanged += 1;
          lines.push(`  ${name} -> ${t.service}/${t.account}: unchanged (sha256[:8]=${digest})`);
        } else {
          await keystoreSetAsync(t.service, t.account, val);
          const refreshed = await keystoreBatchMetadataAsync([{ service: t.service, account: t.account }]);
          const word = cur === null ? "created" : "updated";
          if (cur === null) created += 1;
          else updated += 1;
          auditMap[auditRecordKey(t.service, t.account, cfg.service)] = {
            updated_at: nowUtcMinute(),
            updated_by: formatActor(cfg, source),
            action: word,
            cached_mdat: refreshed.get(`${t.service}\u0000${t.account}`)?.mdat,
            length: val.length,
            sha8: digest,
            jwt,
          };
          lines.push(`  ${name} -> ${t.service}/${t.account}: ${word} (sha256[:8]=${digest})`);
        }
      } catch {
        failed += 1;
        lines.push(`  ${name} -> ${t.service}/${t.account}: FAILED`);
      }
    }
  }

  saveAuditMap(paths.auditFile, auditMap);
  lines.push(`kc sync: ${created} created, ${updated} updated, ${unchanged} unchanged, ${failed} failed`);
  return { ok: failed === 0, created, updated, unchanged, failed, lines };
}

export async function syncGuiEnvironmentAsync(cfg = resolveVaultConfig()): Promise<number> {
  ensureVaultFiles(cfg);
  const paths = getVaultPaths(cfg);
  const names = readNameList(paths.shellList);
  let count = 0;
  await Promise.all(
    names.map(async (n) => {
      const val = await keystoreGetAsync(cfg.service, n);
      if (val !== null) {
        await launchctlSetOrUnset("setenv", n, val);
        count += 1;
      }
    }),
  );
  return count;
}

export function syncRaycastScriptDropdowns(cfg = resolveVaultConfig(), customDir?: string): number {
  const dir = customDir || cfg.raycastScriptsDir;
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) return 0;
  ensureVaultFiles(cfg);
  const paths = getVaultPaths(cfg);
  const shellVars = readNameList(paths.shellList).sort();
  const shellSet = new Set(shellVars);
  const mcpVars = readNameList(paths.mcpList)
    .filter((n) => !shellSet.has(n))
    .sort();

  const items: Array<{ title: string; value: string }> = [];
  for (const n of shellVars) items.push({ title: `${n} (shell+gui)`, value: n });
  for (const n of mcpVars) items.push({ title: `${n} (mcp-only)`, value: n });
  if (items.length === 0) items.push({ title: "No secrets stored yet (use kc set)", value: "" });

  let updated = 0;
  for (const fn of fs.readdirSync(dir).sort()) {
    if (!fn.endsWith(".sh")) continue;
    const fp = path.join(dir, fn);
    let content: string;
    try {
      content = fs.readFileSync(fp, "utf8");
    } catch {
      continue;
    }
    if (!content.includes("# kc-managed-dropdown")) continue;
    const replaced = content.replace(
      /^(# @raycast\.argument1\s+)(\{.*\})\s*$/m,
      (_match, prefix: string, jsonPart: string) => {
        try {
          const parsed = JSON.parse(jsonPart) as Record<string, unknown>;
          parsed.data = items;
          return `${prefix}${JSON.stringify(parsed)}`;
        } catch {
          return _match;
        }
      },
    );
    if (replaced !== content) {
      const mode = fs.statSync(fp).mode;
      writeFileAtomic0600(fp, replaced);
      fs.chmodSync(fp, mode);
      updated += 1;
    }
  }
  return updated;
}

// ─── Concealed clipboard & quoting helpers ───

const CONCEALED_JXA = [
  "ObjC.import('AppKit'); ObjC.import('Foundation');",
  "const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;",
  "const str = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding);",
  "const pb = $.NSPasteboard.generalPasteboard;",
  "pb.clearContents;",
  "pb.setStringForType(str, $.NSPasteboardTypeString);",
  "pb.setDataForType($.NSData.data, $('org.nspasteboard.ConcealedType'));",
  "pb.setDataForType($.NSData.data, $('org.nspasteboard.TransientType'));",
  "pb.setDataForType($.NSData.data, $('org.nspasteboard.AutoGeneratedType'));",
].join("");

export async function copySecretConcealedAsync(value: string, autoClearSeconds = 45): Promise<void> {
  const platform = detectKeystorePlatform();
  if (platform === "darwin") {
    await new Promise<void>((resolve, reject) => {
      const child = spawn("/usr/bin/osascript", ["-l", "JavaScript", "-e", CONCEALED_JXA], {
        stdio: ["pipe", "ignore", "ignore"],
      });
      child.on("error", reject);
      child.on("close", (code) => (code === 0 ? resolve() : reject(new Error("osascript clipboard failed"))));
      child.stdin.end(value, "utf8");
    });

    if (autoClearSeconds > 0) {
      const expectedHash = crypto.createHash("sha256").update(value, "utf8").digest("hex");
      const cleanerScript = `
        const { execFileSync, spawnSync } = require("node:child_process");
        const crypto = require("node:crypto");
        setTimeout(() => {
          try {
            const cur = execFileSync("/usr/bin/pbpaste", { encoding: "utf8" });
            const h = crypto.createHash("sha256").update(cur, "utf8").digest("hex");
            if (h === "${expectedHash}") {
              spawnSync("/usr/bin/pbcopy", { input: "", encoding: "utf8" });
            }
          } catch {}
        }, ${autoClearSeconds * 1000});
      `;
      const detached = spawn(process.execPath, ["-e", cleanerScript], {
        detached: true,
        stdio: "ignore",
      });
      detached.unref();
    }
    return;
  }

  if (platform === "win32") {
    // Set clipboard with Windows 11 History & Cloud-Sync exclusion flags
    const psSet = `
$val = [Console]::In.ReadToEnd()
Add-Type -AssemblyName System.Windows.Forms
$do = New-Object System.Windows.Forms.DataObject
$do.SetText($val)
$zero = New-Object System.IO.MemoryStream (,[byte[]](0,0,0,0))
$do.SetData('CanIncludeInClipboardHistory', $false, $zero)
$do.SetData('CanUploadToCloudClipboard', $false, $zero)
$do.SetData('ExcludeClipboardContentFromMonitorProcessing', $false, $zero)
[System.Windows.Forms.Clipboard]::SetDataObject($do, $true)
`;
    await new Promise<void>((resolve, reject) => {
      const child = spawn("powershell.exe", ["-NoProfile", "-STA", "-NonInteractive", "-Command", psSet], {
        stdio: ["pipe", "ignore", "ignore"],
      });
      child.on("error", reject);
      child.on("close", () => resolve());
      child.stdin.end(value, "utf8");
    });

    if (autoClearSeconds > 0) {
      const expectedHash = crypto.createHash("sha256").update(value, "utf8").digest("hex");
      const cleanerScript = `
        const { execFileSync } = require("node:child_process");
        const crypto = require("node:crypto");
        setTimeout(() => {
          try {
            const cur = execFileSync("powershell.exe", ["-NoProfile", "-STA", "-NonInteractive", "-Command", "[Console]::Out.Write((Get-Clipboard -Raw))"], { encoding: "utf8" });
            const h = crypto.createHash("sha256").update(cur, "utf8").digest("hex");
            if (h === "${expectedHash}") {
              execFileSync("powershell.exe", ["-NoProfile", "-STA", "-NonInteractive", "-Command", "Set-Clipboard -Value $null"]);
            }
          } catch {}
        }, ${autoClearSeconds * 1000});
      `;
      const detached = spawn(process.execPath, ["-e", cleanerScript], { detached: true, stdio: "ignore" });
      detached.unref();
    }
    return;
  }

  await new Promise<void>((resolve, reject) => {
    const child = spawn("xclip", ["-selection", "clipboard"], { stdio: ["pipe", "ignore", "ignore"] });
    child.on("error", reject);
    child.on("close", () => resolve());
    child.stdin.end(value, "utf8");
  });
}

export function quotePosixSh(val: string): string {
  return `'${val.replace(/'/g, "'\\''")}'`;
}

export function quoteFish(val: string): string {
  return `'${val.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
}

export function quotePowerShell(val: string): string {
  return `'${val.replace(/'/g, "''")}'`;
}

export function parseExecArgs(args: ReadonlyArray<string>): {
  pairs: Array<[targetEnv: string, sourceKey: string]>;
  command: string[];
} {
  const sep = args.indexOf("--");
  if (sep <= 0 || sep === args.length - 1) {
    throw new Error("Usage: kc exec <VAR|DST=SRC>... -- <command> [args...]");
  }
  const pairs: Array<[string, string]> = [];
  for (const spec of args.slice(0, sep)) {
    if (spec.includes("=")) {
      const [dst, src] = spec.split("=", 2);
      if (!dst || !src || !VALID_VAR_NAME_RE.test(dst) || !VALID_VAR_NAME_RE.test(src)) {
        throw new Error(`Invalid variable mapping "${spec}". Expected DST_VAR=SRC_VAR.`);
      }
      pairs.push([dst, src]);
    } else {
      if (!VALID_VAR_NAME_RE.test(spec)) {
        throw new Error(`Invalid variable name "${spec}".`);
      }
      pairs.push([spec, spec]);
    }
  }
  return { pairs, command: [...args.slice(sep + 1)] };
}

export function checkRevealAllowed(
  name: string,
  opts?: { env?: NodeJS.ProcessEnv; stdinTty?: boolean; stdoutTty?: boolean },
): { ok: boolean; reason?: string } {
  const env = opts?.env ?? process.env;
  const stdinTty = opts?.stdinTty ?? Boolean(process.stdin.isTTY);
  const stdoutTty = opts?.stdoutTty ?? Boolean(process.stdout.isTTY);
  if (!stdinTty || !stdoutTty) {
    return {
      ok: false,
      reason: `Refusing to print "${name}" on a non-interactive pipe or redirected stream.`,
    };
  }
  if (env.TERM === "dumb") {
    return { ok: false, reason: `Refusing to print "${name}" in a dumb/headless terminal.` };
  }
  for (const marker of NON_INTERACTIVE_ENV_MARKERS) {
    if (env[marker]) {
      return {
        ok: false,
        reason: `Refusing to print "${name}" inside an automated runner (${marker} is set). Use kc exec instead.`,
      };
    }
  }
  return { ok: true };
}

export function buildRaycastMcpArgs(name: string): string {
  return JSON.stringify(["exec", name, "--", "/path/to/mcp-server"]);
}

export function buildMcpJsonEntry(name: string): string {
  return JSON.stringify(
    {
      "my-mcp-server": {
        command: getKcBinPath(),
        args: ["exec", name, "--", "/path/to/mcp-server"],
      },
    },
    null,
    2,
  );
}

export function buildCliCommand(name: string): string {
  return `kc exec ${name} -- your-command --flag`;
}
