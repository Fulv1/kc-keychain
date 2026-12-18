import { getPreferenceValues } from "@raycast/api";
import os from "node:os";
import path from "node:path";
import { VaultConfig, resolveVaultConfig } from "./core/vault";

interface ExtensionPrefs {
  keychainService?: string;
  configDirectory?: string;
}

function expandTilde(p: string): string {
  if (p === "~") return os.homedir();
  if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
  return p;
}

export function getExtensionVaultConfig(): VaultConfig {
  const prefs = getPreferenceValues<ExtensionPrefs>();
  const service = prefs.keychainService?.trim() || undefined;
  const configDir = prefs.configDirectory?.trim() ? expandTilde(prefs.configDirectory.trim()) : undefined;
  return resolveVaultConfig({ service, configDir });
}
