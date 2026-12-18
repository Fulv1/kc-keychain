import {
  Action,
  ActionPanel,
  Alert,
  Clipboard,
  Color,
  Detail,
  Icon,
  List,
  LocalStorage,
  Toast,
  confirmAlert,
  showToast,
} from "@raycast/api";
import { useCallback, useEffect, useState } from "react";
import { EntryForm } from "./EntryForm";
import { keystoreGetAsync } from "./core/keystore";
import {
  SecretItem,
  VaultState,
  buildCliCommand,
  buildMcpJsonEntry,
  buildRaycastMcpArgs,
  deleteSecretAsync,
  getKcBinPath,
  isKcCliInstalled,
  listVaultStateAsync,
  syncLinkedTargetsAsync,
  toggleSecretScopeAsync,
} from "./core/vault";
import { getExtensionVaultConfig } from "./prefs";

const CACHE_KEY = "kc-vault-metadata-cache-v2";

function SecretDetailView({ item }: { item: SecretItem }) {
  const [revealed, setRevealed] = useState<string | null>(null);
  const [loadingSecret, setLoadingSecret] = useState<boolean>(false);
  const kcBin = getKcBinPath();

  const jwtBlock = item.jwt.isJwt
    ? [
        "### Decoded JWT Metadata (Non-Secret Claims)",
        `- **Status**: \`${item.jwt.status || "valid"}\``,
        item.jwt.expDate ? `- **Expires**: \`${item.jwt.expDate}\` (${item.jwt.daysLeft}d)` : "",
        item.jwt.iatDate ? `- **Issued**: \`${item.jwt.iatDate}\`` : "",
        item.jwt.issuer ? `- **Issuer**: \`${item.jwt.issuer}\`` : "",
        item.jwt.subject ? `- **Subject**: \`${item.jwt.subject}\`` : "",
        "",
      ]
        .filter(Boolean)
        .join("\n")
    : "";

  const valueSection = revealed
    ? `### Secret Value (Decrypted in Memory Only)\n\`\`\`text\n${revealed}\n\`\`\`\n`
    : `### Secret Value\n*Not decrypted during list browsing. Press \`Cmd+R\` to reveal temporarily or \`Enter\` to copy concealed.*\n`;

  const auditBlock = [
    "### Audit Trail",
    `- **Last Modified (UTC)**: \`${item.updatedAt || "unknown"}\``,
    `- **Modified By**: \`${item.updatedBy || "unknown"}\``,
    item.createdAt ? `- **Created in Keychain (UTC)**: \`${item.createdAt}\`` : "",
    item.lastAction ? `- **Last Action**: \`${item.lastAction}\`` : "",
    "",
  ]
    .filter(Boolean)
    .join("\n");

  const md = [
    `# \`${item.name}\``,
    `- **Keychain Service**: \`${item.service}\` · **Scope**: \`${item.scope}\` · **Length**: \`${item.length} chars\` · **SHA-256[:8]**: \`#${item.sha8}\``,
    "",
    auditBlock,
    valueSection,
    jwtBlock,
    item.readOnlyExternal
      ? ""
      : [
          "### Zero-Plaintext Usage Snippets",
          "**1. Raycast AI MCP UI (`Settings -> AI -> MCP`)**",
          `- **Command**: \`${kcBin}\``,
          `- **Arguments**: \`${buildRaycastMcpArgs(item.name)}\``,
          "",
          "**2. MCP JSON (`claude_desktop_config.json` / `mcp_config.json`)**",
          "```json",
          buildMcpJsonEntry(item.name),
          "```",
          "",
          "**3. Terminal / Scripts (`zsh`, `bash`, `fish`)**",
          "```bash",
          buildCliCommand(item.name),
          "```",
        ].join("\n"),
  ]
    .filter(Boolean)
    .join("\n");

  return (
    <Detail
      isLoading={loadingSecret}
      navigationTitle={item.name}
      markdown={md}
      actions={
        <ActionPanel>
          <Action
            title="Copy Secret Value (Concealed)"
            icon={Icon.Key}
            onAction={async () => {
              setLoadingSecret(true);
              try {
                const v = await keystoreGetAsync(item.service, item.name);
                if (!v) return;
                await Clipboard.copy(v, { concealed: true });
                await showToast({
                  style: Toast.Style.Success,
                  title: `Copied ${item.name} (concealed)`,
                  message: "Hidden from Raycast Clipboard History",
                });
              } finally {
                setLoadingSecret(false);
              }
            }}
          />
          <Action
            title={revealed ? "Hide Secret Value" : "Reveal Secret Value"}
            icon={revealed ? Icon.EyeDisabled : Icon.Eye}
            shortcut={{ modifiers: ["cmd"], key: "r" }}
            onAction={async () => {
              if (revealed) {
                setRevealed(null);
              } else {
                setLoadingSecret(true);
                try {
                  setRevealed(await keystoreGetAsync(item.service, item.name));
                } finally {
                  setLoadingSecret(false);
                }
              }
            }}
          />
          {!item.readOnlyExternal && (
            <>
              <Action.CopyToClipboard
                title="Copy Raycast MCP Arguments"
                content={buildRaycastMcpArgs(item.name)}
                shortcut={{ modifiers: ["cmd", "shift"], key: "c" }}
              />
              <Action.CopyToClipboard
                title="Copy MCP JSON Block"
                content={buildMcpJsonEntry(item.name)}
                shortcut={{ modifiers: ["cmd", "shift"], key: "j" }}
              />
            </>
          )}
        </ActionPanel>
      }
    />
  );
}

export default function ManageSecretsCommand() {
  const [state, setState] = useState<VaultState | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [filter, setFilter] = useState<string>("all");
  const cliInstalled = isKcCliInstalled();

  const reload = useCallback(async () => {
    setIsLoading(true);
    try {
      const cfg = getExtensionVaultConfig();
      const fresh = await listVaultStateAsync(cfg);
      setState(fresh);
      await LocalStorage.setItem(CACHE_KEY, JSON.stringify(fresh));
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Failed to read Keychain metadata",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    void (async () => {
      const cached = await LocalStorage.getItem<string>(CACHE_KEY);
      if (cached && active) {
        try {
          setState(JSON.parse(cached) as VaultState);
        } catch {
          // ignore stale cache
        }
      }
      if (active) await reload();
    })();
    return () => {
      active = false;
    };
  }, [reload]);

  const items = state?.items ?? [];
  const filtered = items.filter((it) => (filter === "all" ? true : it.scope === filter));
  const shellItems = filtered.filter((i) => i.scope === "shell+gui");
  const mcpItems = filtered.filter((i) => i.scope === "mcp-only");
  const extItems = filtered.filter((i) => i.scope === "external");

  function renderAccessories(item: SecretItem): List.Item.Accessory[] {
    const acc: List.Item.Accessory[] = [];
    if (!item.present) {
      acc.push({ tag: { value: "MISSING", color: Color.Red } });
      return acc;
    }
    if (item.jwt.isJwt) {
      if (item.jwt.status === "expired") {
        acc.push({ tag: { value: `EXPIRED ${item.jwt.expDate || ""}`.trim(), color: Color.Red } });
      } else if (item.jwt.status === "expiring_soon") {
        acc.push({ tag: { value: `exp ${item.jwt.daysLeft}d`, color: Color.Orange } });
      } else if (item.jwt.expDate) {
        acc.push({ tag: { value: `exp ${item.jwt.expDate}`, color: Color.Green } });
      } else {
        acc.push({ tag: { value: "JWT", color: Color.Green } });
      }
    }
    if (item.scope === "shell+gui") {
      acc.push({ tag: { value: "shell+gui", color: Color.Blue } });
    } else if (item.scope === "mcp-only") {
      acc.push({ tag: { value: "mcp-only", color: Color.Purple } });
    } else {
      acc.push({ tag: { value: item.label, color: Color.SecondaryText } });
    }
    acc.push({ text: `${item.length}c · #${item.sha8}` });
    return acc;
  }

  function renderIcon(item: SecretItem) {
    if (!item.present || item.jwt.status === "expired") {
      return { source: Icon.ExclamationMark, tintColor: Color.Red };
    }
    if (item.scope === "mcp-only") {
      return { source: Icon.Lock, tintColor: Color.Purple };
    }
    if (item.scope === "external") {
      return { source: Icon.Shield, tintColor: Color.SecondaryText };
    }
    return { source: Icon.Key, tintColor: Color.Blue };
  }

  async function handleSyncTargets() {
    const toast = await showToast({ style: Toast.Style.Animated, title: "Syncing linked Keychain targets..." });
    try {
      const cfg = getExtensionVaultConfig();
      const res = await syncLinkedTargetsAsync(undefined, "raycast-sync", cfg);
      toast.style = res.ok ? Toast.Style.Success : Toast.Style.Failure;
      toast.title = res.ok
        ? `Synced: ${res.created} created, ${res.updated} updated, ${res.unchanged} unchanged`
        : `${res.failed} target(s) failed`;
      await reload();
    } catch (err) {
      toast.style = Toast.Style.Failure;
      toast.title = "Sync failed";
      toast.message = err instanceof Error ? err.message : String(err);
    }
  }

  function renderItem(item: SecretItem) {
    return (
      <List.Item
        key={item.id}
        title={item.name}
        subtitle={item.updatedAt ? `${item.updatedAt} · ${item.updatedBy || ""}` : undefined}
        icon={renderIcon(item)}
        accessories={renderAccessories(item)}
        actions={
          <ActionPanel>
            <ActionPanel.Section title="Secret Actions">
              <Action
                title="Copy Secret Value (Concealed)"
                icon={Icon.Clipboard}
                onAction={async () => {
                  const val = await keystoreGetAsync(item.service, item.name);
                  if (!val) {
                    await showToast({ style: Toast.Style.Failure, title: `${item.name} not found in Keychain` });
                    return;
                  }
                  await Clipboard.copy(val, { concealed: true });
                  await showToast({
                    style: Toast.Style.Success,
                    title: `Copied ${item.name} (concealed)`,
                    message: `${val.length}c · Hidden from Clipboard History`,
                  });
                }}
              />
              <Action.Push
                title="Inspect Metadata & MCP Snippets"
                icon={Icon.Eye}
                shortcut={{ modifiers: ["cmd"], key: "i" }}
                target={<SecretDetailView item={item} />}
              />
              {!item.readOnlyExternal && (
                <Action.Push
                  title="Rotate Secret Value"
                  icon={Icon.RotateClockwise}
                  shortcut={{ modifiers: ["cmd"], key: "e" }}
                  target={
                    <EntryForm
                      initialName={item.name}
                      initialScope={item.scope === "mcp-only" ? "mcp-only" : "shell+gui"}
                      lockName={true}
                      onSaved={() => void reload()}
                    />
                  }
                />
              )}
            </ActionPanel.Section>

            {!item.readOnlyExternal && (
              <ActionPanel.Section title="Zero-Plaintext Snippets">
                <Action.CopyToClipboard
                  title="Copy Raycast MCP Arguments"
                  icon={Icon.Code}
                  content={buildRaycastMcpArgs(item.name)}
                  shortcut={{ modifiers: ["cmd", "shift"], key: "c" }}
                />
                <Action.CopyToClipboard
                  title="Copy MCP JSON Entry"
                  icon={Icon.CodeBlock}
                  content={buildMcpJsonEntry(item.name)}
                  shortcut={{ modifiers: ["cmd", "shift"], key: "j" }}
                />
                <Action.CopyToClipboard
                  title="Copy CLI Wrapper Command (kc exec)"
                  icon={Icon.Terminal}
                  content={buildCliCommand(item.name)}
                  shortcut={{ modifiers: ["cmd", "shift"], key: "k" }}
                />
                <Action.CopyToClipboard
                  title="Copy Variable Name Only"
                  icon={Icon.Tag}
                  content={item.name}
                  shortcut={{ modifiers: ["cmd", "opt"], key: "c" }}
                />
              </ActionPanel.Section>
            )}

            <ActionPanel.Section title="Manage">
              {!item.readOnlyExternal && (
                <Action
                  title={item.scope === "shell+gui" ? "Move to MCP-Only Scope" : "Move to Shell + GUI Scope"}
                  icon={Icon.Switch}
                  shortcut={{ modifiers: ["cmd"], key: "t" }}
                  onAction={async () => {
                    try {
                      const cfg = getExtensionVaultConfig();
                      const next = await toggleSecretScopeAsync(
                        item.name,
                        item.scope === "mcp-only" ? "mcp-only" : "shell+gui",
                        "raycast",
                        cfg,
                      );
                      await showToast({
                        style: Toast.Style.Success,
                        title: `${item.name} moved to ${next}`,
                      });
                      await reload();
                    } catch (err) {
                      await showToast({
                        style: Toast.Style.Failure,
                        title: "Scope change failed",
                        message: err instanceof Error ? err.message : String(err),
                      });
                    }
                  }}
                />
              )}
              <Action.Push
                title="Add New Secret"
                icon={Icon.Plus}
                shortcut={{ modifiers: ["cmd"], key: "n" }}
                target={<EntryForm onSaved={() => void reload()} />}
              />
              <Action
                title="Sync Linked Keychain Targets"
                icon={Icon.Link}
                shortcut={{ modifiers: ["cmd"], key: "s" }}
                onAction={() => void handleSyncTargets()}
              />
              <Action
                title="Refresh Secrets"
                icon={Icon.ArrowClockwise}
                shortcut={{ modifiers: ["cmd", "shift"], key: "r" }}
                onAction={() => void reload()}
              />
              {!item.readOnlyExternal && (
                <Action
                  title="Delete Secret from Keychain"
                  icon={Icon.Trash}
                  style={Action.Style.Destructive}
                  shortcut={{ modifiers: ["ctrl"], key: "x" }}
                  onAction={async () => {
                    const ok = await confirmAlert({
                      title: `Delete ${item.name} from Keychain?`,
                      message: "Removes the secret from macOS Keychain, launchctl, and kc registries.",
                      primaryAction: { title: "Delete Secret", style: Alert.ActionStyle.Destructive },
                    });
                    if (!ok) return;
                    const cfg = getExtensionVaultConfig();
                    await deleteSecretAsync(item.name, cfg);
                    await showToast({ style: Toast.Style.Success, title: `Deleted ${item.name}` });
                    await reload();
                  }}
                />
              )}
            </ActionPanel.Section>
          </ActionPanel>
        }
      />
    );
  }

  const pendingCount = state?.pendingSync.length ?? 0;

  return (
    <List
      isLoading={isLoading}
      searchBarPlaceholder="Search Keychain secrets by variable name..."
      searchBarAccessory={
        <List.Dropdown tooltip="Filter by Scope" value={filter} onChange={setFilter}>
          <List.Dropdown.Item title="All Keychain Secrets" value="all" icon={Icon.Key} />
          <List.Dropdown.Item title="Shell + GUI (Auto-Export)" value="shell+gui" icon={Icon.Terminal} />
          <List.Dropdown.Item title="MCP Only (kc exec)" value="mcp-only" icon={Icon.Lock} />
          <List.Dropdown.Item title="External Keychain Items" value="external" icon={Icon.Shield} />
        </List.Dropdown>
      }
      actions={
        <ActionPanel>
          <Action.Push title="Add New Secret" icon={Icon.Plus} target={<EntryForm onSaved={() => void reload()} />} />
        </ActionPanel>
      }
    >
      {!cliInstalled && (
        <List.Section title="CLI Companion Notice">
          <List.Item
            title="kc CLI not found at ~/.local/bin/kc"
            subtitle="Optional: install kc-keychain CLI to enable in-memory `kc exec` injection in shells and MCP servers"
            icon={{ source: Icon.Warning, tintColor: Color.Orange }}
            actions={
              <ActionPanel>
                <Action.OpenInBrowser title="View kc-keychain CLI Setup" url="https://github.com/Fulv1/kc-keychain" />
              </ActionPanel>
            }
          />
        </List.Section>
      )}

      {pendingCount > 0 && (
        <List.Section title="Pending Linked Sync">
          <List.Item
            title={`${pendingCount} linked Keychain target(s) waiting for sync`}
            subtitle="Press Enter or Cmd+S to propagate secrets declared in local-integrations.json"
            icon={{ source: Icon.Link, tintColor: Color.Orange }}
            actions={
              <ActionPanel>
                <Action title="Sync Linked Keychain Targets" icon={Icon.Link} onAction={() => void handleSyncTargets()} />
              </ActionPanel>
            }
          />
        </List.Section>
      )}

      {shellItems.length > 0 && (
        <List.Section title="Shell + GUI Auto-Export" subtitle={`${shellItems.length} secret(s)`}>
          {shellItems.map(renderItem)}
        </List.Section>
      )}

      {mcpItems.length > 0 && (
        <List.Section title="MCP / On-Demand Only (kc exec)" subtitle={`${mcpItems.length} secret(s)`}>
          {mcpItems.map(renderItem)}
        </List.Section>
      )}

      {extItems.length > 0 && (
        <List.Section title="External Keychain Items (Read-Only)" subtitle={`${extItems.length} item(s)`}>
          {extItems.map(renderItem)}
        </List.Section>
      )}
    </List>
  );
}
