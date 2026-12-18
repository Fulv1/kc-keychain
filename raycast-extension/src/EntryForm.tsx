import { Action, ActionPanel, Form, Icon, Toast, showToast, useNavigation } from "@raycast/api";
import { useState } from "react";
import { VALID_VAR_NAME_RE, saveSecretAsync } from "./core/vault";
import { getExtensionVaultConfig } from "./prefs";

export interface EntryFormProps {
  initialName?: string;
  initialScope?: "shell+gui" | "mcp-only";
  lockName?: boolean;
  onSaved?: () => void;
}

export function EntryForm({ initialName = "", initialScope = "shell+gui", lockName = false, onSaved }: EntryFormProps) {
  const { pop } = useNavigation();
  const [nameError, setNameError] = useState<string | undefined>();
  const [valueError, setValueError] = useState<string | undefined>();
  const [saving, setSaving] = useState<boolean>(false);

  async function handleSubmit(values: { name?: string; value: string; scope: string }) {
    const secretName = (lockName ? initialName : values.name || "").trim();
    if (!VALID_VAR_NAME_RE.test(secretName)) {
      setNameError("Use letters, digits, and underscores only (e.g. OPENAI_API_KEY).");
      return;
    }
    const secretVal = (values.value || "").trim();
    if (!secretVal) {
      setValueError("Secret value cannot be empty.");
      return;
    }

    setSaving(true);
    try {
      const targetScope = values.scope === "mcp-only" ? "mcp-only" : "shell+gui";
      const cfg = getExtensionVaultConfig();
      const res = await saveSecretAsync(secretName, secretVal, {
        scope: targetScope,
        keepExistingScope: false,
        source: "raycast",
        cfg,
      });
      const syncNote = res.synced.length > 0 ? ` · synced ${res.synced.length}` : "";
      await showToast({
        style: Toast.Style.Success,
        title: `Stored ${secretName} in Keychain`,
        message: `${targetScope} · ${secretVal.length}c · #${res.sha8}${syncNote}`,
      });
      if (onSaved) {
        onSaved();
        pop();
      }
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Failed to store secret",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setSaving(false);
    }
  }

  return (
    <Form
      isLoading={saving}
      navigationTitle={lockName ? `Rotate ${initialName}` : "Add or Rotate Keychain Secret"}
      actions={
        <ActionPanel>
          <Action.SubmitForm
            title={lockName ? "Rotate Secret in Keychain" : "Save Secret in Keychain"}
            icon={Icon.Key}
            onSubmit={handleSubmit}
          />
        </ActionPanel>
      }
    >
      {lockName ? (
        <Form.Description title="Variable Name" text={initialName} />
      ) : (
        <Form.TextField
          id="name"
          title="Variable Name"
          placeholder="OPENAI_API_KEY"
          defaultValue={initialName}
          error={nameError}
          onChange={() => nameError && setNameError(undefined)}
        />
      )}
      <Form.PasswordField
        id="value"
        title="Secret Value"
        placeholder="Paste secret (stored in macOS Keychain only)"
        error={valueError}
        onChange={() => valueError && setValueError(undefined)}
      />
      <Form.Dropdown id="scope" title="Injection Scope" defaultValue={initialScope}>
        <Form.Dropdown.Item
          value="shell+gui"
          title="Shell + GUI (zsh, bash, fish & launchctl)"
          icon={Icon.Terminal}
        />
        <Form.Dropdown.Item
          value="mcp-only"
          title="MCP / kc exec only (isolated from interactive shells)"
          icon={Icon.Lock}
        />
      </Form.Dropdown>
      <Form.Description
        title="Security Guarantee"
        text="Secrets are written to the macOS login Keychain via stdin hex (-i). Zero plaintext is ever written to .zshrc, .bashrc, config.fish, or MCP config files."
      />
    </Form>
  );
}
