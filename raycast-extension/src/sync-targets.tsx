import { Action, ActionPanel, Detail, Icon, Toast, showToast } from "@raycast/api";
import { useCallback, useEffect, useState } from "react";
import { SyncTargetsSummary, syncLinkedTargetsAsync } from "./core/vault";
import { getExtensionVaultConfig } from "./prefs";

export default function SyncTargetsCommand() {
  const [summary, setSummary] = useState<SyncTargetsSummary | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  const runSync = useCallback(async () => {
    setLoading(true);
    try {
      const cfg = getExtensionVaultConfig();
      const res = await syncLinkedTargetsAsync(undefined, "raycast-sync", cfg);
      setSummary(res);
      await showToast({
        style: res.ok ? Toast.Style.Success : Toast.Style.Failure,
        title: res.ok
          ? `Sync complete: ${res.created} created, ${res.updated} updated, ${res.unchanged} unchanged`
          : `Sync finished with ${res.failed} failure(s)`,
      });
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Sync failed",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void runSync();
  }, [runSync]);

  const md = [
    "# Linked Keychain Target Sync (`sync_on_set`)",
    "",
    "Propagates primary Keychain secrets into linked service/account targets declared in `local-integrations.json` without exposing secret values.",
    "",
    summary ? "```text\n" + summary.lines.join("\n") + "\n```" : "Synchronizing targets...",
  ].join("\n");

  return (
    <Detail
      isLoading={loading}
      markdown={md}
      actions={
        <ActionPanel>
          <Action title="Re-run Keychain Sync" icon={Icon.ArrowClockwise} onAction={() => void runSync()} />
        </ActionPanel>
      }
    />
  );
}
