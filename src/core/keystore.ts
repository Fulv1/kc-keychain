import { execFile, spawn, spawnSync } from "node:child_process";
import os from "node:os";

export type KeystorePlatform = "darwin" | "win32" | "linux";

export interface KeystoreItemMeta {
  exists: boolean;
  cdat?: string;
  mdat?: string;
}

/**
 * Strict identifier allowlist enforced before every OS keystore IPC call.
 * Blocks quotes, newlines, option flags, and shell metacharacters so batching
 * commands over `security -i` stdin is immune to command injection.
 */
export const KEYSTORE_ID_RE = /^[A-Za-z0-9_.:@-]{1,128}$/;

export function assertSafeKeystoreId(value: string, label = "identifier"): string {
  if (!value || value.startsWith("-") || !KEYSTORE_ID_RE.test(value)) {
    throw new Error(`Invalid keystore ${label}: "${value}"`);
  }
  return value;
}

export function detectKeystorePlatform(): KeystorePlatform {
  const p = os.platform();
  if (p === "darwin" || p === "win32") return p;
  return "linux";
}

function runStdinProcessAsync(cmd: string, args: string[], stdinText: string): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => { stdout += chunk; });
    child.stderr.on("data", (chunk: string) => { stderr += chunk; });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }));
    child.stdin.end(stdinText, "utf8");
  });
}

function execFilePromise(cmd: string, args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(cmd, args, { encoding: "utf8", maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (!err) {
        resolve({ code: 0, stdout: stdout ?? "", stderr: stderr ?? "" });
      } else {
        const code = typeof (err as NodeJS.ErrnoException).code === "number" ? Number((err as NodeJS.ErrnoException).code) : 1;
        resolve({ code, stdout: stdout ?? "", stderr: stderr ?? "" });
      }
    });
  });
}

// ─── Windows Credential Manager P/Invoke helpers (UTF-16LE, zero argv secrets) ───

const WIN_CRED_PS = `
Add-Type -Namespace KcWin32 -Name Cred -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct CREDENTIAL {
  public uint Flags;
  public uint Type;
  public string TargetName;
  public string Comment;
  public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
  public uint CredentialBlobSize;
  public IntPtr CredentialBlob;
  public uint Persist;
  public uint AttributeCount;
  public IntPtr Attributes;
  public string TargetAlias;
  public string UserName;
}
[DllImport("Advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool CredReadW(string target, uint type, int reservedFlag, out IntPtr credentialPtr);
[DllImport("Advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool CredWriteW([In] ref CREDENTIAL userCredential, [In] uint flags);
[DllImport("Advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool CredDeleteW(string target, uint type, int flags);
[DllImport("Advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool CredEnumerateW(string filter, uint flags, out int count, out IntPtr pCredentials);
[DllImport("Advapi32.dll", SetLastError = true)]
public static extern void CredFree([In] IntPtr cred);
'@
`;

function winTarget(service: string, account: string): string {
  return `${assertSafeKeystoreId(service, "service")}:${assertSafeKeystoreId(account, "account")}`;
}

/**
 * Lossless decoder for `/usr/bin/security find-generic-password -g` stderr.
 * Unlike `-w` (which ambiguously dumps raw hex without `0x` whenever a secret
 * contains newlines, backslashes, quotes, or UTF-8 bytes), `-g` unambiguously
 * prefixes hex-encoded blobs with `password: 0x<HEX>` and wraps plain ASCII
 * strings (including 64-char hex API keys) in `password: "<ASCII>"`.
 */
function decodeMacSecurityPassword(stderr: string): string | null {
  const hexMatch = stderr.match(/^password:\s*0x([0-9A-Fa-f]+)\b/m);
  if (hexMatch?.[1]) {
    return Buffer.from(hexMatch[1], "hex").toString("utf8");
  }
  const strMatch = stderr.match(/^password:\s*"(.*)"\r?$/m);
  if (strMatch && strMatch[1] !== undefined) {
    return strMatch[1];
  }
  if (/^password:\s*\r?$/m.test(stderr)) {
    return "";
  }
  return null;
}

// ─── Parse macOS `security -i` batched metadata output (zero secret decryption) ───

function parseMacBatchMetadataOutput(
  stdout: string,
  queries: ReadonlyArray<{ service: string; account: string }>,
): Map<string, KeystoreItemMeta> {
  const result = new Map<string, KeystoreItemMeta>();
  for (const q of queries) {
    result.set(`${q.service}\u0000${q.account}`, { exists: false });
  }
  const blocks = stdout.split(/(?=^keychain:\s)/m);
  const parseTag = (block: string, tag: string): string | undefined => {
    const m = block.match(new RegExp(`"${tag}"<timedate>=.*?"(\\d{4})(\\d{2})(\\d{2})(\\d{2})(\\d{2})\\d{2}Z`));
    return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}` : undefined;
  };
  for (const block of blocks) {
    if (!block.startsWith("keychain:")) continue;
    const svcMatch = block.match(/"svce"<blob>="([^"]+)"/);
    const acctMatch = block.match(/"acct"<blob>="([^"]+)"/);
    if (!svcMatch?.[1] || !acctMatch?.[1]) continue;
    const key = `${svcMatch[1]}\u0000${acctMatch[1]}`;
    if (result.has(key)) {
      result.set(key, {
        exists: true,
        cdat: parseTag(block, "cdat"),
        mdat: parseTag(block, "mdat"),
      });
    }
  }
  return result;
}

// ─── Asynchronous API (non-blocking for Raycast UI & parallel CLI execution) ───

export async function keystoreBatchMetadataAsync(
  queries: ReadonlyArray<{ service: string; account: string }>,
  platform = detectKeystorePlatform(),
): Promise<Map<string, KeystoreItemMeta>> {
  const empty = new Map<string, KeystoreItemMeta>();
  if (queries.length === 0) return empty;
  for (const q of queries) {
    assertSafeKeystoreId(q.service, "service");
    assertSafeKeystoreId(q.account, "account");
  }

  if (platform === "darwin") {
    const batch = queries
      .map((q) => `find-generic-password -s "${q.service}" -a "${q.account}"\n`)
      .join("");
    const r = await runStdinProcessAsync("/usr/bin/security", ["-i"], batch);
    return parseMacBatchMetadataOutput(r.stdout, queries);
  }

  if (platform === "win32") {
    for (const q of queries) {
      empty.set(`${q.service}\u0000${q.account}`, { exists: false });
    }
    const script = `${WIN_CRED_PS}
$count = 0
$pCreds = [IntPtr]::Zero
if ([KcWin32.Cred]::CredEnumerateW($null, 0, [ref]$count, [ref]$pCreds)) {
  try {
    $ptrSize = [IntPtr]::Size
    for ($i = 0; $i -lt $count; $i++) {
      $itemPtr = [Runtime.InteropServices.Marshal]::ReadIntPtr($pCreds, $i * $ptrSize)
      $c = [Runtime.InteropServices.Marshal]::PtrToStructure($itemPtr, [Type][KcWin32.Cred+CREDENTIAL])
      if ($c.Type -eq 1 -and $c.TargetName) {
        $ft = (([int64]$c.LastWritten.dwHighDateTime) -shl 32) -bor ([uint32]$c.LastWritten.dwLowDateTime)
        $dt = [DateTime]::FromFileTimeUtc($ft).ToString('yyyy-MM-dd HH:mm')
        [Console]::Out.WriteLine("$($c.TargetName)|$dt")
      }
    }
  } finally { [KcWin32.Cred]::CredFree($pCreds) }
}`;
    const r = await runStdinProcessAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "-"], script);
    if (r.code === 0) {
      const targetLookup = new Map<string, string>();
      for (const q of queries) {
        targetLookup.set(winTarget(q.service, q.account), `${q.service}\u0000${q.account}`);
      }
      for (const line of r.stdout.split(/\r?\n/)) {
        const sep = line.lastIndexOf("|");
        if (sep <= 0) continue;
        const tName = line.slice(0, sep);
        const mdat = line.slice(sep + 1).trim();
        const k = targetLookup.get(tName);
        if (k) {
          empty.set(k, { exists: true, mdat });
        }
      }
    }
    return empty;
  }

  // Fallback for Windows / Linux: parallel non-decrypting / lookup checks
  await Promise.all(
    queries.map(async (q) => {
      const val = await keystoreGetAsync(q.service, q.account, platform);
      empty.set(`${q.service}\u0000${q.account}`, { exists: val !== null });
    }),
  );
  return empty;
}

export async function keystoreGetAsync(
  service: string,
  account: string,
  platform = detectKeystorePlatform(),
): Promise<string | null> {
  assertSafeKeystoreId(service, "service");
  assertSafeKeystoreId(account, "account");

  if (platform === "darwin") {
    const r = await execFilePromise("/usr/bin/security", ["find-generic-password", "-s", service, "-a", account, "-g"]);
    if (r.code !== 0) return null;
    return decodeMacSecurityPassword(r.stderr);
  }

  if (platform === "win32") {
    const target = winTarget(service, account);
    const script = `${WIN_CRED_PS}
$ptr = [IntPtr]::Zero
if (-not [KcWin32.Cred]::CredReadW('${target}', 1, 0, [ref]$ptr)) { exit 1 }
try {
  $c = [Runtime.InteropServices.Marshal]::PtrToStructure($ptr, [Type][KcWin32.Cred+CREDENTIAL])
  $bytes = New-Object byte[] $c.CredentialBlobSize
  [Runtime.InteropServices.Marshal]::Copy($c.CredentialBlob, $bytes, 0, $c.CredentialBlobSize)
  [Console]::Out.Write([Text.Encoding]::Unicode.GetString($bytes))
} finally { [KcWin32.Cred]::CredFree($ptr) }`;
    const r = await runStdinProcessAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "-"], script);
    return r.code === 0 ? r.stdout : null;
  }

  const r = await execFilePromise("secret-tool", ["lookup", "service", service, "account", account]);
  return r.code === 0 ? r.stdout.replace(/\r?\n$/, "") : null;
}

export async function keystoreSetAsync(
  service: string,
  account: string,
  value: string,
  platform = detectKeystorePlatform(),
): Promise<void> {
  assertSafeKeystoreId(service, "service");
  assertSafeKeystoreId(account, "account");
  if (!value) throw new Error("Secret value cannot be empty.");

  if (platform === "darwin") {
    const hex = Buffer.from(value, "utf8").toString("hex");
    const label = `${service}:${account}`;
    const cmd = `add-generic-password -s "${service}" -a "${account}" -l "${label}" -X ${hex} -U\n`;
    const r = await runStdinProcessAsync("/usr/bin/security", ["-i"], cmd);
    if (r.code !== 0) {
      throw new Error(`Keychain write failed for ${account}: ${r.stderr.trim()}`);
    }
    return;
  }

  if (platform === "win32") {
    const target = winTarget(service, account);
    const b64 = Buffer.from(value, "utf16le").toString("base64");
    const script = `${WIN_CRED_PS}
$bytes = [Convert]::FromBase64String('${b64}')
$blob = [Runtime.InteropServices.Marshal]::AllocHGlobal($bytes.Length)
try {
  [Runtime.InteropServices.Marshal]::Copy($bytes, 0, $blob, $bytes.Length)
  $c = New-Object KcWin32.Cred+CREDENTIAL
  $c.Type = 1; $c.TargetName = '${target}'; $c.Persist = 2
  $c.CredentialBlobSize = [uint32]$bytes.Length; $c.CredentialBlob = $blob
  $c.UserName = $env:USERNAME
  if (-not [KcWin32.Cred]::CredWriteW([ref]$c, 0)) { exit 1 }
} finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($blob) }`;
    const r = await runStdinProcessAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "-"], script);
    if (r.code !== 0) throw new Error(`Credential Manager write failed for ${account}`);
    return;
  }

  const r = await runStdinProcessAsync(
    "secret-tool",
    ["store", `--label=${service}:${account}`, "service", service, "account", account],
    value,
  );
  if (r.code !== 0) {
    throw new Error(`secret-tool write failed for ${account}: ${r.stderr.trim()}`);
  }
}

export async function keystoreDeleteAsync(
  service: string,
  account: string,
  platform = detectKeystorePlatform(),
): Promise<boolean> {
  assertSafeKeystoreId(service, "service");
  assertSafeKeystoreId(account, "account");

  if (platform === "darwin") {
    const r = await execFilePromise("/usr/bin/security", ["delete-generic-password", "-s", service, "-a", account]);
    return r.code === 0;
  }
  if (platform === "win32") {
    const target = winTarget(service, account);
    const script = `${WIN_CRED_PS}\nif (-not [KcWin32.Cred]::CredDeleteW('${target}', 1, 0)) { exit 1 }`;
    const r = await runStdinProcessAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "-"], script);
    return r.code === 0;
  }
  const r = await execFilePromise("secret-tool", ["clear", "service", service, "account", account]);
  return r.code === 0;
}

// ─── Synchronous helpers (used only for `kc exec` right before execve/spawn) ───

export function keystoreGetSync(
  service: string,
  account: string,
  platform = detectKeystorePlatform(),
): string | null {
  assertSafeKeystoreId(service, "service");
  assertSafeKeystoreId(account, "account");
  if (platform === "darwin") {
    const r = spawnSync("/usr/bin/security", ["find-generic-password", "-s", service, "-a", account, "-g"], {
      encoding: "utf8",
    });
    return r.status === 0 && typeof r.stderr === "string" ? decodeMacSecurityPassword(r.stderr) : null;
  }
  if (platform === "linux") {
    const r = spawnSync("secret-tool", ["lookup", "service", service, "account", account], { encoding: "utf8" });
    return r.status === 0 && typeof r.stdout === "string" ? r.stdout.replace(/\r?\n$/, "") : null;
  }
  return null;
}
