import { useState, useRef } from "react";
import { Download, Upload, AlertTriangle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dialog } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { useVaultStore } from "@/stores/useVaultStore";
import {
  derivePasswordAuthKey,
  derivePasswordEnvelopeKey,
  generateSalt,
  aesGcmEncrypt,
  aesGcmDecrypt,
  fromBase64,
  toBase64,
} from "@/lib/crypto";
import { parseOtpauthUri } from "@/features/vault/utils/totp";
import { buildOtpauthUri } from "@/features/vault/utils/otpauth-uri";
import {
  tryParseGoogleAuthMigration,
  tryParseAegis,
  tryParse2Fas,
} from "@/features/vault/utils/external-imports";
import { ImportPreview } from "@/features/vault/components/import-preview";
import { buildCandidates } from "@/features/vault/utils/import-candidates";
import type { ImportCandidate } from "@/features/vault/utils/import-candidates";
import { partitionImport } from "@/features/vault/utils/entry-validation";
import type { SkippedEntry } from "@/features/vault/utils/entry-validation";
import { apiClient } from "@/lib/api-client";
import { downloadIconAsDataUrl, isIconUrl, resizeImageBytesToDataUrl } from "@/lib/icon-fetch";
import type { KdfConfig } from "@/types/api-types";
import type { VaultEntryPlaintext } from "@/types/vault-types";

/**
 * Split a data: URL into its MIME type and raw bytes. Returns null for shapes
 * we don't handle (extra mime params like `;charset=…;base64`, or base64 the
 * decoder rejects) — the caller then drops that icon, which is acceptable.
 */
function parseDataUrl(dataUrl: string): { mime: string; bytes: Uint8Array } | null {
  const match = /^data:([^;,]*)(;base64)?,([\s\S]*)$/.exec(dataUrl);
  if (!match) return null;
  const mime = match[1] || "application/octet-stream";
  const isBase64 = match[2] !== undefined;
  try {
    const bytes = isBase64
      ? fromBase64(match[3])
      : new TextEncoder().encode(decodeURIComponent(match[3]));
    return { mime, bytes };
  } catch {
    return null;
  }
}

/**
 * Normalise every entry icon to a 64×64 PNG data URL. URL icons are fetched
 * via the proxy; embedded data: icons (from Aegis/2FAS) are decoded and
 * resized. The original pre-resize bytes for each resolved icon are recorded
 * in `sourceBytes` (keyed by the resulting data URL) so the import flow can
 * compute a stable sourceHash when adding to the library. Icons that fail to
 * resolve become undefined.
 */
async function resolveIcons(
  entries: VaultEntryPlaintext[],
  sourceBytes: Map<string, Uint8Array>,
  onProgress?: (done: number, total: number) => void,
): Promise<VaultEntryPlaintext[]> {
  const needsResolve = (icon: string | undefined): boolean =>
    isIconUrl(icon) || (icon?.startsWith("data:") ?? false);

  // Resolve each distinct icon once; progress tracks distinct icons (matching
  // the Android client) rather than per-entry.
  const originals = [...new Set(
    entries.map(e => e.icon).filter((i): i is string => needsResolve(i)),
  )];
  if (originals.length === 0) return entries;

  let done = 0;
  onProgress?.(0, originals.length);

  const resolved = new Map<string, string | null>(); // original icon -> normalised data URL
  for (const original of originals) {
    let normalised: string | null = null;
    if (isIconUrl(original)) {
      const fetched = await downloadIconAsDataUrl(original);
      if (fetched) {
        normalised = fetched.dataUrl;
        sourceBytes.set(normalised, fetched.sourceBytes);
      }
    } else {
      const parsed = parseDataUrl(original);
      if (parsed) {
        const dataUrl = await resizeImageBytesToDataUrl(parsed.bytes, parsed.mime);
        if (dataUrl) {
          normalised = dataUrl;
          sourceBytes.set(normalised, parsed.bytes);
        }
      }
    }
    resolved.set(original, normalised);
    done++;
    onProgress?.(done, originals.length);
  }

  return entries.map(e => {
    if (!needsResolve(e.icon)) return e;
    return { ...e, icon: resolved.get(e.icon!) ?? undefined };
  });
}

export function ImportExport() {
  const { toast } = useToast();
  const entries = useVaultStore((s) => s.entries);

  // Export state
  const [showExportDialog, setShowExportDialog] = useState(false);
  const [exportPassword, setExportPassword] = useState("");
  const [exportFormat, setExportFormat] = useState<"encrypted" | "plain" | "otpauth">("encrypted");
  const [exporting, setExporting] = useState(false);

  // Import state
  const [showImportDialog, setShowImportDialog] = useState(false);
  const [importPassword, setImportPassword] = useState("");
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importing, setImporting] = useState(false);
  const [importCandidates, setImportCandidates] = useState<ImportCandidate[] | null>(null);
  const [skipped, setSkipped] = useState<SkippedEntry[]>([]);
  const [iconProgress, setIconProgress] = useState<{ done: number; total: number } | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  // Original pre-resize bytes for icons resolved during the current import,
  // keyed by the normalised data URL — used for sourceHash at confirm time.
  const iconSourceBytes = useRef<Map<string, Uint8Array>>(new Map());

  const handleExport = async () => {
    if (exportFormat === "encrypted" && !exportPassword) return;
    setExporting(true);
    try {
      const plainEntries = entries.map(e => ({
        issuer: e.issuer,
        accountName: e.accountName,
        secret: e.secret,
        algorithm: e.algorithm,
        digits: e.digits,
        period: e.period,
        icon: e.icon,
      }));

      let fileContent: string;
      let fileName: string;

      if (exportFormat === "encrypted") {
        const salt = generateSalt();
        const kdf: KdfConfig = { algorithm: "argon2id", memoryMb: 64, iterations: 3, parallelism: 4, salt: toBase64(salt) };
        const authKey = await derivePasswordAuthKey(exportPassword, salt, kdf);
        const encKey = await derivePasswordEnvelopeKey(authKey);
        const plainJson = new TextEncoder().encode(JSON.stringify(plainEntries));
        const encrypted = await aesGcmEncrypt(encKey, plainJson);

        fileContent = JSON.stringify({
          version: 1,
          format: "pstotp-export",
          salt: toBase64(salt),
          payload: toBase64(new Uint8Array([...encrypted.ciphertext, ...encrypted.nonce])),
          ciphertext: toBase64(encrypted.ciphertext),
          nonce: toBase64(encrypted.nonce),
        });
        fileName = `pstotp-export-${new Date().toISOString().split("T")[0]}.json`;
      } else if (exportFormat === "otpauth") {
        fileContent = entries.map(e => buildOtpauthUri(e)).join("\n");
        fileName = `pstotp-export-${new Date().toISOString().split("T")[0]}.txt`;
      } else {
        fileContent = JSON.stringify({ version: 1, format: "pstotp-plain", entries: plainEntries }, null, 2);
        fileName = `pstotp-export-${new Date().toISOString().split("T")[0]}-PLAIN.json`;
      }

      const mimeType = exportFormat === "otpauth" ? "text/plain" : "application/json";
      const blob = new Blob([fileContent], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fileName;
      a.click();
      URL.revokeObjectURL(url);
      toast("Vault exported");
      void apiClient.post("/account/vault/exported");
      setShowExportDialog(false);
      setExportPassword("");
    } catch {
      toast("Export failed", "error");
    } finally {
      setExporting(false);
    }
  };

  /** Checks the parsed accounts, fetches their icons and opens the preview. False when none is usable. */
  const preview = async (parsed: unknown[], rejected: SkippedEntry[] = []): Promise<boolean> => {
    const checked = partitionImport(parsed);
    const allSkipped = [...rejected, ...checked.skipped];
    if (checked.valid.length === 0) {
      const first = allSkipped[0];
      toast(first ? `Nothing to import. ${first.name}: ${first.reason}` : "Nothing to import", "error");
      return false;
    }
    const resolved = await resolveIcons(checked.valid, iconSourceBytes.current, (done, total) => setIconProgress({ done, total }));
    setIconProgress(null);
    setSkipped(allSkipped);
    setImportCandidates(buildCandidates(resolved, entries));
    return true;
  };

  const handleImportFile = async (file?: File) => {
    const f = file ?? importFile;
    if (!f) return;
    iconSourceBytes.current.clear();
    try {
      const text = await f.text();

      const trimmed = text.trim();

      // otpauth-migration:// (Google Authenticator) — check first so it
      // doesn't fall into the plain otpauth:// branch.
      if (trimmed.startsWith("otpauth-migration://")) {
        const parsed = tryParseGoogleAuthMigration(trimmed);
        if (!parsed || parsed.length === 0) {
          toast("No TOTP accounts found in Google Authenticator export", "error");
          return;
        }
        await preview(parsed);
        return;
      }

      // Plain otpauth:// URI list (one per line)
      if (trimmed.startsWith("otpauth://")) {
        const lines = trimmed.split("\n").filter(l => l.trim().startsWith("otpauth://"));
        const parsed: VaultEntryPlaintext[] = [];
        const rejected: SkippedEntry[] = [];
        lines.forEach((line, i) => {
          try {
            parsed.push(parseOtpauthUri(line.trim()));
          } catch (err) {
            rejected.push({ name: `Link ${i + 1}`, reason: err instanceof Error ? err.message : "Invalid URI" });
          }
        });
        await preview(parsed, rejected);
        return;
      }

      // JSON formats
      let json: unknown;
      try {
        json = JSON.parse(text);
      } catch {
        toast("Unrecognized file format", "error");
        return;
      }

      const asRecord = json as Record<string, unknown>;
      if (asRecord.format === "pstotp-export" && asRecord.ciphertext && asRecord.nonce) {
        // Encrypted — need password
        setShowImportDialog(true);
        return;
      }
      if (asRecord.format === "pstotp-plain" && Array.isArray(asRecord.entries)) {
        await preview(asRecord.entries);
        return;
      }

      const aegis = tryParseAegis(json);
      if (aegis) {
        await preview(aegis);
        return;
      }

      const twoFas = tryParse2Fas(json);
      if (twoFas) {
        await preview(twoFas);
        return;
      }

      toast("Unrecognized file format", "error");
    } catch {
      toast("Failed to read file", "error");
    }
  };

  const handleDecryptImport = async () => {
    if (!importFile || !importPassword) return;
    setImporting(true);
    iconSourceBytes.current.clear();
    try {
      const text = await importFile.text();
      const json = JSON.parse(text);
      const salt = fromBase64(json.salt);
      const kdf: KdfConfig = { algorithm: "argon2id", memoryMb: 64, iterations: 3, parallelism: 4, salt: json.salt };
      const authKey = await derivePasswordAuthKey(importPassword, salt, kdf);
      const encKey = await derivePasswordEnvelopeKey(authKey);
      const ciphertext = fromBase64(json.ciphertext);
      const nonce = fromBase64(json.nonce);
      const plainBytes = await aesGcmDecrypt(encKey, ciphertext, nonce);
      const decrypted: unknown[] = JSON.parse(new TextDecoder().decode(plainBytes));
      if (await preview(decrypted)) setShowImportDialog(false);
    } catch {
      toast("Incorrect password or corrupted file", "error");
    } finally {
      setImporting(false);
    }
  };

  return (
    <div>
      <label className="text-sm font-medium">Import & Export</label>
      <p className="text-muted-foreground mt-0.5 mb-3 text-sm">
        Export your vault entries or import from another authenticator.
      </p>

      <div className="flex gap-2">
        <Button size="sm" variant="secondary" onClick={() => setShowExportDialog(true)}>
          <Download className="mr-1.5 h-3.5 w-3.5" /> Export
        </Button>
        <Button size="sm" variant="secondary" onClick={() => fileInputRef.current?.click()}>
          <Upload className="mr-1.5 h-3.5 w-3.5" /> Import
        </Button>
        <input ref={fileInputRef} type="file" accept=".json,.txt" className="hidden"
          onChange={(e) => { const f = e.target.files?.[0]; if (f) { setImportFile(f); void handleImportFile(f); } e.target.value = ""; }} />
      </div>

      {iconProgress && (
        <p className="mt-2 text-xs text-muted-foreground">
          Downloading icons... {iconProgress.done} / {iconProgress.total}
        </p>
      )}

      {importCandidates && (
        <ImportPreview
          candidates={importCandidates}
          skipped={skipped}
          iconSourceBytes={iconSourceBytes}
          onFinished={() => { setImportCandidates(null); setImportFile(null); }}
        />
      )}

      {/* Export dialog */}
      <Dialog open={showExportDialog} onClose={() => setShowExportDialog(false)} title="Export Vault">
        <form onSubmit={(e) => { e.preventDefault(); void handleExport(); }} className="space-y-4">
          <div className="flex gap-2">
            <Button type="button" size="sm"
              variant={exportFormat === "encrypted" ? "primary" : "secondary"}
              onClick={() => setExportFormat("encrypted")}>
              Encrypted
            </Button>
            <Button type="button" size="sm"
              variant={exportFormat === "plain" ? "primary" : "secondary"}
              onClick={() => setExportFormat("plain")}>
              Plain JSON
            </Button>
            <Button type="button" size="sm"
              variant={exportFormat === "otpauth" ? "primary" : "secondary"}
              onClick={() => setExportFormat("otpauth")}>
              otpauth:// URIs
            </Button>
          </div>

          {(exportFormat === "plain" || exportFormat === "otpauth") && (
            <div className="flex items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              TOTP secrets will be visible in the exported file.
            </div>
          )}

          {exportFormat === "encrypted" && (
            <Input id="export-password" type="password" required label="Export Password"
              value={exportPassword} onChange={(e) => setExportPassword(e.target.value)}
              autoComplete="new-password" autoFocus />
          )}

          <p className="text-muted-foreground text-xs">{entries.length} entries will be exported.</p>

          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={() => setShowExportDialog(false)}>Cancel</Button>
            <Button type="submit" size="sm" disabled={exporting || (exportFormat === "encrypted" && !exportPassword)}>
              {exporting ? "Exporting..." : "Export"}
            </Button>
          </div>
        </form>
      </Dialog>

      {/* Encrypted import password dialog */}
      <Dialog open={showImportDialog} onClose={() => setShowImportDialog(false)} title="Decrypt Import">
        <form onSubmit={(e) => { e.preventDefault(); void handleDecryptImport(); }} className="space-y-4">
          <p className="text-muted-foreground text-sm">This file is encrypted. Enter the password used during export.</p>
          <Input id="import-password" type="password" required label="Password"
            value={importPassword} onChange={(e) => setImportPassword(e.target.value)}
            autoComplete="current-password" autoFocus />
          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={() => setShowImportDialog(false)}>Cancel</Button>
            <Button type="submit" size="sm" disabled={importing || !importPassword}>
              {importing ? "Decrypting..." : "Decrypt"}
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
