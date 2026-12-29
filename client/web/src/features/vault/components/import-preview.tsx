import { useState } from "react";
import type { RefObject } from "react";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { useVaultStore } from "@/stores/useVaultStore";
import { encryptEntry } from "@/features/vault/utils/vault-crypto";
import { upsertEntry } from "@/features/vault/api/vault-api";
import { apiClient, ApiError } from "@/lib/api-client";
import { isWiped, VaultLockedError } from "@/lib/crypto";
import { useIconLibraryStore } from "@/stores/useIconLibraryStore";
import type { IconInput } from "@/stores/useIconLibraryStore";
import type { VaultEntry, VaultEntryPlaintext } from "@/types/vault-types";
import { cn } from "@/lib/css-utils";
import type { SkippedEntry } from "@/features/vault/utils/entry-validation";
import { copyName, hasSameCodes, overwritten } from "@/features/vault/utils/import-candidates";
import type { ImportAction, ImportCandidate } from "@/features/vault/utils/import-candidates";

interface ImportPreviewProps {
  /** What was found, already matched against the vault. */
  candidates: ImportCandidate[];
  /** Accounts left out because no codes could be generated for them. */
  skipped?: SkippedEntry[];
  /** Original pre-resize bytes of the icons in [candidates], keyed by data URL (for the icon library's hashes). */
  iconSourceBytes?: RefObject<Map<string, Uint8Array>>;
  /** Called after the import finished or was cancelled. */
  onFinished: () => void;
}

/**
 * Shows what an import found, lets the user resolve duplicates, and saves the result. Used by the file import in
 * Settings and for a Google Authenticator migration QR code scanned in Add Account.
 */
export function ImportPreview({ candidates: initial, skipped = [], iconSourceBytes, onFinished }: ImportPreviewProps) {
  const { toast } = useToast();
  const entries = useVaultStore((s) => s.entries);
  const vaultKey = useVaultStore((s) => s.vaultKey);
  const addEntry = useVaultStore((s) => s.addEntry);
  const updateEntry = useVaultStore((s) => s.updateEntry);
  const addIconsBatch = useIconLibraryStore((s) => s.addIconsBatch);

  const [candidates, setCandidates] = useState<ImportCandidate[]>(initial);
  const [addToLibrary, setAddToLibrary] = useState(true);
  const [importing, setImporting] = useState(false);

  const duplicates = candidates.filter(c => c.existingMatch);
  const activeCount = candidates.filter(c => c.action !== "skip").length;
  const hasIcons = candidates.some(c => c.action !== "skip" && c.imported.icon?.startsWith("data:"));

  const handleDuplicateActionChange = (action: ImportAction) => {
    setCandidates(prev => prev.map(c => c.existingMatch ? { ...c, action } : c));
  };

  /**
   * Opt-in: add the imported entries' icons to the icon library in a single
   * batched write. Returns a short note for the success toast (or ""). Never
   * throws — the entries are already imported, so a library failure is
   * non-fatal.
   */
  const maybeAddIconsToLibrary = async (stored: ImportCandidate[]): Promise<string> => {
    if (!addToLibrary || !vaultKey) return "";
    const seen = new Set<string>();
    const items: IconInput[] = [];
    for (const c of stored) {
      const icon = c.imported.icon;
      if (!icon?.startsWith("data:") || seen.has(icon)) continue;
      seen.add(icon);
      items.push({
        // makeIcon owns the blank-label fallback.
        label: c.imported.issuer,
        dataUrl: icon,
        sourceBytes: iconSourceBytes?.current.get(icon) ?? null,
      });
    }
    if (items.length === 0) return "";
    try {
      const { added, duplicates, overflow } = await addIconsBatch(vaultKey, items);
      if (added === 0 && duplicates === 0 && overflow === 0) return "";
      let note = ` · ${added} icon${added !== 1 ? "s" : ""} added`;
      const extra: string[] = [];
      if (duplicates > 0) extra.push(`${duplicates} duplicate${duplicates !== 1 ? "s" : ""}`);
      if (overflow > 0) extra.push(`${overflow} over limit`);
      if (extra.length > 0) note += ` (${extra.join(", ")})`;
      return note;
    } catch {
      return "";
    }
  };

  const handleConfirmImport = async () => {
    if (!vaultKey) return;
    setImporting(true);
    const stored: ImportCandidate[] = [];
    const refused: string[] = [];
    const notImported = () => refused.length === 0 ? "" : `. Not imported: ${refused.join(", ")}`;

    const overwrite = async (match: VaultEntry, source: VaultEntryPlaintext) => {
      const plaintext = overwritten(match, source);
      const payload = await encryptEntry(vaultKey, plaintext, match.id);
      const response = await upsertEntry(match.id, payload, match.version);
      updateEntry(match.id, { ...plaintext, version: response.entryVersion });
    };

    const allEntries = [...entries]; // Track additions for name deduplication
    const add = async (source: VaultEntryPlaintext) => {
      const id = crypto.randomUUID();
      const plaintext = { ...source, accountName: copyName(source, entries, allEntries) };
      const entry: VaultEntry = { ...plaintext, id, version: 1 };
      const payload = await encryptEntry(vaultKey, plaintext, id);
      await upsertEntry(id, payload, 0);
      if (!isWiped(vaultKey)) addEntry(entry);
      allEntries.push(entry);
    };

    try {
      for (const candidate of candidates) {
        if (candidate.action === "skip") continue;
        try {
          if (candidate.action === "overwrite" && candidate.existingMatch) {
            await overwrite(candidate.existingMatch, candidate.imported);
          } else {
            await add(candidate.imported);
          }
          stored.push(candidate);
        } catch (err) {
          // Only this entry was refused; anything else would hit the others too.
          if (!(err instanceof ApiError && (err.status === 400 || err.status === 409))) throw err;
          refused.push(`${candidate.imported.issuer} / ${candidate.imported.accountName} (${err.message})`);
        }
      }
      const summary = `Imported ${stored.length} entries${await maybeAddIconsToLibrary(stored)}`;
      toast(summary + notImported(), refused.length === 0 ? "success" : "error");
      void apiClient.post("/account/vault/imported");
      onFinished();
    } catch (err) {
      // Surface the server's reason when available — covers the
      // OriginValidationFilter "Origin not allowed" case, the
      // AccountStatusFilter "Account is disabled" / "Password reset
      // required" cases, the 401 stale-device case (api-client already
      // attempted refresh+retry, so a 401 here means re-auth failed),
      // and any other ApiError-flavoured failure. Falls back to the
      // generic toast for non-API errors (network, JSON corruption).
      let message = "Import failed";
      if (err instanceof ApiError) message = err.message;
      else if (err instanceof VaultLockedError) {
        message = `The vault was locked, so the import stopped after ${stored.length} of ${activeCount} entries`;
      }
      toast(message + notImported(), "error");
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="mt-3 rounded-md border border-border p-3 space-y-2">
      <p className="text-sm font-medium">
        {candidates.length} entries found
        {duplicates.length > 0 && (
          <span className="text-amber-600 dark:text-amber-400">
            {" "}({duplicates.length} duplicate{duplicates.length !== 1 ? "s" : ""})
          </span>
        )}
      </p>

      {skipped.length > 0 && (
        <div className="text-destructive max-h-24 overflow-y-auto text-xs">
          <p className="font-medium">{skipped.length} skipped:</p>
          {skipped.map((s, i) => <p key={i}>{s.name}: {s.reason}</p>)}
        </div>
      )}

      {duplicates.length > 0 && (
        <div className="flex items-center gap-2 text-xs">
          <span className="text-muted-foreground">Duplicates:</span>
          <div className="flex gap-1">
            {(["overwrite", "add", "skip"] as const).map(action => (
              <Button key={action} type="button" size="sm"
                variant={duplicates.every(c => c.action === action) ? "primary" : "secondary"}
                className="h-6 px-2 text-[11px]"
                onClick={() => handleDuplicateActionChange(action)}>
                {action === "overwrite" ? "Overwrite" : action === "add" ? "Add copy" : "Skip"}
              </Button>
            ))}
          </div>
        </div>
      )}

      <div className="max-h-48 overflow-y-auto space-y-1">
        {candidates.map((c, i) => (
          <div key={i} className={cn(
            "flex items-center justify-between text-xs rounded px-1.5 py-0.5",
            c.action === "skip" ? "text-muted-foreground/50 line-through" : "text-muted-foreground",
            c.existingMatch && "bg-amber-500/5"
          )}>
            <span>
              {c.imported.issuer} — {c.imported.accountName}
              {c.existingMatch && (
                <span className="ml-1.5 text-[10px] text-amber-600 dark:text-amber-400 font-medium uppercase">
                  {hasSameCodes(c.existingMatch, c.imported) ? "duplicate" : "different codes"}
                </span>
              )}
            </span>
            {c.existingMatch && (
              <select
                className="ml-2 h-5 shrink-0 rounded border border-input bg-background px-1 text-[11px]"
                value={c.action}
                onChange={(e) => {
                  setCandidates(prev => prev.map((p, j) =>
                    j === i ? { ...p, action: e.target.value as ImportAction } : p
                  ));
                }}>
                <option value="overwrite">Overwrite</option>
                <option value="add">Add copy</option>
                <option value="skip">Skip</option>
              </select>
            )}
          </div>
        ))}
      </div>

      {hasIcons && (
        <label className="flex items-center gap-2 text-xs text-muted-foreground">
          <input
            type="checkbox"
            checked={addToLibrary}
            onChange={(e) => setAddToLibrary(e.target.checked)}
          />
          Add icons to My Icons
        </label>
      )}

      <div className="flex gap-2">
        <Button size="sm" onClick={() => void handleConfirmImport()} disabled={importing || activeCount === 0}>
          {importing ? "Importing..." : `Import ${activeCount} ${activeCount === 1 ? "entry" : "entries"}`}
        </Button>
        <Button size="sm" variant="secondary" onClick={onFinished}>
          Cancel
        </Button>
      </div>
    </div>
  );
}
