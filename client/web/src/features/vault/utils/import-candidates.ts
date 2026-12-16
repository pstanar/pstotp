import type { VaultEntry, VaultEntryPlaintext } from "@/types/vault-types";

export type ImportAction = "overwrite" | "add" | "skip";

export interface ImportCandidate {
  imported: VaultEntryPlaintext;
  existingMatch: VaultEntry | null;
  action: ImportAction;
}

function findMatch(entry: VaultEntryPlaintext, existing: VaultEntry[]): VaultEntry | null {
  return existing.find(e =>
    e.issuer.toLowerCase() === entry.issuer.toLowerCase() &&
    e.accountName.toLowerCase() === entry.accountName.toLowerCase()
  ) ?? null;
}

/** Pairs each imported entry with the existing one it duplicates (same issuer and account, ignoring case). */
export function buildCandidates(imported: VaultEntryPlaintext[], existing: VaultEntry[]): ImportCandidate[] {
  return imported.map(entry => {
    const match = findMatch(entry, existing);
    return { imported: entry, existingMatch: match, action: match ? "overwrite" : "add" };
  });
}

/** The name itself, or "name (2)", "name (3)", … when the issuer already has an account with that name. */
export function makeUniqueName(name: string, issuer: string, existing: VaultEntry[]): string {
  const taken = new Set(
    existing
      .filter(e => e.issuer.toLowerCase() === issuer.toLowerCase())
      .map(e => e.accountName.toLowerCase())
  );
  if (!taken.has(name.toLowerCase())) return name;
  for (let i = 2; ; i++) {
    const candidate = `${name} (${i})`;
    if (!taken.has(candidate.toLowerCase())) return candidate;
  }
}
