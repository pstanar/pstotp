import type { VaultEntry, VaultEntryPlaintext } from "@/types/vault-types";
import { normalizeSecret } from "./base32";

export type ImportAction = "overwrite" | "add" | "skip";

export interface ImportCandidate {
  imported: VaultEntryPlaintext;
  existingMatch: VaultEntry | null;
  action: ImportAction;
}

type Matcher = (existing: VaultEntry, imported: VaultEntryPlaintext) => boolean;

const sameText = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

const sameLabel: Matcher = (e, i) => sameText(e.issuer, i.issuer) && sameText(e.accountName, i.accountName);

export const hasSameCodes: Matcher = (e, i) =>
  normalizeSecret(e.secret) === normalizeSecret(i.secret) &&
  e.algorithm === i.algorithm && e.digits === i.digits && e.period === i.period;

/** Whether the entry is named like a copy of the imported one, "name (2)". */
const namedAsCopy: Matcher = (e, i) =>
  sameText(e.issuer, i.issuer) &&
  e.accountName.toLowerCase().startsWith(i.accountName.toLowerCase()) &&
  /^ \(\d+\)$/.test(e.accountName.slice(i.accountName.length));

/**
 * Pairs each imported entry with the vault entry it duplicates: same issuer and account name, ignoring case. Each vault
 * entry is matched once, those with the same codes first. What has the same codes is skipped by default; what differs
 * is added beside the existing entry, so that the defaults never replace a secret.
 */
export function buildCandidates(imported: VaultEntryPlaintext[], existing: VaultEntry[]): ImportCandidate[] {
  const matches: (VaultEntry | null)[] = imported.map(() => null);
  const claimed = new Set<VaultEntry>();
  const passes: Matcher[] = [
    (e, i) => sameLabel(e, i) && hasSameCodes(e, i),
    (e, i) => namedAsCopy(e, i) && hasSameCodes(e, i),
    sameLabel,
  ];

  for (const matcher of passes) {
    imported.forEach((entry, index) => {
      if (matches[index]) return;
      const match = existing.find(e => !claimed.has(e) && matcher(e, entry));
      if (!match) return;
      matches[index] = match;
      claimed.add(match);
    });
  }

  return imported.map((entry, index) => {
    const match = matches[index];
    return { imported: entry, existingMatch: match, action: match && hasSameCodes(match, entry) ? "skip" : "add" };
  });
}

/** The name itself, or "name (2)", "name (3)", … when the issuer already has an account with that name. */
export function makeUniqueName(name: string, issuer: string, existing: VaultEntry[]): string {
  const taken = new Set(
    existing
      .filter(e => sameText(e.issuer, issuer))
      .map(e => e.accountName.toLowerCase())
  );
  if (!taken.has(name.toLowerCase())) return name;
  for (let i = 2; ; i++) {
    const candidate = `${name} (${i})`;
    if (!taken.has(candidate.toLowerCase())) return candidate;
  }
}

/**
 * The account name for an added entry. Numbered when the vault had the name before the import; two accounts that share
 * a name only within the imported file keep it.
 */
export function copyName(entry: VaultEntryPlaintext, vaultBefore: VaultEntry[], vaultNow: VaultEntry[]): string {
  if (!vaultBefore.some(e => sameLabel(e, entry))) return entry.accountName;
  return makeUniqueName(entry.accountName, entry.issuer, vaultNow);
}

/**
 * What overwriting [match] stores. The entry keeps its account name, which may be that of a numbered copy, and a source
 * without icons doesn't remove the one it has.
 */
export function overwritten(match: VaultEntry, imported: VaultEntryPlaintext): VaultEntryPlaintext {
  return { ...imported, accountName: match.accountName, icon: imported.icon ?? match.icon };
}
