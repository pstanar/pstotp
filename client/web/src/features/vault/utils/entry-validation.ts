import { decodeSecret, normalizeSecret, SUPPORTED_ALGORITHMS } from "./base32";
import type { VaultEntryPlaintext } from "@/types/vault-types";

/** A day. Longer periods are no real TOTP accounts, and huge ones overflow on other clients. */
const MAX_PERIOD = 86400;

/** Older plain JSON imports stored whatever the file held, so a number can be text. It generates codes all the same. */
const numeric = (value: unknown, fallback: number): number =>
  value == null ? fallback : typeof value === "string" && /^\d+$/.test(value) ? Number(value) : (value as number);

const text = (value: unknown, fallback = ""): string => (typeof value === "string" ? value : fallback);

/**
 * Fills the fields a stored or imported entry leaves out, so that the pages can rely on their types. Wrong values are
 * kept: such an entry is shown with an error, or rejected by validatedEntry.
 */
export function withEntryDefaults(raw: object): VaultEntryPlaintext {
  const e = raw as Partial<VaultEntryPlaintext>;
  return {
    ...e,
    issuer: text(e.issuer),
    accountName: text(e.accountName),
    secret: text(e.secret),
    algorithm: text(e.algorithm) || "SHA1",
    digits: numeric(e.digits, 6),
    period: numeric(e.period, 30),
  };
}

/**
 * Checks a new entry, however it arrives, and returns it with a normalised secret and algorithm. The rules are those of
 * Android's EntryValidation, plus the longest period. Throws with a message fit to show the user.
 */
export function validatedEntry(raw: object): VaultEntryPlaintext {
  const entry = withEntryDefaults(raw);
  const secret = normalizeSecret(entry.secret);
  if (!secret) throw new Error("Secret key is required");
  decodeSecret(secret);
  const { digits, period } = entry;
  if (!Number.isInteger(digits) || digits < 4 || digits > 10) throw new Error("Digits must be between 4 and 10");
  if (!Number.isInteger(period) || period <= 0 || period > MAX_PERIOD) {
    throw new Error(`Period must be between 1 and ${MAX_PERIOD} seconds`);
  }
  const algorithm = entry.algorithm.toUpperCase();
  if (!SUPPORTED_ALGORITHMS.includes(algorithm)) throw new Error(`Unsupported algorithm: ${entry.algorithm}`);
  return { ...entry, secret, algorithm, icon: typeof entry.icon === "string" ? entry.icon : undefined };
}

export interface SkippedEntry {
  name: string;
  reason: string;
}

/** How a left-out account is named to the user. */
export function skippedName(issuer: string, accountName: string): string {
  return [issuer, accountName].filter(Boolean).join(" / ") || "An account";
}

/**
 * Splits an import into the usable accounts and the ones left out, so that one bad account does not lose the rest.
 * The accounts the parser already left out come first in `skipped`.
 */
export function partitionImport(
  entries: unknown[],
  leftOut: SkippedEntry[] = [],
): { valid: VaultEntryPlaintext[]; skipped: SkippedEntry[] } {
  const valid: VaultEntryPlaintext[] = [];
  const skipped = [...leftOut];
  for (const raw of entries) {
    const record = typeof raw === "object" && raw !== null ? raw : {};
    try {
      valid.push(validatedEntry(record));
    } catch (err) {
      const { issuer, accountName } = withEntryDefaults(record);
      skipped.push({
        name: skippedName(issuer, accountName),
        reason: err instanceof Error ? err.message : "Invalid entry",
      });
    }
  }
  return { valid, skipped };
}
