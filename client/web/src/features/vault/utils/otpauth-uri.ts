import type { VaultEntryPlaintext } from "@/types/vault-types";
import { normalizeSecret } from "./base32";

/**
 * The label to write for an entry. Normally just the account name (the issuer travels in the `issuer` parameter).
 * An account that has no issuer but contains a colon would be split on read ("a:b" read back as issuer "a",
 * account "b"), so it is written with an empty issuer in front: ":a:b", which every reader splits back into an
 * empty issuer and "a:b".
 */
export function otpauthLabel(entry: VaultEntryPlaintext): string {
  // Fall back to the issuer when the account is blank — `otpauth://totp/?…`
  // with an empty path segment isn't accepted by every importer, and the
  // account is now genuinely optional from the user's POV.
  const name = entry.accountName || entry.issuer || "Account";
  return !entry.issuer && name.includes(":") ? `:${name}` : name;
}

export function buildOtpauthUri(entry: VaultEntryPlaintext): string {
  const label = encodeURIComponent(otpauthLabel(entry));

  const params = new URLSearchParams();
  params.set("secret", normalizeSecret(entry.secret));
  if (entry.issuer) params.set("issuer", entry.issuer);
  params.set("algorithm", entry.algorithm || "SHA1");
  params.set("digits", String(entry.digits || 6));
  params.set("period", String(entry.period || 30));

  return `otpauth://totp/${label}?${params.toString()}`;
}
