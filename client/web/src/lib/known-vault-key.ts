import { basePath } from "@/lib/base-path";
import { sha256Hex } from "@/lib/crypto";
import { getValue, putValue } from "@/lib/device-key-store";

/**
 * Remembers which vault key belongs to an account, as a hash. A device envelope can be made by anyone who knows this
 * browser's public key, the server included, so a key from one is only used if it is the key that the user's password
 * opened here before. Servers at other paths of the same origin share the storage, so the path is part of the record.
 */
const recordKey = (email: string) => `vault-key:${basePath}:${email.trim().toLowerCase()}`;

/**
 * Call it only with a key that the user's own secret opened, or that was made here, and before the key is in the vault
 * store: a lock wipes it there. A failure is ignored: the next passkey sign-in then asks for the password.
 */
export async function rememberVaultKey(email: string, vaultKey: Uint8Array): Promise<void> {
  if (!email.trim()) return;
  try {
    await putValue(recordKey(email), await sha256Hex(vaultKey));
  } catch {
    // See above
  }
}

export async function checkVaultKey(email: string, vaultKey: Uint8Array): Promise<"known" | "different" | "unknown"> {
  try {
    const known = await getValue(recordKey(email));
    if (!known) return "unknown";
    return known === (await sha256Hex(vaultKey)) ? "known" : "different";
  } catch {
    return "unknown";
  }
}
