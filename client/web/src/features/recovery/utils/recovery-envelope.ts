import { aesGcmEncrypt, deriveRecoveryUnlockKey, toBase64 } from "@/lib/crypto";
import type { Envelope } from "@/types/api-types";

/**
 * The vault key wrapped for account recovery: encrypted under a key derived from the password's `authKey`,
 * which recovery re-derives after proving the password. It has to be rebuilt whenever the password (and so
 * the `authKey`) changes, or recovery can no longer open it.
 */
export async function buildRecoveryEnvelope(authKey: Uint8Array, vaultKey: Uint8Array): Promise<Envelope> {
  const recoveryUnlockKey = await deriveRecoveryUnlockKey(authKey);
  const { ciphertext, nonce } = await aesGcmEncrypt(recoveryUnlockKey, vaultKey);
  return { ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), version: 1 };
}
