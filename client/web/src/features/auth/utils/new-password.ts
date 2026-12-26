import {
  derivePasswordAuthKey,
  derivePasswordEnvelopeKey,
  derivePasswordVerifier,
  generateSalt,
  toBase64,
  wrapVaultKey,
} from "@/lib/crypto";
import { buildRecoveryEnvelope } from "@/features/recovery/utils/recovery-envelope";
import type { Envelope, KdfConfig, PasswordVerifierDto } from "@/types/api-types";

/**
 * Everything the server stores for a password, at registration, change or reset. Both envelopes that open with it are
 * made together, the recovery one included, so that a changed password never leaves a stale one.
 */
export async function buildNewPasswordMaterial(password: string, vaultKey: Uint8Array): Promise<{
  verifier: PasswordVerifierDto;
  passwordEnvelope: Envelope;
  recoveryEnvelope: Envelope;
}> {
  const salt = generateSalt();
  const kdf: KdfConfig = { algorithm: "argon2id", memoryMb: 64, iterations: 3, parallelism: 4, salt: toBase64(salt) };
  const authKey = await derivePasswordAuthKey(password, salt, kdf);
  const { ciphertext, nonce } = await wrapVaultKey(await derivePasswordEnvelopeKey(authKey), vaultKey);

  return {
    verifier: { verifier: toBase64(await derivePasswordVerifier(authKey)), kdf },
    passwordEnvelope: { ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), version: 1 },
    recoveryEnvelope: await buildRecoveryEnvelope(authKey, vaultKey),
  };
}
