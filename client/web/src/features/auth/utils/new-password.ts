import {
  aesGcmEncrypt,
  derivePasswordAuthKey,
  derivePasswordEnvelopeKey,
  derivePasswordVerifier,
  generateSalt,
  toBase64,
} from "@/lib/crypto";
import { buildRecoveryEnvelope } from "@/features/recovery/utils/recovery-envelope";
import type { Envelope, KdfConfig, PasswordVerifierDto } from "@/types/api-types";

/**
 * Everything the server stores for a new password. The vault key stays the same, but both envelopes that open with the
 * password have to be made again, the recovery one included.
 */
export async function buildNewPasswordMaterial(password: string, vaultKey: Uint8Array): Promise<{
  verifier: PasswordVerifierDto;
  passwordEnvelope: Envelope;
  recoveryEnvelope: Envelope;
}> {
  const salt = generateSalt();
  const kdf: KdfConfig = { algorithm: "argon2id", memoryMb: 64, iterations: 3, parallelism: 4, salt: toBase64(salt) };
  const authKey = await derivePasswordAuthKey(password, salt, kdf);
  const { ciphertext, nonce } = await aesGcmEncrypt(await derivePasswordEnvelopeKey(authKey), vaultKey);

  return {
    verifier: { verifier: toBase64(await derivePasswordVerifier(authKey)), kdf },
    passwordEnvelope: { ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), version: 1 },
    recoveryEnvelope: await buildRecoveryEnvelope(authKey, vaultKey),
  };
}
