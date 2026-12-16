import { generateRecoveryCode, generateSalt, hashRecoveryCode, toBase64 } from "@/lib/crypto";
import type { Envelope, RecoveryDto } from "@/types/api-types";

export const RECOVERY_CODE_COUNT = 8;

/** A fresh set of recovery codes: the codes to show the user, and what the server stores instead of them. */
export interface RecoveryCodeSet {
  codes: string[];
  codeHashes: string[];
  /** Dedicated salt the codes are hashed with, independent of the password's KDF salt. */
  salt: Uint8Array;
}

export async function generateRecoveryCodeSet(): Promise<RecoveryCodeSet> {
  const salt = generateSalt();
  const codes = Array.from({ length: RECOVERY_CODE_COUNT }, () => generateRecoveryCode());
  const codeHashes: string[] = [];
  for (const code of codes) {
    codeHashes.push(await hashRecoveryCode(code, salt));
  }
  return { codes, codeHashes, salt };
}

/** The server's `RecoveryDto`: the recovery envelope plus the hashes of the new codes. */
export function toRecoveryDto(envelope: Envelope, set: RecoveryCodeSet): RecoveryDto {
  return {
    recoveryEnvelopeCiphertext: envelope.ciphertext,
    recoveryEnvelopeNonce: envelope.nonce,
    recoveryEnvelopeVersion: envelope.version,
    recoveryCodeHashes: set.codeHashes,
    recoveryCodeSalt: toBase64(set.salt),
  };
}
