import { requestStepUpProof } from "@/features/auth/utils/step-up";
import { regenerateRecoveryCodes } from "@/features/recovery/api/recovery-api";
import { generateRecoveryCodeSet, toRecoveryDto } from "@/features/recovery/utils/recovery-codes";
import { buildRecoveryEnvelope } from "@/features/recovery/utils/recovery-envelope";

/**
 * Replaces the account's recovery codes with a fresh set and returns them. The old ones stop working.
 *
 * The password is proved to the server (it verifies the proof as part of the replacement), so a wrong password
 * fails here instead of producing codes whose recovery envelope could never be opened. Throws on failure.
 */
export async function regenerateRecoveryCodesWithPassword(
  email: string,
  password: string,
  vaultKey: Uint8Array,
): Promise<string[]> {
  const { proof, authKey } = await requestStepUpProof(email, password);

  const codeSet = await generateRecoveryCodeSet();
  const envelope = await buildRecoveryEnvelope(authKey, vaultKey);
  await regenerateRecoveryCodes(toRecoveryDto(envelope, codeSet), proof);
  return codeSet.codes;
}
