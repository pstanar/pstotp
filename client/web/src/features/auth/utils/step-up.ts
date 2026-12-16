import {
  computeClientProof,
  derivePasswordAuthKey,
  derivePasswordVerifier,
  fromBase64,
  toBase64,
} from "@/lib/crypto";
import { requestLoginChallenge } from "@/features/auth/api/auth-api";
import { getDeviceInfoWithKeyPair } from "@/features/auth/utils/device-info";

/** The answer to a login challenge, as the server's `VerifierProof`. */
export interface StepUpProof {
  loginSessionId: string;
  clientProof: string;
}

/**
 * Proves knowledge of the account password to the server without logging in: requests a fresh login
 * challenge and answers it. The server verifies the proof (and consumes the challenge) in the request that
 * carries it, so this issues no tokens and leaves no login event behind.
 *
 * Also returns the password's `authKey` under the server's KDF, which the recovery envelope is derived from.
 *
 * @param onDeriving called once the challenge is in hand and the (slow) key derivation starts, for progress UI.
 */
export async function requestStepUpProof(
  email: string,
  password: string,
  onDeriving?: () => void,
): Promise<{ proof: StepUpProof; authKey: Uint8Array }> {
  const { device } = await getDeviceInfoWithKeyPair();
  const challenge = await requestLoginChallenge(email, device);

  onDeriving?.();
  const salt = fromBase64(challenge.challenge.kdf.salt);
  const authKey = await derivePasswordAuthKey(password, salt, challenge.challenge.kdf);
  const verifier = await derivePasswordVerifier(authKey);
  const nonce = fromBase64(challenge.challenge.nonce);
  const clientProof = await computeClientProof(verifier, nonce, challenge.loginSessionId);

  return {
    proof: { loginSessionId: challenge.loginSessionId, clientProof: toBase64(clientProof) },
    authKey,
  };
}
