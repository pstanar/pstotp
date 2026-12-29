import {
  deriveEcdhKey, exportEcdhPublicKey, fromBase64, guidToBytes, hmacSha256, importEcdhPublicKey, toBase64,
} from "@/lib/crypto";
import type { DeviceChallenge, DeviceProof } from "@/types/api-types";

const VERSION = 1;
// Must differ from the context of the device envelopes. Otherwise a challenge with the public key of a stored envelope
// would make this device compute the key of that envelope.
const CONTEXT = "device-proof-v1";

export type DeviceProofPurpose = "login" | "passkey" | "password-reset" | "recovery";

/** Proves to the server that this browser holds the private half of its device key, for one session only. */
export async function computeDeviceProof(
  keyPair: CryptoKeyPair,
  challenge: DeviceChallenge,
  purpose: DeviceProofPurpose,
  sessionId: string,
): Promise<DeviceProof> {
  if (challenge.version !== VERSION) throw new Error("This server needs a newer version of the app.");

  const serverPublic = fromBase64(challenge.publicKey);
  const key = await deriveEcdhKey(keyPair.privateKey, await importEcdhPublicKey(serverPublic), CONTEXT);
  const message = new Uint8Array([
    ...new TextEncoder().encode(purpose), 0, ...guidToBytes(sessionId),
    ...serverPublic, ...(await exportEcdhPublicKey(keyPair.publicKey)),
  ]);
  return { version: VERSION, proof: toBase64(await hmacSha256(key, message)) };
}
