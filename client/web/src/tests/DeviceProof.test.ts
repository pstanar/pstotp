import { describe, it, expect } from "vitest";
import { computeDeviceProof } from "@/lib/device-proof";
import type { DeviceProofPurpose } from "@/lib/device-proof";
import { fromBase64, generateEcdhKeyPair, importEcdhPublicKey } from "@/lib/crypto";
import vectors from "./vectors/device-identity-vectors.json";

async function importKeyPair(privateKey: string, publicKey: string): Promise<CryptoKeyPair> {
  return {
    privateKey: await crypto.subtle.importKey(
      "pkcs8", fromBase64(privateKey) as BufferSource, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]),
    publicKey: await importEcdhPublicKey(fromBase64(publicKey)),
  };
}

describe("device proof", () => {
  it.each(vectors.proofs)("matches the shared vector for $purpose", async (v) => {
    const keyPair = await importKeyPair(v.devicePrivate, v.devicePublic);

    const proof = await computeDeviceProof(
      keyPair, { version: 1, publicKey: v.serverPublic }, v.purpose as DeviceProofPurpose, v.sessionId);

    expect(proof).toEqual({ version: 1, proof: v.proof });
  });

  it("refuses a challenge of another version", async () => {
    const keyPair = await generateEcdhKeyPair();

    await expect(
      computeDeviceProof(keyPair, { version: 2, publicKey: vectors.proofs[0].serverPublic }, "login", vectors.proofs[0].sessionId),
    ).rejects.toThrow("This server needs a newer version of the app.");
  });
});
