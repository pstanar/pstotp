import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  aesGcmDecrypt,
  computeClientProof,
  derivePasswordAuthKey,
  derivePasswordVerifier,
  deriveRecoveryUnlockKey,
  fromBase64,
  generateVaultKey,
  hashRecoveryCode,
  toBase64,
} from "@/lib/crypto";
import type { KdfConfig } from "@/types/api-types";

// The network and the browser key store are the edges; everything else (KDF, HKDF, HMAC, AES-GCM) is real.
vi.mock("@/features/auth/api/auth-api", () => ({ requestLoginChallenge: vi.fn() }));
vi.mock("@/features/recovery/api/recovery-api", () => ({ regenerateRecoveryCodes: vi.fn() }));
vi.mock("@/features/auth/utils/device-info", () => ({
  getDeviceInfoWithKeyPair: vi.fn().mockResolvedValue({ device: { deviceName: "test" } }),
}));

import { requestLoginChallenge } from "@/features/auth/api/auth-api";
import { regenerateRecoveryCodes } from "@/features/recovery/api/recovery-api";
import { requestStepUpProof } from "@/features/auth/utils/step-up";
import { buildRecoveryEnvelope } from "@/features/recovery/utils/recovery-envelope";
import { RECOVERY_CODE_COUNT, generateRecoveryCodeSet, toRecoveryDto } from "@/features/recovery/utils/recovery-codes";
import { regenerateRecoveryCodesWithPassword } from "@/features/recovery/utils/regenerate-codes";

// Real Argon2 runs make these slow: a shared CI runner needs more than the default 5 s.
vi.setConfig({ testTimeout: 30_000 });

const SESSION_ID ="0b1f6c3e-8d2a-4c8e-9b7a-1e2d3c4b5a69";
const SALT = new Uint8Array(16).fill(7);
const NONCE = new Uint8Array(16).fill(9);
// The weakest parameters the client accepts (MIN_KDF) keep the test fast.
const KDF: KdfConfig = { algorithm: "argon2id", memoryMb: 32, iterations: 2, parallelism: 1, salt: toBase64(SALT) };

function serverChallenge() {
  vi.mocked(requestLoginChallenge).mockResolvedValue({
    loginSessionId: SESSION_ID,
    challenge: { nonce: toBase64(NONCE), kdf: KDF },
  } as Awaited<ReturnType<typeof requestLoginChallenge>>);
}

async function expectedProof(password: string): Promise<string> {
  const authKey = await derivePasswordAuthKey(password, SALT, KDF);
  const verifier = await derivePasswordVerifier(authKey);
  return toBase64(await computeClientProof(verifier, NONCE, SESSION_ID));
}

beforeEach(() => {
  vi.clearAllMocks();
  serverChallenge();
});

describe("requestStepUpProof", () => {
  it("answers the login challenge with a proof of the password", async () => {
    const { proof } = await requestStepUpProof("a@b.c", "correct horse");

    expect(proof.loginSessionId).toBe(SESSION_ID);
    expect(proof.clientProof).toBe(await expectedProof("correct horse"));
  });

  it("produces a different proof for a different password", async () => {
    const { proof } = await requestStepUpProof("a@b.c", "wrong horse");

    expect(proof.clientProof).not.toBe(await expectedProof("correct horse"));
  });

  it("does not log in: it only asks for a challenge", async () => {
    await requestStepUpProof("a@b.c", "pw");

    expect(requestLoginChallenge).toHaveBeenCalledTimes(1);
  });

  it("returns the authKey the recovery envelope is derived from, and signals when derivation starts", async () => {
    const onDeriving = vi.fn();
    const { authKey } = await requestStepUpProof("a@b.c", "pw", onDeriving);

    expect(onDeriving).toHaveBeenCalledTimes(1);
    expect(toBase64(authKey)).toBe(toBase64(await derivePasswordAuthKey("pw", SALT, KDF)));
  });
});

describe("buildRecoveryEnvelope", () => {
  it("wraps the vault key so that the key recovery re-derives from the password opens it", async () => {
    const vaultKey = generateVaultKey();
    const authKey = await derivePasswordAuthKey("pw", SALT, KDF);

    const envelope = await buildRecoveryEnvelope(authKey, vaultKey);

    const unlockKey = await deriveRecoveryUnlockKey(authKey);
    const opened = await aesGcmDecrypt(unlockKey, fromBase64(envelope.ciphertext), fromBase64(envelope.nonce));
    expect(toBase64(opened)).toBe(toBase64(vaultKey));
    expect(envelope.version).toBe(1);
  });

  it("cannot be opened with the key of another password", async () => {
    const envelope = await buildRecoveryEnvelope(await derivePasswordAuthKey("pw", SALT, KDF), generateVaultKey());
    const otherKey = await deriveRecoveryUnlockKey(await derivePasswordAuthKey("other", SALT, KDF));

    await expect(
      aesGcmDecrypt(otherKey, fromBase64(envelope.ciphertext), fromBase64(envelope.nonce)),
    ).rejects.toThrow();
  });
});

describe("recovery code sets", () => {
  it("generates the fixed number of distinct codes, each hashed under the set's own salt", async () => {
    const set = await generateRecoveryCodeSet();

    expect(set.codes).toHaveLength(RECOVERY_CODE_COUNT);
    expect(new Set(set.codes).size).toBe(RECOVERY_CODE_COUNT);
    expect(set.codeHashes).toHaveLength(RECOVERY_CODE_COUNT);
    expect(set.codeHashes[2]).toBe(await hashRecoveryCode(set.codes[2], set.salt));
  });

  it("uses a fresh salt every time", async () => {
    const [a, b] = [await generateRecoveryCodeSet(), await generateRecoveryCodeSet()];

    expect(toBase64(a.salt)).not.toBe(toBase64(b.salt));
  });

  it("assembles the server DTO from an envelope and a set", async () => {
    const set = await generateRecoveryCodeSet();
    const dto = toRecoveryDto({ ciphertext: "ct", nonce: "n", version: 1 }, set);

    expect(dto).toEqual({
      recoveryEnvelopeCiphertext: "ct",
      recoveryEnvelopeNonce: "n",
      recoveryEnvelopeVersion: 1,
      recoveryCodeHashes: set.codeHashes,
      recoveryCodeSalt: toBase64(set.salt),
    });
  });
});

describe("regenerateRecoveryCodesWithPassword", () => {
  it("sends the password proof with eight new codes' hashes and an envelope recovery can open", async () => {
    vi.mocked(regenerateRecoveryCodes).mockResolvedValue({ rotatedAt: "now" });
    const vaultKey = generateVaultKey();

    const codes = await regenerateRecoveryCodesWithPassword("a@b.c", "pw", vaultKey);

    expect(codes).toHaveLength(RECOVERY_CODE_COUNT);
    expect(new Set(codes).size).toBe(RECOVERY_CODE_COUNT);

    expect(regenerateRecoveryCodes).toHaveBeenCalledTimes(1);
    const [rotated, proof] = vi.mocked(regenerateRecoveryCodes).mock.calls[0];
    expect(proof).toEqual({ loginSessionId: SESSION_ID, clientProof: await expectedProof("pw") });

    // Hashes match the codes shown, under the salt that travels with them.
    expect(rotated.recoveryCodeHashes).toHaveLength(RECOVERY_CODE_COUNT);
    const salt = fromBase64(rotated.recoveryCodeSalt!);
    expect(rotated.recoveryCodeHashes[3]).toBe(await hashRecoveryCode(codes[3], salt));

    // The envelope opens with the key recovery derives from the password under the server's KDF.
    const unlockKey = await deriveRecoveryUnlockKey(await derivePasswordAuthKey("pw", SALT, KDF));
    const opened = await aesGcmDecrypt(
      unlockKey,
      fromBase64(rotated.recoveryEnvelopeCiphertext),
      fromBase64(rotated.recoveryEnvelopeNonce),
    );
    expect(toBase64(opened)).toBe(toBase64(vaultKey));
  });

  it("returns no codes when the server refuses the proof", async () => {
    vi.mocked(regenerateRecoveryCodes).mockRejectedValue(new Error("Unauthorized"));

    await expect(regenerateRecoveryCodesWithPassword("a@b.c", "wrong", generateVaultKey())).rejects.toThrow(
      "Unauthorized",
    );
  });
});
