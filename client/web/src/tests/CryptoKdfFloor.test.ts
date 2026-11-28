import { describe, it, expect } from "vitest";
import { derivePasswordAuthKey, MAX_KDF, MIN_KDF, toBase64 } from "@/lib/crypto";
import type { KdfConfig } from "@/types/api-types";

const salt = new Uint8Array(16).fill(3);
const kdf = (over: Partial<KdfConfig> = {}): KdfConfig => ({
  algorithm: "argon2id",
  memoryMb: MIN_KDF.memoryMb,
  iterations: MIN_KDF.iterations,
  parallelism: MIN_KDF.parallelism,
  salt: toBase64(salt),
  ...over,
});

/**
 * The login parameters come from the server. A hostile or compromised one could return a trivially weak setting
 * and brute-force the captured proof offline, so the client refuses to derive a key below a floor, like the
 * Android and iOS clients.
 */
describe("derivePasswordAuthKey KDF floor", () => {
  it("derives at exactly the floor", async () => {
    const key = await derivePasswordAuthKey("pw", salt, kdf());

    expect(key).toHaveLength(32);
  });

  it("refuses too little memory", async () => {
    await expect(derivePasswordAuthKey("pw", salt, kdf({ memoryMb: MIN_KDF.memoryMb - 1 }))).rejects.toThrow(/too weak/);
    await expect(derivePasswordAuthKey("pw", salt, kdf({ memoryMb: 1 }))).rejects.toThrow(/too weak/);
  });

  it("refuses too few iterations", async () => {
    await expect(derivePasswordAuthKey("pw", salt, kdf({ iterations: 1 }))).rejects.toThrow(/too weak/);
  });

  it("refuses no parallelism", async () => {
    await expect(derivePasswordAuthKey("pw", salt, kdf({ parallelism: 0 }))).rejects.toThrow(/too weak/);
  });

  it("refuses a cost above the ceiling before spending any of it", async () => {
    await expect(derivePasswordAuthKey("pw", salt, kdf({ memoryMb: MAX_KDF.memoryMb + 1 }))).rejects.toThrow(/too expensive/);
    await expect(derivePasswordAuthKey("pw", salt, kdf({ memoryMb: 4_000_000 }))).rejects.toThrow(/too expensive/);
    await expect(derivePasswordAuthKey("pw", salt, kdf({ iterations: MAX_KDF.iterations + 1 }))).rejects.toThrow(/too expensive/);
    await expect(derivePasswordAuthKey("pw", salt, kdf({ parallelism: MAX_KDF.parallelism + 1 }))).rejects.toThrow(/too expensive/);
  });

  it("refuses values that are not numbers", async () => {
    await expect(derivePasswordAuthKey("pw", salt, kdf({ memoryMb: NaN }))).rejects.toThrow(/too weak/);
    await expect(
      derivePasswordAuthKey("pw", salt, { ...kdf(), iterations: undefined as unknown as number }),
    ).rejects.toThrow(/too weak/);
  });

  it("accepts the parameters every client registers with", async () => {
    const key = await derivePasswordAuthKey("pw", salt, kdf({ memoryMb: 64, iterations: 3, parallelism: 4 }));

    expect(key).toHaveLength(32);
  });
});
