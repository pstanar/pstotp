const INVALID = "Secret key is not valid Base32";

export const SUPPORTED_ALGORITHMS: readonly string[] = ["SHA1", "SHA256", "SHA512"];

/** A secret without whitespace, "-" separators and "=" padding, in upper case. The same on Android. */
export function normalizeSecret(raw: string): string {
  return raw.replace(/[\s=-]/g, "").toUpperCase();
}

/** The key bytes of a Base32 secret. Throws when it is not Base32 or holds no whole byte. */
export function decodeSecret(secret: string): Uint8Array {
  const key = base32Decode(normalizeSecret(secret));
  if (key.length === 0) throw new Error(INVALID);
  return key;
}

const BASE32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Decode(input: string): Uint8Array {
  const bits: number[] = [];

  for (const char of input) {
    const val = BASE32_CHARS.indexOf(char);
    if (val === -1) throw new Error(INVALID);
    bits.push(...toBits(val, 5));
  }

  const bytes = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = fromBits(bits.slice(i * 8, i * 8 + 8));
  }

  return bytes;
}

function toBits(value: number, count: number): number[] {
  const bits: number[] = [];
  for (let i = count - 1; i >= 0; i--) {
    bits.push((value >> i) & 1);
  }
  return bits;
}

function fromBits(bits: number[]): number {
  let value = 0;
  for (const bit of bits) {
    value = (value << 1) | bit;
  }
  return value;
}
