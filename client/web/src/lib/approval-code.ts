import { derivePasswordAuthKey, fromBase64, toBase64 } from "@/lib/crypto";

const CONTEXT = "device-approval-code-v1";
const LENGTH = 8;
// Crockford's base32: no I, L, O or U
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/**
 * The code a device shows while it waits for approval, for its key and the account. Whoever approves it enters the code,
 * and their client compares it with the key the server sent. It is slow to compute, so that a server can't find another
 * key with the same code.
 *
 * @param typedEmail what the user typed on this device. Never use an email or an ID that the server sent: a server that
 *   can choose both would find two inputs with the same code much faster.
 */
export async function computeApprovalCode(typedEmail: string, devicePublicKey: string): Promise<string> {
  const email = new TextEncoder().encode(typedEmail.trim().toLowerCase());
  const input = new Uint8Array([...new TextEncoder().encode(CONTEXT), 0, ...email]);
  const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", input)).slice(0, 16);
  // Decoded and encoded again, so that only the bytes of the key count
  const key = toBase64(fromBase64(devicePublicKey));
  return encodeApprovalCode(await derivePasswordAuthKey(
    key, salt, { algorithm: "argon2id", memoryMb: 64, iterations: 3, parallelism: 4, salt: toBase64(salt) }));
}

export function encodeApprovalCode(hash: Uint8Array): string {
  const bits = [...hash.slice(0, 5)].map((b) => b.toString(2).padStart(8, "0")).join("");
  return Array.from({ length: LENGTH }, (_, i) => ALPHABET[parseInt(bits.slice(i * 5, i * 5 + 5), 2)]).join("");
}

export function formatApprovalCode(code: string): string {
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

/**
 * Whether a device's name gives its code. Whoever makes a request chooses the name, and could have the user copy the code
 * from there instead of from their own device. Other characters between those of the code don't hide it.
 */
export function containsApprovalCode(name: string, code: string): boolean {
  return normalizeApprovalCode(name.normalize("NFKC")).replace(/[^0-9A-Z]/g, "").includes(code);
}

/** Undoes what people change when they copy a code by hand. */
export function normalizeApprovalCode(input: string): string {
  return input.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
}
