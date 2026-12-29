import { argon2id } from "hash-wasm";
import type { KdfConfig } from "@/types/api-types";

// --- Base64 helpers (standard base64, matching .NET Convert.ToBase64String) ---

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

export function fromBase64(str: string): Uint8Array {
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// --- Random generation ---

export function generateRandomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

export function generateSalt(): Uint8Array {
  return generateRandomBytes(16);
}

export function generateVaultKey(): Uint8Array {
  return generateRandomBytes(32);
}

// --- Argon2id (via hash-wasm WASM) ---

/**
 * The weakest Argon2id parameters the client will derive a key with. The parameters usually come from the server
 * (login, recovery, step-up, password change), and a hostile or compromised one could return something like
 * 1 MB / 1 iteration and then brute-force the captured login proof offline. The Android and iOS clients enforce
 * the same floor.
 */
export const MIN_KDF = { memoryMb: 32, iterations: 2, parallelism: 1 } as const;

/** The ceiling (what the server accepts too): a server cannot ask for so much that signing in exhausts the device. */
export const MAX_KDF = { memoryMb: 256, iterations: 10, parallelism: 16 } as const;

function assertKdfAcceptable(kdf: KdfConfig): void {
  // Written as negated comparisons so that NaN, undefined and non-numbers fail too.
  if (!(kdf.memoryMb >= MIN_KDF.memoryMb) || !(kdf.iterations >= MIN_KDF.iterations) || !(kdf.parallelism >= MIN_KDF.parallelism)) {
    throw new Error(
      `The server asked for password hashing parameters that are too weak ` +
        `(minimum ${MIN_KDF.memoryMb} MB, ${MIN_KDF.iterations} iterations, ${MIN_KDF.parallelism} lane).`,
    );
  }
  if (kdf.memoryMb > MAX_KDF.memoryMb || kdf.iterations > MAX_KDF.iterations || kdf.parallelism > MAX_KDF.parallelism) {
    throw new Error(
      `The server asked for password hashing parameters that are too expensive ` +
        `(maximum ${MAX_KDF.memoryMb} MB, ${MAX_KDF.iterations} iterations, ${MAX_KDF.parallelism} lanes).`,
    );
  }
}

export async function derivePasswordAuthKey(
  password: string,
  salt: Uint8Array,
  kdfConfig: KdfConfig,
): Promise<Uint8Array> {
  assertKdfAcceptable(kdfConfig);
  const hash = await argon2id({
    password,
    salt,
    memorySize: kdfConfig.memoryMb * 1024, // MB to KB
    iterations: kdfConfig.iterations,
    parallelism: kdfConfig.parallelism,
    hashLength: 32,
    outputType: "binary",
  });
  return new Uint8Array(hash);
}

// --- HKDF-SHA256 (Web Crypto) ---

async function hkdfDerive(
  ikm: Uint8Array,
  info: string,
  length: number = 32,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", ikm as BufferSource, "HKDF", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0), // Backend HkdfHelper passes no salt
      info: new TextEncoder().encode(info),
    },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

export function derivePasswordVerifier(
  passwordAuthKey: Uint8Array,
): Promise<Uint8Array> {
  return hkdfDerive(passwordAuthKey, "auth-verifier-v1");
}

export function derivePasswordEnvelopeKey(
  passwordAuthKey: Uint8Array,
): Promise<Uint8Array> {
  return hkdfDerive(passwordAuthKey, "vault-password-envelope-v1");
}

export function deriveRecoveryUnlockKey(
  recoverySeed: Uint8Array,
): Promise<Uint8Array> {
  return hkdfDerive(recoverySeed, "totp-vault-recovery-unlock-v1");
}

// --- HMAC-SHA256 (Web Crypto) ---

export async function hmacSha256(key: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  const hmacKey = await crypto.subtle.importKey(
    "raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, message as BufferSource));
}

export async function computeClientProof(
  verifier: Uint8Array,
  nonce: Uint8Array,
  loginSessionId: string,
): Promise<Uint8Array> {
  const sessionIdBytes = guidToBytes(loginSessionId);

  // message = nonce || sessionIdBytes
  const message = new Uint8Array(nonce.length + sessionIdBytes.length);
  message.set(nonce, 0);
  message.set(sessionIdBytes, nonce.length);

  return hmacSha256(verifier, message);
}

// --- Vault lock ---

/** The vault was locked while the work that needed its key was still running. */
export class VaultLockedError extends Error {
  constructor() {
    super("The vault is locked.");
    this.name = "VaultLockedError";
  }
}

/**
 * Whether the vault was locked since [key] was read from the store. Locking overwrites the key with zeros in place, so
 * work that is still running holds the wiped array.
 */
export function isWiped(key: Uint8Array): boolean {
  return key.every((b) => b === 0);
}

export function assertNotWiped(key: Uint8Array): void {
  if (isWiped(key)) throw new VaultLockedError();
}

// --- AES-256-GCM (Web Crypto) ---

/** Throws [VaultLockedError] for a wiped key: anyone could decrypt the result. */
export async function aesGcmEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  associatedData?: Uint8Array,
): Promise<{ ciphertext: Uint8Array; nonce: Uint8Array }> {
  assertNotWiped(key);
  const nonce = generateRandomBytes(12);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key as BufferSource,
    "AES-GCM",
    false,
    ["encrypt"],
  );
  // Web Crypto appends the 16-byte tag to the ciphertext
  const params: AesGcmParams = { name: "AES-GCM", iv: nonce as BufferSource };
  if (associatedData) params.additionalData = associatedData as BufferSource;
  const encrypted = await crypto.subtle.encrypt(
    params,
    cryptoKey,
    plaintext as BufferSource,
  );
  return { ciphertext: new Uint8Array(encrypted), nonce };
}

/**
 * Encrypts the vault key itself, for an envelope. Always use this for that: it throws [VaultLockedError] for a wiped
 * vault key, which would make an envelope that opens to zeros and so lose the vault.
 */
export async function wrapVaultKey(
  wrappingKey: Uint8Array,
  vaultKey: Uint8Array,
): Promise<{ ciphertext: Uint8Array; nonce: Uint8Array }> {
  // A copy, because the vault can be locked between the check and the encryption.
  const copy = vaultKey.slice();
  assertNotWiped(copy);
  try {
    return await aesGcmEncrypt(wrappingKey, copy);
  } finally {
    copy.fill(0);
  }
}

export async function aesGcmDecrypt(
  key: Uint8Array,
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  associatedData?: Uint8Array,
): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key as BufferSource,
    "AES-GCM",
    false,
    ["decrypt"],
  );
  const params: AesGcmParams = { name: "AES-GCM", iv: nonce as BufferSource };
  if (associatedData) params.additionalData = associatedData as BufferSource;
  const decrypted = await crypto.subtle.decrypt(
    params,
    cryptoKey,
    ciphertext as BufferSource,
  );
  return new Uint8Array(decrypted);
}

// --- GUID to bytes (.NET mixed-endian format) ---
// .NET Guid.ToByteArray() layout:
//   [4 bytes LE] [2 bytes LE] [2 bytes LE] [2 bytes BE] [6 bytes BE]
// Example: "aabbccdd-eeff-0011-2233-445566778899"
//   → [dd,cc,bb,aa, ff,ee, 11,00, 22,33, 44,55,66,77,88,99]

export function guidToBytes(guid: string): Uint8Array {
  const hex = guid.replace(/-/g, "");
  if (hex.length !== 32) throw new Error(`Invalid GUID: ${guid}`);

  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }

  // Reverse first 4 bytes (little-endian)
  const t0 = bytes[0]; bytes[0] = bytes[3]; bytes[3] = t0;
  const t1 = bytes[1]; bytes[1] = bytes[2]; bytes[2] = t1;
  // Reverse bytes 4-5 (little-endian)
  const t4 = bytes[4]; bytes[4] = bytes[5]; bytes[5] = t4;
  // Reverse bytes 6-7 (little-endian)
  const t6 = bytes[6]; bytes[6] = bytes[7]; bytes[7] = t6;
  // Bytes 8-15 stay big-endian (as-is)

  return bytes;
}

// --- Recovery code generation ---

export function generateRecoveryCode(): string {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // No I/O/0/1 to avoid confusion
  const bytes = generateRandomBytes(10);
  let code = "";
  // Bitmask instead of modulo: `b % n` on a crypto byte produces biased results
  // unless 256 is divisible by n. The bitmask `b & (n-1)` is unbiased when n is
  // a power of 2 — chars.length must stay 32 (2^5) for this to hold.
  for (const b of bytes) code += chars[b & (chars.length - 1)];
  return code;
}

/**
 * SHA-256 of arbitrary bytes, returned as lowercase hex: a stable
 * fingerprint, for icon de-duplication and to recognise the vault key.
 * That is safe for a vault key only because it is 256 random bits. Never
 * use it for passwords or codes, which can be guessed.
 */
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  const out = new Uint8Array(digest);
  let hex = "";
  for (const b of out) hex += b.toString(16).padStart(2, "0");
  return hex;
}

export async function hashRecoveryCode(
  code: string,
  salt: Uint8Array,
): Promise<string> {
  const hash = await argon2id({
    password: code,
    salt,
    memorySize: 64 * 1024, // 64 MB in KB
    iterations: 3,
    parallelism: 4,
    hashLength: 32,
    outputType: "binary",
  });
  return toBase64(new Uint8Array(hash));
}

// --- ECDH P-256 (Web Crypto) ---

const ECDH_CURVE = "P-256";
const DEVICE_ENVELOPE_CONTEXT = "device-envelope-v1";
export const ECDH_PUBLIC_KEY_LENGTH = 65; // Uncompressed P-256 point

export async function generateEcdhKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: ECDH_CURVE },
    false, // non-extractable private key (for IndexedDB storage)
    ["deriveKey", "deriveBits"],
  );
}

export async function exportEcdhPublicKey(key: CryptoKey): Promise<Uint8Array> {
  const raw = await crypto.subtle.exportKey("raw", key);
  return new Uint8Array(raw);
}

export async function importEcdhPublicKey(bytes: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    bytes as BufferSource,
    { name: "ECDH", namedCurve: ECDH_CURVE },
    true,
    [],
  );
}

export async function deriveEcdhWrappingKey(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
): Promise<Uint8Array> {
  return deriveEcdhKey(privateKey, publicKey, DEVICE_ENVELOPE_CONTEXT);
}

/** A 32-byte key that only the holders of the two private keys can compute. Each use needs its own context. */
export async function deriveEcdhKey(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
  context: string,
): Promise<Uint8Array> {
  // ECDH → raw shared secret
  const sharedBits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: publicKey },
    privateKey,
    256,
  );
  return hkdfDerive(new Uint8Array(sharedBits), context);
}

/** Pack an ECDH device envelope: ephemeralPublicKey(65) || nonce(12) || ciphertext+tag */
export async function packEcdhDeviceEnvelope(
  vaultKey: Uint8Array,
  recipientPublicKey: CryptoKey,
): Promise<{ ciphertext: string; nonce: string }> {
  // Generate ephemeral key pair
  const ephemeral = await generateEcdhKeyPair();
  const ephemeralPub = await exportEcdhPublicKey(ephemeral.publicKey);

  // Derive wrapping key
  const wrappingKey = await deriveEcdhWrappingKey(ephemeral.privateKey, recipientPublicKey);

  // Encrypt VaultKey
  const { ciphertext, nonce } = await wrapVaultKey(wrappingKey, vaultKey);

  // Pack ephemeral public key into ciphertext field
  const packed = new Uint8Array(ephemeralPub.length + ciphertext.length);
  packed.set(ephemeralPub, 0);
  packed.set(ciphertext, ephemeralPub.length);

  return {
    ciphertext: toBase64(packed),
    nonce: toBase64(nonce),
  };
}

/** Unpack an ECDH device envelope and decrypt VaultKey */
export async function unpackEcdhDeviceEnvelope(
  ciphertextBase64: string,
  nonceBase64: string,
  devicePrivateKey: CryptoKey,
): Promise<Uint8Array> {
  const packed = fromBase64(ciphertextBase64);
  const nonce = fromBase64(nonceBase64);

  // Split: ephemeral public key || actual ciphertext+tag
  const ephemeralPub = packed.slice(0, ECDH_PUBLIC_KEY_LENGTH);
  const ciphertext = packed.slice(ECDH_PUBLIC_KEY_LENGTH);

  // Import ephemeral public key and derive wrapping key
  const ephemeralKey = await importEcdhPublicKey(ephemeralPub);
  const wrappingKey = await deriveEcdhWrappingKey(devicePrivateKey, ephemeralKey);

  // Decrypt VaultKey
  return aesGcmDecrypt(wrappingKey, ciphertext, nonce);
}
