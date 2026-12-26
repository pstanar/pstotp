import {
  packEcdhDeviceEnvelope,
  unpackEcdhDeviceEnvelope,
  aesGcmDecrypt,
  assertNotWiped,
  fromBase64,
} from "@/lib/crypto";
import { updateSelfEnvelope } from "@/features/devices/api/devices-api";
import { fetchVault } from "@/features/vault/api/vault-api";
import { decryptEntry } from "@/features/vault/utils/vault-crypto";
import { loadDeviceKeyPair } from "@/lib/device-key-store";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import type { Envelope } from "@/types/api-types";
import type { VaultEntry } from "@/types/vault-types";

const WRONG_KEY = "The vault key does not open the vault.";

/**
 * Fetches the vault's entries and decrypts them with the given vault key. Entries it does not open are listed apart, so
 * that one of them can't keep the others from the user. Throws if the vault was locked in the meantime, or if the key
 * opens no entry at all: then it belongs to another vault, whose entries must not be offered for deletion.
 */
export async function fetchAndDecryptVault(
  vaultKey: Uint8Array,
): Promise<{ entries: VaultEntry[]; unreadableIds: string[] }> {
  const vaultResponse = await fetchVault();
  const entries: VaultEntry[] = [];
  const unreadableIds: string[] = [];
  const active = vaultResponse.entries.filter((dto) => !dto.deletedAt);
  const results = await Promise.allSettled(active.map((dto) => decryptEntry(vaultKey, dto.entryPayload, dto.id)));
  results.forEach((result, i) => {
    const { id, entryVersion } = active[i];
    if (result.status === "fulfilled") entries.push({ ...result.value, id, version: entryVersion });
    else unreadableIds.push(id);
  });
  assertNotWiped(vaultKey);
  if (unreadableIds.length > 0 && entries.length === 0) throw new Error(WRONG_KEY);
  return { entries, unreadableIds };
}

/** Loads the vault and unlocks it. */
export async function openVault(vaultKey: Uint8Array) {
  const { entries, unreadableIds } = await fetchAndDecryptVault(vaultKey);
  useVaultStore.getState().unlock(entries, unreadableIds);
}

/**
 * Loads the open vault again. Entries that only now turn out unreadable make it fail: the session cookies may belong to
 * another user who signed in from another tab, and the vault page would offer to delete that user's vault.
 */
export async function refreshVault(vaultKey: Uint8Array) {
  const { entries, unreadableIds } = await fetchAndDecryptVault(vaultKey);
  const { unreadableIds: known, setEntries } = useVaultStore.getState();
  if (unreadableIds.some((id) => !known.includes(id))) throw new Error(WRONG_KEY);
  setEntries(entries, unreadableIds);
}

/**
 * Loads the vault after a sign-in and, given this device's public key, renews its envelope. While a password reset is
 * forced the server refuses both, so they wait for PasswordResetGate.
 */
export async function openVaultUnlessResetForced(vaultKey: Uint8Array, publicKey?: CryptoKey) {
  if (useAuthStore.getState().passwordResetRequired) return;
  await openVault(vaultKey);
  if (publicKey) rebuildDeviceEnvelope(vaultKey, publicKey);
}

/** Try to decrypt the device envelope using the stored ECDH key pair. Returns null on failure. */
export async function tryDecryptDeviceEnvelope(
  deviceId: string,
  envelope: Envelope,
): Promise<Uint8Array | null> {
  try {
    const storedKeyPair = await loadDeviceKeyPair(deviceId);
    if (!storedKeyPair) return null;
    return await unpackEcdhDeviceEnvelope(
      envelope.ciphertext,
      envelope.nonce,
      storedKeyPair.privateKey,
    );
  } catch {
    // Device key mismatch or format change — caller handles fallback
    return null;
  }
}

/** Decrypt the password envelope using a derived envelope key. */
export async function decryptPasswordEnvelope(
  envelopeKey: Uint8Array,
  envelope: Envelope,
): Promise<Uint8Array> {
  const ciphertext = fromBase64(envelope.ciphertext);
  const nonce = fromBase64(envelope.nonce);
  return aesGcmDecrypt(envelopeKey, ciphertext, nonce);
}

/** Re-wrap vaultKey with the current ECDH key and push to server. Fire-and-forget. */
export function rebuildDeviceEnvelope(vaultKey: Uint8Array, publicKey: CryptoKey) {
  void (async () => {
    try {
      const envelope = await packEcdhDeviceEnvelope(vaultKey, publicKey);
      await updateSelfEnvelope({ ciphertext: envelope.ciphertext, nonce: envelope.nonce, version: 1 });
    } catch {
      // Rebuild failed — will retry on next password login
    }
  })();
}
