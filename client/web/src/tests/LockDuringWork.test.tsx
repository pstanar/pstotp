import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ImportPreview } from "@/features/vault/components/import-preview";
import { UnreadableEntriesNotice } from "@/features/vault/components/unreadable-entries-notice";
import { buildCandidates } from "@/features/vault/utils/import-candidates";
import { decryptEntry, encryptEntry } from "@/features/vault/utils/vault-crypto";
import { encryptIconLibrary } from "@/features/vault/utils/icon-library-crypto";
import { fetchAndDecryptVault, openVault, refreshVault } from "@/features/auth/utils/vault-unlock";
import { buildNewPasswordMaterial } from "@/features/auth/utils/new-password";
import { buildRecoveryEnvelope } from "@/features/recovery/utils/recovery-envelope";
import {
  aesGcmDecrypt, generateEcdhKeyPair, generateRandomBytes, generateVaultKey, packEcdhDeviceEnvelope, wrapVaultKey,
} from "@/lib/crypto";
import { ApiError } from "@/lib/api-client";
import { useIconLibraryStore } from "@/stores/useIconLibraryStore";
import { useVaultStore } from "@/stores/useVaultStore";
import type { VaultEntryPlaintext } from "@/types/vault-types";

const api = vi.hoisted(() => ({
  upsertEntry: vi.fn(),
  deleteEntry: vi.fn(),
  fetchVault: vi.fn(),
  fetchIconLibrary: vi.fn(),
  putIconLibrary: vi.fn(),
}));
vi.mock("@/features/vault/api/vault-api", () => ({
  upsertEntry: api.upsertEntry,
  deleteEntry: api.deleteEntry,
  fetchVault: api.fetchVault,
}));
vi.mock("@/features/vault/api/icon-library-api", () => ({
  fetchIconLibrary: api.fetchIconLibrary,
  putIconLibrary: api.putIconLibrary,
}));
vi.mock("@/lib/api-client", async (orig) => ({
  ...(await orig<typeof import("@/lib/api-client")>()),
  apiClient: { post: vi.fn(async () => undefined) },
}));

const account = (issuer: string): VaultEntryPlaintext => ({
  issuer, accountName: "alice", secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30,
});
const lock = () => useVaultStore.getState().lock();
const LOCKED = /vault is locked/i;

let vaultKey: Uint8Array;
/** The same key in an array that lock() does not wipe. */
let keyCopy: Uint8Array;

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset());
  vaultKey = generateVaultKey();
  keyCopy = vaultKey.slice();
  useVaultStore.getState().setVaultKey(vaultKey);
  useVaultStore.getState().unlock([]);
});
afterEach(lock);

// Locking wipes the key array in place, and work that was already running still holds that array.
describe("locking the vault while work is running", () => {
  it("stops an import: nothing more is uploaded, and no secret returns to the locked store", async () => {
    api.upsertEntry.mockImplementationOnce(async () => { lock(); return { entryVersion: 1 }; });
    api.upsertEntry.mockResolvedValue({ entryVersion: 1 });
    render(<ImportPreview candidates={buildCandidates([account("A"), account("B")], [])} onFinished={() => {}} />);

    await userEvent.click(screen.getByRole("button", { name: "Import 2 entries" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Import 2 entries" })).toBeEnabled());

    expect(api.upsertEntry).toHaveBeenCalledTimes(1);
    const [id, payload] = api.upsertEntry.mock.calls[0];
    expect((await decryptEntry(keyCopy, payload, id)).issuer).toBe("A");
    expect(useVaultStore.getState().entries).toEqual([]);
  });

  it("never wraps a wiped key for a new password", async () => {
    const encrypt = vi.spyOn(crypto.subtle, "encrypt");
    const work = buildNewPasswordMaterial("Correct-Horse-9", vaultKey);
    lock();
    await expect(work).rejects.toThrow(LOCKED);
    expect(encrypt).not.toHaveBeenCalled(); // Not even for the first of the two envelopes.
    encrypt.mockRestore();
  });

  it("wraps the real key when the lock comes after the check", async () => {
    const wrappingKey = generateVaultKey();
    const work = wrapVaultKey(wrappingKey, vaultKey);
    lock();
    const { ciphertext, nonce } = await work;
    expect(await aesGcmDecrypt(wrappingKey, ciphertext, nonce)).toEqual(keyCopy);
  });

  it("ends the old session's work when someone signs in without a lock before", async () => {
    useVaultStore.getState().setVaultKey(generateVaultKey());
    await expect(encryptEntry(vaultKey, account("A"), "id")).rejects.toThrow(LOCKED);
  });

  it("never wraps a wiped key for recovery", async () => {
    const work = buildRecoveryEnvelope(generateRandomBytes(32), vaultKey);
    lock();
    await expect(work).rejects.toThrow(LOCKED);
  });

  it("never wraps a wiped key for another device", async () => {
    const { publicKey } = await generateEcdhKeyPair();
    const work = packEcdhDeviceEnvelope(vaultKey, publicKey);
    lock();
    await expect(work).rejects.toThrow(LOCKED);
  });

  it("does not hand over entries that finished loading after the lock", async () => {
    api.fetchVault.mockImplementation(async () => { lock(); return { entries: [] }; });
    await expect(fetchAndDecryptVault(vaultKey)).rejects.toThrow(LOCKED);
  });

  it("ignores changes to the entries of a locked vault", () => {
    lock();
    const { addEntry, setEntries } = useVaultStore.getState();
    addEntry({ ...account("A"), id: "1", version: 1 });
    setEntries([{ ...account("B"), id: "2", version: 1 }]);
    expect(useVaultStore.getState().entries).toEqual([]);
    expect(useVaultStore.getState().lastSyncAt).toBeNull();
  });

  it("does not repeat an icon library save after a version conflict", async () => {
    api.fetchIconLibrary.mockResolvedValue({ encryptedPayload: "", version: 0 });
    api.putIconLibrary.mockImplementationOnce(async () => { lock(); throw new ApiError(409, "conflict"); });
    api.putIconLibrary.mockResolvedValue({ version: 2 });

    await expect(useIconLibraryStore.getState().addIcon(vaultKey, "Logo", "data:image/png;base64,AAA")).rejects.toThrow(LOCKED);

    expect(api.putIconLibrary).toHaveBeenCalledTimes(1);
    expect(useIconLibraryStore.getState().icons).toEqual([]);
  });

  it("does not keep icons whose save finished after the lock", async () => {
    api.fetchIconLibrary.mockResolvedValue({ encryptedPayload: "", version: 0 });
    api.putIconLibrary.mockImplementation(async () => { lock(); return { version: 1 }; });

    await useIconLibraryStore.getState().addIcon(vaultKey, "Logo", "data:image/png;base64,AAA").catch(() => {});

    expect(useIconLibraryStore.getState()).toMatchObject({ icons: [], loaded: false, serverVersion: 0 });
  });

  it("does not keep an icon library that finished loading after the lock", async () => {
    const encryptedPayload = await encryptIconLibrary(vaultKey, {
      version: 1, icons: [{ id: "i", label: "Logo", data: "data:image/png;base64,AAA", createdAt: "" }],
    });
    // Resolves the load up to its last step, then locks: hashing the icon is the only thing left to do.
    const digest = vi.spyOn(crypto.subtle, "digest").mockImplementationOnce(async () => { lock(); return new ArrayBuffer(32); });
    api.fetchIconLibrary.mockResolvedValue({ encryptedPayload, version: 1 });

    await useIconLibraryStore.getState().load(vaultKey);

    expect(digest).toHaveBeenCalled();
    digest.mockRestore();
    expect(useIconLibraryStore.getState()).toMatchObject({ icons: [], loaded: false, loadError: null });
  });
});

const dto = async (id: string, key: Uint8Array) =>
  ({ id, entryPayload: await encryptEntry(key, account("A"), id), entryVersion: 1, deletedAt: null });

describe("an entry that cannot be decrypted", () => {
  it("means the wrong vault if no entry can be: nothing is opened or offered for deletion", async () => {
    lock();
    api.fetchVault.mockResolvedValue({ entries: [await dto("theirs", generateVaultKey())] });
    await expect(openVault(keyCopy)).rejects.toThrow();
    expect(useVaultStore.getState()).toMatchObject({ isUnlocked: false, unreadableIds: [] });
  });

  // Another tab may have signed in as someone else: the notice must not offer to delete that user's vault.
  it("makes a refresh fail, unless it was known at sign-in", async () => {
    api.fetchVault.mockResolvedValue({ entries: [await dto("good", vaultKey), await dto("bad", generateVaultKey())] });
    const mine = [{ ...account("A"), id: "mine", version: 1 }];

    useVaultStore.getState().unlock(mine);
    await expect(refreshVault(vaultKey)).rejects.toThrow();
    expect(useVaultStore.getState()).toMatchObject({ entries: mine, unreadableIds: [] });

    useVaultStore.getState().unlock(mine, ["bad"]);
    await refreshVault(vaultKey);
    expect(useVaultStore.getState()).toMatchObject({ entries: [{ id: "good" }], unreadableIds: ["bad"] });
  });

  it("does not keep the others from opening", async () => {
    api.fetchVault.mockResolvedValue({ entries: [await dto("good", vaultKey), await dto("bad", generateVaultKey())] });

    const vault = await fetchAndDecryptVault(vaultKey);

    expect(vault).toMatchObject({ entries: [{ id: "good", issuer: "A" }], unreadableIds: ["bad"] });
  });
});

describe("the notice about entries that cannot be decrypted", () => {
  it("deletes them after a confirmation, except what another device has repaired", async () => {
    const other = generateVaultKey();
    api.fetchVault.mockResolvedValue({ entries: [await dto("good", vaultKey), await dto("bad", other), await dto("repaired", vaultKey)] });
    useVaultStore.getState().unlock([{ ...account("A"), id: "good", version: 1 }], ["bad", "repaired"]);
    api.deleteEntry.mockResolvedValue(undefined);
    render(<UnreadableEntriesNotice />);

    await userEvent.click(screen.getByRole("button", { name: /Delete/ }));
    expect(api.deleteEntry).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Delete" }));

    await waitFor(() => expect(screen.queryByRole("alert")).not.toBeInTheDocument());
    expect(api.deleteEntry.mock.calls).toEqual([["bad"]]);
    expect(useVaultStore.getState().entries).toHaveLength(1);
  });
});
