import { create } from "zustand";
import type { VaultEntry } from "@/types/vault-types";
import { useIconLibraryStore } from "./useIconLibraryStore";

interface VaultState {
  isUnlocked: boolean;
  vaultKey: Uint8Array | null;
  entries: VaultEntry[];
  /** Entries on the server that the vault key does not open. */
  unreadableIds: string[];
  lastSyncAt: string | null;
}

/** Changes to the entries are ignored while the vault is locked: they come from work that outlived the lock. */
interface VaultActions {
  setVaultKey: (key: Uint8Array) => void;
  unlock: (entries: VaultEntry[], unreadableIds?: string[]) => void;
  lock: () => void;
  /** [unreadableIds] stay as they are when left out. */
  setEntries: (entries: VaultEntry[], unreadableIds?: string[]) => void;
  addEntry: (entry: VaultEntry) => void;
  updateEntry: (id: string, entry: Partial<VaultEntry>) => void;
  removeEntry: (id: string) => void;
}

interface VaultStore extends VaultState, VaultActions {}

const initialState: VaultState = {
  isUnlocked: false,
  vaultKey: null,
  entries: [],
  unreadableIds: [],
  lastSyncAt: null,
};

export const useVaultStore = create<VaultStore>()((set, get) => ({
  ...initialState,
  setVaultKey: (key) => {
    // A sign-in over an open vault ends the work that still uses the old key, as a lock does.
    const { vaultKey } = get();
    if (vaultKey && vaultKey !== key) vaultKey.fill(0);
    set({ vaultKey: key });
  },
  unlock: (entries, unreadableIds = []) =>
    set({
      isUnlocked: true,
      entries,
      unreadableIds,
      lastSyncAt: new Date().toISOString(),
    }),
  lock: () => {
    // Zero out vault key before clearing. Running work notices by this that it has to stop: see isWiped().
    const { vaultKey } = get();
    if (vaultKey) vaultKey.fill(0);
    // Drop any cached icon-library state too — it was keyed by this vault key.
    useIconLibraryStore.getState().clear();
    set(initialState);
  },
  setEntries: (entries, unreadableIds) =>
    set((state) => state.isUnlocked
      ? { entries, unreadableIds: unreadableIds ?? state.unreadableIds, lastSyncAt: new Date().toISOString() }
      : state),
  addEntry: (entry) =>
    set((state) => (state.isUnlocked ? { entries: [...state.entries, entry] } : state)),
  updateEntry: (id, updates) =>
    set((state) => ({
      entries: state.entries.map((e) =>
        e.id === id ? { ...e, ...updates } : e,
      ),
    })),
  removeEntry: (id) =>
    set((state) => ({
      entries: state.entries.filter((e) => e.id !== id),
      unreadableIds: state.unreadableIds.filter((u) => u !== id),
    })),
}));
