/** Stands in for `@/lib/device-key-store`, since jsdom has no IndexedDB. DeviceKeyStore.test.ts tests the real one. */
export function fakeKeyStore(keyPair: { current: CryptoKeyPair | null }, stored = new Map<string, unknown>()) {
  return {
    saveDeviceKeyPair: async () => {},
    loadDeviceKeyPair: async () => keyPair.current,
    getOrCreateLocalKeyPair: async () => keyPair.current,
    getValue: async (key: string) => stored.get(key) ?? null,
    putValue: async (key: string, value: unknown) => { stored.set(key, value); },
  };
}
