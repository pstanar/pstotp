import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { getOrCreateLocalKeyPair, getValue, loadDeviceKeyPair, putValue, saveDeviceKeyPair } from "@/lib/device-key-store";

/** As much of IndexedDB as the store uses. A browser that can't commit a transaction only reports that it was aborted. */
function fakeIndexedDb(records: Map<string, unknown>, state: { aborts: boolean }) {
  const later = (call: () => void) => setTimeout(call, 0);
  let created = false;
  const db = {
    createObjectStore: () => { created = true; },
    transaction: () => {
      if (!created) throw new Error("no such store");
      const tx: Record<string, unknown> = { error: null };
      const finish = (change: () => void) => later(() => {
        if (state.aborts) {
          tx.error = new Error("quota");
          (tx.onabort as (() => void) | undefined)?.();
        } else {
          change();
          (tx.oncomplete as (() => void) | undefined)?.();
        }
      });
      tx.objectStore = () => ({
        put: (value: unknown, key: string) => finish(() => records.set(key, value)),
        get: (key: string) => {
          const request: Record<string, unknown> = {};
          later(() => { request.result = records.get(key); (request.onsuccess as () => void)(); });
          return request;
        },
      });
      return tx;
    },
  };
  return {
    open: () => {
      const request: Record<string, unknown> = { result: db };
      later(() => {
        if (!created) (request.onupgradeneeded as () => void)();
        (request.onsuccess as () => void)();
      });
      return request;
    },
  };
}

const records = new Map<string, unknown>();
const state = { aborts: false };
const pair = (name: string) => ({ name }) as unknown as CryptoKeyPair;

beforeEach(() => {
  records.clear();
  state.aborts = false;
  vi.stubGlobal("indexedDB", fakeIndexedDb(records, state));
});
afterEach(() => vi.unstubAllGlobals());

it("keeps values and key pairs under their own keys", async () => {
  await putValue("a", "value");
  await saveDeviceKeyPair("d", pair("mine"));

  expect([...records]).toEqual([["a", "value"], ["d", pair("mine")]]);
  expect(await getValue("a")).toBe("value");
  expect(await loadDeviceKeyPair("d")).toEqual(pair("mine"));
  expect(await getValue("b")).toBeNull();
});

it("makes this browser's key pair once", async () => {
  expect(await getOrCreateLocalKeyPair(async () => pair("first"))).toEqual(pair("first"));
  expect(await getOrCreateLocalKeyPair(async () => pair("second"))).toEqual(pair("first"));
});

it("fails instead of waiting for ever when the browser aborts the write", { timeout: 2_000 }, async () => {
  state.aborts = true;
  await expect(putValue("a", "value")).rejects.toThrow("quota");
});
