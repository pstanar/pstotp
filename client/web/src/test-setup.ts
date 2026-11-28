import "@testing-library/jest-dom/vitest";

// Node 25+ defines a global `localStorage` of its own that, without --localstorage-file, has no working methods
// and shadows jsdom's (`localStorage.setItem` is then undefined). Fall back to an in-memory Storage so the stores
// that persist to it behave the same on every Node version.
function memoryStorage(): Storage {
  const data = new Map<string, string>();
  return {
    get length() { return data.size; },
    clear: () => data.clear(),
    getItem: (key) => data.get(key) ?? null,
    key: (index) => [...data.keys()][index] ?? null,
    removeItem: (key) => { data.delete(key); },
    setItem: (key, value) => { data.set(key, String(value)); },
  };
}

function storageWorks(): boolean {
  try {
    return typeof globalThis.localStorage?.setItem === "function";
  } catch {
    return false;
  }
}

if (!storageWorks()) {
  Object.defineProperty(globalThis, "localStorage", { value: memoryStorage(), configurable: true, writable: true });
}
