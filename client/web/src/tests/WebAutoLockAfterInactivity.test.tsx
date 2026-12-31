import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render } from "@testing-library/react";
import { RootLayout } from "@/app/root-layout";
import { generateVaultKey } from "@/lib/crypto";
import { useAuthStore } from "@/stores/useAuthStore";
import { DEFAULT_LOCK_TIMEOUT_MS, useSettingsStore } from "@/stores/useSettingsStore";
import { useVaultStore } from "@/stores/useVaultStore";

const navigate = vi.hoisted(() => vi.fn());
vi.mock("@tanstack/react-router", () => ({
  Outlet: () => null,
  useNavigate: () => navigate,
  // Any page but the vault: the lock must not depend on which one is open.
  useRouterState: () => "/settings",
}));
vi.mock("@/components/theme-provider", () => ({
  ThemeProvider: ({ children }: { children: React.ReactNode }) => children,
}));
vi.mock("@/hooks/use-shutdown-on-close", () => ({ useShutdownOnClose: () => {} }));

const idle = (ms: number) => act(() => void vi.advanceTimersByTime(ms));
const openVault = () => {
  useVaultStore.getState().setVaultKey(generateVaultKey());
  useVaultStore.getState().unlock([]);
};

beforeEach(() => {
  vi.useFakeTimers();
  navigate.mockReset();
  useSettingsStore.getState().setLockTimeoutMs(DEFAULT_LOCK_TIMEOUT_MS);
});
afterEach(() => {
  useVaultStore.getState().lock();
  useAuthStore.getState().passwordResetDone();
  vi.useRealTimers();
});

describe("WebAutoLockAfterInactivity", () => {
  it("locks an open vault after the idle time and goes to sign-in", () => {
    openVault();
    render(<RootLayout />);

    idle(DEFAULT_LOCK_TIMEOUT_MS);

    expect(useVaultStore.getState().vaultKey).toBeNull();
    expect(useVaultStore.getState().isUnlocked).toBe(false);
    expect(navigate).toHaveBeenCalledWith({ to: "/login" });
  });

  it("starts the idle time again on input", () => {
    openVault();
    render(<RootLayout />);

    idle(DEFAULT_LOCK_TIMEOUT_MS - 1);
    fireEvent.keyDown(window);
    idle(DEFAULT_LOCK_TIMEOUT_MS - 1);

    expect(useVaultStore.getState().isUnlocked).toBe(true);
  });

  it("leaves the vault open when the setting is Never", () => {
    useSettingsStore.getState().setLockTimeoutMs(0);
    openVault();
    render(<RootLayout />);

    idle(24 * 60 * 60 * 1000);

    expect(useVaultStore.getState().isUnlocked).toBe(true);
  });

  // That screen signs out when idle, which locking first would cut short: the session would stay open.
  it("leaves a forced password reset to its own screen", () => {
    openVault();
    useAuthStore.getState().requirePasswordReset();
    render(<RootLayout />);

    idle(DEFAULT_LOCK_TIMEOUT_MS);

    expect(navigate).not.toHaveBeenCalled();
  });

  it("does nothing while no vault is open", () => {
    render(<RootLayout />);

    idle(DEFAULT_LOCK_TIMEOUT_MS);

    expect(navigate).not.toHaveBeenCalled();
  });

  it("clears decrypted entries from memory on lock", () => {
    const key = generateVaultKey();
    useVaultStore.getState().setVaultKey(key);
    useVaultStore.getState().unlock([
      { id: "1", version: 1, issuer: "A", accountName: "a", secret: "SEC1", algorithm: "SHA1", digits: 6, period: 30 },
      { id: "2", version: 1, issuer: "B", accountName: "b", secret: "SEC2", algorithm: "SHA1", digits: 6, period: 30 },
    ]);

    useVaultStore.getState().lock();

    // Entries array should be empty — no trace of secrets
    const state = useVaultStore.getState();
    expect(state.entries).toHaveLength(0);
    expect(state.vaultKey).toBeNull();
    // Original key bytes should be zeroed
    expect(key.every((b) => b === 0)).toBe(true);
  });

  it("vault key is zeroed on lock to prevent memory extraction", () => {
    const key = generateVaultKey();
    const keySnapshot = new Uint8Array(key); // copy before lock
    useVaultStore.getState().setVaultKey(key);
    useVaultStore.getState().unlock([]);

    useVaultStore.getState().lock();

    // The original key buffer should be all zeros
    expect(key.every((b) => b === 0)).toBe(true);
    // But the snapshot we took before should still have the original values
    expect(keySnapshot.some((b) => b !== 0)).toBe(true);
  });
});
