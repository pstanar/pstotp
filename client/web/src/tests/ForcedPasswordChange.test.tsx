import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mocks = vi.hoisted(() => ({
  completeLogin: vi.fn(),
  completeAssertion: vi.fn(),
  completeRecovery: vi.fn(),
  changePassword: vi.fn(),
  fetchVault: vi.fn(),
  updateSelfEnvelope: vi.fn(),
  material: vi.fn(),
  navigate: vi.fn(),
  keyPair: { current: null as CryptoKeyPair | null },
}));

vi.mock("@tanstack/react-router", () => ({
  Link: (props: { children: React.ReactNode }) => <a>{props.children}</a>,
  useNavigate: () => mocks.navigate,
}));
vi.mock("@/features/auth/utils/device-info", () => ({
  getDeviceInfoWithKeyPair: async () => ({ device: {}, keyPair: mocks.keyPair.current }),
}));
vi.mock("@/lib/device-key-store", async () => (await import("./fake-key-store")).fakeKeyStore(mocks.keyPair));
vi.mock("@/features/vault/api/vault-api", () => ({ fetchVault: mocks.fetchVault }));
vi.mock("@/features/devices/api/devices-api", () => ({ updateSelfEnvelope: mocks.updateSelfEnvelope }));
vi.mock("@/features/auth/api/auth-api", () => ({
  requestLoginChallenge: async () => ({ loginSessionId: SESSION_ID, challenge: { nonce: btoa("0123456789abcdef"), kdf: KDF }, deviceChallenge: DEVICE_CHALLENGE }),
  completeLogin: mocks.completeLogin,
  changePassword: mocks.changePassword,
}));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: async () => ({}) }));
vi.mock("@/features/webauthn/api/webauthn-api", () => ({
  beginAssertion: async () => ({ ceremonyId: SESSION_ID, publicKeyOptions: {}, deviceChallenge: DEVICE_CHALLENGE }),
  completeAssertion: mocks.completeAssertion,
}));
vi.mock("@/features/recovery/api/recovery-api", () => ({
  redeemRecoveryCode: async () => ({ recoverySessionId: SESSION_ID }),
  getRecoveryMaterial: mocks.material,
  completeRecovery: mocks.completeRecovery,
}));

import { DEVICE_CHALLENGE } from "./device-challenge";
import { LoginForm } from "@/features/auth/components/login-form";
import { PasswordResetGate } from "@/features/auth/components/password-reset-gate";
import { RecoveryPage } from "@/features/recovery/components/recovery-page";
import { apiClient } from "@/lib/api-client";
import { rememberVaultKey } from "@/lib/known-vault-key";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import {
  aesGcmEncrypt,
  derivePasswordAuthKey,
  derivePasswordEnvelopeKey,
  deriveRecoveryUnlockKey,
  fromBase64,
  generateEcdhKeyPair,
  generateVaultKey,
  packEcdhDeviceEnvelope,
  toBase64,
} from "@/lib/crypto";

const SESSION_ID = "686ae08b-5549-470e-bd01-054afcd89b85";
const PASSWORD = "Account-Passw0rd";
const NEW_PASSWORD = "New-Passw0rd-2026";
const KDF = { algorithm: "argon2id", memoryMb: 32, iterations: 2, parallelism: 1, salt: btoa("fedcba9876543210") };
const DEVICE = { deviceId: "d", status: "approved" };

async function passwordEnvelope(vaultKey: Uint8Array) {
  const authKey = await derivePasswordAuthKey(PASSWORD, fromBase64(KDF.salt), KDF);
  const { ciphertext, nonce } = await aesGcmEncrypt(await derivePasswordEnvelopeKey(authKey), vaultKey);
  return { ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), version: 1 };
}

async function deviceEnvelope(vaultKey: Uint8Array) {
  return { ...(await packEcdhDeviceEnvelope(vaultKey, mocks.keyPair.current!.publicKey)), version: 1 };
}

beforeEach(async () => {
  cleanup();
  vi.clearAllMocks();
  mocks.fetchVault.mockResolvedValue({ entries: [] });
  mocks.updateSelfEnvelope.mockResolvedValue(undefined);
  mocks.changePassword.mockResolvedValue({});
  useVaultStore.getState().lock();
  useAuthStore.getState().logout();
  mocks.keyPair.current = await generateEcdhKeyPair();
});

/** The server refuses the vault and the device envelope until the password is replaced. */
function expectHeldAtPasswordChange() {
  expect(useAuthStore.getState().passwordResetRequired).toBe(true);
  expect(mocks.fetchVault).not.toHaveBeenCalled();
  expect(mocks.updateSelfEnvelope).not.toHaveBeenCalled();
}

describe("signing in while a password reset is forced", () => {
  it("keeps the vault key and leaves the vault alone after a password login", async () => {
    const vaultKey = generateVaultKey();
    mocks.completeLogin.mockResolvedValue({
      userId: "u", device: DEVICE, forcePasswordReset: true,
      envelopes: { password: await passwordEnvelope(vaultKey) },
    });
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
    await userEvent.click(screen.getByRole("button", { name: "Sign In" }));

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" }));
    expect(useVaultStore.getState().vaultKey).toEqual(vaultKey);
    expectHeldAtPasswordChange();
  });

  it("does the same after a passkey login", async () => {
    const vaultKey = generateVaultKey();
    await rememberVaultKey("a@example.com", vaultKey);
    mocks.completeAssertion.mockResolvedValue({
      userId: "u", device: DEVICE, forcePasswordReset: true,
      envelopes: { device: await deviceEnvelope(vaultKey) },
    });
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" }));
    expectHeldAtPasswordChange();
  });

  it("does the same when the passkey login needs the password to unlock", async () => {
    mocks.completeAssertion.mockResolvedValue({
      userId: "u", device: DEVICE, forcePasswordReset: true,
      envelopes: { password: await passwordEnvelope(generateVaultKey()) },
    });
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));
    // The sign-in form has a "Password" field too, disabled while the passkey is checked: wait for the unlock form.
    await screen.findByRole("button", { name: "Unlock Vault" });
    await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
    await userEvent.click(screen.getByRole("button", { name: "Unlock Vault" }));

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" }));
    expectHeldAtPasswordChange();
  });
});

describe("a password reset forced during a session", () => {
  afterEach(() => vi.unstubAllGlobals());

  async function refusedWith(error: string) {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error }), { status: 403, headers: { "content-type": "application/json" } }),
    ));
    await expect(apiClient.get("/vault")).rejects.toThrow(error);
  }

  it("is noticed from the server's refusal", async () => {
    await refusedWith("Password reset required");

    expect(useAuthStore.getState().passwordResetRequired).toBe(true);
  });

  it("is not assumed from any other refusal", async () => {
    await refusedWith("Origin not allowed");

    expect(useAuthStore.getState().passwordResetRequired).toBe(false);
  });
});

describe("PasswordResetGate", () => {
  function renderGate(passwordResetRequired: boolean) {
    useAuthStore.getState().login({
      userId: "u", email: "a@example.com", deviceId: "d", deviceStatus: "approved", role: null, passwordResetRequired,
    });
    useVaultStore.getState().setVaultKey(generateVaultKey());
    render(<PasswordResetGate><p>vault content</p></PasswordResetGate>);
  }

  async function submit(newPassword: string) {
    await userEvent.type(screen.getByLabelText("Current Password"), PASSWORD);
    await userEvent.type(screen.getByLabelText("New Password"), newPassword);
    await userEvent.type(screen.getByLabelText("Confirm New Password"), newPassword);
    await userEvent.click(screen.getByRole("button", { name: "Change Password" }));
  }

  it("is out of the way normally", () => {
    renderGate(false);

    expect(screen.getByText("vault content")).toBeInTheDocument();
  });

  it("shows only the password change while one is forced", () => {
    renderGate(true);

    expect(screen.queryByText("vault content")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Current Password")).toBeInTheDocument();
  });

  it("opens the vault once the password is changed", async () => {
    renderGate(true);
    await submit(NEW_PASSWORD);

    expect(await screen.findByText("vault content", {}, { timeout: 20_000 })).toBeInTheDocument();
    expect(mocks.changePassword).toHaveBeenCalledOnce();
    expect(useVaultStore.getState().isUnlocked).toBe(true);
    await waitFor(() => expect(mocks.updateSelfEnvelope).toHaveBeenCalled());
  }, 30_000);

  it("signs out if the vault can't be loaded after the change", async () => {
    const logout = vi.spyOn(apiClient, "logout").mockResolvedValue();
    mocks.fetchVault.mockRejectedValue(new Error("unreachable"));
    renderGate(true);
    await submit(NEW_PASSWORD);

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith({ to: "/login" }), { timeout: 20_000 });
    expect(logout).toHaveBeenCalledOnce();
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
    logout.mockRestore();
  }, 30_000);

  it("does not accept the old password as the new one", async () => {
    renderGate(true);
    await submit(PASSWORD);

    expect(await screen.findByText(/different from the current one/)).toBeInTheDocument();
    expect(mocks.changePassword).not.toHaveBeenCalled();
  });

  it("can be left by signing out", async () => {
    const logout = vi.spyOn(apiClient, "logout").mockResolvedValue();
    renderGate(true);
    await userEvent.click(screen.getByRole("button", { name: "Sign out" }));

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith({ to: "/login" }));
    expect(logout).toHaveBeenCalledOnce();
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
    expect(useVaultStore.getState().vaultKey).toBeNull();
    logout.mockRestore();
  });
});

describe("recovery while a password reset is forced", () => {
  it("still shows the new recovery codes, then holds at the password change", async () => {
    const authKey = await derivePasswordAuthKey(PASSWORD, fromBase64(KDF.salt), KDF);
    const { ciphertext, nonce } = await aesGcmEncrypt(await deriveRecoveryUnlockKey(authKey), generateVaultKey());
    mocks.material.mockResolvedValue({
      status: "ready", replacementDeviceId: "d", deviceChallenge: DEVICE_CHALLENGE,
      recoveryEnvelope: { ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), version: 1 },
    });
    mocks.completeRecovery.mockResolvedValue({ userId: "u", forcePasswordReset: true });

    render(<RecoveryPage />);
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
    await userEvent.type(screen.getByLabelText("Recovery Code"), "ABCD1234XY");
    await userEvent.click(screen.getByRole("button", { name: "Recover Account" }));

    expect(await screen.findByText("Account Recovered", {}, { timeout: 20_000 })).toBeInTheDocument();
    expect(useAuthStore.getState().passwordResetRequired).toBe(true);
    expect(mocks.fetchVault).not.toHaveBeenCalled();
  }, 30_000);
});
