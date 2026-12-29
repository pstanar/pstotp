import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mocks = vi.hoisted(() => ({
  completeLogin: vi.fn(),
  completeAssertion: vi.fn(),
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
vi.mock("@/features/vault/api/vault-api", () => ({ fetchVault: async () => ({ entries: [] }) }));
vi.mock("@/features/devices/api/devices-api", () => ({ updateSelfEnvelope: async () => {} }));
vi.mock("@/features/auth/api/auth-api", () => ({
  requestLoginChallenge: async () => ({ loginSessionId: SESSION_ID, challenge: { nonce: btoa("0123456789abcdef"), kdf: KDF }, deviceChallenge: DEVICE_CHALLENGE }),
  completeLogin: mocks.completeLogin,
}));

vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: async () => ({}) }));
vi.mock("@/features/webauthn/api/webauthn-api", () => ({
  beginAssertion: async () => ({ ceremonyId: SESSION_ID, publicKeyOptions: {}, deviceChallenge: DEVICE_CHALLENGE }),
  completeAssertion: mocks.completeAssertion,
}));

import { DEVICE_CHALLENGE } from "./device-challenge";
import { LoginForm } from "@/features/auth/components/login-form";
import { apiClient } from "@/lib/api-client";
import { rememberVaultKey } from "@/lib/known-vault-key";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import {
  aesGcmEncrypt,
  derivePasswordAuthKey,
  derivePasswordEnvelopeKey,
  fromBase64,
  generateEcdhKeyPair,
  generateVaultKey,
  packEcdhDeviceEnvelope,
  toBase64,
} from "@/lib/crypto";

const SESSION_ID = "686ae08b-5549-470e-bd01-054afcd89b85";
const PASSWORD = "Account-Passw0rd";
const KDF = { algorithm: "argon2id", memoryMb: 32, iterations: 2, parallelism: 1, salt: btoa("fedcba9876543210") };

/** What anyone who knows this device's public key, the server included, can produce for a key of their choice. */
async function deviceEnvelope(vaultKey: Uint8Array) {
  return { ...(await packEcdhDeviceEnvelope(vaultKey, mocks.keyPair.current!.publicKey)), version: 1 };
}

async function passwordEnvelope(vaultKey: Uint8Array, password = PASSWORD) {
  const authKey = await derivePasswordAuthKey(password, fromBase64(KDF.salt), KDF);
  const { ciphertext, nonce } = await aesGcmEncrypt(await derivePasswordEnvelopeKey(authKey), vaultKey);
  return { ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), version: 1 };
}

async function signIn(envelopes: object) {
  mocks.completeLogin.mockResolvedValue({
    userId: "u", device: { deviceId: "d", status: "approved" }, envelopes,
  });
  render(<LoginForm onSwitchToRegister={() => {}} />);
  await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
  await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
  await userEvent.click(screen.getByRole("button", { name: "Sign In" }));
}

async function expectRefused() {
  expect(await screen.findByText(/did not send a key/)).toBeInTheDocument();
  expect(useVaultStore.getState().vaultKey).toBeNull();
  expect(useAuthStore.getState().isAuthenticated).toBe(false);
  expect(mocks.navigate).not.toHaveBeenCalled();
  // The server has already set the session cookies, and only it can remove them.
  expect(logout).toHaveBeenCalledOnce();
}

const logout = vi.spyOn(apiClient, "logout");

describe("LoginForm: the vault key at password login", () => {
  beforeEach(async () => {
    cleanup();
    vi.clearAllMocks();
    logout.mockResolvedValue();
    useVaultStore.getState().lock();
    useAuthStore.getState().logout();
    mocks.keyPair.current = await generateEcdhKeyPair();
  });

  it("comes from the password envelope", async () => {
    const accountKey = generateVaultKey();
    await signIn({ password: await passwordEnvelope(accountKey), device: await deviceEnvelope(generateVaultKey()) });

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" }));
    expect(useVaultStore.getState().vaultKey).toEqual(accountKey);
    expect(logout).not.toHaveBeenCalled();
  });

  it("is never taken from a device envelope", async () => {
    await signIn({ device: await deviceEnvelope(generateVaultKey()) });

    await expectRefused();
  });

  it("is refused when the password envelope doesn't open", async () => {
    await signIn({
      password: await passwordEnvelope(generateVaultKey(), "another password"),
      device: await deviceEnvelope(generateVaultKey()),
    });

    await expectRefused();
  });
});

describe("LoginForm: outdated recovery", () => {
  beforeEach(async () => {
    cleanup();
    vi.clearAllMocks();
    useAuthStore.getState().logout();
    mocks.keyPair.current = await generateEcdhKeyPair();
  });

  it("is remembered after a password login", async () => {
    await signIn({ password: await passwordEnvelope(generateVaultKey()), recoveryOutdated: true });

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalled());
    expect(useAuthStore.getState().recoveryOutdated).toBe(true);
  });

  it("is remembered after a passkey login", async () => {
    const vaultKey = generateVaultKey();
    await rememberVaultKey("a@example.com", vaultKey);
    mocks.completeAssertion.mockResolvedValue({
      userId: "u", device: { deviceId: "d", status: "approved" },
      envelopes: { device: await deviceEnvelope(vaultKey), recoveryOutdated: true },
    });
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalled());
    expect(useAuthStore.getState().recoveryOutdated).toBe(true);
  });
});
