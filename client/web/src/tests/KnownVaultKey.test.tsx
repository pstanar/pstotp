import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mocks = vi.hoisted(() => ({
  get: vi.fn(), post: vi.fn(), put: vi.fn(), navigate: vi.fn(),
  keyPair: { current: null as CryptoKeyPair | null },
  stored: new Map<string, unknown>(), unpacked: [] as Uint8Array[],
}));

vi.mock("@tanstack/react-router", () => ({
  Link: (props: { children: React.ReactNode }) => <a>{props.children}</a>,
  useNavigate: () => mocks.navigate,
}));
vi.mock("@/lib/device-key-store", async () => (await import("./fake-key-store")).fakeKeyStore(mocks.keyPair, mocks.stored));
// Keeps the keys that came out of device envelopes, to see that refused ones are wiped
vi.mock("@/lib/crypto", async (orig) => {
  const real = await orig<typeof import("@/lib/crypto")>();
  return {
    ...real,
    unpackEcdhDeviceEnvelope: async (...args: Parameters<typeof real.unpackEcdhDeviceEnvelope>) => {
      const key = await real.unpackEcdhDeviceEnvelope(...args);
      mocks.unpacked.push(key);
      return key;
    },
  };
});
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: async () => ({}) }));

import { ForgotPasswordPage } from "@/features/auth/components/forgot-password-page";
import { LoginForm } from "@/features/auth/components/login-form";
import { RegisterForm } from "@/features/auth/components/register-form";
import { RecoveryPage } from "@/features/recovery/components/recovery-page";
import { apiClient } from "@/lib/api-client";
import {
  aesGcmEncrypt, derivePasswordAuthKey, derivePasswordEnvelopeKey, deriveRecoveryUnlockKey, fromBase64,
  generateEcdhKeyPair, generateVaultKey, packEcdhDeviceEnvelope, sha256Hex, toBase64,
} from "@/lib/crypto";
import { checkVaultKey, rememberVaultKey } from "@/lib/known-vault-key";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import { DEVICE_CHALLENGE } from "./device-challenge";

const EMAIL = "a@example.com";
const PASSWORD = "Account-Passw0rd";
const NEW_PASSWORD = "New-Passw0rd-2026";
const ID = "686ae08b-5549-470e-bd01-054afcd89b85";
const KDF = { algorithm: "argon2id", memoryMb: 32, iterations: 2, parallelism: 1, salt: btoa("fedcba9876543210") };
const SLOW = { timeout: 25_000 };
const RECORD = `vault-key::${EMAIL}`;
const WARNING = "This browser can't check that the server sent the right key, because you haven't signed in with your "
  + "password here since the last update. Continue only if you trust the server.";

let vaultKey: Uint8Array;
/** Every key that was put in use, in order, copied. */
let used: Uint8Array[];

async function wrapped(key: Uint8Array, value: Uint8Array) {
  const { ciphertext, nonce } = await aesGcmEncrypt(key, value);
  return { ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), version: 1 };
}
const sealed = async (key: Uint8Array) => ({ ...(await packEcdhDeviceEnvelope(key, mocks.keyPair.current!.publicKey)), version: 1 });

/** @param deviceKey what the server put in the device envelope */
async function serve(deviceKey: Uint8Array, more: Record<string, unknown> = {}) {
  const authKey = await derivePasswordAuthKey(PASSWORD, fromBase64(KDF.salt), KDF);
  const signedIn = {
    userId: "u", device: { deviceId: "d", status: "approved", persistentKeyAllowed: false },
    envelopes: { password: await wrapped(await derivePasswordEnvelopeKey(authKey), vaultKey), device: await sealed(deviceKey) },
  };
  const answers: Record<string, unknown> = {
    "/auth/login": { loginSessionId: ID, challenge: { nonce: btoa("0123456789abcdef"), kdf: KDF }, deviceChallenge: DEVICE_CHALLENGE },
    "/auth/login/complete": signedIn,
    "/webauthn/assert/begin": { ceremonyId: ID, publicKeyOptions: {}, deviceChallenge: DEVICE_CHALLENGE },
    "/webauthn/assert/complete": signedIn,
    "/auth/password/reset/begin": { resetSessionId: ID, codeSent: true, deviceChallenge: DEVICE_CHALLENGE },
    "/auth/password/reset/verify": { verified: true, deviceEnvelope: await sealed(deviceKey) },
    "/auth/password/reset/complete": signedIn,
    ...more,
  };
  mocks.post.mockImplementation(async (path: string) => {
    if (!(path in answers)) throw new Error(`Unexpected request: ${path}`);
    return answers[path];
  });
}

beforeEach(async () => {
  cleanup();
  localStorage.clear();
  mocks.stored.clear();
  mocks.unpacked.length = 0;
  vi.restoreAllMocks();
  for (const mock of [mocks.get, mocks.post, mocks.put, mocks.navigate]) mock.mockReset();
  mocks.get.mockResolvedValue({ entries: [] });
  mocks.put.mockResolvedValue(undefined);
  vi.spyOn(apiClient, "get").mockImplementation(mocks.get);
  vi.spyOn(apiClient, "post").mockImplementation(mocks.post);
  vi.spyOn(apiClient, "put").mockImplementation(mocks.put);
  useAuthStore.getState().logout();
  useVaultStore.getState().lock();
  mocks.keyPair.current = await generateEcdhKeyPair();
  vaultKey = generateVaultKey();
  used = [];
  const setVaultKey = useVaultStore.getState().setVaultKey;
  useVaultStore.setState({ setVaultKey: (key) => { used.push(key.slice()); setVaultKey(key); } });
  return () => useVaultStore.setState({ setVaultKey });
});

function breakStorage() {
  const fail = () => { throw new Error("no storage"); };
  vi.spyOn(mocks.stored, "get").mockImplementation(fail);
  vi.spyOn(mocks.stored, "set").mockImplementation(fail);
}
const refusedKeyIsWiped = () => expect(mocks.unpacked.map((key) => key.every((b) => b === 0))).toEqual([true]);

const inVault = () => waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" }), SLOW);

async function signIn() {
  render(<LoginForm onSwitchToRegister={() => {}} />);
  await userEvent.type(screen.getByLabelText("Email"), EMAIL);
  await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
  await userEvent.click(screen.getByRole("button", { name: "Sign In" }));
}
async function signInWithPasskey() {
  render(<LoginForm onSwitchToRegister={() => {}} />);
  await userEvent.type(screen.getByLabelText("Email"), EMAIL);
  await userEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));
}
async function verifyReset() {
  render(<ForgotPasswordPage />);
  await userEvent.type(screen.getByLabelText("Email"), EMAIL);
  await userEvent.click(screen.getByRole("button", { name: "Send Code" }));
  await userEvent.type(await screen.findByLabelText("Verification Code"), "123456");
  await userEvent.click(screen.getByRole("button", { name: "Verify" }));
}
async function chooseNewPassword() {
  await userEvent.type(await screen.findByLabelText("New Password"), NEW_PASSWORD);
  await userEvent.type(screen.getByLabelText("Confirm Password"), NEW_PASSWORD);
  await userEvent.click(screen.getByRole("button", { name: "Reset Password" }));
}
const completedResets = () => mocks.post.mock.calls.filter(([path]) => path === "/auth/password/reset/complete");

describe("the stored hash", () => {
  it("tells keys apart, per account", async () => {
    await rememberVaultKey(" A@Example.com ", vaultKey);

    expect(mocks.stored.get(RECORD)).toBe(await sha256Hex(vaultKey));
    expect(await checkVaultKey(EMAIL, vaultKey)).toBe("known");
    expect(await checkVaultKey(EMAIL, generateVaultKey())).toBe("different");
    expect(await checkVaultKey("b@example.com", vaultKey)).toBe("unknown");
  });

  it("is kept apart for servers on the same origin", async () => {
    await rememberVaultKey(EMAIL, vaultKey);
    document.head.innerHTML = `<meta name="pstotp-base" content="/totp-test">`;
    vi.resetModules();
    const other = await import("@/lib/known-vault-key");

    expect(await other.checkVaultKey(EMAIL, vaultKey)).toBe("unknown");
    await other.rememberVaultKey(EMAIL, generateVaultKey());

    expect(await checkVaultKey(EMAIL, vaultKey)).toBe("known");
    document.head.innerHTML = "";
  });

  it("is unknown when it can't be read, and a failure to store it is ignored", async () => {
    breakStorage();
    await rememberVaultKey(EMAIL, vaultKey);
    expect(await checkVaultKey(EMAIL, vaultKey)).toBe("unknown");
  });

  it("isn't kept without an email", async () => {
    await rememberVaultKey(" ", vaultKey);
    expect(mocks.stored.size).toBe(0);
    expect(await checkVaultKey("", vaultKey)).toBe("unknown");
  });
});

describe("a key that the user's own secret opened is remembered", { timeout: 60_000 }, () => {
  it("after a password sign-in, and signing out keeps it", async () => {
    await serve(vaultKey);
    await signIn();
    await inVault();
    useVaultStore.getState().lock();
    useAuthStore.getState().logout();

    expect(await checkVaultKey(EMAIL, vaultKey)).toBe("known");
  });

  it("after a registration", async () => {
    await serve(vaultKey, {
      "/auth/register/begin": { registrationSessionId: ID }, "/auth/register/verify-email": {},
      "/auth/register": { userId: "u", deviceId: "d" },
    });
    render(<RegisterForm onSwitchToLogin={() => {}} />);
    await userEvent.type(screen.getByLabelText("Email"), EMAIL);
    await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
    await userEvent.click(screen.getByRole("button", { name: "Create Account" }));
    await userEvent.type(await screen.findByLabelText("Verification Code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Verify & Create Account" }));
    await screen.findByRole("heading", { name: "Recovery Codes" }, SLOW);

    expect(await checkVaultKey(EMAIL, used[0])).toBe("known");
  });

  it("after a recovery", async () => {
    const authKey = await derivePasswordAuthKey(PASSWORD, fromBase64(KDF.salt), KDF);
    await serve(vaultKey, {
      "/recovery/codes/redeem": { recoverySessionId: ID, requiresWebAuthn: false, releaseEarliestAt: "2026-01-01T00:00:00Z" },
      [`/recovery/session/${ID}/material`]: {
        status: "ready", replacementDeviceId: "d", deviceChallenge: DEVICE_CHALLENGE,
        recoveryEnvelope: await wrapped(await deriveRecoveryUnlockKey(authKey), vaultKey),
      },
      [`/recovery/session/${ID}/complete`]: { userId: "u" },
    });
    render(<RecoveryPage />);
    await userEvent.type(screen.getByLabelText("Email"), EMAIL);
    await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
    await userEvent.type(screen.getByLabelText("Recovery Code"), "AAAA-BBBB");
    await userEvent.click(screen.getByRole("button", { name: "Recover Account" }));
    await screen.findByText("Account Recovered", {}, SLOW);

    expect(await checkVaultKey(EMAIL, vaultKey)).toBe("known");
  });

  it("and a failure to store the hash doesn't stop a password sign-in", async () => {
    breakStorage();
    await serve(vaultKey);
    await signIn();
    await inVault();

    expect(useVaultStore.getState().vaultKey).toEqual(vaultKey);
  });
});

describe("a passkey sign-in", { timeout: 60_000 }, () => {
  it("opens the vault with the known key", async () => {
    await rememberVaultKey(EMAIL, vaultKey);
    await serve(vaultKey);
    await signInWithPasskey();
    await inVault();

    expect(used).toEqual([vaultKey]);
  });

  it.each(["another key", "no hash yet"])("asks for the password: %s", async (reason) => {
    if (reason === "another key") await rememberVaultKey(EMAIL, vaultKey);
    await serve(generateVaultKey());
    await signInWithPasskey();
    await userEvent.type(await screen.findByLabelText("Password", { selector: "#unlock-password" }, SLOW), PASSWORD);
    expect(used).toEqual([]);
    refusedKeyIsWiped();

    await userEvent.click(screen.getByRole("button", { name: "Unlock Vault" }));
    await inVault();

    expect(used).toEqual([vaultKey]);
    expect(await checkVaultKey(EMAIL, vaultKey)).toBe("known");
  });

  it("stores nothing itself", async () => {
    await serve(vaultKey);
    await signInWithPasskey();
    await screen.findByLabelText("Password", { selector: "#unlock-password" }, SLOW);

    expect(mocks.stored.size).toBe(0);
  });
});

describe("a password reset", { timeout: 60_000 }, () => {
  it("goes on without a warning with the known key", async () => {
    await rememberVaultKey(EMAIL, vaultKey);
    await serve(vaultKey);
    await verifyReset();
    await screen.findByLabelText("New Password");
    expect(screen.queryByText(WARNING)).toBeNull();

    await chooseNewPassword();
    await inVault();
    expect(used).toEqual([vaultKey]);
  });

  it("stops at another key", async () => {
    await rememberVaultKey(EMAIL, vaultKey);
    await serve(generateVaultKey());
    await verifyReset();

    expect(await screen.findByText("The server sent a key that isn't the one this browser used before.")).toBeInTheDocument();
    expect(screen.queryByLabelText("New Password")).toBeNull();
    expect(completedResets()).toHaveLength(0);
    refusedKeyIsWiped();
    expect(used).toEqual([]);
  });

  it("warns when there is no hash, and stores none", async () => {
    await serve(vaultKey);
    await verifyReset();
    expect(await screen.findByText(WARNING)).toBeInTheDocument();

    await chooseNewPassword();
    await inVault();
    expect(completedResets()).toHaveLength(1);
    expect(mocks.stored.size).toBe(0);
  });
});
