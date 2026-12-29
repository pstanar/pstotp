import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mocks = vi.hoisted(() => ({
  redeem: vi.fn(),
  material: vi.fn(),
  complete: vi.fn(),
  fetchVault: vi.fn(),
  beginAssertion: vi.fn(),
  startAuthentication: vi.fn(),
  keyPair: { current: null as CryptoKeyPair | null },
}));

vi.mock("@tanstack/react-router", () => ({
  Link: (props: { children: React.ReactNode }) => <a>{props.children}</a>,
  useNavigate: () => vi.fn(),
}));
vi.mock("@/features/auth/utils/device-info", () => ({
  getDeviceInfoWithKeyPair: async () => ({ device: {}, keyPair: mocks.keyPair.current }),
}));
// jsdom has no IndexedDB
vi.mock("@/lib/device-key-store", () => ({ saveDeviceKeyPair: async () => {}, loadDeviceKeyPair: async () => null }));
vi.mock("@/features/vault/api/vault-api", () => ({ fetchVault: mocks.fetchVault }));
vi.mock("@/features/auth/api/auth-api", () => ({
  requestLoginChallenge: async () => ({ loginSessionId: SESSION_ID, challenge: { nonce: btoa("0123456789abcdef"), kdf: KDF } }),
}));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: mocks.startAuthentication }));
vi.mock("@/features/webauthn/api/webauthn-api", () => ({
  beginAssertion: mocks.beginAssertion,
  completeAssertion: async () => ({}),
}));
vi.mock("@/features/recovery/api/recovery-api", () => ({
  redeemRecoveryCode: mocks.redeem,
  getRecoveryMaterial: mocks.material,
  completeRecovery: mocks.complete,
}));

import { DEVICE_CHALLENGE } from "./device-challenge";
import { RecoveryPage } from "@/features/recovery/components/recovery-page";
import { loadPendingRecovery, savePendingRecovery } from "@/features/recovery/utils/pending-recovery";
import { ApiError } from "@/lib/api-client";
import { aesGcmEncrypt, derivePasswordAuthKey, deriveRecoveryUnlockKey, fromBase64, generateEcdhKeyPair, generateVaultKey, toBase64 } from "@/lib/crypto";
import { useAuthStore } from "@/stores/useAuthStore";

const SESSION_ID = "686ae08b-5549-470e-bd01-054afcd89b85";
const EMAIL = "a@example.com";
const PASSWORD = "Account-Passw0rd";
const CODE = "ABCD1234XY";
const RELEASE = "2027-01-01T00:00:00Z";
const KDF = { algorithm: "argon2id", memoryMb: 32, iterations: 2, parallelism: 1, salt: btoa("fedcba9876543210") };
const SLOW = { timeout: 20_000 };

const pending = { status: "pending", releaseEarliestAt: RELEASE };
async function ready() {
  const authKey = await derivePasswordAuthKey(PASSWORD, fromBase64(KDF.salt), KDF);
  const { ciphertext, nonce } = await aesGcmEncrypt(await deriveRecoveryUnlockKey(authKey), generateVaultKey());
  return { status: "ready", replacementDeviceId: "d", deviceChallenge: DEVICE_CHALLENGE, recoveryEnvelope: { ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), version: 1 } };
}

/** Everything in localStorage, keys and values. */
const stored = () => Array.from({ length: localStorage.length }, (_, i) => localStorage.key(i)!)
  .map((key) => `${key}=${localStorage.getItem(key)}`).join();

async function start() {
  render(<RecoveryPage />);
  await userEvent.type(screen.getByLabelText("Email"), EMAIL);
  await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
  await userEvent.type(screen.getByLabelText("Recovery Code"), CODE);
  await userEvent.click(screen.getByRole("button", { name: "Recover Account" }));
}
const continueButton = () => screen.findByRole("button", { name: "Continue Recovery" }, SLOW);

/** Starts a recovery that has to wait, then opens the page anew. */
async function startAndReopen() {
  mocks.material.mockResolvedValue(pending);
  await start();
  await continueButton();
  cleanup();
  mocks.material.mockClear();
  render(<RecoveryPage />);
}
async function continueWith(password: string) {
  await userEvent.type(screen.getByLabelText("Password"), password);
  await userEvent.click(await continueButton());
}

beforeEach(async () => {
  cleanup();
  vi.resetAllMocks();
  localStorage.clear();
  useAuthStore.getState().logout();
  mocks.fetchVault.mockResolvedValue({ entries: [] });
  mocks.redeem.mockResolvedValue({ recoverySessionId: SESSION_ID, requiresWebAuthn: false, releaseEarliestAt: RELEASE });
  mocks.complete.mockResolvedValue({ userId: "u" });
  mocks.beginAssertion.mockResolvedValue({ ceremonyId: "c", publicKeyOptions: {} });
  mocks.startAuthentication.mockResolvedValue({});
  mocks.keyPair.current = await generateEcdhKeyPair();
});

describe("a recovery that waits out the hold", { timeout: 60_000 }, () => {
  it("is finished with the password alone after the page was closed", async () => {
    await startAndReopen();
    expect(screen.getByText(new Date(RELEASE).toLocaleString())).toBeInTheDocument();
    expect(screen.queryByLabelText("Recovery Code")).not.toBeInTheDocument();

    mocks.material.mockResolvedValue(await ready());
    await continueWith(PASSWORD);

    expect(await screen.findByText("Account Recovered", {}, SLOW)).toBeInTheDocument();
    expect(mocks.redeem).toHaveBeenCalledOnce();
    expect(mocks.complete.mock.calls[0][0]).toBe(SESSION_ID);
    expect(useAuthStore.getState().email).toBe(EMAIL);

    cleanup();
    render(<RecoveryPage />);
    expect(screen.getByLabelText("Recovery Code")).toBeInTheDocument();
  });

  it("stores neither the password nor the recovery code", async () => {
    await startAndReopen();

    expect(stored()).toContain(SESSION_ID);
    expect(stored()).not.toContain(PASSWORD);
    expect(stored()).not.toContain(CODE);
  });

  it("can be tried again after a wrong password", async () => {
    await startAndReopen();
    mocks.material.mockResolvedValue(await ready());
    await continueWith("Wrong-Passw0rd");
    expect(await screen.findByText(/Check the password/, {}, SLOW)).toBeInTheDocument();
    expect(mocks.complete).not.toHaveBeenCalled();

    await userEvent.clear(screen.getByLabelText("Password"));
    await continueWith(PASSWORD);

    expect(await screen.findByText("Account Recovered", {}, SLOW)).toBeInTheDocument();
  });

  it("says so when the hold is not over", async () => {
    await startAndReopen();
    await continueWith(PASSWORD);

    expect(await screen.findByText(/hold period is not over/)).toBeInTheDocument();
  });

  it("asks for the code again when the server no longer knows the session", async () => {
    await startAndReopen();
    mocks.material.mockRejectedValue(new ApiError(404, "Not found"));
    await continueWith(PASSWORD);

    expect(await screen.findByText(/no longer active/)).toHaveTextContent(/sign in with your password/);
    expect(screen.getByLabelText("Email")).toHaveValue(EMAIL);
    expect(screen.getByLabelText("Recovery Code")).toBeInTheDocument();
    expect(stored()).not.toContain(SESSION_ID);
  });

  it("does not take along the one that another tab continued under a new ID", async () => {
    await startAndReopen();
    const newer = { sessionId: "newer", email: EMAIL, releaseAt: RELEASE };
    savePendingRecovery(newer);
    mocks.material.mockRejectedValue(new ApiError(404, "Not found"));
    await continueWith(PASSWORD);

    expect(await screen.findByText(/no longer active/)).toBeInTheDocument();
    expect(loadPendingRecovery()).toEqual(newer);
  });

  it("shows the server's reason when it can't go on, and is kept", async () => {
    await startAndReopen();
    mocks.material.mockRejectedValue(new ApiError(409, "Recovery codes can't open this vault."));
    await continueWith(PASSWORD);

    expect(await screen.findByText("Recovery codes can't open this vault.")).toBeInTheDocument();
    expect(await continueButton()).toBeEnabled();
  });

  it("is kept when the server can't be reached", async () => {
    await startAndReopen();
    mocks.material.mockRejectedValue(new Error("Could not reach the server."));
    await continueWith(PASSWORD);

    expect(await screen.findByText("Could not reach the server.")).toBeInTheDocument();
    expect(await continueButton()).toBeEnabled();
  });

  it("can be put aside to recover with a code", async () => {
    await startAndReopen();
    await userEvent.click(screen.getByRole("button", { name: "Use a recovery code instead" }));

    expect(screen.getByLabelText("Recovery Code")).toBeInTheDocument();
  });

  it("is not lost when the passkey prompt is dismissed", async () => {
    mocks.material.mockResolvedValue({ status: "webauthn_required" });
    mocks.startAuthentication.mockRejectedValueOnce(new Error("Dismissed"));
    await start();
    expect(await screen.findByText("Dismissed", {}, SLOW)).toBeInTheDocument();

    mocks.material.mockResolvedValueOnce({ status: "webauthn_required" }).mockResolvedValue(await ready());
    await userEvent.click(await continueButton());

    expect(await screen.findByText("Account Recovered", {}, SLOW)).toBeInTheDocument();
    expect(mocks.redeem).toHaveBeenCalledOnce();
  });
});

describe("a recovery without a hold", { timeout: 60_000 }, () => {
  it("does not mention a hold period", async () => {
    let release!: (material: unknown) => void;
    mocks.material.mockReturnValue(new Promise((resolve) => { release = resolve; }));
    await start();
    await waitFor(() => expect(mocks.material).toHaveBeenCalled(), SLOW);

    expect(screen.queryByText("Recovery Hold Period")).not.toBeInTheDocument();
    expect(loadPendingRecovery()?.sessionId).toBe(SESSION_ID);

    release(await ready());
    expect(await screen.findByText("Account Recovered", {}, SLOW)).toBeInTheDocument();
  });

  it("is completed for the session just started", async () => {
    mocks.material.mockResolvedValue(await ready());
    await start();

    expect(await screen.findByText("Account Recovered", {}, SLOW)).toBeInTheDocument();
    expect(mocks.complete.mock.calls[0][0]).toBe(SESSION_ID);
  });
});

it("shows the reason when the server refuses to start a recovery, and does not remember it", async () => {
  mocks.redeem.mockRejectedValue(new ApiError(409, "Recovery codes can't open this vault."));
  await start();

  expect(await screen.findByText("Recovery codes can't open this vault.", {}, SLOW)).toBeInTheDocument();
  expect(screen.getByLabelText("Recovery Code")).toHaveValue(CODE);
  expect(loadPendingRecovery()).toBeNull();
  expect(mocks.material).not.toHaveBeenCalled();
}, 60_000);

it("shows the new codes even if the vault can't be loaded afterwards", async () => {
  mocks.material.mockResolvedValue(await ready());
  mocks.fetchVault.mockRejectedValue(new Error("unreachable"));
  await start();

  expect(await screen.findByText("Account Recovered", {}, SLOW)).toBeInTheDocument();
  await waitFor(() => expect(mocks.fetchVault).toHaveBeenCalled());
}, 60_000);
