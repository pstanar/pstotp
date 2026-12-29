import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mocks = vi.hoisted(() => ({ post: vi.fn(), startAuthentication: vi.fn(async () => ({})), keyPair: { current: null as CryptoKeyPair | null } }));

vi.mock("@tanstack/react-router", () => ({
  Link: (props: { children: React.ReactNode }) => <a>{props.children}</a>,
  useNavigate: () => vi.fn(),
}));
// jsdom has no IndexedDB
vi.mock("@/lib/device-key-store", () => ({
  saveDeviceKeyPair: async () => {},
  loadDeviceKeyPair: async () => mocks.keyPair.current,
  getOrCreateLocalKeyPair: async () => mocks.keyPair.current,
}));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: mocks.startAuthentication }));

import { LoginForm } from "@/features/auth/components/login-form";
import { ForgotPasswordPage } from "@/features/auth/components/forgot-password-page";
import { RecoveryPage } from "@/features/recovery/components/recovery-page";
import { ApiError, apiClient } from "@/lib/api-client";
import {
  aesGcmEncrypt, deriveEcdhKey, derivePasswordAuthKey, deriveRecoveryUnlockKey, exportEcdhPublicKey, fromBase64,
  generateEcdhKeyPair, generateVaultKey, guidToBytes, toBase64,
} from "@/lib/crypto";
import type { DeviceChallenge } from "@/types/api-types";

// One for each kind of session, so that a proof for the wrong one shows
const LOGIN_ID = "686ae08b-5549-470e-bd01-054afcd89b85";
const CEREMONY_ID = "a1b2c3d4-e5f6-4789-9abc-def012345678";
const RESET_ID = "0f1e2d3c-4b5a-4697-8879-6a5b4c3d2e1f";
const RECOVERY_ID = "deadbeef-1234-4567-89ab-0123456789ab";
const PASSWORD = "Account-Passw0rd";
const KDF = { algorithm: "argon2id", memoryMb: 32, iterations: 2, parallelism: 1, salt: btoa("fedcba9876543210") };
const SLOW = { timeout: 20_000 };

let serverKey: CryptoKeyPair;
let deviceChallenge: DeviceChallenge;

/** What the server computes from its own private key. */
async function expectedProof(purpose: string, sessionId: string) {
  const device = mocks.keyPair.current!.publicKey;
  const key = await deriveEcdhKey(serverKey.privateKey, device, "device-proof-v1");
  const hmac = await crypto.subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const message = new Uint8Array([
    ...new TextEncoder().encode(purpose), 0, ...guidToBytes(sessionId),
    ...(await exportEcdhPublicKey(serverKey.publicKey)), ...(await exportEcdhPublicKey(device)),
  ]);
  return { version: 1, proof: toBase64(new Uint8Array(await crypto.subtle.sign("HMAC", hmac, message))) };
}

/** Answers requests by path; one without an answer fails. */
function answer(answers: Record<string, unknown>) {
  mocks.post.mockImplementation(async (path: string) => {
    if (!(path in answers)) throw new Error(`Unexpected request: ${path}`);
    const value = answers[path];
    if (value instanceof Error) throw value;
    return typeof value === "function" ? (value as () => unknown)() : value;
  });
}
async function sentTo(path: string) {
  await waitFor(() => expect(mocks.post.mock.calls.some(([p]) => p === path)).toBe(true), SLOW);
  return mocks.post.mock.calls.find(([p]) => p === path)![1] as { deviceProof?: unknown };
}
const loginChallenge = () => ({ loginSessionId: LOGIN_ID, challenge: { nonce: btoa("0123456789abcdef"), kdf: KDF }, deviceChallenge });
const refused = new ApiError(403, "This device could not prove its identity.");

describe("the device proof", { timeout: 60_000 }, () => {
  beforeEach(async () => {
    cleanup();
    localStorage.clear();
    mocks.post.mockReset();
    mocks.startAuthentication.mockClear();
    vi.spyOn(apiClient, "post").mockImplementation(mocks.post);
    mocks.keyPair.current = await generateEcdhKeyPair();
    serverKey = await generateEcdhKeyPair();
    deviceChallenge = { version: 1, publicKey: toBase64(await exportEcdhPublicKey(serverKey.publicKey)) };
  });

  it("is sent with a password sign-in, and a refusal is shown as such", async () => {
    answer({ "/auth/login": loginChallenge(), "/auth/login/complete": refused });
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
    await userEvent.click(screen.getByRole("button", { name: "Sign In" }));

    expect((await sentTo("/auth/login/complete")).deviceProof).toEqual(await expectedProof("login", LOGIN_ID));
    expect(await screen.findByText(refused.message)).toBeInTheDocument();
  });

  it("is sent with a passkey sign-in", async () => {
    answer({
      "/webauthn/assert/begin": { ceremonyId: CEREMONY_ID, publicKeyOptions: {}, deviceChallenge },
      "/webauthn/assert/complete": refused,
    });
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));

    expect((await sentTo("/webauthn/assert/complete")).deviceProof).toEqual(await expectedProof("passkey", CEREMONY_ID));
    expect(await screen.findByText(refused.message)).toBeInTheDocument();
  });

  it("doesn't ask for the passkey when the server sends no challenge", async () => {
    answer({ "/webauthn/assert/begin": { ceremonyId: CEREMONY_ID, publicKeyOptions: {} } });
    render(<LoginForm onSwitchToRegister={() => {}} />);
    await userEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));

    expect(await screen.findByText(/The server sent no device challenge/)).toBeInTheDocument();
    expect(mocks.startAuthentication).not.toHaveBeenCalled();
  });

  it("says when a password reset needs a newer version", async () => {
    answer({ "/auth/password/reset/begin": { resetSessionId: RESET_ID, codeSent: true, deviceChallenge: { ...deviceChallenge, version: 2 } } });
    render(<ForgotPasswordPage />);
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.click(screen.getByRole("button", { name: "Send Code" }));
    await userEvent.type(await screen.findByLabelText("Verification Code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));

    expect(await screen.findByText("This server needs a newer version of the app.")).toBeInTheDocument();
  });

  it("is sent with the code of a password reset", async () => {
    answer({
      "/auth/password/reset/begin": { resetSessionId: RESET_ID, codeSent: true, deviceChallenge },
      "/auth/password/reset/verify": { verified: true },
    });
    render(<ForgotPasswordPage />);
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.click(screen.getByRole("button", { name: "Send Code" }));
    await userEvent.type(await screen.findByLabelText("Verification Code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));

    expect((await sentTo("/auth/password/reset/verify")).deviceProof).toEqual(await expectedProof("password-reset", RESET_ID));
  });

  it("is sent when a recovery is completed, but not with its passkey step", async () => {
    const authKey = await derivePasswordAuthKey(PASSWORD, fromBase64(KDF.salt), KDF);
    const { ciphertext, nonce } = await aesGcmEncrypt(await deriveRecoveryUnlockKey(authKey), generateVaultKey());
    const materials = [{ status: "webauthn_required" }, {
      status: "ready", replacementDeviceId: "d", deviceChallenge,
      recoveryEnvelope: { ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), version: 1 },
    }];
    answer({
      "/auth/login": loginChallenge(),
      "/recovery/codes/redeem": { recoverySessionId: RECOVERY_ID, requiresWebAuthn: true, releaseEarliestAt: "2026-01-01T00:00:00Z" },
      [`/recovery/session/${RECOVERY_ID}/material`]: () => materials.shift(),
      "/webauthn/assert/begin": { ceremonyId: CEREMONY_ID, publicKeyOptions: {} },
      "/webauthn/assert/complete": { success: true },
      [`/recovery/session/${RECOVERY_ID}/complete`]: refused,
    });
    render(<RecoveryPage />);
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
    await userEvent.type(screen.getByLabelText("Recovery Code"), "ABCD1234XY");
    await userEvent.click(screen.getByRole("button", { name: "Recover Account" }));

    expect((await sentTo(`/recovery/session/${RECOVERY_ID}/complete`)).deviceProof).toEqual(await expectedProof("recovery", RECOVERY_ID));
    expect((await sentTo("/webauthn/assert/complete")).deviceProof).toBeUndefined();
    expect(await screen.findByText(refused.message)).toBeInTheDocument();
  });
});
