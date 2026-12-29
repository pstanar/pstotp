import { expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mocks = vi.hoisted(() => ({
  completePasswordReset: vi.fn(),
  navigate: vi.fn(),
  verify: vi.fn(),
  keyPair: { current: null as CryptoKeyPair | null },
}));

vi.mock("@tanstack/react-router", () => ({
  Link: (props: { children: React.ReactNode }) => <a>{props.children}</a>,
  useNavigate: () => mocks.navigate,
}));
vi.mock("@/features/auth/utils/device-info", () => ({
  getDeviceInfoWithKeyPair: async () => ({ device: {}, keyPair: mocks.keyPair.current }),
}));
// jsdom has no IndexedDB
vi.mock("@/lib/device-key-store", () => ({
  saveDeviceKeyPair: async () => {},
  getOrCreateLocalKeyPair: async () => mocks.keyPair.current,
}));
vi.mock("@/features/vault/api/vault-api", () => ({ fetchVault: async () => ({ entries: [] }) }));
vi.mock("@/features/devices/api/devices-api", () => ({ updateSelfEnvelope: async () => {} }));
vi.mock("@/features/auth/api/auth-api", () => ({
  beginPasswordReset: async () => ({ resetSessionId: "686ae08b-5549-470e-bd01-054afcd89b85", codeSent: true, deviceChallenge: DEVICE_CHALLENGE }),
  verifyPasswordResetCode: mocks.verify,
  completePasswordReset: mocks.completePasswordReset,
}));

import { DEVICE_CHALLENGE } from "./device-challenge";
import { ForgotPasswordPage } from "@/features/auth/components/forgot-password-page";
import {
  aesGcmDecrypt,
  derivePasswordAuthKey,
  deriveRecoveryUnlockKey,
  fromBase64,
  generateEcdhKeyPair,
  generateVaultKey,
  packEcdhDeviceEnvelope,
} from "@/lib/crypto";
import { useAuthStore } from "@/stores/useAuthStore";
import type { Envelope, PasswordVerifierDto } from "@/types/api-types";

const NEW_PASSWORD = "New-Passw0rd-2026";

it("a password reset sends a recovery envelope that opens with the new password", { timeout: 30_000 }, async () => {
  const vaultKey = generateVaultKey();
  mocks.keyPair.current = await generateEcdhKeyPair();
  mocks.verify.mockResolvedValue({
    verified: true,
    deviceEnvelope: { ...(await packEcdhDeviceEnvelope(vaultKey, mocks.keyPair.current.publicKey)), version: 1 },
  });
  mocks.completePasswordReset.mockResolvedValue({ userId: "u", email: "other@example.com", device: { deviceId: "d", status: "approved" } });

  render(<ForgotPasswordPage />);
  await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
  await userEvent.click(screen.getByRole("button", { name: "Send Code" }));
  await userEvent.type(await screen.findByRole("textbox"), "123456");
  await userEvent.click(screen.getByRole("button", { name: "Verify" }));
  await userEvent.type(await screen.findByLabelText("New Password"), NEW_PASSWORD);
  await userEvent.type(screen.getByLabelText(/^Confirm/), NEW_PASSWORD);
  await userEvent.keyboard("{Enter}");
  await waitFor(() => expect(mocks.navigate).toHaveBeenCalled(), { timeout: 20_000 });

  // Approval codes depend on it, so it must be the typed one
  expect(useAuthStore.getState().email).toBe("a@example.com");
  const [, verifier, , recovery] = mocks.completePasswordReset.mock.calls[0] as [string, PasswordVerifierDto, Envelope, Envelope?];
  expect(recovery).toBeDefined();
  const authKey = await derivePasswordAuthKey(NEW_PASSWORD, fromBase64(verifier.kdf.salt), verifier.kdf);
  const opened = await aesGcmDecrypt(await deriveRecoveryUnlockKey(authKey), fromBase64(recovery!.ciphertext), fromBase64(recovery!.nonce));
  expect(opened).toEqual(vaultKey);
});
