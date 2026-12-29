import { expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mocks = vi.hoisted(() => ({
  register: vi.fn(),
  keyPair: { current: null as CryptoKeyPair | null },
}));

vi.mock("@tanstack/react-router", () => ({ useNavigate: () => vi.fn() }));
vi.mock("@/features/auth/utils/device-info", () => ({
  getDeviceInfoWithKeyPair: async () => ({ device: {}, keyPair: mocks.keyPair.current }),
}));
vi.mock("@/lib/device-key-store", async () => (await import("./fake-key-store")).fakeKeyStore(mocks.keyPair));
vi.mock("@/features/auth/api/auth-api", () => ({
  registerBegin: async () => ({ registrationSessionId: "session" }),
  verifyEmail: async () => {},
  register: mocks.register,
}));

import { RegisterForm } from "@/features/auth/components/register-form";
import {
  aesGcmDecrypt,
  derivePasswordAuthKey,
  derivePasswordEnvelopeKey,
  derivePasswordVerifier,
  deriveRecoveryUnlockKey,
  fromBase64,
  generateEcdhKeyPair,
  toBase64,
  unpackEcdhDeviceEnvelope,
} from "@/lib/crypto";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import type { RegisterRequest } from "@/types/api-types";

const PASSWORD = "Registration-Passw0rd-2026";

it("registration sends a verifier and envelopes that belong to the typed password", { timeout: 30_000 }, async () => {
  mocks.keyPair.current = await generateEcdhKeyPair();
  mocks.register.mockResolvedValue({ userId: "u", deviceId: "d", email: "other@example.com" });

  render(<RegisterForm onSwitchToLogin={() => {}} />);
  await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
  await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
  await userEvent.click(screen.getByRole("button", { name: "Create Account" }));
  await userEvent.type(await screen.findByLabelText("Verification Code"), "123456");
  await userEvent.click(screen.getByRole("button", { name: "Verify & Create Account" }));
  await waitFor(() => expect(screen.getByRole("heading", { name: "Recovery Codes" })).toBeInTheDocument(), { timeout: 25_000 });

  // Approval codes depend on it, so it must be the typed one
  expect(useAuthStore.getState().email).toBe("a@example.com");
  const request = mocks.register.mock.calls[0][0] as RegisterRequest;
  const vaultKey = useVaultStore.getState().vaultKey;
  const { kdf, verifier } = request.passwordVerifier;
  expect(kdf).toMatchObject({ algorithm: "argon2id", memoryMb: 64, iterations: 3, parallelism: 4 });

  const authKey = await derivePasswordAuthKey(PASSWORD, fromBase64(kdf.salt), kdf);
  expect(verifier).toBe(toBase64(await derivePasswordVerifier(authKey)));

  const open = (key: Uint8Array, e: { ciphertext: string; nonce: string }) =>
    aesGcmDecrypt(key, fromBase64(e.ciphertext), fromBase64(e.nonce));
  expect(await open(await derivePasswordEnvelopeKey(authKey), request.passwordEnvelope)).toEqual(vaultKey);
  expect(await open(await deriveRecoveryUnlockKey(authKey), {
    ciphertext: request.recovery.recoveryEnvelopeCiphertext,
    nonce: request.recovery.recoveryEnvelopeNonce,
  })).toEqual(vaultKey);
  expect(await unpackEcdhDeviceEnvelope(
    request.deviceEnvelope.ciphertext, request.deviceEnvelope.nonce, mocks.keyPair.current.privateKey,
  )).toEqual(vaultKey);
});
