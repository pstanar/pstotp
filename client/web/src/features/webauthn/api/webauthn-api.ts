import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
  AuthenticationResponseJSON,
} from "@simplewebauthn/browser";
import { apiClient } from "@/lib/api-client";
import type { DeviceChallenge, DeviceProof, WebAuthnCredentialInfo, LoginCompleteResponse } from "@/types/api-types";

// Registration (authenticated)
export function beginRegistration(): Promise<{
  ceremonyId: string;
  publicKeyOptions: PublicKeyCredentialCreationOptionsJSON;
}> {
  return apiClient.post("/webauthn/register/begin");
}

export function completeRegistration(
  ceremonyId: string,
  friendlyName: string,
  attestationResponse: RegistrationResponseJSON,
): Promise<{ id: string; friendlyName: string }> {
  return apiClient.post("/webauthn/register/complete", {
    ceremonyId,
    friendlyName,
    attestationResponse,
  });
}

// Assertion (public — login or recovery step-up)
export function beginAssertion(
  email?: string,
  recoverySessionId?: string,
): Promise<{
  ceremonyId: string;
  publicKeyOptions: PublicKeyCredentialRequestOptionsJSON;
  /** Not for a recovery, whose passkey step signs no device in. */
  deviceChallenge?: DeviceChallenge;
}> {
  return apiClient.post("/webauthn/assert/begin", { email, recoverySessionId });
}

export function completeAssertion(
  ceremonyId: string,
  assertionResponse: AuthenticationResponseJSON,
  device?: { deviceName: string; platform: string; clientType: string; devicePublicKey: string },
  deviceProof?: DeviceProof,
): Promise<{
  success?: boolean;
  userId?: string;
  accessToken?: string | null;
  refreshToken?: string | null;
  device?: { deviceId: string; status: string; persistentKeyAllowed: boolean };
  envelopes?: LoginCompleteResponse["envelopes"];
  approvalRequestId?: string;
  role?: string;
  forcePasswordReset?: boolean;
}> {
  return apiClient.post("/webauthn/assert/complete", {
    ceremonyId,
    assertionResponse,
    device,
    deviceProof,
  });
}

// Management (authenticated)
export function listCredentials(): Promise<{ credentials: WebAuthnCredentialInfo[] }> {
  return apiClient.get("/webauthn/credentials");
}

export function renameCredential(credentialId: string, friendlyName: string): Promise<void> {
  return apiClient.put(`/webauthn/credentials/${credentialId}/rename`, { friendlyName });
}

export function revokeCredential(credentialId: string): Promise<void> {
  return apiClient.post(`/webauthn/credentials/${credentialId}/revoke`);
}
