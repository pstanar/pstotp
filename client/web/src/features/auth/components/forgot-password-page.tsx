import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowLeft } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import { ApiError } from "@/lib/api-client";
import { validatePassword } from "@/lib/password-validation";
import {
  beginPasswordReset,
  verifyPasswordResetCode,
  completePasswordReset,
} from "@/features/auth/api/auth-api";
import { getDeviceInfoWithKeyPair } from "@/features/auth/utils/device-info";
import { saveDeviceKeyPair } from "@/lib/device-key-store";
import { computeDeviceProof } from "@/lib/device-proof";
import { checkVaultKey } from "@/lib/known-vault-key";
import {
  openVault,
  rebuildDeviceEnvelope,
} from "@/features/auth/utils/vault-unlock";
import { buildNewPasswordMaterial } from "@/features/auth/utils/new-password";
import type { DeviceChallenge, Envelope } from "@/types/api-types";

type Step = "email" | "code" | "new-password" | "processing" | "no-device-key" | "done";

export function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [step, setStep] = useState<Step>("email");
  const [resetSessionId, setResetSessionId] = useState<string | null>(null);
  const [deviceChallenge, setDeviceChallenge] = useState<DeviceChallenge | null>(null);
  const [codeSent, setCodeSent] = useState(false);
  const [localCode, setLocalCode] = useState<string | null>(null);
  const [vaultKey, setVaultKeyLocal] = useState<Uint8Array | null>(null);
  const [uncheckedKey, setUncheckedKey] = useState(false);

  const loginStore = useAuthStore((s) => s.login);
  const setVaultKey = useVaultStore((s) => s.setVaultKey);
  const navigate = useNavigate();

  const handleBegin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    try {
      const { device } = await getDeviceInfoWithKeyPair();
      const result = await beginPasswordReset(email, device);
      setResetSessionId(result.resetSessionId);
      setDeviceChallenge(result.deviceChallenge);
      setCodeSent(result.codeSent);
      setLocalCode(result.verificationCode ?? null);
      setStep("code");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to start password reset.");
    }
  };

  const handleVerifyCode = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!resetSessionId || !deviceChallenge) return;

    try {
      const { keyPair } = await getDeviceInfoWithKeyPair();
      const deviceProof = await computeDeviceProof(keyPair, deviceChallenge, "password-reset", resetSessionId);
      const result = await verifyPasswordResetCode(resetSessionId, code, deviceProof);
      if (!result.verified) {
        setError("Invalid verification code.");
        return;
      }

      // Try to decrypt vault key via device envelope
      if (result.deviceEnvelope) {
        const key = await tryDecryptDeviceEnvelopeByKey(result.deviceEnvelope);
        if (key) {
          const check = await checkVaultKey(email, key);
          if (check === "different") {
            key.fill(0);
            setError("The server sent a key that isn't the one this browser used before.");
            return;
          }
          setUncheckedKey(check === "unknown");
          setVaultKeyLocal(key);
          setStep("new-password");
          return;
        }
      }

      // No device key available
      setStep("no-device-key");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verification failed.");
    }
  };

  const handleSetNewPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!resetSessionId || !vaultKey) return;

    const validation = validatePassword(newPassword);
    if (!validation.valid) {
      setError(validation.errors[0]);
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    try {
      setStep("processing");

      const next = await buildNewPasswordMaterial(newPassword, vaultKey);
      const result = await completePasswordReset(
        resetSessionId, next.verifier, next.passwordEnvelope, next.recoveryEnvelope,
      );

      if (!result.device) {
        setError("Password reset completed but no device info returned.");
        setStep("new-password");
        return;
      }

      // Log in
      loginStore({
        userId: result.userId,
        email,
        deviceId: result.device.deviceId,
        deviceStatus: result.device.status,
        role: result.role ?? null,
      });
      const { keyPair } = await getDeviceInfoWithKeyPair();
      await saveDeviceKeyPair(result.device.deviceId, keyPair);

      // Unlock vault. The key isn't remembered: the next sign-in with the password proves it.
      setVaultKey(vaultKey);
      await openVault(vaultKey);

      // Rebuild device envelope with new key material
      rebuildDeviceEnvelope(vaultKey, keyPair.publicKey);

      void navigate({ to: "/" });
    } catch (err) {
      setStep("new-password");
      setError(err instanceof ApiError ? err.message : "Failed to reset password.");
    }
  };

  return (
    <div className="mx-auto max-w-sm px-4 py-12">
      <div className="mb-6 flex items-center gap-3">
        <Link to="/login" className="text-muted-foreground hover:text-foreground">
          <ArrowLeft className="h-5 w-5" />
        </Link>
        <h1 className="text-xl font-bold">Forgot Password</h1>
      </div>

      {step === "email" && (
        <form onSubmit={handleBegin} className="space-y-4">
          <p className="text-muted-foreground text-sm">
            Enter your email address. We'll send a verification code to reset your password.
          </p>
          <Input id="reset-email" type="email" required label="Email" value={email}
            onChange={(e) => setEmail(e.target.value)} placeholder="alice@example.com"
            autoComplete="email" autoFocus />
          {error && <p className="text-destructive text-sm">{error}</p>}
          <Button type="submit" className="w-full">Send Code</Button>
        </form>
      )}

      {step === "code" && (
        <form onSubmit={handleVerifyCode} className="space-y-4">
          {codeSent && (
            <p className="text-muted-foreground text-sm">
              Enter the verification code sent to {email}.
            </p>
          )}
          {localCode && (
            <div className="bg-accent rounded-md px-3 py-2 text-xs">
              Your code: <span className="font-mono font-bold">{localCode}</span>
            </div>
          )}
          {!codeSent && !localCode && (
            <div className="text-muted-foreground space-y-2 text-sm">
              <p>
                This server doesn't send email. Ask whoever runs this server for your code. They can
                get it by starting the PsTotp server program with:
              </p>
              <code className="bg-accent block rounded-md px-3 py-2 text-xs break-all">
                {`--show-reset-code ${email}`}
              </code>
              <p>
                Your reference: <span className="font-mono font-bold">{resetSessionId?.slice(0, 8)}</span>
              </p>
              <p>The code is valid for 15 minutes. Keep this page open.</p>
            </div>
          )}
          <Input id="reset-code" type="text" required label="Verification Code" value={code}
            onChange={(e) => setCode(e.target.value)} className="font-mono"
            autoComplete="one-time-code" autoFocus />
          {error && <p className="text-destructive text-sm">{error}</p>}
          <Button type="submit" className="w-full">Verify</Button>
        </form>
      )}

      {step === "new-password" && (
        <form onSubmit={handleSetNewPassword} className="space-y-4">
          <div className="rounded-md border border-green-500/30 bg-green-500/10 px-4 py-2 text-sm text-green-700 dark:text-green-400">
            Identity verified. Set your new password.
          </div>
          {uncheckedKey && (
            <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-700 dark:text-amber-400">
              This browser can&apos;t check that the server sent the right key, because you haven&apos;t signed in with your
              password here since the last update. Continue only if you trust the server.
            </div>
          )}
          <input type="email" value={email} autoComplete="username" readOnly hidden aria-hidden="true" tabIndex={-1} />
          <Input id="new-password" type="password" required label="New Password" value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)} autoComplete="new-password" autoFocus />
          <Input id="confirm-password" type="password" required label="Confirm Password" value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)} autoComplete="new-password" />
          {error && <p className="text-destructive text-sm">{error}</p>}
          <Button type="submit" className="w-full">Reset Password</Button>
        </form>
      )}

      {step === "processing" && (
        <p className="text-muted-foreground text-center text-sm">Resetting password...</p>
      )}

      {step === "no-device-key" && (
        <div className="space-y-4">
          <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-700 dark:text-amber-400">
            This browser doesn't have your device key. Password reset requires the same browser you previously logged in from.
          </div>
          <p className="text-muted-foreground text-sm">
            If you do remember your password and have a recovery code, you can use account recovery.
          </p>
          <Link to="/recovery">
            <Button variant="secondary" className="w-full">Go to Account Recovery</Button>
          </Link>
          <Link to="/login">
            <Button variant="ghost" className="w-full">Back to Login</Button>
          </Link>
        </div>
      )}
    </div>
  );
}

/** Try to decrypt device envelope using the local ECDH key pair from IndexedDB. */
async function tryDecryptDeviceEnvelopeByKey(envelope: Envelope): Promise<Uint8Array | null> {
  const { unpackEcdhDeviceEnvelope } = await import("@/lib/crypto");
  const { getOrCreateLocalKeyPair } = await import("@/lib/device-key-store");
  const { generateEcdhKeyPair } = await import("@/lib/crypto");

  const keyPair = await getOrCreateLocalKeyPair(generateEcdhKeyPair);
  try {
    return await unpackEcdhDeviceEnvelope(envelope.ciphertext, envelope.nonce, keyPair.privateKey);
  } catch {
    return null;
  }
}
