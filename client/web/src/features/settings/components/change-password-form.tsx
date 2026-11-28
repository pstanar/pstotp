import { useState } from "react";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import { ApiError } from "@/lib/api-client";
import { validatePassword } from "@/lib/password-validation";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  derivePasswordAuthKey,
  derivePasswordVerifier,
  derivePasswordEnvelopeKey,
  aesGcmEncrypt,
  generateSalt,
  toBase64,
} from "@/lib/crypto";
import { changePassword } from "@/features/auth/api/auth-api";
import { requestStepUpProof } from "@/features/auth/utils/step-up";
import { buildRecoveryEnvelope } from "@/features/recovery/utils/recovery-envelope";
import type { KdfConfig } from "@/types/api-types";

type Status = "idle" | "verifying" | "deriving-old" | "deriving-new" | "submitting" | "success";

export function ChangePasswordForm() {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<Status>("idle");
  const email = useAuthStore((s) => s.email);
  const vaultKey = useVaultStore((s) => s.vaultKey);

  const loading = status !== "idle" && status !== "success";

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (newPassword !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    const validation = validatePassword(newPassword);
    if (!validation.valid) {
      setError("Password requirements: " + validation.errors.join(", "));
      return;
    }
    if (!email || !vaultKey) {
      setError("Not authenticated.");
      return;
    }

    try {
      // Steps 1-2: Prove the CURRENT password (fresh login challenge, answered with the old verifier)
      setStatus("verifying");
      const { proof } = await requestStepUpProof(email, currentPassword, () => setStatus("deriving-old"));

      // Step 3: Derive NEW password verifier + envelope key
      setStatus("deriving-new");
      const newSalt = generateSalt();
      const newKdfConfig: KdfConfig = {
        algorithm: "argon2id",
        memoryMb: 64,
        iterations: 3,
        parallelism: 4,
        salt: toBase64(newSalt),
      };
      const newAuthKey = await derivePasswordAuthKey(newPassword, newSalt, newKdfConfig);
      const newVerifier = await derivePasswordVerifier(newAuthKey);
      const newEnvelopeKey = await derivePasswordEnvelopeKey(newAuthKey);

      // Step 4: Wrap VaultKey with the new envelope keys. The recovery envelope is derived from the
      // password too, so it travels in the same request and changes atomically with it.
      const { ciphertext, nonce: envNonce } = await aesGcmEncrypt(newEnvelopeKey, vaultKey);
      const newRecoveryEnvelope = await buildRecoveryEnvelope(newAuthKey, vaultKey);

      // Step 5: Call password change endpoint
      setStatus("submitting");
      await changePassword(
        proof,
        { verifier: toBase64(newVerifier), kdf: newKdfConfig },
        { ciphertext: toBase64(ciphertext), nonce: toBase64(envNonce), version: 1 },
        newRecoveryEnvelope,
      );

      setStatus("success");
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
    } catch (err) {
      setStatus("idle");
      if (err instanceof ApiError) {
        if (err.status === 401) setError("Current password is incorrect.");
        else if (err.status === 403) setError("Device not approved for this operation.");
        else if (err.status === 429) setError("Too many attempts. Please try again later.");
        else setError(err.message);
      } else {
        setError(err instanceof Error ? err.message : "Password change failed.");
      }
    }
  };

  if (status === "success") {
    return (
      <div className="space-y-2">
        <p className="text-sm font-medium text-emerald-600 dark:text-emerald-400">Password changed successfully.</p>
        {error && <p className="text-sm text-amber-600 dark:text-amber-400">{error}</p>}
        <Button variant="link" size="sm" onClick={() => { setStatus("idle"); setError(null); }} className="h-auto p-0">
          Change again
        </Button>
      </div>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-3">
      <input type="email" value={email ?? ""} autoComplete="username" readOnly hidden aria-hidden="true" tabIndex={-1} />
      <Input id="current-password" type="password" required label="Current Password"
        value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)}
        disabled={loading} autoComplete="current-password" />
      <Input id="new-password" type="password" required label="New Password"
        value={newPassword} onChange={(e) => setNewPassword(e.target.value)}
        disabled={loading} autoComplete="new-password" />
      <Input id="confirm-password" type="password" required label="Confirm New Password"
        value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)}
        disabled={loading} autoComplete="new-password" />

      {error && <p className="text-destructive text-sm">{error}</p>}

      <Button type="submit" disabled={loading} size="sm">
        {loading
          ? status === "verifying" ? "Verifying..."
          : status === "deriving-old" ? "Verifying current password..."
          : status === "deriving-new" ? "Deriving new keys..."
          : "Changing password..."
          : "Change Password"}
      </Button>
    </form>
  );
}
