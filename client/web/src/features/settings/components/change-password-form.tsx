import { useState } from "react";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import { ApiError } from "@/lib/api-client";
import { validatePassword } from "@/lib/password-validation";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { changePassword } from "@/features/auth/api/auth-api";
import { requestStepUpProof } from "@/features/auth/utils/step-up";
import { buildNewPasswordMaterial } from "@/features/auth/utils/new-password";

type Status = "idle" | "verifying" | "deriving-old" | "deriving-new" | "submitting" | "success";

interface ChangePasswordFormProps {
  /** Refuse the current password as the new one. The server can't tell, it only sees verifiers. */
  mustDiffer?: boolean;
  /** Runs after the server has accepted the new password. */
  onChanged?: () => Promise<void>;
}

export function ChangePasswordForm({ mustDiffer, onChanged }: ChangePasswordFormProps) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<Status>("idle");
  const email = useAuthStore((s) => s.email);
  const recoveryRenewed = useAuthStore((s) => s.recoveryRenewed);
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
    if (mustDiffer && newPassword === currentPassword) {
      setError("The new password must be different from the current one.");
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

      // Step 3: Derive everything the server stores for the NEW password
      setStatus("deriving-new");
      const next = await buildNewPasswordMaterial(newPassword, vaultKey);

      // Step 4: Call password change endpoint
      setStatus("submitting");
      await changePassword(proof, next.verifier, next.passwordEnvelope, next.recoveryEnvelope);

      recoveryRenewed();
      setStatus("success");
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      await onChanged?.();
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
