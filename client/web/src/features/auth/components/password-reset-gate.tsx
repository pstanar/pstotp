import { Button } from "@/components/ui/button";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import { useSettingsStore } from "@/stores/useSettingsStore";
import { useInactivityLock } from "@/hooks/use-inactivity-lock";
import { loadDeviceKeyPair } from "@/lib/device-key-store";
import { ChangePasswordForm } from "@/features/settings/components/change-password-form";
import { fetchAndDecryptVault, rebuildDeviceEnvelope } from "@/features/auth/utils/vault-unlock";
import { useSignOut } from "@/features/auth/hooks/use-sign-out";

/** Shows its children, unless a password reset is forced: then there is nothing to do but change the password. */
export function PasswordResetGate({ children }: { children: React.ReactNode }) {
  const required = useAuthStore((s) => s.passwordResetRequired);
  return required ? <ForcedPasswordChange /> : <>{children}</>;
}

function ForcedPasswordChange() {
  const signOut = useSignOut();
  const lockTimeoutMs = useSettingsStore((s) => s.lockTimeoutMs);
  // The vault key is in memory here too, so idling locks this screen as it does the vault page.
  useInactivityLock(() => void signOut(), lockTimeoutMs, lockTimeoutMs > 0);

  const openVault = async () => {
    const { vaultKey, unlock } = useVaultStore.getState();
    const { deviceId, passwordResetDone } = useAuthStore.getState();
    if (!vaultKey) return signOut();
    try {
      unlock(await fetchAndDecryptVault(vaultKey));
      const keyPair = deviceId ? await loadDeviceKeyPair(deviceId) : null;
      if (keyPair) rebuildDeviceEnvelope(vaultKey, keyPair.publicKey);
      passwordResetDone();
    } catch {
      // The password is already changed, so signing in with it is the way forward.
      await signOut();
    }
  };

  return (
    <div className="mx-auto max-w-sm space-y-4 px-4 py-12">
      <h1 className="text-xl font-bold">Choose a new password</h1>
      <p className="text-muted-foreground text-sm">
        An administrator requires you to change your password before you can use your vault.
      </p>
      <ChangePasswordForm mustDiffer onChanged={openVault} />
      <Button variant="ghost" className="w-full" onClick={() => void signOut()}>Sign out</Button>
    </div>
  );
}
