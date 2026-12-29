import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { approveDevice } from "@/features/devices/api/devices-api";
import { computeApprovalCode, containsApprovalCode, normalizeApprovalCode } from "@/lib/approval-code";
import { VaultLockedError, assertNotWiped, fromBase64, importEcdhPublicKey, packEcdhDeviceEnvelope } from "@/lib/crypto";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import type { DeviceInfo } from "@/types/api-types";

interface ApproveDeviceDialogProps {
  /** As it was when the dialog was opened. The code is checked against this key, and the vault key is sealed to it. */
  device: DeviceInfo;
  onClose: () => void;
  onApproved: () => void;
}

export function ApproveDeviceDialog({ device, onClose, onApproved }: ApproveDeviceDialogProps) {
  // Every sign-in stores what the user typed, which is nothing after a passkey sign-in without an email.
  const signedInEmail = useAuthStore((s) => s.email);
  const [enteredEmail, setEnteredEmail] = useState("");
  const [code, setCode] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleApprove = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setWorking(true);
    try {
      if (!device.devicePublicKey || !device.approvalRequestId) throw new Error("This device can't be approved.");
      const expected = await computeApprovalCode(signedInEmail || enteredEmail, device.devicePublicKey);
      if (containsApprovalCode(device.deviceName, expected)) {
        setError("The name of this device contains its code, which only a dishonest request does. Reject it.");
        return;
      }
      if (normalizeApprovalCode(code) !== expected) {
        setError("This code belongs to another device. Check it, or reject the request.");
        return;
      }

      const vaultKey = useVaultStore.getState().vaultKey;
      if (!vaultKey) throw new VaultLockedError();
      const recipient = await importEcdhPublicKey(fromBase64(device.devicePublicKey));
      const { ciphertext, nonce } = await packEcdhDeviceEnvelope(vaultKey, recipient);
      assertNotWiped(vaultKey);
      await approveDevice(device.deviceId, device.approvalRequestId, { ciphertext, nonce, version: 1 });
      onApproved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to approve device.");
    } finally {
      setWorking(false);
    }
  };

  return (
    // Closing it would not stop an approval that is under way
    <Dialog open onClose={() => { if (!working) onClose(); }} title={`Approve "${device.deviceName}"?`}>
      <form onSubmit={handleApprove} className="space-y-4">
        {device.requestedAt && (
          <p className="text-muted-foreground text-sm">Requested {new Date(device.requestedAt).toLocaleString()}</p>
        )}
        {!signedInEmail && (
          <Input id="approver-email" type="email" required label="Your account's email" value={enteredEmail}
            onChange={(e) => setEnteredEmail(e.target.value)} disabled={working} autoComplete="email" />
        )}
        <Input id="approval-code" type="text" required label="Enter the code shown on that device" value={code}
          onChange={(e) => setCode(e.target.value)} disabled={working} className="font-mono" autoComplete="off" autoFocus />
        <p className="text-muted-foreground text-sm">
          Only read it from the device itself. If you aren&apos;t signing in on another device, choose Reject.
        </p>
        {error && <p className="text-destructive text-sm">{error}</p>}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" size="sm" onClick={onClose} disabled={working}>Cancel</Button>
          <Button type="submit" size="sm" disabled={working}>{working ? "Checking..." : "Approve"}</Button>
        </div>
      </form>
    </Dialog>
  );
}
