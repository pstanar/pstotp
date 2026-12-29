import { useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowLeft } from "lucide-react";
import { ApiError } from "@/lib/api-client";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useAuthStore } from "@/stores/useAuthStore";
import { useVaultStore } from "@/stores/useVaultStore";
import {
  deriveRecoveryUnlockKey,
  aesGcmDecrypt,
  packEcdhDeviceEnvelope,
  fromBase64,
} from "@/lib/crypto";
import { startAuthentication } from "@simplewebauthn/browser";
import { requestStepUpProof } from "@/features/auth/utils/step-up";
import { generateRecoveryCodeSet, toRecoveryDto } from "@/features/recovery/utils/recovery-codes";
import { buildRecoveryEnvelope } from "@/features/recovery/utils/recovery-envelope";
import {
  clearPendingRecovery, loadPendingRecovery, savePendingRecovery, type PendingRecovery,
} from "@/features/recovery/utils/pending-recovery";
import { redeemRecoveryCode, getRecoveryMaterial, completeRecovery } from "@/features/recovery/api/recovery-api";
import { beginAssertion, completeAssertion } from "@/features/webauthn/api/webauthn-api";
import { getDeviceInfoWithKeyPair } from "@/features/auth/utils/device-info";
import { saveDeviceKeyPair } from "@/lib/device-key-store";
import { rememberVaultKey } from "@/lib/known-vault-key";
import { computeDeviceProof } from "@/lib/device-proof";
import { openVaultUnlessResetForced } from "@/features/auth/utils/vault-unlock";
import type { DeviceChallenge, Envelope } from "@/types/api-types";

type Step = "input" | "processing" | "webauthn" | "completing" | "done";

const STEP_LABELS: Partial<Record<Step, string>> = {
  processing: "Verifying...",
  webauthn: "Verify passkey...",
  completing: "Recovering...",
};

export function RecoveryPage() {
  // A recovery that is under way, possibly since an earlier visit
  const [pending, setPending] = useState(loadPendingRecovery);
  const [email, setEmail] = useState(pending?.email ?? "");
  const [password, setPassword] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [step, setStep] = useState<Step>("input");
  const [newRecoveryCodes, setNewRecoveryCodes] = useState<string[] | null>(null);
  const [copied, setCopied] = useState(false);

  const loginStore = useAuthStore((s) => s.login);
  const setVaultKey = useVaultStore((s) => s.setVaultKey);
  const navigate = useNavigate();

  const forgetPending = (recovery: PendingRecovery) => {
    clearPendingRecovery(recovery.sessionId);
    setPending(null);
  };

  const handleStart = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setStep("processing");
    let recovery: PendingRecovery | undefined;
    try {
      const { proof, authKey } = await requestStepUpProof(email, password);
      const { recoverySessionId, releaseEarliestAt } = await redeemRecoveryCode(email, recoveryCode, proof);

      // The code is spent now, so nothing that goes wrong from here on may lose the session
      recovery = { sessionId: recoverySessionId, email, releaseAt: releaseEarliestAt };
      savePendingRecovery(recovery);
      await continueRecovery(recovery, authKey);
    } catch (err) {
      showFailure(err, recovery);
    }
  };

  const handleContinue = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pending) return;
    setError(null);
    setStep("processing");
    try {
      if (!(await continueRecovery(pending))) setError("The hold period is not over yet.");
    } catch (err) {
      showFailure(err, pending);
    }
  };

  /** @param recovery the recovery that failed, unless it had not started */
  const showFailure = (err: unknown, recovery?: PendingRecovery) => {
    setStep("input");
    if (recovery && err instanceof ApiError && err.status === 404) {
      forgetPending(recovery);
      setError(
        "This recovery is no longer active. If it was completed, sign in with your password. If it was continued " +
        "elsewhere, enter the recovery code it was started with. Otherwise start again with an unused one.",
      );
      return;
    }
    if (recovery) setPending(recovery);
    if (err instanceof ApiError && err.status === 401) setError("Invalid email or password.");
    else if (err instanceof ApiError && err.status === 429) setError("Too many attempts. Please try again later.");
    else setError(err instanceof Error ? err.message : "Recovery failed.");
  };

  /**
   * Takes a started recovery as far as the server allows.
   * @param knownAuthKey the password's authKey, if it was derived already
   * @returns false when the hold period is not over
   */
  const continueRecovery = async (recovery: PendingRecovery, knownAuthKey?: Uint8Array): Promise<boolean> => {
    const { device, keyPair } = await getDeviceInfoWithKeyPair();
    let material = await getRecoveryMaterial(recovery.sessionId, device);

    if (material.status === "webauthn_required") {
      setStep("webauthn");
      const { ceremonyId, publicKeyOptions } = await beginAssertion(undefined, recovery.sessionId);
      const assertionResp = await startAuthentication({ optionsJSON: publicKeyOptions });
      await completeAssertion(ceremonyId, assertionResp);
      material = await getRecoveryMaterial(recovery.sessionId, device);
    }

    if (material.status === "pending") {
      const updated = { ...recovery, releaseAt: material.releaseEarliestAt ?? recovery.releaseAt };
      savePendingRecovery(updated);
      setPending(updated);
      setStep("input");
      return false;
    }
    if (material.status !== "ready") throw new Error(`Unexpected recovery status: ${material.status}`);
    if (!material.recoveryEnvelope || !material.replacementDeviceId || !material.deviceChallenge)
      throw new Error("Recovery material incomplete.");

    setStep("completing");
    const authKey = knownAuthKey ?? (await requestStepUpProof(recovery.email, password)).authKey;
    await finishRecovery(
      recovery, authKey, keyPair, material.recoveryEnvelope, material.replacementDeviceId, material.deviceChallenge,
    );
    return true;
  };

  const finishRecovery = async (
    recovery: PendingRecovery, authKey: Uint8Array, keyPair: CryptoKeyPair,
    envelope: Envelope, replacementDeviceId: string, deviceChallenge: DeviceChallenge,
  ) => {
    const recoveryUnlockKey = await deriveRecoveryUnlockKey(authKey);
    let vaultKey: Uint8Array;
    try {
      vaultKey = await aesGcmDecrypt(recoveryUnlockKey, fromBase64(envelope.ciphertext), fromBase64(envelope.nonce));
    } catch {
      throw new Error("The vault could not be decrypted. Check the password and try again.");
    }

    const codeSet = await generateRecoveryCodeSet();
    const devEnvelope = await packEcdhDeviceEnvelope(vaultKey, keyPair.publicKey);
    const newRecoveryEnvelope = await buildRecoveryEnvelope(authKey, vaultKey);

    const completeResult = await completeRecovery(
      recovery.sessionId, replacementDeviceId,
      { ciphertext: devEnvelope.ciphertext, nonce: devEnvelope.nonce, version: 1 },
      toRecoveryDto(newRecoveryEnvelope, codeSet),
      await computeDeviceProof(keyPair, deviceChallenge, "recovery", recovery.sessionId),
    );
    clearPendingRecovery(recovery.sessionId);

    loginStore({
      userId: completeResult.userId, email: recovery.email, deviceId: replacementDeviceId,
      deviceStatus: "approved", role: null,
      passwordResetRequired: completeResult.forcePasswordReset,
    });
    await rememberVaultKey(recovery.email, vaultKey);
    try {
      await saveDeviceKeyPair(replacementDeviceId, keyPair);
      setVaultKey(vaultKey);
      await openVaultUnlessResetForced(vaultKey);
    } catch {
      // The account is recovered and the old codes are gone, so the new ones must be shown whatever happens here.
      // The vault page asks to sign in when the vault isn't open.
    }

    setNewRecoveryCodes(codeSet.codes);
    setStep("done");
  };

  // Recovery codes display after completion
  if (step === "done" && newRecoveryCodes) {
    return (
      <div className="mx-auto max-w-sm px-4 py-12">
        <div className="space-y-6">
          <div className="text-center">
            <h1 className="text-2xl font-bold">Account Recovered</h1>
            <p className="text-muted-foreground mt-2 text-sm">
              Save your new recovery codes. The old codes are no longer valid.
            </p>
          </div>

          <div className="bg-muted rounded-lg p-4 font-mono text-sm sm:text-base">
            <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 sm:gap-2">
              {newRecoveryCodes.map((code, i) => (
                <div key={i} className="text-center">{code}</div>
              ))}
            </div>
          </div>

          <Button variant="secondary" className="w-full"
            onClick={async () => {
              await navigator.clipboard.writeText(newRecoveryCodes.join("\n"));
              setCopied(true);
              setTimeout(() => setCopied(false), 2000);
            }}>
            {copied ? "Copied!" : "Copy to clipboard"}
          </Button>

          <p className="text-destructive text-center text-xs font-medium">
            These codes will not be shown again.
          </p>

          <Button className="w-full" onClick={() => void navigate({ to: "/" })}>
            Go to Vault
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-sm px-4 py-12">
      <div className="mb-6 flex items-center gap-3">
        <Link to="/login" className="text-muted-foreground hover:text-foreground">
          <ArrowLeft className="h-5 w-5" />
        </Link>
        <h1 className="text-xl font-bold">Account Recovery</h1>
      </div>

      <form onSubmit={pending ? handleContinue : handleStart} className="space-y-4">
        {pending ? (
          <>
            <div className="bg-accent rounded-lg p-4 text-center">
              <p className="text-sm font-medium">Recovery Hold Period</p>
              <p className="text-muted-foreground mt-1 text-sm">
                For security, {pending.email} can be recovered after:
              </p>
              <p className="mt-2 font-mono text-sm font-bold">{new Date(pending.releaseAt).toLocaleString()}</p>
            </div>
            <p className="text-muted-foreground text-sm">
              You can close this page and come back to it in this browser. Elsewhere, enter the same recovery code
              again, so keep it until you are done.
            </p>
          </>
        ) : (
          <>
            <p className="text-muted-foreground text-sm">
              Enter your email, password, and one of your recovery codes to regain access.
            </p>
            <Input id="recovery-email" type="email" required label="Email" value={email}
              onChange={(e) => setEmail(e.target.value)} disabled={step !== "input"}
              placeholder="alice@example.com" autoComplete="email" />
          </>
        )}

        <Input id="recovery-password" type="password" required label="Password" value={password}
          onChange={(e) => setPassword(e.target.value)} disabled={step !== "input"} autoComplete="current-password" />
        {!pending && (
          <Input id="recovery-code" type="text" required label="Recovery Code" value={recoveryCode}
            onChange={(e) => setRecoveryCode(e.target.value)} disabled={step !== "input"}
            className="font-mono" placeholder="ABCD1234XY" />
        )}

        {error && <p className="text-destructive text-sm">{error}</p>}

        <Button type="submit" disabled={step !== "input"} className="w-full">
          {STEP_LABELS[step] ?? (pending ? "Continue Recovery" : "Recover Account")}
        </Button>
        {pending && (
          <Button type="button" variant="secondary" disabled={step !== "input"} className="w-full"
            onClick={() => { forgetPending(pending); setError(null); }}>
            Use a recovery code instead
          </Button>
        )}
      </form>
    </div>
  );
}
