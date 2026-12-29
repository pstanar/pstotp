import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { computeApprovalCode, formatApprovalCode } from "@/lib/approval-code";
import type { DeviceDto } from "@/types/api-types";

/**
 * Shows the code that approves this browser.
 *
 * @param email what the user typed; empty after a passkey sign-in without an email. See computeApprovalCode.
 */
export function PendingApproval({ email, device }: { email: string; device: DeviceDto }) {
  const [enteredEmail, setEnteredEmail] = useState("");
  const [codeEmail, setCodeEmail] = useState(email.trim());
  const [code, setCode] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!codeEmail || failed) return;
    let ignore = false;
    computeApprovalCode(codeEmail, device.devicePublicKey)
      .then((result) => { if (!ignore) setCode(formatApprovalCode(result)); })
      .catch(() => { if (!ignore) setFailed(true); });
    return () => { ignore = true; };
  }, [codeEmail, device.devicePublicKey, failed]);

  return (
    <div className="mb-4 space-y-3 rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm" role="status">
      <p className="font-semibold">This device needs approval</p>
      {failed ? (
        <>
          <p className="text-destructive">The code couldn&apos;t be computed.</p>
          <Button type="button" size="sm" onClick={() => setFailed(false)}>Try Again</Button>
        </>
      ) : codeEmail ? (
        <>
          <p>
            On a device you already use, open Settings &gt; Devices, choose &ldquo;{device.deviceName}&rdquo; and enter
            this code:
          </p>
          <p className="text-center font-mono text-2xl font-bold tracking-wider">{code ?? "..."}</p>
          <p>Then sign in here again.</p>
        </>
      ) : (
        <form onSubmit={(e) => { e.preventDefault(); setCodeEmail(enteredEmail.trim()); }} className="space-y-3">
          <Input id="approval-email" type="email" required label="Your account's email" value={enteredEmail}
            onChange={(e) => setEnteredEmail(e.target.value)} autoComplete="email" />
          <Button type="submit" size="sm">Show Code</Button>
        </form>
      )}
    </div>
  );
}
