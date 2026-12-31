# PsTotp — Recovery

This document is for end users who can't reach their vault: lost
password, or lost every device. PsTotp offers two different paths, and
they have different prerequisites:

- **Password reset** replaces a forgotten password. It works only in a
  browser where you have signed in before.
- **Account recovery** gets you in when you have no signed-in device
  left. It needs a recovery code **and your current password**.

So if you have forgotten your password and have no such browser, neither
path works. Read the first section to pick the right flow, then follow
the matching walkthrough.

> **Admin-facing recovery-session handling** — how an admin cancels a
> stuck session, what to look for in the audit log, when to intervene —
> lives in [`docs/ADMIN.md`](ADMIN.md). This file is for the end user
> running the flow.

## Which flow do I want?

| Your situation | What you want | Why |
| --- | --- | --- |
| "I know my password and want a different one" | **Change Password** | Done in the app or on the web, while signed in. |
| "I forgot my password, and I have a browser I've signed in with before" | **Password reset** | That browser holds a key that opens your vault. |
| "I lost every device, but I know my password and kept a recovery code" | **Account recovery** | There's a 24-hour hold period by design. |
| "I forgot my password and have no browser I signed in with before" | **Unrecoverable**, also with recovery codes | A recovery code doesn't replace the password. See *Worst case*. |
| "I lost every device and my recovery codes" | **Unrecoverable** | By design. There is no admin escape hatch. See *Worst case*. |

## What recovery codes are

When you register, the client generates **eight one-time recovery
codes** and shows them to you exactly once. (The Android app keeps
them, encrypted, and shows them again after an unlock until you tap
**I've Saved My Codes**.) They look like this:

```
XP3Q7MRKD9
KJ8N2FHTZQ
R4CB6PMWVY
…
```

- 10 characters each, drawn from a 32-character alphabet that
  deliberately excludes I, O, 0, and 1 so there's no ambiguity when
  you read them back off a sticky note.
- Each starts one recovery. **Keep the one you used until that recovery
  is finished**: until then the same code (with your password) is what
  continues it, and a different one is refused. Keep it secret too:
  someone who has both the code and your password could take over the
  recovery, without waiting if the hold has already passed, unless you
  have a passkey. After that it's burnt; if the recovery expired or was
  cancelled, start again with a fresh one.
- Stored on the server only as **Argon2id hashes**. The server never
  holds the plaintext.
- Regenerable at any time from **Settings → Account → Recovery Codes** (in the
  Android app, **Recovery Codes** in the settings) on any signed-in device. New codes invalidate all previous ones in one
  atomic operation — you can't have "half" old and "half" new.

**Where to keep them.** Not on a device that uses PsTotp. Common good
answers: a printout in a drawer; a password-manager that isn't used
for your authenticator (another reason PsTotp isn't a password
manager); a safety deposit box for high-stakes accounts. If you're
keeping the PDF / screenshot on the same phone that runs PsTotp,
you're not actually protected against the scenario these codes are
supposed to cover.

## Password reset

### Change the password while signed in

This needs your current password, so it is not for a forgotten one.

1. Go to **Settings → Account → Change Password** (in the Android app,
   **Change Password**).
2. Enter the current password, new password, confirm new password.
3. Done. This device stays signed in. Others have to sign in again with
   the new password.

Under the hood: the client re-wraps the vault key with a key derived
from the new password, and the server replaces the password verifier. No
admin involvement. No email round-trip.

### From the sign-in screen (Forgot password)

Web only, and only in a browser where you have signed in before.

1. On the sign-in page click **Forgot password?**.
2. Enter your email address. The server mails you a 6-digit code
   (valid 15 minutes; rate-limited).
3. Enter the code.
4. Enter a new password. The browser opens your vault with the key it
   kept and wraps it for the new password.

Prerequisites for this flow to finish:

- **Email delivery has to work.** On a production deployment, the
  admin configures SMTP. Without SMTP, whoever runs the server gets the
  code with `--show-reset-code EMAIL` (see `docs/ADMIN.md` →
  *Password reset without email*). Only a server that listens on
  loopback alone shows the code on the page, to a browser on the same
  machine.
- **The browser must still hold its device key.** In another browser,
  or after clearing site data, the page says that it doesn't have your
  device key. No other device can do this step for you.
- **The browser checks the key it gets from the server.** It compares it with
  the key your password opened there before, and stops if they differ. If you
  haven't signed in there with your password since the update that added this
  check, it can't compare, and the page warns you. Continue only if you trust
  the server.

Your recovery codes keep working after a reset, together with the new
password. Resets made with versions before this was fixed broke them:
the web app then shows a notice after you sign in. Regenerate the codes
under **Settings → Account** to repair it, on a device or browser where
you can still open the vault. Until then, account recovery refuses to
start and uses no code, and one that is already waiting can't be
finished. The old password doesn't help: without such a device, the
vault is lost unless the server's operator has a backup from before the
reset.

The Android app shows the same warning as a banner on the vault screen.
It appears after your next sign-in on the phone, and tapping it opens
the recovery codes screen, where you can make new ones. If you make new
codes somewhere else, the banner stays until the phone signs in again.

## Recovery codes (last-device recovery)

This is the flow for the day every signed-in device is gone and you have
your password and one of those eight codes.

### What will happen

1. **Start.** Enter your email, password and one recovery code.
2. **Pass the passkey check, if applicable.** If you have any passkeys
   registered, the server requires one before it releases anything. This
   prevents a stolen password and code from being enough.
3. **Wait out the hold period.** Default is 24 hours. The server
   refuses to release vault material until that window expires. This
   exists so that if you're not the one running the flow, you
   have time to notice and have an admin cancel it.
4. **Come back and complete.** You have 48 hours after the hold ends.
   Enter your password again; the server registers the device you're on.
5. **Save your new recovery codes.** The server replaces all eight as
   part of completion. Write them down.

Recovery does not change your password. To change it, do so after you
are back in.

### Running it

1. On the web sign-in page, click **Recover account** (or go to
   `https://<your-host>/recovery`). In the Android app, tap **Lost
   access? Recover account** on the screen where you connect to the
   server.
2. Enter your email address, password and one recovery code, then click
   **Recover Account**.
3. If you have passkeys, you're asked for one now. A roaming
   authenticator such as a YubiKey works; so does a platform
   authenticator you registered and still have.
4. The page shows **Recovery Hold Period** and the time after which your
   account can be recovered. Write that time down.
5. **Close the page and wait.** The same browser, or the Android app,
   remembers the recovery.
6. Once the hold passes, come back, enter your password and continue. In
   another browser, or if the browser data was cleared, enter the email,
   password and **the same recovery code** again: it continues the
   recovery that is already running, without restarting the hold. If you
   have passkeys, you'll be asked for one again, and the first browser
   has to do the same if you go back to it.
7. On completion you'll see **eight new recovery codes.** Write them
   down immediately. All the old ones stop working.

### Rate limits

Three wrong recovery codes for one email within an hour, or five wrong
passwords for one email from one address within 15 minutes, and the server answers
HTTP 429 until the time has passed. Registration and password reset also
limit starts per client address (see `docs/ADMIN.md` → *Rate limits*).

### "It's been 24 hours and still pending"

Double-check the release timestamp the server gave you at step 3 — if
the admin has configured a longer `Recovery:HoldPeriodHours`, the
wait is longer than 24h. If you're past the release timestamp and the
server still reports pending, contact the admin; the audit log will
show whether your session was cancelled.

### If you started the flow by mistake

The session is not self-cancelling, and while it runs the server refuses
to start another one with a different code. Either:

- Wait for it to expire on its own.
- Ask the admin to cancel it from the Admin UI.

The session doesn't compromise anything just by existing — it only
releases material after the hold passes, and only to a caller who
finishes all steps. But if you know someone else started it, cancel
it anyway and investigate.

## WebAuthn step-up

If you had passkeys registered before losing your devices, the server
requires a passkey assertion before it releases anything. This
matters when:

- You used a **roaming authenticator** (YubiKey, cross-device passkey
  from a password manager) — you still have it, even though you lost
  the phone / laptop, so step-up works.
- You used **platform passkeys** bound to specific devices that you
  no longer have — step-up can't clear, and recovery is effectively
  unreachable.

The step-up requirement is a safety feature: a recovery code alone
isn't enough to release vault material when you opted into the
stronger authenticator. If you originally registered a roaming
authenticator, keep it with your recovery codes; the two together
are the recovery kit.

## Post-recovery checklist

After a successful recovery, do this in order:

1. **Write down the new recovery codes.** All eight. Don't skip
   because you're relieved.
2. **Revoke the lost devices.** Go to **Settings → Devices** and
   click through to revoke any entries that correspond to devices you
   no longer have. This doesn't affect your vault — it just tells the
   server the listed devices should no longer be allowed to sync even
   if they turn up later.
3. **Decide about passkeys.** Any passkeys on lost devices should be
   revoked under **Settings → Account → Passkeys & Security Keys**. If the passkey was on a
   roaming authenticator you still hold, it's still valid and worth
   keeping.
4. **Check the audit log.** **Settings → Audit** shows the
   **Recovery Code Redeemed** and **Recovery Completed** events for the
   flow you just finished. Confirm they match what you did.

## Worst case: nothing left that opens the vault

This applies if you have lost your devices and your recovery codes, or
if you have forgotten your password and have no browser you signed in
with before, with or without codes.

**First check your phone.** If the Android app still unlocks with your
fingerprint or face, unlock it and export your accounts from the
settings. That needs no password.

Otherwise there's no way out. This is not a limitation we can paper over — the
server stores only ciphertext, and opening it takes your password or a
device that was signed in. A recovery code only gets the server to hand
over the data that your password opens. Without either, the vault's
contents are lost.

No admin can help. Any backdoor would be a zero-knowledge violation
and would make PsTotp pointless.

Practical advice: when you **re-create your vault from scratch**, plan
around not hitting this again.

- Register at least two devices and keep both signed in.
- Put your recovery codes somewhere that isn't any of your PsTotp
  devices.
- If your threat model justifies it, register a roaming hardware
  authenticator (YubiKey) — it's the most survivable form factor.

## See also

- [`docs/ADMIN.md`](ADMIN.md) — admin-facing handling of recovery
  sessions (canceling, audit-trail interpretation).
- [`docs/TROUBLESHOOTING.md`](TROUBLESHOOTING.md) — symptom lookup for
  "recovery code rejected", "session expired mid-flow".
- [`SECURITY.md`](../SECURITY.md) — threat model and why the worst
  case exists.
