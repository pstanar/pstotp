# Threat Model

## Assets

| Asset | Location | Sensitivity |
|---|---|---|
| TOTP secrets (plaintext) | Client memory only, while unlocked | Critical — grants access to user's 2FA-protected accounts |
| VaultKey | Client memory only, while unlocked | Critical — decrypts all vault entries |
| Password | Client memory only, during auth | High — derives verifier, envelope key and recovery unlock key |
| Encrypted vault entries | Server DB, Android local DB | Medium — ciphertext without key is inert |
| Wrapped vault key envelopes | Server DB; Android local DB (password, biometric) | Medium — ciphertext, requires device key, password or biometric key to unwrap |
| Password verifier | Server DB | Medium — answers the login challenge in place of the password, but cannot decrypt vault |
| Recovery codes | User's offline storage (printed) | High — authorize emergency recovery flow |
| Device private keys | Web: non-extractable key in IndexedDB. Android: app storage, encrypted with an Android Keystore key | High — unwraps device-specific vault key envelope |
| Refresh tokens | Client; server DB holds hashes | Medium — grants session continuity |

## Threat scenarios

### T1: Stolen password

**Attacker has:** the user's password (phishing, credential stuffing, keylogger).

**What they can do:**
- Pass the password step of sign-in, which registers their device as pending
- Open a password envelope they have obtained. The server hands envelopes at sign-in only to approved devices
- With one of the recovery codes as well: run account recovery (see T4)

**What they cannot do (without device approval or a recovery code):**
- Complete new-device registration — requires approval from an existing trusted device
- Access the vault from a new device without the approval step

**Mitigations:**
- New-device approval requires an existing trusted device to authorize, and the code that the new device shows
- A device is recognised by proof that it holds its private key, at every sign-in, password reset and recovery. Its public
  key isn't secret and is not enough
- The web client keeps neither the password nor the vault key between sessions
- Audit events for successful and failed sign-ins, and for device approval, rejection and revocation
- Rate limiting of failed logins (5 per 15 minutes per email, counted in memory)
- A pending device appears in the device list. No notification is sent

**Residual risk:** If the attacker also controls an approved device (see T2), password knowledge grants full access. Password change + device revocation is the response.

---

### T2: Stolen unlocked device

**Attacker has:** physical access to a device where the vault is currently unlocked in memory.

**What they can do:**
- Read all decrypted TOTP codes currently displayed
- Copy TOTP secrets from memory if they can attach a debugger
- Use the active session to sync, export, or modify vault entries
- Approve new devices from this trusted device

**What they cannot do:**
- Open a locked vault without the password, a passkey or, on Android, an enrolled biometric
- Change the password or regenerate recovery codes without the current password

**Mitigations:**
- Auto-lock, default 5 minutes; the choices are 1, 5 or 15 minutes, 1 hour and never. The web client counts time without
  input, Android counts time in the background and locks on return
- The vault is locked after an app restart or page reload
- Explicit lock action
- Android: `FLAG_SECURE` to prevent app-switcher preview of codes
- Password proof required again for password change and recovery code regeneration. Approving a device asks for the new
  device's code, not for the password
- Device revocation from another trusted device

**Residual risk:** Anything visible on screen at the moment of theft is compromised. Auto-lock limits the window.

---

### T3: Stolen encrypted server database

**Attacker has:** full copy of the database contents.

**What they get:**
- Encrypted vault entry blobs (`entry_payload`) — ciphertext only
- Wrapped vault key envelopes — ciphertext only
- Password verifiers (derived from the Argon2id output of the password)
- Recovery code hashes (Argon2id)
- Email addresses and hashes of refresh tokens
- Device metadata (names, platforms, timestamps)
- Audit event history, including IP addresses
- WebAuthn credential public keys

**What they can do:**
- Attempt offline brute-force against password verifiers (Argon2id with m=64MB makes this expensive)
- Open the vault of a user whose password they guess that way: the password also opens the password envelope
- Answer the login challenge with a verifier, without knowing the password: the verifier is the key of the login proof.
  A session with access to the account's data still needs an approved device and its private key
- Correlate device metadata and audit trails

**What they cannot do:**
- Decrypt any vault entries (VaultKey never stored on server)
- Derive VaultKey from password verifier (verifier and envelope key use different HKDF contexts)
- Use WebAuthn public keys to sign challenges (private keys are on devices)
- Use recovery code hashes to recover the vault (hashes are one-way, and a recovery code does not decrypt anything: the
  recovery envelope opens with a key derived from the password)

**Mitigations:**
- Argon2id with aggressive parameters (m=64MB, t=3, p=4) for password verifier
- Separate HKDF derivation paths for auth verifier vs. envelope key — the verifier itself does not yield the envelope key, only the password does
- All vault content encrypted client-side before upload
- Recovery codes stored as slow hashes only
- Up to the operator: encryption at rest, patching and access control on the database host

**Residual risk:** A weak password can be guessed offline, and opens the vault. Device metadata and audit trails are visible in plaintext. Issuer and account names are encrypted inside vault entry payloads, so no TOTP account metadata leaks.

---

### T4: Malicious email/account recovery attempt

**Attacker has:** access to the user's email inbox (compromised email account).

**What they can do:**
- Start a password reset and receive its verification code

**What they cannot do:**
- Decrypt the vault — email is never sufficient to release vault recovery material
- Recover the account — recovery does not use email. It requires the password, a recovery code (offline artifact) and, if
  the account has passkeys, a passkey
- Bypass the recovery hold period (24 hours by default, `Recovery:HoldPeriodHours`)
- Approve a new device — requires an existing approved device, not email
- Reset the password from a device of their own — a reset is completed only on an approved device, which proves its key

**Mitigations:**
- Email only carries verification codes (registration and password reset), never an authorization factor for vault access
- Recovery hold period, during which an administrator or a signed-in approved device (through the API) can cancel
- Recovery attempts on an account are audited. No notification is sent
- Rate limiting on recovery: 3 wrong codes per hour per email, 5 wrong passwords per 15 minutes per email and address

**Residual risk:** A recovery started by someone who has the password and a recovery code goes through after the hold unless
it is noticed and cancelled. An attacker with only email access cannot act on vault contents.

---

### T5: Replay or tampering during sync

**Attacker has:** ability to intercept or modify network traffic (MITM position).

**What they can do (without TLS bypass):**
- Nothing, when the clients reach the server over HTTPS

**What they can do (with TLS bypass, e.g., compromised CA):**
- Replay captured API requests
- Modify encrypted payloads in transit
- Intercept JWT tokens and impersonate sessions
- Attempt to downgrade or swap vault entries

**Mitigations:**
- HTTPS in production, set up by the operator (usually at a reverse proxy). The server also listens on plain HTTP, which
  is meant for loopback or a private network. The Android app refuses plain HTTP except to local development addresses
- AEAD encryption on vault entries — tampered ciphertext fails authentication tag verification on the client
- Optimistic concurrency via `entryVersion` — stale or replayed updates of an entry are rejected by the server
- Access tokens expire after 15 minutes, refresh tokens after 30 days
- Refresh token rotation: previous token revoked on each refresh
- Revoking a device ends its session
- Challenge-response login flow with server-issued nonce — replay of `clientProof` fails because nonce is single-use
- HSTS header outside development, to prevent protocol downgrade

**Residual risk:** A full MITM with TLS bypass can answer the clients as the server would, so T6 applies, including changed
web code. With unchanged clients, vault contents stay encrypted. Stolen tokens work until they expire or are revoked.

### T6: Compromised server

**Attacker has:** control of the server or its database, and can answer the clients as they like.

**What they can do:**
- Read what T3 exposes and guess passwords offline as there. They can also send weaker key derivation settings at the next
  sign-in, down to the minimum that the clients accept (32 MB, 2 iterations), which makes guessing cheaper
- Delete or withhold data, and refuse service
- Serve changed web code. That code runs with everything the user types and opens, so nothing below protects a browser
  that loads it. The Android app doesn't load code from the server

**What they cannot do (with unchanged clients):**
- Have the vault key sealed to a key of their own when a device is approved: the approving client compares the code that
  the user reads from the new device with the key it is about to use
- Have a client adopt a vault key of their choice through a device envelope, which anyone who knows the device's public key
  can make: the clients keep a hash of the key that the password opened, and otherwise ask for the password

**Mitigations:**
- The approval code is slow to compute and depends only on the new device's key and on the email typed on each device, never
  on a value from the server
- After a password sign-in, the vault key is taken from the password envelope only

**Residual risk:**
- Malicious web code, as above
- A password reset in a browser that has no hash yet (no password sign-in there since the update that introduced it) can't
  check the key. The page warns, and the user decides whether to trust the server. If the server planted a key of its own
  there, the new password envelope holds that key. The user's other devices accept it at their next password sign-in,
  and what is encrypted with it from then on can be read by the server
- A weak password, as in T3
- A user who approves a device with a code that didn't come from the device itself

---

## Summary matrix

| Threat | Vault secrets exposed? | Requires additional factor? | Primary defense |
|---|---|---|---|
| T1: Stolen password | No (without device approval) | Device approval | Approval code, device key proof |
| T2: Stolen unlocked device | Yes (while unlocked) | Physical access | Auto-lock, device revocation |
| T3: Stolen server DB | No (unless the password is guessed) | N/A | Client-side encryption, separated key derivation |
| T4: Malicious recovery | No | Recovery code + password | Hold period; email is not a recovery factor |
| T5: Replay/tampering | No | TLS bypass | HTTPS, AEAD, nonce-based challenge |
| T6: Compromised server | No (except for the residual risks above) | Code read from the new device | Client-side encryption, approval code, known vault key |
