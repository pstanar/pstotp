# PsTotp — API Guide

This document is the **narrative reference** for the PsTotp HTTP API —
how the flows fit together, what order callers invoke things in, and
what the zero-knowledge boundary means for your requests. The
request schemas live in [`docs/openapi.json`](openapi.json)
(generated from the server's endpoint metadata); it doesn't describe
response bodies. Drop that file into
[Redoc](https://redocly.github.io/redoc/), or use the Scalar UI served
at `/scalar/v1` on a Development instance, for an interactive explorer.

If you're writing a client (CLI, alt mobile app, integration script),
read this first, then generate request types off the OpenAPI schema.

## Orientation

- **Base URL**: whatever host you deploy to (e.g. `https://totp.example.com`).
- **Reverse-proxy prefix**: every endpoint path in this doc is relative
  to the deployment's base path. If PsTotp is mounted under `/totp`,
  read `/api/vault` as `/totp/api/vault`.
- **API prefix**: the API lives under `/api/…`. Outside it there is
  `/.well-known/assetlinks.json` (for Android passkeys).
- **JSON**: property names are camelCase, and `null` properties are
  left out of responses. Binary values are base64.
- **OpenAPI**: `GET /openapi/v1.json` and `GET /scalar/v1`, both in
  Development only.
- **Health**: `GET /api/health` → `{ "status": "healthy" }`. Public,
  unauthenticated, useful for liveness probes. It does not touch the database.
- **Readiness**: `GET /api/health/ready` → `200 { "status": "ready" }`
  when the database is reachable and no migration is pending, otherwise
  `503 { "status": "unavailable" }`. Public, unauthenticated.

## Authentication model

**Two transport styles, one token format.** Clients present a JWT
access token on every authenticated request. How the token is carried
is negotiated at login:

- **Web (`clientType: "web"`)** → httpOnly `__Host-access_token` and
  `__Host-refresh_token` cookies. The server sets them on login; the
  browser sends them automatically. Clients include
  `credentials: "include"` on `fetch`.
- **Mobile (`clientType: "android"` / `"ios"`)** → `accessToken` and
  `refreshToken` are returned in the JSON body. Clients store them
  (on Android via `EncryptedSharedPreferences`) and send
  `Authorization: Bearer <access-token>` on subsequent requests.

Every endpoint that needs a sign-in also checks that the account isn't
disabled and that the calling device is approved. While an admin's forced
password reset is pending, only the password change is allowed. Cookie
requests other than `GET`, `HEAD` and `OPTIONS` must come from an
allowed origin.

### Register

```
POST /api/auth/register/begin          { email }
                                       → { registrationSessionId, emailVerificationRequired, verificationCode? }
POST /api/auth/register/verify-email   { registrationSessionId, verificationCode }
POST /api/auth/register                { registrationSessionId, email, passwordVerifier: { verifier, kdf },
                                         passwordEnvelope, device, deviceEnvelope, recovery }
                                       → { userId, deviceId, accessToken?, refreshToken? }
```

`verificationCode` is returned when the server has no SMTP. Both `begin` and `register` answer
403 when an admin has turned registration off.

An envelope is `{ ciphertext, nonce, version }`. `recovery` is
`{ recoveryEnvelopeCiphertext, recoveryEnvelopeNonce, recoveryEnvelopeVersion,
recoveryCodeHashes, recoveryCodeSalt }`. Registration stores the
password, device and recovery envelopes and approves the first device,
so the user is usable immediately after.

Registration does not grant any role. Admin status comes from the
`Admins` config array (list of emails); the server stamps the role into
`user.Role` on every successful sign-in. To bootstrap an admin, add your
email to `Admins` and sign in — order doesn't matter, you can register
first and edit the config after. See `docs/ADMIN.md` → *Becoming an
admin* for the full story.

### Keys and envelopes

The client derives everything from the password; the server only stores
the results. HKDF here is HKDF-SHA256 with an empty salt and 32 bytes of
output.

```
authKey  = Argon2id(password, kdf.salt, kdf parameters, 32 bytes)
verifier = HKDF(authKey, info = "auth-verifier-v1")                sent to the server
password envelope = AES-GCM(HKDF(authKey, "vault-password-envelope-v1"), vault key)
recovery envelope = AES-GCM(HKDF(authKey, "totp-vault-recovery-unlock-v1"), vault key)
```

Nonces are 12 bytes, and `ciphertext` includes the GCM tag. The server
accepts `argon2id` only, with 32–256 MB, 2–10 iterations, parallelism
1–16 and a salt of 16–64 bytes.

### Login (two-phase challenge-response)

Raw passwords never leave the client. Login is a HMAC-over-server-nonce
proof.

```
POST /api/auth/login                   request:  { email, device: { deviceName, platform, clientType, devicePublicKey } }
                                       response: { loginSessionId, challenge: { nonce, kdf: { algorithm, memoryMb, iterations, parallelism, salt } }, deviceChallenge }

POST /api/auth/login/complete          request:  { loginSessionId, clientProof, deviceProof }
                                       response: { userId, accessToken?, refreshToken?, device: { deviceId, status, persistentKeyAllowed },
                                                   envelopes?, approvalRequestId?, role?, forcePasswordReset }
```

The client derives the password verifier as above and computes
`clientProof` = HMAC-SHA256(key = verifier, message = nonce || session
ID), with the session ID as its 16 bytes in .NET's `Guid.ToByteArray()`
order. The server computes the same HMAC from its stored verifier and
compares. The login session lasts 5 minutes. An unknown email gets a
challenge too.

**Complete's response depends on the device's state.** Tokens are issued
either way (cookies for web, body fields for mobile).

- **Device approved** → an `envelopes` block with the password-wrapped
  vault key (`password`) and, if the device has one, the device-wrapped
  vault key (`device`). After a password login, use only the
  password-wrapped one. `recoveryOutdated: true` in the block means
  recovery would fail until the user regenerates the recovery codes or
  changes the password; tell them.
- **Device pending approval** → no `envelopes`, and an
  `approvalRequestId`. The client shows this device's approval code (see
  below) and signs in again later. Until an approved device of the same
  account approves it, every endpoint that needs a sign-in answers 403.

### Approving a device

`POST /api/devices/{deviceId}/approve` takes the `approvalRequestId`, the vault key sealed to the new device's public
key (`deviceEnvelope`), and `approvalAuth: { "type": "code" }`. The type states that the user entered the code that the
new device shows, and that it matched. The server can't check this: the code protects against a server that sends
another key than the new device's. Any other type is answered with 400 "Update the app to approve devices."

```
GET  /api/devices                        → { devices: [...] }, with devicePublicKey for pending ones
POST /api/devices/{deviceId}/approve     { approvalRequestId, approvalAuth, deviceEnvelope }
POST /api/devices/{deviceId}/reject      a pending device
POST /api/devices/{deviceId}/revoke      an approved device
PUT  /api/devices/self/envelope          { ciphertext, nonce, version }, replaces the caller's device envelope
```

Both devices compute the code themselves:

1. `salt` = the first 16 bytes of SHA-256(`"device-approval-code-v1"` || 0x00 || email), with the email trimmed, in
   lower case, as UTF-8.
2. `hash` = Argon2id(password = the new device's public key in standard base64, `salt`, 64 MB, 3 iterations,
   parallelism 4, 32 bytes).
3. The code is the first 40 bits of `hash` in Crockford's base32: 8 characters, shown as `7K3F-Q2MX`. When reading what
   the user entered, ignore case, spaces and dashes, and read O as 0, and I and L as 1.

The email must be the one the user typed on that device, never one from the server. The approving device computes the
code from the key in `GET /api/devices` and must seal the vault key to that same key. It refuses a device whose name
contains the code: whoever makes the request chooses the name. Test vectors are in
`client/web/src/tests/vectors/device-identity-vectors.json`.

### Proof of the device key

A device's P-256 public key is its identity, and it isn't secret. Password sign-in, passkey sign-in, password reset
and recovery therefore also require proof that the client holds the private key:

| Flow | `deviceChallenge` comes from | `deviceProof` goes to | Purpose | Session ID |
|---|---|---|---|---|
| Password sign-in | `auth/login` | `auth/login/complete` | `login` | `loginSessionId` |
| Passkey sign-in | `webauthn/assert/begin` | `webauthn/assert/complete` | `passkey` | `ceremonyId` |
| Password reset | `auth/password/reset/begin` | `auth/password/reset/verify` | `password-reset` | `resetSessionId` |
| Recovery | `recovery/session/{id}/material`, once `ready` | `recovery/session/{id}/complete` | `recovery` | the session's ID |

`deviceChallenge` is `{ version: 1, publicKey }` with a P-256 public key made for that session. `deviceProof` is
`{ version: 1, proof }`, in base64:

```
key   = HKDF-SHA256(ECDH(device private key, challenge public key), salt = empty, info = "device-proof-v1", 32 bytes)
proof = HMAC-SHA256(key, purpose || 0x00 || session ID || challenge public key || device public key)
```

The purpose is ASCII. The session ID is its 16 bytes in .NET's `Guid.ToByteArray()` order, as in the password proof.
Both public keys are 65-byte uncompressed points. `client/web/src/tests/vectors/device-identity-vectors.json` has test
vectors.

A sign-in or recovery without `deviceProof` gets a 400 that asks to update the app, and one with a wrong proof a 403. In a
password reset, `verify` still accepts the code but returns no `deviceEnvelope`, and `complete` answers 400.

Access tokens from a server without these proofs get a 401 after the upgrade. Refresh as usual.

### Token refresh and logout

```
POST /api/auth/refresh                 rotate access token + refresh token
POST /api/auth/logout                  clear cookies / invalidate refresh token
```

Both take `{ refreshToken }` in the body from mobile clients; web
clients send `{}` and the cookie. An access token lasts 15 minutes, a
refresh token 30 days. Web clients get a 401 and silently refresh once
before surfacing an error — see **Handle a 401 mid-session**.

### Passkeys (WebAuthn)

Passkeys are supported on web and Android. One endpoint pair covers both
sign-in and the passkey step of a recovery:

```
POST /api/webauthn/assert/begin        { email } or { recoverySessionId }
                                       → { ceremonyId, publicKeyOptions, deviceChallenge? }
POST /api/webauthn/assert/complete     { ceremonyId, assertionResponse, device?, deviceProof? }
```

A sign-in sends `device` and `deviceProof`, and gets the same response
as `login/complete`. The passkey step of a recovery needs neither and
gets `{ success: true }`.

Enrolling and managing credentials needs a sign-in:

```
POST /api/webauthn/register/begin      → { ceremonyId, publicKeyOptions }
POST /api/webauthn/register/complete   { ceremonyId, friendlyName, attestationResponse }
GET  /api/webauthn/credentials
PUT  /api/webauthn/credentials/{id}/rename   { friendlyName }
POST /api/webauthn/credentials/{id}/revoke
```

### Password reset and recovery

Two distinct flows, often confused:

- **Password reset** (user forgot the password but has a browser that
  was signed in before). Email-based verification, one-time code, then
  that browser rewraps the vault key for the new password.
- **Recovery** (user has lost all devices but knows the password).
  Redeems a one-time recovery code with a password proof, optionally does a WebAuthn step-up, then after a
  configurable **release hold window** receives the recovery envelope
  that can unwrap the vault key. The hold is defence-in-depth against
  stolen recovery codes.

```
Password reset:
  POST /api/auth/password/reset/begin      { email, device }
                                           → { resetSessionId, codeSent, verificationCode?, deviceChallenge }
  POST /api/auth/password/reset/verify     { resetSessionId, verificationCode, deviceProof }
                                           → { verified, kdf?, deviceEnvelope? }
  POST /api/auth/password/reset/complete   { resetSessionId, newVerifier, newPasswordEnvelope, newRecoveryEnvelope }
                                           → same shape as login/complete, without envelopes

  A reset can only be completed on the device named in `begin`, which must be an approved device of the account.

  `begin` answers codeSent=false when the server has no SMTP. The code then comes from the server's
  operator (--show-reset-code); verificationCode is returned only to a local user of a loopback-only server.

Recovery:
  POST /api/recovery/codes/redeem          { email, recoveryCode, verifierProof: { loginSessionId, clientProof } }
                                           → { recoverySessionId, requiresWebAuthn, releaseEarliestAt }
  POST /api/recovery/session/{id}/material { replacementDevice }
                                           → { status, recoveryEnvelope?, replacementDeviceId?, releaseEarliestAt?,
                                               deviceChallenge? }
  POST /api/recovery/session/{id}/complete { replacementDeviceId, deviceEnvelope, rotatedRecovery, deviceProof }
                                           → { userId, accessToken?, refreshToken?, forcePasswordReset }

  `status` is "webauthn_required", "pending" (the hold hasn't elapsed) or "ready". The hold is
  Recovery:HoldPeriodHours (default 24), and the session expires 48 hours after it ends. `complete`
  rotates the recovery codes and installs the new device envelope.

  While a recovery is active, `redeem` with the code that started it resumes it: the answer has a new
  recoverySessionId with the same release time, the earlier ID stops working, and a passkey step-up has to be
  repeated. A different unused code gets a 409 and is not spent.

  When the recovery envelope is outdated (see `recoveryOutdated` above), `redeem` answers 409 to anyone who proves the
  password, and spends no code. `material` answers 409 too, and works again once the envelope is renewed.

  `material` also answers 409 to a device other than the one that first got it. Redeem the code again to continue there.
```

See `docs/RECOVERY.md` for the operator-facing view.

### Signed-in password and recovery changes

```
POST /api/account/password/change        { currentProof, newVerifier, newPasswordEnvelope, newRecoveryEnvelope }
                                         → { accessToken?, refreshToken? }
POST /api/recovery/codes/regenerate      { rotatedRecovery, currentProof } → { rotatedAt }
POST /api/recovery/session/{id}/cancel   cancel a recovery of your own account
```

`currentProof` is `{ loginSessionId, clientProof }`: get a challenge from
`auth/login` and compute the proof from the current password, without
calling `login/complete`. Each challenge is good for one attempt; a
wrong proof gets a 401. `newRecoveryEnvelope` is required, because the
recovery envelope is wrapped under a key derived from the password. A
password change revokes the account's refresh tokens and returns new
ones for the caller.

## Vault sync

The vault is the server's reason to exist. Every entry is AES-GCM
ciphertext keyed to the user's vault key — the server stores
`entryPayload` opaquely and never sees issuer, account, or secret.

```
GET    /api/vault                       → { entries: [...], serverTime }
PUT    /api/vault/{entryId}             upsert with optimistic concurrency
DELETE /api/vault/{entryId}             soft-delete (tombstone with deletedAt)
POST   /api/vault/reorder               batch sort-order update: { entryIds: [...] }
```

### Entry shape on the wire

```json
{
  "id": "uuid",
  "entryPayload": "<base64 ciphertext>",
  "entryVersion": 7,
  "updatedAt": "2026-04-22T12:34:56Z",
  "sortOrder": 3
}
```

`deletedAt` appears on deleted entries. Only opaque fields. If you think you need to add a plaintext field
here — `issuer`, `lastUsed`, anything — stop and re-read
`docs/architecture/threat-model.md`. Per-user metadata that the server
does see (device list, audit events, sort order, recovery timers)
lives elsewhere and is deliberately scoped to things the server
operates on.

### Optimistic concurrency on upsert

`PUT /api/vault/{entryId}` takes `{ entryPayload, entryVersion }` and
answers `{ id, entryVersion, updatedAt }`. A new entry is stored as
version 1 at the end of the list; `reorder` changes the order. For an
existing entry, `entryVersion` is the version the client believes it's
updating. If the server's stored version doesn't match, you get a 409:

```
409 Conflict
{ "error": "Version conflict", "currentVersion": 9 }
```

Last-write-wins per project policy: clients refetch the entry, merge
their local change onto the server's state, and PUT again with the
new version. The `currentVersion` field tells you what to refetch
against. `entryVersion` is an EF concurrency token, so of two writers
that both passed the in-memory check, one still gets the 409.

A deletion is final: a `PUT` to a deleted entry is a 409 whatever
version it carries. If the refetched entry has a `deletedAt`, take over
the deletion instead of trying again. `DELETE` has no version and wins
over a simultaneous edit.

`DELETE` and reorder can return a 409 without a `currentVersion` when
other requests keep changing the same entries. Nothing was changed
then; send the same request again.

Entry ids are chosen by the client and are unique per account, not
across accounts.

### Icon library

Per-user blob of reusable icons. Same client-side encryption story as
vault entries; the server stores one row per user and enforces
optimistic concurrency both in-memory AND at the DB level
(`Version` is an EF concurrency token, so two racing writers that
both passed the in-memory check still get one 409 from the UPDATE):

```
GET /api/vault/icon-library             → { encryptedPayload, version, updatedAt }
PUT /api/vault/icon-library             request: { encryptedPayload, expectedVersion }
                                        → { version, updatedAt }
                                        409 shape: { error, version? }
```

A user without a library reads an empty `encryptedPayload` with version
0, and creates one with `expectedVersion: 0`. Payload cap is 2 MB. Clients cap to 100 icons client-side.

## Common sequences

### Sign in, unlock, sync

```
POST /api/auth/login                         → challenge
POST /api/auth/login/complete                → tokens + envelopes (or approval-pending)
# Client decrypts the password envelope locally → vault key
GET  /api/vault                              → ciphertext entries
# Client decrypts each entry locally
GET  /api/vault/icon-library                 → ciphertext library (optional)
```

### Add an entry

```
# Client generates the entry plaintext, encrypts with the vault key
PUT  /api/vault/{newUuid}                    body: { entryPayload, entryVersion: 1 }
                                             200: { id, entryVersion: 1, updatedAt }
```

### Resolve a 409 on save

```
PUT  /api/vault/{id}                         body: { entryPayload, entryVersion: 7 }
                                             409: { error, currentVersion: 9 }
GET  /api/vault                              → refetch
# Client re-encrypts the entry against the fresh server state
PUT  /api/vault/{id}                         body: { entryPayload, entryVersion: 9 }
                                             200
```

Same recipe for `/api/vault/icon-library` — read `version`, PUT with
`expectedVersion`, on 409 refetch + retry once.

### Handle a 401 mid-session

Access tokens are short-lived. On any authenticated request:

1. Server responds `401 Unauthorized`.
2. Client `POST /api/auth/refresh` (cookies / refresh token body).
3. On success: retry the original request once.
4. On refresh failure: log out and surface "session expired".

The web client's `api-client.ts` and the Android `ApiClient` both
implement this transparently with single-flight coalescing so
concurrent requests share one refresh.

## Error model

**Most refusals that carry a body return `{ "error": "..." }`**, with
optional extra fields (`currentVersion`, `version`, `origin`). Many 401,
403, 404 and 429 responses have no body, and an unhandled server error
returns a problem-details object (`title`, `status`, `traceId`).
Callers should:

1. Check **status code** first — never branch on error-message text.
2. Parse the body as JSON best-effort; treat missing / malformed bodies
   as a plain status-coded error ("HTTP 500", etc.).
3. Never surface raw body text to users — a reverse proxy's HTML
   error page can otherwise end up in your UI. Both bundled clients
   (`client/web/src/lib/api-client.ts`,
   `client/android/core/src/main/java/.../core/api/ApiClient.kt`) follow
   this pattern; copy it.

Common statuses you'll see:

| Status | Meaning                              | Recipe                              |
| :----: | :----------------------------------- | :---------------------------------- |
| 400    | Validation / shape error             | Fix the request, surface `error`    |
| 401    | Missing or expired token, wrong proof | Token: refresh + retry once        |
| 403    | Device not approved, account disabled, password reset required, foreign origin | Surface; don't retry |
| 404    | Unknown entity / route               | Surface                             |
| 409    | Conflict with the current state      | Vault: refetch + retry once (LWW)   |
| 429    | Rate limit                           | Back off; no retry time is sent     |
| 5xx    | Server-side problem                  | Exponential backoff, surface error  |

## Other endpoints

All need a sign-in, except `system/closing`.

```
GET  /api/security/audit-events?limit=   your own events, newest first (default 50, max 200) → { events }
POST /api/account/vault/exported         record an export in the audit log
POST /api/account/vault/imported         record an import in the audit log
GET  /api/icon-proxy?url=                fetch an image the browser can't (public http/https hosts, image/*, 2 MB)
GET  /api/system/info                    → { shutdownAvailable, multiUser }
POST /api/system/shutdown                stop the server; 404 unless shutdown is enabled
POST /api/system/closing                 the app's own page on the server machine reports that it is closing
```

## Admin endpoints

Require the `AdminPolicy` (role claim = `Admin`). Not meant for
unattended scripts yet — the server issues access tokens via the
interactive password flow, and there's no machine-auth story today.
Operators who need scriptable admin access should use system-level DB
backups / dumps instead, or wait for the planned API-key mechanism.

```
GET    /api/admin/users?search=              → { users, totalCount }
GET    /api/admin/users/{id}
POST   /api/admin/users/{id}/disable
POST   /api/admin/users/{id}/enable
POST   /api/admin/users/{id}/force-password-reset
DELETE /api/admin/users/{id}
POST   /api/admin/users/{id}/recovery-sessions/{sessionId}/cancel
POST   /api/admin/backup                     { password } → application/json, password-encrypted export
POST   /api/admin/restore                    multipart (file, password); replaces all data with the backup's
GET    /api/admin/settings                   → { registrationEnabled, updatedAt }
PUT    /api/admin/settings/registration      { enabled }
```

The backup format is DB-independent — export from a Postgres instance,
restore into SQLite, or vice versa. Both `/backup` and `/restore` ask
for a password so the file can leave the server's trust boundary
safely; see `docs/DEPLOY.md` for the operational walkthrough.

## Zero-knowledge boundary

A compact restatement of what the server does and does not see,
because it drives every design decision above:

- **Server sees**: email, device list + ECDH public keys, sort orders,
  audit events, timers (recovery hold, session TTLs), ciphertext
  blobs, wrapped envelopes, and the URLs fetched through the icon proxy.
- **Server never sees**: passwords (only the verifier derived from them),
  vault keys (only wrapped forms), vault entry contents (only
  ciphertext), icon library contents (only ciphertext).

If you propose a feature that needs server-side plaintext access to
any vault material — cross-device search, "find duplicates",
server-computed stats — stop and reread
[`docs/architecture/threat-model.md`](architecture/threat-model.md)
first. That's the highest-value invariant in the whole system.

## Keeping this doc honest

The OpenAPI schema (`docs/openapi.json`) is the authoritative reference
for request fields; CI and `build.sh` / `build.ps1` regenerate it and
fail if the committed copy drifts. This narrative doc is
prose and drifts the old-fashioned way — send a PR if you spot
something stale.
