# iOS follow-up: server hardening (recovery-code proof, KDF validation)

Work still to do on the `ios-port` branch (on macOS, since it needs Xcode / `swift test`) after the server,
web and Android changes below. **Delete this file once everything in it is done.**

## What changed on the server / web / Android

All of this lives on the `main`-based branch `server-hardening-proof-kdf` (four commits on top of the dependency
fix `fix-cbor-advisory`; commit hashes may change after rebases, so find them by title):

- `Database: Fix SQL Server and MySQL migrations; run the tests against real databases` (not relevant to iOS)
- `Server: Require a password proof for recovery-code regeneration; validate KDF parameters and envelopes`
- `Web: Send the password proof when regenerating recovery codes`
- `Android: Prove the password when regenerating recovery codes; rotate recovery envelope on password change`

`CHANGELOG.md` on that branch describes the same changes for operators.

Behaviour of the server now (**a breaking API change, deliberately a hard break: no grace period**):

| Endpoint | Change |
|---|---|
| `POST /recovery/codes/regenerate` | Body is now `{ rotatedRecovery, currentProof }`. `currentProof` is `{ loginSessionId, clientProof }`, the same shape as `currentProof` in password change. The proof is verified against the account's verifier and the login session is consumed. **401** for a wrong, expired (5 min) or already-used proof; **400** for a missing proof, empty `recoveryCodeHashes` or a malformed envelope; **429** when throttled. Nothing changes on failure. A *failed* proof burns its login session (see below); a request rejected with a 400 before the proof is checked does not. |
| `POST /account/password/change` | New **required** body field `newRecoveryEnvelope` (`{ ciphertext, nonce, version }`); omitting it is a **400** (checked before the proof is consumed). The recovery envelope is replaced in the same transaction as the password. A client that does not send it can no longer change the password at all, so iOS must be updated together with this server version. |
| `POST /auth/register`, `POST /account/password/change`, password reset complete | The KDF is validated: `algorithm` must be `argon2id`, `memoryMb` 32-256, `iterations` 2-10, `parallelism` 1-16, `salt` base64 of 16-64 bytes. Otherwise **400** `{ "error": "<reason>" }` (before any session is consumed). |

An envelope-only call to `/recovery/codes/regenerate` (empty `recoveryCodeHashes`) no longer exists; the
rotation that follows a password change travels in the password-change request instead.

**Throttling and session rules for every step-up proof** (password change, regenerate, and the proof in
`/recovery/codes/redeem`), added after a review of the first version:

- A **failed proof is counted and audited** like a failed login. Budget: 5 failures per user per 15 minutes
  for password change / regenerate (its own bucket, so it cannot lock the owner out of signing in). Failed
  proofs at the *public* `/recovery/codes/redeem` are throttled per email **and client address** (5 per 15
  minutes), apart from the recovery-code budget (3 wrong codes per hour per email), which only someone who has
  proved the password can spend; so an attacker who knows only an email cannot lock its owner out of recovery.
  Over budget the server answers **429**, even for a correct proof. iOS should show a "too many attempts, try
  again later" message for 429.
- The password and recovery **envelopes are shape-checked**: nonce and ciphertext must be base64, the nonce
  exactly 12 bytes, the ciphertext between 16 bytes (an AES-GCM tag) and 1024 bytes. A malformed envelope is a
  **400** before any proof is consumed. iOS's `EnvelopeHelper.encrypt` output already satisfies this (a 12-byte
  nonce, a 48-byte ciphertext for a 32-byte key); the same rule applies to the envelopes sent at registration,
  password reset and recovery completion.
- A **failed proof burns its login session**. A client that re-sends the same request (iOS's `ApiClient`
  refreshes tokens and retries a 401 once, like Android's) gets a second 401 that is *not* counted again, so a
  single typo costs one attempt. To try again the user must get a new challenge, which `serverChallenge`
  already does on every call.
- A proof is only accepted for a login session issued for **the same account** (401 otherwise, and that other
  account's session is left alone), and a malformed `clientProof` is a 401, not a 500.

## 1. Required iOS changes

### 1a. Send the proof when regenerating recovery codes

`PsTotpCore/Sources/PsTotpCore/Api/Endpoints.swift` (`RecoveryApi.regenerateCodes`, ~line 149):

```swift
public func regenerateCodes(rotatedRecovery: RecoveryDto, currentProof: ClientProofDto) async throws {
    struct Body: Encodable, Sendable { let rotatedRecovery: RecoveryDto; let currentProof: ClientProofDto }
    let _: EmptyResponse = try await client.post("/recovery/codes/regenerate",
                                                 body: Body(rotatedRecovery: rotatedRecovery, currentProof: currentProof))
}
```

`PsTotpCore/Sources/PsTotpCore/Auth/AuthService.swift` (`regenerateRecoveryCodes`, ~line 274): `serverChallenge`
already returns what is needed. Pass `try challenge.proof()` and map a 401 to `.incorrectPassword`, exactly as
`changePassword` already does:

```swift
do {
    try await recoveryApi.regenerateCodes(rotatedRecovery: recovery, currentProof: try challenge.proof())
} catch ApiError.http(401, _) {
    return .incorrectPassword
}
```

Decision to make: the existing local pre-check (`repository.unlockVault(password:)`, "checked here because
the server can't tell") is now redundant, since the server is authoritative. Either drop it (one code path,
and the check can no longer disagree with the server, e.g. after a password change made on another device) or
keep it as a fast fail that avoids a network round trip. Dropping it is the recommendation. If dropped, update the
doc comment on `regenerateRecoveryCodes`, which says the server can't check the password.

Also map a **429** from regenerate / password change to its own message instead of the generic server error
(the existing `serverFailureMessage` path may already do so; check).

Also fix the comment in `AuthService.changePassword` (the `catch ApiError.http(401, _)` branch) that says the
server "leaves the login session unused" on a wrong proof: it now burns it. The behaviour that code relies on
(a retried request gets a second 401) still holds; only the comment is wrong.

Note: the proof is computed from the challenge before `makeRecovery` hashes the eight codes with Argon2.
The login session lives 5 minutes, which is ample, but keep the order challenge -> hash -> send.

### 1b. Rotate the recovery envelope on password change (iOS has the same gap Android had)

`AuthService.changePassword` (~line 243) never rotates the recovery envelope: after a password change the
recovery envelope is still wrapped under a key derived from the OLD password, so account recovery with the
new password can't open it. (Android had the identical bug, fixed in the Android commit above; web already
did this as a second best-effort call.)

Add the envelope to the same request. `new` (from `Self.newPasswordMaterial`) already has `authKey`:

```swift
let recoveryEnvelope = try EnvelopeHelper.encrypt(
    key: KeyDerivation.deriveRecoveryUnlockKey(recoverySeed: new.authKey), plaintext: vaultKey)
```

and in `Endpoints.swift` (`AuthApi.changePassword`, ~line 52) add a non-optional `newRecoveryEnvelope: Envelope`
parameter and a matching `let newRecoveryEnvelope: Envelope` in `Body`. The server rejects a request without it.

### 1c. Tests to update / add

- `PsTotpCoreTests/AuthServiceTests.swift`
  - `regeneratingGivesNewCodesWhoseEnvelopeRecoveryCanOpen` (~line 363): also assert the request body has
    `currentProof.loginSessionId` matching the challenge reply and a non-empty `clientProof`.
  - `aWrongPasswordSendsNothingBecauseTheServerCouldNotTell` (just below it): this becomes "a wrong password is
    refused by the server": script challenge, then `401` (then refresh + `401`, as in
    `aWrongCurrentPasswordChangesNothing`) and expect `.incorrectPassword`. Skip this change if you keep the
    local pre-check, but then still add a test for a server-side 401 that the local check could not predict.
  - Add a password-change test asserting the body contains `newRecoveryEnvelope` and that it opens with
    `deriveRecoveryUnlockKey(recoverySeed: authKey(newPassword))` to the vault key.
- `PsTotpTests/AppModelConnectionTests.swift` (~lines 515-535): `regeneratingRecoveryCodesReturnsEightNewOnes`
  still passes unchanged (a challenge reply is already scripted); `aWrongPasswordIsRefusedBeforeAnythingIsSent`
  must change together with the decision in 1a.
- Optionally a KDF test: registration with the default 64/3/4 is within the server's bounds, so nothing is needed,
  but a note in the test file saying where the bounds live (`src/Server.Application/Crypto/KdfConfigValidator.cs`)
  avoids surprise if the defaults are ever changed.

## 2. Docs to update on `ios-port` (BUGS-TODO.md and DIFFERENCES.md)

`docs/BUGS-TODO.md`
- Android "Regenerating recovery codes never checks the password": move to **Done** (fixed by the server
  requiring a proof; the Android client sends it). Fix the "(web is not affected ...)" sentence: web now sends the
  proof instead of doing a throwaway login.
- Server "Design question: regenerating recovery codes needs no proof of the password": move to **Done**
  (implemented as a hard break; password change carries the envelope).
- Add as **Done**: Android and iOS did not rotate the recovery envelope on password change (Android fixed on
  `main`; iOS when 1b is done).
- Web "No floor on server-supplied KDF parameters": stays open (client side). Add that the server now
  validates the bounds at write time, so only accounts created before that can have out-of-range parameters.
- Android "Offline unlock breaks if the account's KDF isn't the default": **stays open**. The server now rejects
  out-of-range parameters, but in-range non-default ones (for example 32 MB / 2 / 1) are still accepted, so the
  bug is still reachable with a modified client. Reword "no validation" in that entry.
- Server "no `apple-app-site-association` endpoint": unchanged, still deferred.

`client/ios/DIFFERENCES.md`
- Row 46 ("Regenerating recovery codes with a wrong password"): it is no longer a difference once Android is fixed.
  All three clients now authenticate to the server with a proof (and web no longer does a throwaway login).
  Either remove the row or rewrite it as "same on all clients", depending on how you treat resolved rows.
- If the local pre-check is kept in 1a, add a row for it (iOS checks the vault's own password first; others
  rely on the server).
- Update the "Status of the decisions" intro if the row count changes.

## 3. Also changed on `main` that may affect an iOS merge

- Dependency refresh (`Fido2.AspNet` 4.3.3, EF Core 10.0.15, three obsolete pins removed). Server only. If you
  verify passkey behaviour against the server later, note that Fido2 was upgraded; the config keys are unchanged.
- The server needs no `apple-app-site-association` change for this work.

## 4. Verify on macOS

```sh
(cd client/ios/PsTotpCore && swift test)          # core logic, incl. the AuthService tests above
cd client/ios && xcodegen generate                # then run the PsTotpTests scheme in Xcode / xcodebuild
```

End-to-end against a real server (recommended, since the unit tests use scripted replies): run the server from
the `server-hardening-proof-kdf` branch (or after it is merged), then in the simulator
1. connect, open Settings -> Recovery Codes, regenerate with the right password (works) and with a wrong one
   ("Incorrect password", old codes still valid);
2. change the password, then perform an account recovery with a recovery code and the NEW password (this proves
   the recovery envelope moved with the password, i.e. 1b).

Merge order: land `fix-cbor-advisory` and `server-hardening-proof-kdf` on `main` first, then merge `main` into
`ios-port`, then do this follow-up.
