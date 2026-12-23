# Everything to do on macOS (one place)

Everything below needs Xcode, `swift test` or a Mac-only tool, so it could not be done from the Windows machine the
Android / web / server work was done on. Work top to bottom. **Delete an item (or this file) when it is done.**

Written 2026-11-28. Branch names are used instead of commit hashes, because hashes change when history is reworked.

## 0. Before you start: get the branches in

The fixes this file refers to live on branches that are **not merged yet**. The merge order is:

1. `fix-cbor-advisory` (dependency / audit fix, server only)
2. `server-hardening-proof-kdf` (stacked on 1; server, web, Android)
3. `fix/small-bugs` and `fix/data-loss` (both stacked on 2; web and Android)

Then merge `main` into `ios-port`. **Expect conflicts in `OtpauthUri.kt` and `totp.ts`**: `fix/small-bugs` carries the Android
and web halves of the colon-in-account-name fix that this branch already has as its own commit (`Fix: Keep colons in otpauth
account names`), extended with the no-issuer case and the pure-function split used by the tests. Take `main`'s version of
those two files (`OtpauthUriLabelTest.kt` and `OtpauthParserColonInAccount.test.ts` are identical on both sides) and keep this
branch's Swift files. Until then the Android tests named below are only on those branches (read them
with `git show fix/data-loss:<path>`).

Toolchain check:

```sh
(cd client/ios/PsTotpCore && swift test)     # should be green before you change anything
cd client/ios && xcodegen generate           # then the PsTotpTests scheme in Xcode / xcodebuild
```

## 1. Server hardening follow-up (required: the server API changed)

The server now **requires** a password proof to regenerate recovery codes and a new recovery envelope on password
change (a hard break, no grace period). Until iOS is updated it cannot regenerate codes or change the password
against the new server.

**Done 2026-12-22** (local password pre-check dropped). Full details, code snippets and test changes: **[`SERVER-HARDENING-FOLLOWUP.md`](SERVER-HARDENING-FOLLOWUP.md)**. In short:

- [x] **1a.** `RecoveryApi.regenerateCodes` sends `{ rotatedRecovery, currentProof }`; `AuthService.regenerateRecoveryCodes`
  passes `challenge.proof()` and maps 401 to `.incorrectPassword`. Decide whether to drop the local password pre-check
  (recommended).
- [x] **1b.** `AuthService.changePassword` sends the new, required `newRecoveryEnvelope` (iOS has the same gap Android had:
  the recovery envelope stayed under the old password's key).
- [x] **1c.** Update / add the tests listed there (`AuthServiceTests`, `AppModelConnectionTests`).
- [x] Show a "too many attempts, try again later" message for HTTP **429** on regenerate and password change.
- [x] Fix the `AuthService.changePassword` comment that says a wrong proof leaves the login session unused (it now burns it).
- [x] Update `DIFFERENCES.md` row 46 (regenerating with a wrong password) as described in that file.

## 2. Make iOS match the other clients

### 2a. Non-numeric `digits` / `period` are silently defaulted

`OtpauthUri.parse` (`PsTotpCore/Sources/PsTotpCore/Model/OtpauthUri.swift`, lines ~46-50) uses
`query["digits"].flatMap { Int($0) } ?? 6` (and `?? 30` for the period), so `digits=abc` becomes 6 and `period=x`
becomes 30 without an error. Web (`wholeNumber` in `totp.ts`) and Android (`EntryValidation.parseWholeNumber`) now
**reject** a value that is present but not a whole number.

- [ ] Parse with a present-but-invalid check: a missing parameter uses the default, a present one that is not a whole
  number throws (`digitsOutOfRange` / `invalidPeriod`, or a new error). Mind `Int("+6")`, `Int(" 6")` and
  `Int("6.0")`: decide what counts as whole and match web / Android (`6` yes; `6.0`, `abc`, empty, `1e1` no).
- [ ] Tests in `OtpauthUri` tests (and `ExternalImports` if they share the parser): `digits=abc`, `period=x`,
  `digits=` (empty), `period=0`, and absent parameters still defaulting.

### 2b. No ceiling on server-supplied KDF parameters

`Argon2.swift` enforces only the floor (`minMemoryMb = 32` etc.). Web (`MAX_KDF`) and Android (`KdfBounds`) now also
refuse anything above **256 MB / 10 iterations / 16 lanes**, the same bounds the server accepts when it stores
parameters, so a hostile server cannot make the app allocate gigabytes at login.

- [ ] Add the ceilings next to the floors in `Argon2.swift` (`kdfParameterBelowMinimum` has a sibling for "above
  maximum", or one "out of range" case). Keep the pinned local defaults (64 MB / 3 / 4) inside the range.
- [ ] Test each of the three ceilings, both ends of the range accepted, and that Int.max memory is refused **before**
  any allocation. Reference: Android `KdfBoundsTest`, web `CryptoKdfFloor.test.ts`.

### 2c. Port the Android sync / connect fixes (or check iOS already has them)

`DIFFERENCES.md` and `BUGS-TODO.md` say iOS already does most of these. The Android work added **pure-logic tests**
that make a good spec: read each, and confirm the iOS code and tests cover the same cases.

- [ ] `SyncDecisionsTest`: a tombstone is dropped only after the server confirmed or answered 404; an edit/delete made
  during a push keeps the pending flag; pull actions (insert, soft delete, replace, apply sort order only, skip), incl.
  "a local reorder that is not sent yet wins".
- [ ] `VaultKeyChangeTest`: re-encrypt every entry (**tombstones included**, entry id as AES-GCM associated data) and the icon
  library when the vault key changes; an entry the old key cannot read is left alone and **not** queued for sync;
  the biometric key is cleared whenever the key changed or the old one is unknown.
- [ ] `IconDedupTest`: merge of a never-synced local icon library into the server's (server first, then local icons
  matching neither by id nor by hash, within the count and byte caps); also clear the library's server version on logout.
- [ ] `PendingRecoveryTest`: a recovery waiting out the hold period is saved (no secrets) and resumable after leaving
  the screen or killing the app; ignore a saved one for another server.
- [ ] `EntryOrderingTest`: reordering a filtered list writes the visible ids back into the slots the visible entries
  occupied; hidden ones keep theirs.
- [ ] `RefreshPolicyTest`: only 400 / 401 / 403 from the refresh endpoint end the session; 429 / 5xx / network do not;
  a failure to store the rotated tokens ends the session clearly. (iOS `ApiClient.performRefresh` reportedly does this: confirm.)
- [ ] `DeviceRulesTest`: Revoke is offered only for an **approved** device other than this one; "This device" is
  recognised by the stored device id; nothing is revocable when this device's id is unknown.
- [ ] Offline unlock with a non-default account KDF: the local envelope is built from a key derived with the **pinned**
  parameters (`KdfConfig.isPinnedDefault`; Android `LocalKdfTest`, iOS test `loginWithPasswordEnvelopeAdoptsTheServerVaultKey`).
  Apply the same rule to the passkey path when it is ported.

### 2d. Shared crypto vectors

Android now runs `CrossClientVectorsTest` against **iOS's own** `Vectors/crypto-vectors.json` (HKDF, HMAC, SHA-256,
Base32, TOTP, derived keys, client proof, envelope, vault entry, Google migration link). Both clients stay honest only
while that file is the single source.

- [ ] If you regenerate the vectors (`Vectors/generate.mjs`), **copy the new file to**
  `client/android/core/src/test/resources/crypto-vectors.json` on the Android side and re-run its tests. The two copies
  must stay identical.

## 3. Features that are not ported

- [ ] **Scanning Google's `otpauth-migration://` QR codes** (iOS; Android is done: a migration code opens the import preview, see
  `OtpauthScan.firstAccountCode` / `ImportPreviewHost`, tests in `ScanTest`). A scan can hold many accounts: route it
  through the existing import preview and duplicate handling, like Android. Check what `QRImport.swift` does today.
  (Web is done too: `ImportPreview` in `add-account-dialog.tsx`; the web tests are the spec for duplicates, confirm, cancel and a damaged code.)
- [ ] **Colon in the account name with an empty issuer** (Android and web are fixed on `fix/small-bugs`; iOS is not): an
  account such as `a:b` with no issuer is exported as `otpauth://totp/a%3Ab?...` and read back split (issuer `a`,
  account `b`), because the URI has no `issuer` parameter to anchor on. The fix is on the writing side, so old readers
  benefit too: when the issuer is empty and the account contains a colon, write the label with an empty issuer in front
  (`:a:b`), which the existing reader splits back into an empty issuer and account `a:b`. In `OtpauthUri.build`
  (`PsTotpCore/Sources/PsTotpCore/Model/OtpauthUri.swift`, where it encodes `entry.accountName` into the path):
  `let label = entry.issuer.isEmpty && entry.accountName.contains(":") ? ":" + entry.accountName : entry.accountName`
  and encode `label`. Test (copy the cases from Android `OtpauthUriLabelRoundtripTest` / web
  `OtpauthRoundtripEmptyIssuer.test.ts`): build then parse must return the same issuer and account for `a:b`, `bob: work`,
  `a:b:c`, `https://example.com:8080`, `trailing:`, `x:`, with and without an issuer. Accounts with leading or trailing
  spaces are trimmed by the split case on every client (not changed).
- [ ] **Passkeys: add one and sign in with one**, and the passkey step-up inside account recovery. Deferred by decision;
  needs an Associated Domains entitlement, a paid developer team and a server endpoint (next item). See
  `DIFFERENCES.md` → "Not ported yet". Unverifiable on the simulator.
- [ ] **Server: `/.well-known/apple-app-site-association`** (`MapWellKnownEndpoints` serves only `assetlinks.json`). Needed
  only for iOS passkeys; suggested config `Apple:AppIds` (`<TeamID>.<bundle id>`). Also confirm the server accepts the
  origin an iOS native passkey reports (`https://<rp id>`) against `Fido2:Origins`. Do this together with the item above.

## 4. Verify on a device / simulator (not covered by unit tests)

Against a real server (run it from the merged `main`, or the `fix/data-loss` branch). On Android these were tried on an
emulator on 2026-11-28; do the equivalents on iOS:

- [ ] **Connect a device that already holds accounts** (set up standalone, add two or more accounts, then register / sign
  in): the accounts must still open, sync to a second client, and survive lock / unlock.
- [ ] **Edit while disconnected, then reconnect** to the same account: the edits are pushed, not overwritten by the next pull.
- [ ] **Delete while offline, then go online**: the entry stays deleted.
- [ ] **Account recovery during the hold period**: leave the screen and kill the app, then resume; complete after the hold.
- [ ] **Recovery codes**: regenerate with the right and a wrong password; change the password, then recover with a code and
  the NEW password (proves 1b).
- [ ] **Revoke a second device** from the Devices screen (the Android emulator pass could not test this: it needs a
  second approved device).
- [ ] **Reorder while a search filter is active**: hidden entries keep their places.
- [ ] **A server that answers 429 / 5xx on token refresh** (stop the server mid-session, or return a 503 from a proxy):
  the user stays signed in.
- [ ] **A server that returns out-of-range KDF parameters** (after 2b): login refuses with a clear error instead of
  hashing.

## 5. Docs to update when done

- [ ] `docs/BUGS-TODO.md`: the "iOS:" items under **Open → Android** (non-numeric digits/period, KDF ceiling, sync/connect port).
- [ ] `DIFFERENCES.md`: row 46 and the "Status of the decisions" intro (see `SERVER-HARDENING-FOLLOWUP.md` §2).
- [ ] Delete `SERVER-HARDENING-FOLLOWUP.md` once section 1 is done, then this file.
