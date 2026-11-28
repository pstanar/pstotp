# Bugs & gaps found while porting to iOS

Collected while reading the server / web / Android code for the iOS port. Fix as a batch.
**Verified** = reproduced or proven by running code; **Suspected** = from reading only, confirm before fixing.

Most of the Android / web items below are now fixed on two branches stacked on `server-hardening-proof-kdf`
(`fix/small-bugs` and `fix/data-loss`); see **Done**. They are not merged yet, so on `main` the entries still
apply. What is left open is listed first.

**Everything that needs a Mac (iOS changes, device checks, deferred features) is collected in
[`client/ios/MAC-TODO.md`](../client/ios/MAC-TODO.md).**

## Open

### Android

- [ ] **Gap: scanning ignores Google's `otpauth-migration://` QR codes (iOS)** — fixed on Android and web (see Done); iOS still
  rejects them when scanned although importing the link from a file works.
- [ ] **Not exercised on a device** — the emulator pass (2026-11-28) did not cover: Revoke (needs a second approved
  device), reorder during a search (drag), and the passkey sign-in path. Their logic has unit tests only.
- [ ] **iOS: non-numeric `digits` / `period` in an otpauth URI are silently defaulted** — the web and Android
  clients now reject them (`wholeNumber` / `parseWholeNumber`); iOS still falls back to the defaults. Match
  the other clients.
- [ ] **iOS: no ceiling on server-supplied KDF parameters** — web and Android refuse anything above 256 MB /
  10 iterations / 16 lanes (the same bounds the server accepts when it stores them); iOS only enforces the
  floor. A hostile server could otherwise exhaust the device at login.
- [ ] **iOS: same sync / connect bugs as Android** — the fixes below are listed for Android; iOS already did most
  of them and its notes are in `client/ios/DIFFERENCES.md`. When porting, take the Android tests as the spec:
  `SyncDecisionsTest`, `VaultKeyChangeTest`, `IconDedupTest`, `PendingRecoveryTest`, `EntryOrderingTest`,
  `RefreshPolicyTest`, and the shared vectors test (`CrossClientVectorsTest`, which reads the same
  `crypto-vectors.json` as the iOS package).

### Web client

- [ ] **Blank-vs-missing issuer differs from Android (resolved by the label fix, keep in mind)** — web already
  treated `issuer=` as absent; Android used the empty string. Both now follow `resolveLabel`.

### Server

- [ ] **Gap: no `apple-app-site-association` endpoint (iOS passkeys)** — `MapWellKnownEndpoints` serves
  `/.well-known/assetlinks.json` (from `Android:PackageName` / `Android:CertFingerprints`) but nothing for iOS.
  Native iOS passkeys need `https://<rp domain>/.well-known/apple-app-site-association` listing
  `webcredentials.apps: ["<TeamID>.<bundle id>"]`, plus an Associated Domains entitlement in the app for that
  domain. Only needed if iOS passkey add/sign-in is ever implemented (deferred, see `client/ios/DIFFERENCES.md`).
  Suggested config: `Apple:AppIds`. Also confirm the server accepts the origin an iOS native passkey reports
  (`https://<rp id>`) against `Fido2:Origins`.

## Done

### Server (branch `server-hardening-proof-kdf`)

- [x] **Regenerating recovery codes never checked the password** (Android; web did a throwaway login, iOS checked
  locally) and **recovery-code regeneration needed no proof of the password** (server): `POST
  /recovery/codes/regenerate` now requires a step-up `VerifierProof`, verified and consumed like a password
  change; web and Android send it. Failed proofs are throttled (429), audited, and burn their login session.
  iOS still has to follow: `client/ios/SERVER-HARDENING-FOLLOWUP.md`.
- [x] **Changing the password left the recovery envelope under the old password's key** (Android, and iOS has the
  same gap; web rotated it in a second best-effort call). The password-change request now carries
  `newRecoveryEnvelope` (required) and the server replaces it in the same transaction. Fixed for web and
  Android; iOS in the follow-up document.
- [x] **Server KDF parameters and envelopes were not validated** — registration, password change, password reset
  and admin restore now bounds-check the KDF; the password and recovery envelopes are shape-checked. A restore
  refuses a backup holding out-of-range KDF parameters.
- [x] **Web: 8 open Dependabot alerts** — resolved: 0 open alerts and a clean `npm audit` (2026-11-28), after the
  npm overrides and the dependency refresh.
- [x] **SQL Server and MySQL could not be set up from the migrations** (found by running the test suite against
  real servers; both defects date from the first migrations) — SQL Server: `RefreshTokens` reached `Users` by two
  cascade paths; MySQL: `DropUniqueEnvelopeIndex` dropped an index a foreign key needed. The suite now runs on
  SQLite, PostgreSQL, SQL Server and MySQL. (The SQLite migration logs EF's "PRAGMA foreign_keys cannot be
  executed in a transaction" warning when it rebuilds the table; harmless, left as is.)

### Small bugs (branch `fix/small-bugs`)

- [x] **Scanning Google Authenticator's `otpauth-migration://` QR codes** (Android) — a migration code from the camera or a
  photo opens the import preview (reusable `ImportPreviewHost`, also shown on Add Account), so every account and
  its duplicate handling is reviewed first. Tried on an emulator through the Image tab; the live-camera path
  shares the same code but was not exercised. **Web** does the same: a
  migration code scanned, read from an image or pasted into Add Account opens the shared `ImportPreview` (moved out
  of the Settings import, unchanged); tested through the dialog. iOS is still open.
- [x] **`OtpauthUri.parse` had no tests** (Android) — the rules moved into a pure `fromParts` / `splitLabel` that 15 JVM
  tests cover; the thin `android.net.Uri` layer around them is unchanged (checked on an emulator).
- [x] **Invalid secret crashed the card** (Android) — every new entry (manual, paste, QR, import) is validated and
  its secret normalised (`EntryValidation`: whitespace, `=` and `-` stripped); a bad stored entry shows an error
  state on the card instead of crashing the list (`TotpGenerator.generateOrNull`).
- [x] **Imported entries weren't validated; `period: 0` crashed the list** (Android) — Aegis / 2FAS / pstotp-plain /
  encrypted imports go through `EntryValidation.validatedImport`.
- [x] **Google migration URI: `+` became a space** (Android) — the `data=` value is decoded without turning `+`
  into a space.
- [x] **QR scanner stopped for good after one rejected code; photo import only inspected the first barcode**
  (Android) — `ScanDebouncer` lets scanning continue after a rejection; the photo path picks the first
  `otpauth://` barcode.
- [x] **Card didn't show the account name** (Android) — shown as a caption.
- [x] **`parseOtpauthUri` accepted `NaN` digits/period** (web) — rejected with a whole-number check.
- [x] **3 failing tests in `WebLockNowAction.test.tsx` under Node 26** (web) — Node 25+ shadows jsdom's `localStorage` with
  a method-less global; `test-setup.ts` now falls back to an in-memory Storage. Checked on Node 26.13.1: the three tests fail without
  it (`Cannot read properties of undefined (reading 'setItem')`) and the whole suite passes with it.
- [x] **No floor on server-supplied KDF parameters** (web) — `MIN_KDF` (32 MB / 2 / 1) is enforced in
  `derivePasswordAuthKey`. Both web and Android now also enforce a **ceiling** (256 MB / 10 / 16, the same bounds
  the server accepts), so a hostile server cannot exhaust the device (`KdfBounds` on Android, `MAX_KDF` on web).

### Data loss and sync (branch `fix/data-loss`)

- [x] **Passkey connect with a locked vault left local-only accounts unreadable** (Android) — the passkey + password step
  refuses while the vault is locked, like the password connect. (`UnlockScreen`'s step has no local vault by
  design: the vault is the account's own there.)
- [x] **Connecting a device that already had local accounts left them under the wrong key** (Android) — the local
  entries (tombstones included) and the icon library are re-encrypted to the account's key in the same transaction
  as the new password envelope, and queued for sync (`AuthService.adoptVaultKey`, `VaultKeyChange`). Applies to
  login, register and the passkey + password path.
- [x] **Offline deletions came back** — a tombstone is dropped only after the server confirmed the delete or answered
  404 (`SyncDecisions.tombstoneCanBeDropped`).
- [x] **A reorder on one device never reached the others** — a pull applies the server's sort order when the entry
  has no unsent change and this device has no unsent reorder (`SyncDecisions.pullAction`).
- [x] **An edit made during a push was marked synced** — the pending flag is kept if the entry changed (or was
  deleted) while the request was in flight (`stillPendingAfterPush`).
- [x] **Edits made while disconnected never synced** — every write sets the pending flags, whatever the mode.
- [x] **Offline unlock broke if the account's KDF wasn't the default** — the local envelope is built from a key
  derived with the pinned parameters (`LocalKdf`, `localEnvelopeAuthKey`) in login, the passkey path and recovery.
- [x] **First connect overwrote the account's icon library** — a device that has never synced the library merges
  with the server's (`IconDedup.merge`, `IconLibraryRepository.pushIfDirty`); logout clears the library's server
  version.
- [x] **Recovery lost its session during the hold period** — the pending recovery is saved (`PendingRecovery`, no
  secrets), "Resume account recovery" is offered on the connect screen, and it survives process death (checked on
  an emulator).
- [x] **Recovery left a stale biometric key** — recovery always clears it; unsent local changes the recovered key
  cannot read are dropped, readable ones are kept.
- [x] **A 5xx or 429 while refreshing the token ended the session** — only 400 / 401 / 403 end it
  (`RefreshPolicy`); a failure to store the rotated tokens now ends the session clearly. **Web** has the same rule
  (`refreshEndsSession`).
- [x] **`setupPassword`, `reorderEntries`, `deleteEntry` and file import were not atomic** — each is one
  transaction now.
- [x] **Reordering while a search was active pushed hidden entries to the end** — the visible ids are written back
  into the slots the visible entries occupied (`EntryOrdering`); the unused `moveEntry` is removed.
- [x] **No way to revoke a device from Android** — Revoke (with confirmation) on approved devices other than this
  one, and a "(this device)" label (`DeviceRules`).
- [x] **Test gap: crypto tests didn't prove interop** — `CrossClientVectorsTest` checks HKDF, HMAC, SHA-256, Base32,
  TOTP, the derived keys, the client proof, envelopes, vault entries and the Google migration link against the
  iOS package's `crypto-vectors.json` (Argon2id is not run: its native library does not load on the JVM).
- [x] **After registering, Settings kept offering "Connect to Server"** (Android) — found on the emulator; the
  session is now shown as connected right away (`AuthViewModel.markConnected`).

### Earlier

- [x] **Colon in account name corrupted on otpauth export → import** (Android, web, iOS) — fixed on this branch in
  `2cefecd`, and for Android and web also on `fix/small-bugs` (the same label rule, so `main` gets it too).
  The edge that rule cannot anchor on, an account containing `:` with an *empty* issuer, is fixed on
  `fix/small-bugs` on the writing side: it is exported with an empty issuer in front of the label (`:a:b`), which
  every reader splits back correctly. **iOS still has to write it that way**: see `client/ios/MAC-TODO.md`.
  Behaviour change to be aware of: a label whose prefix is *not* the `issuer` param is now kept whole
  (`otpauth://totp/Old:alice?issuer=New` → account `Old:alice`; previously `alice`).
