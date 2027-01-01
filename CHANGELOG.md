# Changelog

User-visible and operator-visible changes. Newest first.

## Unreleased

### Upgrading: Android

The app is now signed with a private release key. **Install the new APK over the old one. Do not uninstall: that
deletes a vault stored only on the phone.**

1. Export your vault first (Settings, format "Encrypted"; the other formats hold readable secrets). Keep the file
   until you have unlocked the updated app, then delete it.
2. Server operators: before anyone updates, add the new fingerprint to `Android:CertFingerprints` as a second entry
   (`Android__CertFingerprints__1` if you use environment variables), keep the old one, and restart. Check that
   `https://<your-domain>/.well-known/assetlinks.json` lists both. Otherwise passkey sign-in stops working on Android.

   ```
   38:0A:2D:85:56:42:27:81:C0:1A:2C:2B:0D:69:2C:80:32:4B:DB:61:7B:CD:9A:B2:5E:47:9D:67:EB:C9:D3:A0
   ```

3. Update the app on every phone, then the server. An older app cannot sign in to an updated server.
4. When every phone is updated, remove the old fingerprint (the one that starts `5B:53:E3`).

If Android refuses the update, keep the old app and report it. After updating, builds signed with the debug key can
no longer be installed over the app.

Android 9 or newer is now required. A phone on Android 8 cannot update: export the vault and move it to a newer phone
before the server is updated.

### Upgrading: Docker Compose

- The Postgres volume is now mounted at `/var/lib/postgresql`, which Postgres 18 requires; the database container did
  not start before. **If you changed the image to Postgres 17 or older to get around that, keep your old mount
  (`/var/lib/postgresql/data`), or dump the database first and restore it into 18.** With the new mount an older
  Postgres starts with an empty database.
- The server now creates and upgrades the schema when it starts (`Database__ApplyMigrationsOnStartup=true`). Without
  it a new install had no tables. Remove the line to keep running `--migrate` yourself.
- The server in a container now logs to the console as well as to `/data/logs`, so `docker compose logs` shows it (the compose file keeps 3 files of 10 MB).
  Successful health checks are not logged.
- New `GET /api/health/ready`: 200 only when the database is reachable and no migration is pending. The image uses it
  as its health check; set `HEALTHCHECK_URL` if the server listens on another port.

### Breaking: API changes (server, web and Android must be updated together)

The server now requires proof of the password for two operations that used to rely on the access token alone, a new
recovery envelope whenever the password is replaced, and proof of the device's key to sign in. Web and Android are
updated in the same release; an older client gets an error on these operations. **An older Android app can't sign in to
an updated server.** The new app can still sign in to an older server.

- `POST /api/recovery/codes/regenerate` requires `currentProof` (`{ loginSessionId, clientProof }`: the answer to a
  fresh login challenge, as for a password change). Without it the request is a 400; with a wrong or reused proof
  it is a 401. The old "envelope-only" call (empty `recoveryCodeHashes`) no longer exists.
- `POST /api/account/password/change` requires `newRecoveryEnvelope` (`{ ciphertext, nonce, version }`). The recovery
  envelope is wrapped under a key derived from the password, so it now changes in the same transaction as the
  password. A request without it is a 400, so a client that does not send it cannot change the password.
- `POST /api/auth/password/reset/complete` requires `newRecoveryEnvelope` too, for the same reason.
- Password sign-in, passkey sign-in, password reset and recovery require `deviceProof`, the answer to the new
  `deviceChallenge`. See "Proof of the device key" in `docs/API.md`. A sign-in or recovery without it is a 400, and one
  with a wrong proof a 403.
- `POST /api/devices/{deviceId}/approve` requires `approvalAuth` to be `{ "type": "code" }`. Any other type is a 400.
- A password reset can be finished only on the approved device that started it.

### Upgrading: one account per email address

Emails are now trimmed, stored in lower case, and compared that way, so users can sign in with any spelling. The upgrade
converts existing accounts. On SQLite that happens at startup; elsewhere **run `--migrate`** as for any upgrade, or
accounts stored with capital letters can't sign in.

If two accounts differ only by case or spaces, the upgrade changes nothing, lists them, and exits. Resolve them with the
new `--rename-account ID NEW_EMAIL` command, then start again. See `docs/TROUBLESHOOTING.md`.

### Upgrading: devices

- Approved devices stay approved and signed in. Devices waiting for approval have to sign in again.
- An account now has at most one active device per key. The upgrade keeps an approved one if there is one, and revokes
  the duplicates; the audit log lists them. This comes with two migrations (`DeviceActiveKeyHash`,
  `DeviceChallengeKey`). Except on SQLite, **run `--migrate`**, not `dotnet ef database update` or an SQL script: those
  skip a step, and then every device needs approval again. If that happened, run `--migrate`.
- Each browser asks for the password once, at the next passkey sign-in, unless you have signed in there with the
  password since the upgrade.
- If you think someone else has used your account, change the password after the upgrade. That ends all other sessions
  within 15 minutes.

### Security

- **Signing in, resetting a password and recovering an account need proof of the device's key**, which never leaves the
  device.
- **Approving a device needs the code that the device shows** (web and Android). The approving device checks that the
  code belongs to the key it is about to approve.
- Web: the browser remembers a hash of the vault key that the password opened, and accepts a key from the server only if
  it matches. Otherwise a passkey sign-in asks for the password, and "Forgot password" stops. A browser that has nothing
  to compare with yet shows a warning before the reset.
- A device that isn't approved is refused by every endpoint that needs a sign-in.
- The device set up by an account recovery is approved when the recovery completes. Cancelling the recovery, or letting
  it expire, revokes the device, and an expired recovery can't be completed any more. Rejecting or revoking the device
  in the device list cancels the recovery too.
- A change to the `Admins` setting reaches a signed-in session at its next token refresh, within 15 minutes.
- Closing the last tab stops the server only for a browser on the server machine that opened the app as `localhost`
  (or `127.0.0.1` / `[::1]`). The Docker image turns the shutdown feature off.
- A new device is registered when its password sign-in succeeds, not when it starts. Sign-in and recovery answer the
  same way for every email, and limit the length of emails and device details. This comes with a migration
  (`LoginSessionDevice`); a sign-in that is under way during the upgrade has to be started again.
- Signing in with a password takes the vault key from the password envelope only (web and Android). A sign-in
  that can't open it ends the session, and Android drops its tokens when the server address changes.
- The icon proxy refuses more special-purpose address ranges.
- The server sends a Content-Security-Policy and other security headers, and the app can't be shown in a frame. Icons
  given as a URL are downloaded by the server only, so the server has to be able to reach them.
- **Password reset without SMTP works differently.** The server no longer puts the reset code in the response, so the
  page can't show it. Whoever runs the server prints it with the new `--show-reset-code EMAIL` command (see
  `docs/ADMIN.md`). The one exception is a request from the server machine itself, not through a proxy, to a server
  that listens only on loopback. Servers with SMTP are unaffected. Servers without it should update soon.
- Regenerating recovery codes can no longer be done with a stolen access token, and a typo can no longer produce
  recovery codes that can never be redeemed.
- Failed password proofs (password change, recovery-code regeneration, recovery redemption) are throttled and
  audited like a failed login, answered with 429 when over budget, and burn their login session. They are keyed so
  that an attacker's failures cannot lock the account's owner out: step-up proofs have their own bucket per user,
  and recovery-redemption proofs are throttled per email and client address, apart from the recovery-code budget.
- A proof is only accepted for a login session issued for the same account, and a malformed proof is a 401.
- Password KDF parameters are validated when stored (registration, password change, password reset): `argon2id`,
  32-256 MB, 2-10 iterations, parallelism 1-16, salt 16-64 bytes. An admin **restore** refuses a backup that holds
  an account outside these bounds (nothing is changed); such a backup can no longer be restored.
- The password and recovery envelopes a client sends are shape-checked (base64, 12-byte nonce, plausible ciphertext
  length): a malformed one is a 400 instead of a server error, and is never stored.

### Fixed

- **The web app locked itself only on the vault page.** An unlocked vault left open on Settings, Devices, the audit
  log or another page now locks after the idle time too.
- **A build between releases looked like the last release.** Archives, the APK and the image tag now carry the full
  version (`0.9.3.12`), with `-dirty` for uncommitted changes.
- **Every Android build had `versionCode` 1.** It is now the number of commits, so Android can tell which build is
  newer and refuses to install an older one over it.
- Release builds no longer run unpinned code: the license list tool is pinned in the web lockfile, the all-in-one
  build takes Node from the official image and verifies the Android tools download. Building now needs Node.js 24.15 or newer.
- The build scripts and `docker compose up --build` look for newer base images, so they need the registries to be
  reachable.
- **`--config <path>` was documented but ignored**, so the server could start on an empty default database. It now
  works. A config file named by `--config`, `ConfigFile` or `PsTotpConfigFile` that does not exist now stops the
  server instead of being skipped.
- **Address ranges in `ReverseProxy:KnownProxies` were ignored** without a word. They now work, and an entry that is
  neither an address nor a range is logged.
- The documentation has been corrected where it described things the software does not do.
- **The all-in-one build (`Dockerfile.build`) failed on a branch named `build/...`.**
- The npm license list no longer contains the paths of the machine that built the release.
- **`build.ps1` went on after a failed step** and could package an old or incomplete build under the new version. It
  now stops, as `build.sh` does, and needs PowerShell 7.4 or newer.
- **An account recovery was lost when the page was closed during the hold period** (web). The browser now remembers it,
  and the password is enough to finish. In another browser, entering the same recovery code again continues it with the
  same release time; until now that was refused until the recovery expired. The passkey, if there is one, is asked for
  again, and the earlier browser can only go on by entering the code too. The audit log shows it as
  `recovery_session_resumed`.
- Web: recovery always failed with a hold period of 0, and the new recovery codes were lost if the vault could not be
  loaded right after a recovery.
- **Web: some imported accounts showed wrong codes.** HOTP and Steam tokens from 2FAS, and MD5 accounts from Google
  Authenticator, were imported as ordinary accounts. Accounts that the app can't generate codes for are now left out and
  listed with the reason, also those that were skipped without a word before. A text file with several Google
  Authenticator links can now be imported, and lines that are not links are listed. Accounts imported earlier are not
  changed: delete any that show wrong codes.
- **A password reset ("Forgot password") broke account recovery.** The recovery envelope was not replaced, so recovery
  could not open the vault with the new password. It now is. Accounts already affected are not repaired by the
  upgrade: the web app shows a notice after sign-in until the user regenerates the recovery codes or changes the
  password. The login response says so in `envelopes.recoveryOutdated`. Until then, starting an account recovery is
  refused with an explanation, instead of using up a recovery code and failing after the hold period. The audit log
  shows it as `recovery_refused_outdated`. The Android app shows the notice too: a banner on the vault screen after a
  sign-in; tapping it opens the recovery codes screen.
- **An admin backup could not be restored on a new server**, nor on PostgreSQL if it came from another database: the
  restore failed with an error 500 and left the database as it was. Existing backup files work now too. Files over about
  30 MB were refused; the server now accepts any backup it can export. Behind nginx, `client_max_body_size` has to allow
  it too, see `docs/DEPLOY.md`.
- **Android imported accounts that give wrong codes.** 2FAS tokens of other types were imported as TOTP, and MD5 or
  unknown algorithms from Google Authenticator as SHA1. As on the web, they are now left out and listed with the
  reason, and one bad account no longer rejects the whole file. A file can hold several Google Authenticator links.
  A period over a day is refused, and an entry with a period of 0 no longer crashes the grid view.
- **An import could replace working secrets.** An account with the same issuer and name as one in the vault was
  overwritten by default, also when its secret differed. Now one that gives the same codes is skipped, and one that
  differs is added as a copy. Overwrite is still a choice, and keeps the icon if the file has none. In the web app, an
  account the server refuses no longer stops the rest of the import.
- **The admin backup export failed above about 125 MB of data.** It now works up to about 375 MB, a file of 500 MB.
  Above that it is refused with an explanation instead of an error 500.
- Server: two devices that saved the same account at the same moment both got an OK, and one change was lost. The second
  one now gets the usual version conflict (409).
- Server: saving a deleted account answered OK although it stayed deleted. It is now a conflict (409), and the apps take
  over the deletion.
- **Syncing failed for good after a device moved its accounts to another user on the same server.** The server now accepts
  an account's ID once per user instead of once in total. This comes with a migration (`VaultEntryKeyPerAccount`).
- Android: changing the password did not rotate the recovery envelope, so recovery with the new password could not
  open it. It now does.
- **Android: a server address without `/api` failed with an unreadable error.** The app now adds `/api` itself, and
  `https://` when no scheme is typed. A reply that should be data but is a web page now says to check the address.
- **Android 17: the app could not reach a server on the local network**; every request timed out. Android now requires
  the "Nearby devices" permission for that. The app asks for it when the server's address is a local one, never for a
  server on the internet, and says so when a connection fails without it.
- **Android: a sign-in that was not finished could damage the account it was for.** After a passkey sign-in that stopped
  at the password step, or any sign-in still waiting for approval, the app already used the new account's session with
  this device's own vault key: the next sync could upload unreadable entries, and new recovery codes could not open the
  vault. The app now stores nothing until it has the account's vault key, and a sign-in that fails there no longer ends
  the earlier session.
- **Android: accounts added right after registration could become unreadable** if the recovery codes screen was left
  without confirming it. The app now uses the new account's vault key as soon as the registration is done.
- Android: locking the vault while the app connects to a server cancels the connect and leaves the phone as it was: the
  accounts are still there, and the old password still opens them. A registration that is already under way still
  finishes, and the vault stays locked.
- **Android: recovering an account on a phone that already had accounts lost them**, and could leave the app impossible
  to unlock. They now move to the recovered account, as they do when connecting.
- **Android: after connecting with a passkey, the phone's password could stop opening the vault**, and a phone with
  accounts of its own could not connect that way at all. The app now asks for the account password once when the account
  uses another vault key than the phone, and from then on that password opens the vault. If the password on your phone
  already gives "Vault key mismatch", choose "Unlock with passkey" and enter the account password when asked. Phones that
  are fine may be asked for it once too; fingerprint or face unlock then has to be turned on again.
- **Android: new recovery codes were lost if you left the screen before saving them**, or if the vault locked or the phone
  was rotated. The app now keeps them, encrypted, and shows them again after an unlock until you tap "I've Saved My
  Codes". This applies to registering, recovering an account and regenerating the codes.
- Android: locking the vault now always clears the accounts from memory, also when another open window of the app locks it
  or when a sync, an import or a new account finishes just after the lock. An import that wasn't confirmed is dropped.
- **Android: two accounts that could not be decrypted kept the whole vault closed.** The vault now opens with the other
  accounts, and a notice shows how many are missing and lets you delete them, after fetching the server's copies again.
  A single one was left out without a word before. They also no longer make registering or recovering an account fail after the server has finished it, which
  lost the new recovery codes. Damaged accounts are no longer uploaded when connecting.
- Android: accounts without an account name or issuer, which older web imports could store, were not shown.
- Android: the app froze while it created, unlocked, connected or recovered a vault, and while making or opening an
  encrypted export. That work now runs in the background. An export that can't be written shows an error instead of
  closing the app.
- Android: nothing is synced until a sign-in is completely finished.
- **Android: a change made on the phone was lost if the same account had been changed or deleted on another device.** Both
  versions are now kept: yours is added as a separate account with "(conflict)" in its name, and a message tells you.
- **Android: saving an account that a sync had changed while you were editing it brought its old secret back**, on all
  devices. Only what you changed is saved now. If the sync had deleted the account, the edit was lost; now it is kept.
- **Android: moving the app to another account and back could delete or overwrite accounts there**, if both are on the
  same server. A deletion no longer reaches the other account, and an account that is there already keeps its copy.
- **Android: signing in to another account while a sync was still running could mix the two accounts**, or delete accounts
  in the new one. The sync now stops first, also when disconnecting.
- Android: a password change that an administrator demands for one account is no longer asked for in the next one, if you
  signed in to that without disconnecting first.
- **Android: new recovery codes could be lost** if the app was closed while registering or recovering had to wait for a sync
  to stop. That now happens before the server makes them.
- Android: a password change or new recovery codes could end up with another account if you signed in to one meanwhile. A
  password change is now also completed if its screen is closed.
- Android: a refused sign-in to another server left the app without its earlier session until it was restarted.
- Android: icons added or changed quickly one after the other could undo each other. They now also appear at once instead
  of after the upload.
- Android: after the server was restored from a backup, changes made on the phone were dropped without a word. They now
  replace the server's older copy.
- Android: one account that the server refuses no longer stops the sync of all the others. The sync status says so, also
  for a refused deletion.
- Android: a sign-in whose vault key doesn't open the accounts on the phone is refused and changes nothing.
- Android: connecting a phone to an account could replace the icons in that account's icon library. The phone's icons
  are now added to them.
- **Web: locking the vault while something was still running could expose or lose accounts.** An import went on after the
  lock and uploaded the remaining accounts encrypted with an empty key, which the server could read, and the vault could
  not be opened again. A password change, new recovery codes or a device approval in progress could store an empty key
  in place of the vault key, and saving the icon library had the same fault. All of these now stop at the lock.
- Web: an account that can't be opened with the vault key no longer keeps the others from opening. The vault page says
  how many there are, and offers to delete them. If they come from an import that was interrupted by a lock, the server
  could read their secrets: set those accounts up again at their services, and delete the unreadable ones after that.
- Android 8 to 12: importing accounts from Google Authenticator crashed the app.
- Android: an expired session was reported as "Incorrect password" on the recovery-code and change-password
  screens; both screens now also say so when the server throttles the request.

### Changed

- Dependencies: `Fido2.AspNet` 4.0.1 to 4.3.3 (`ServerDomain`/`ServerName` options renamed to `RPID`/`RPName` in
  code; the `Fido2:ServerDomain` / `Fido2:ServerName` configuration keys are unchanged), EF Core and ASP.NET Core
  10.0.9 to 10.0.15. The pins on `Microsoft.OpenApi` and `SQLitePCLRaw` are gone (no longer needed); the one on
  `System.Security.Cryptography.Pkcs` stays.

### Database

- **SQL Server could not be set up at all.** `RefreshTokens` reached `Users` by two cascade paths (directly, and
  through `Devices`), which SQL Server rejects ("may cause cycles or multiple cascade paths"), so the first
  migration failed on a fresh database. Refresh tokens now reach their user only through their device
  (`Users` -> `Devices` -> `RefreshTokens`); the direct `RefreshTokens.UserId` key no longer cascades. Deleting a user
  or a device still deletes its refresh tokens.
- **MySQL could not be set up either.** The `DropUniqueEnvelopeIndex` migration dropped an index that a foreign key
  still needed ("Cannot drop index ... needed in a foreign key constraint"); it now replaces the index in a single
  statement.
- How it was fixed per provider: the SQL Server, PostgreSQL and MySQL migrations were **edited in place** (no
  deployments of those providers existed), and SQLite got a **new migration** (`RefreshTokenUserNoCascade`). A
  PostgreSQL or MySQL database that was already created from the old migrations keeps the old, cascading key. That
  is harmless, but it differs from a fresh install; to align it, recreate the key without `ON DELETE CASCADE`.
- The server test suite now runs against SQLite, PostgreSQL, SQL Server and MySQL (see `docs/DEVELOPER.md`), and two
  database-free tests guard against a model/migration mismatch and against multiple cascade paths.
