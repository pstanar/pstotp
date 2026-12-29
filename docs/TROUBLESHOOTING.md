# PsTotp — Troubleshooting

Symptom-first lookup for operators running a PsTotp instance. Each
entry is **Symptom → Cause → Fix**. Grep-friendly — the symptoms try
to match the error text or log line you'd actually see.

For the happy-path setup that avoids most of these, start with
`docs/DEPLOY.md`. For daily operations, see `docs/ADMIN.md`.

## Server runtime

### Service won't start — "Jwt:Secret is required"

**Cause.** Production configuration doesn't set `Jwt:Secret` and the
server isn't in the zero-config SQLite mode that would auto-generate
one. The secret is only auto-created when `DatabaseProvider` is unset
and no connection string is provided.

**Fix.** Set `Jwt:Secret` to a base64-encoded 256-bit key. Generate one
with `openssl rand -base64 32` (Linux/macOS) or
`[Convert]::ToBase64String([byte[]](1..32 | % {Get-Random -Max 256}))`
(PowerShell). See `docs/DEPLOY.md` → *Configuration and secrets*.

### Startup fails with "Permission denied" writing to the data directory on a CIFS/NFS mount

**Cause.** The container runs as a non-root `pstotp` user (created
inside the image). When the data volume is a CIFS/SMB or NFS mount
whose `uid`/`gid` and `file_mode` don't match that user, the
`pstotp` process falls into the "other" permission bucket and can't
write. A typical symptom is a 0-byte `jwt-secret.key` appearing on
the share followed by:

```
Unhandled exception. System.UnauthorizedAccessException:
Access to the path '/data/jwt-secret.key' is denied.
```

**Fix.** Add a `user:` override to the compose service so the
container process runs as the same uid/gid that owns the mount:

```yaml
services:
  app:
    user: "1000:1000"   # match uid=1000,gid=1000 in the fstab entry
```

If you can't change the uid, an alternative is to widen the mount's
`file_mode` to `0777` in `/etc/fstab`, though that's less precise.

### Startup fails with "connection refused" on Postgres/MySQL/SQL Server

**Cause.** Database isn't reachable from the app. In docker-compose
this usually means the `db` service hasn't passed its healthcheck yet
and the `app` container started anyway; on systemd it means the DB
service isn't up or the connection string points somewhere wrong.

**Fix.** Check the DB service is running and accepting connections
(`pg_isready -h <host>`). In compose, `depends_on: condition:
service_healthy` is already set — if you removed it, put it back.
If the connection string looks right but still fails, check network
reachability from inside the app container / service user:
`docker compose exec app ...` or `sudo -u pstotp ...`.

### Requests to /api/* return 200 with HTML instead of JSON

**Cause.** `BasePath` is set, but ASP.NET's auto-inserted `UseRouting`
ran **before** `UsePathBase`. Routing then matches against the raw
`/prefix/...` path, nothing matches, and the SPA fallback catches
every request — returning `index.html` as a 200.

**Fix.** Make sure `Program.cs` calls `app.UsePathBase(basePath)`
followed by an explicit `app.UseRouting()`. The shipped code already
does this; only a fork that reordered the pipeline would hit this.

### SPA loads but `__BASE_PATH__` placeholder is visible in the HTML

**Cause.** Something is serving `wwwroot/index.html` raw, bypassing
the MapFallback handler that substitutes the placeholder at serve
time. The shipped pipeline uses `UseStaticFiles` without
`UseDefaultFiles`, so the fallback always gets `/` — only a fork that
re-added `UseDefaultFiles` (or otherwise intercepts the root path)
would hit this.

**Fix.** Remove whatever is serving `index.html` ahead of the
MapFallback handler. Keep `UseStaticFiles` (it serves everything else
in `wwwroot`); let the SPA fallback handle `/` so it can substitute
the `<meta name="pstotp-base">` tag.

### Login succeeds in browser but API calls get CORS errors

**Cause.** `AllowedOrigins` doesn't include the origin the browser
actually presents.

**Fix.** Set `AllowedOrigins` to the exact origin including scheme
(e.g. `https://totp.example.com`, not `totp.example.com`). Multiple
origins are semicolon-separated. In dev,
`appsettings.Development.json` already allows `http://localhost:5173`.

### State-changing requests (PUT/POST/DELETE) return 403 with `"Origin not allowed"`

**Cause.** `OriginValidationFilter` rejected the request because the
browser's `Origin` (or `Referer`) header isn't in `AllowedOrigins`.
This is the defence-in-depth check that pairs with `SameSite=Strict`
cookies. Symptoms in the SPA tend to be generic "request failed"
toasts; the response body and server log both name the offending
origin (`{ "error": "Origin not allowed", "origin": "http://localhost:5245" }`).

**Fix.** Either add the listen URL to `AllowedOrigins`
(`AllowedOrigins=http://localhost:5245`) or unset `AllowedOrigins` so
the server falls back to the auto-resolved default (env-appropriate
default unioned with the actual listen URLs). If you set
`AllowedOrigins` explicitly and forget the listen URL, the server
also emits a startup warning naming both sides.

Common mistake: using a comma instead of a semicolon as the separator.
`AllowedOrigins=https://a.example.com,https://b.example.com` is
parsed as a single unrecognised origin (the whole string including the
comma), not as two separate ones. The separator is `;`:
`AllowedOrigins=https://a.example.com;https://b.example.com`.

Another common mistake: the environment variable change was made in
`docker-compose.yaml` but the container was restarted with
`docker restart <name>` or `docker compose restart` instead of being
**recreated**. Both restart commands preserve the original environment.
To pick up env-var changes you must recreate the container:
`docker compose up -d --force-recreate`.

### "The specified request headers are not allowed" after moving hostnames

**Cause.** `Fido2:Origins` is stale — browsers and Credential Manager
compare the origin the ceremony was initiated on against this list.
Any mismatch, including `http` vs `https` or `example.com` vs
`totp.example.com`, rejects the ceremony.

**Fix.** Update both `Fido2:ServerDomain` (the RP ID, which is the
bare hostname — no scheme, no port) and `Fido2:Origins` (full
origins, with scheme). Existing passkeys remain usable **only** while
the RP ID is unchanged; changing `Fido2:ServerDomain` invalidates all
registered credentials.

### Reverse proxy serves with `/prefix` stripped

**Cause.** `proxy_pass http://backend/;` with the trailing slash. This
tells nginx to strip the `location` prefix before forwarding, which
breaks `UsePathBase`.

**Fix.** `proxy_pass http://backend;` — no trailing slash. See the
nginx walkthrough in `docs/DEPLOY.md`.

### HTTPS-aware redirects loop or send the user to http://

**Cause.** `X-Forwarded-Proto` isn't being trusted. Either the proxy
isn't setting it, or `ReverseProxy:KnownProxies` doesn't include the
proxy's IP.

**Fix.** Ensure the proxy sets `X-Forwarded-Proto $scheme`. Add the
proxy's IP (or range) to `ReverseProxy:KnownProxies`. Loopback is
allowed by default — if your proxy isn't on loopback, you must list it.

### "Address already in use" on port 5000

**Cause.** Another PsTotp instance, another ASP.NET app, or something
unrelated has port 5000.

**Fix.** Stop the other process, or set `ASPNETCORE_URLS` to a
different port: `ASPNETCORE_URLS=http://0.0.0.0:5005`.

### Migrations weren't applied after upgrade (non-SQLite)

**Cause.** Production migrations don't auto-apply for non-SQLite
providers by default. If you skipped the migrate step after updating
the binary, startup succeeds but any new-schema queries fail with
column/table errors.

**Fix.** Run the new binary with `--migrate` once, then start the
service normally:

```bash
PsTotp.Server.Api --migrate
# then start the service as usual
```

Or, for single-instance hobbyist deployments, opt into boot-time
migration via `Database:ApplyMigrationsOnStartup=true`. See
`docs/DEPLOY.md` → *Upgrade / migration workflow* for tradeoffs.

### The server won't start: accounts "have the same email address"

**Cause.** An older version could store two accounts whose emails differ
only by upper and lower case or by spaces. That is no longer allowed, so
the upgrade stopped before changing anything. The message lists each
account with its ID, creation date, last sign-in and number of vault
entries.

**Fix.** Find out which account belongs to the owner of the address. Do
not assume it is the oldest or the most used one. Then give the other a
new address, with the same configuration the server uses (see the
examples for `--show-reset-code` in `docs/ADMIN.md`):

```bash
PsTotp.Server.Api --rename-account 22222222-2222-2222-2222-222222222222 old-account@example.com
```

The renamed account keeps its password and vault, is signed out
everywhere, and loses the admin role unless the new address is in
`Admins`. Start the server again (or run `--migrate` again). If the
account isn't needed, an admin can then delete it in the web UI.

If you don't recognise one of the accounts, review its audit events and
the list of admins before going on.

## Login

### User reports "Incorrect password" but swears the password is right

**Cause.** Several possibilities, ordered by likelihood:

- They're typing a different password than the one stored (happens more
  than you'd think — they had multiple).
- They're rate-limited (5 failed attempts in 15 minutes returns HTTP
  429) and every subsequent attempt silently 429s.
- Server clock is drifting relative to the user's device and the JWT
  issued at login is immediately considered expired.

**Fix.** Check the audit log for `login_failed` (wrong password)
vs a 429 pattern. If they're rate-limited, tell them to wait 15
minutes or restart the server (the limiter is in-memory). If server clock is off,
`sudo timedatectl status` / Windows Time service.

### "Update the app to sign in to this server."

**Cause.** The server is newer than the app or the page. Signing in now needs proof of the device's key, which older
versions don't send. Devices that are still signed in keep working until they have to sign in again.

**Fix.** Update the Android app. In a browser, reload the page. "Update the app to finish the recovery." means the same
for a recovery; the recovery isn't lost.

A "Forgot password" page that was open during the upgrade says instead that the browser doesn't have your device key.
Reload it and start the reset again.

### "This device could not prove its identity."

**Cause.** The password, passkey or recovery code was right, but the answer didn't match the device's key. The audit log
has a `login_failed` with the reason `device_proof` for a sign-in. If the user didn't try to sign in then, someone else
knows their password.

**Fix.** Try again, after reloading the page in a browser. If the user doesn't recognize the attempt, they should change
the password.

### 429 Too Many Requests on /api/auth/login

**Cause.** Rate limiter hit: 5 failures per email per 15 minutes.

**Fix.** Wait it out or restart the server (the in-memory limiter
resets on restart). There's no admin "reset for this user" lever.

### "Password reset required" or "Access denied" on every request

**Cause.** An administrator forced a password reset
(`ForcePasswordReset`). The apps ask for a new password; older
versions of the Android and iOS apps only show the refusal.

**Fix.** The user changes the password (**Change Password** in the app,
or **Forgot password** on the web sign-in page), which clears the flag.
There is no "clear force reset" button. Servers up to and including 0.9.3
never cleared the flag, so update the server if a changed password
doesn't help.

### "This code belongs to another device" when approving a device

**Cause.** The code entered doesn't match the device chosen in the list. Usually another waiting device was chosen: all
Android phones have the same name, and so can two browsers. It also happens when the two devices were signed in with
different spellings of the account's email, for example after `--rename-account`: the approving device still uses the
old address until its next sign-in.

**Fix.** Compare the time of the request, and try the other waiting device. After a renamed account, sign out and in
again with the new address on the approving device, then on the new one. Enter only a code that you read from the new
device itself. If the code is right and still refused, reject the request and sign in again on the new device. If that
doesn't help either, don't approve it: the server may be sending another key than the device's.

### A passkey sign-in in the browser also asks for the password

**Cause.** The browser only uses a vault key from the server if it is the one your password opened there before. It asks
for the password when it can't tell: at the first passkey sign-in after an update from 0.9.3 or older, or in a browser that
was just approved and where you haven't signed in with the password yet.

**Fix.** Enter the password once. If a browser asks at every passkey sign-in, the server keeps sending another key or none,
or the browser couldn't renew the server's copy. Your password still opens the right key, but ask whoever runs the server
to find out why: it can be the sign of a compromised server.

### "The server sent a key that isn't the one this browser used before."

**Cause.** During **Forgot password**, the server's copy of the vault key for this browser holds another key than the one
your password opened here. That can be the sign of a compromised server. It also happens if the account was deleted and
registered again with the same email.

**Fix.** Don't reset the password from this browser until you know why. If you know the account's current password, sign in
with it once: the browser then remembers the right key, and the message goes away if the account was registered again.
Otherwise ask whoever runs the server. If you have another device that is signed in, use it, and check the device list
there.

### "The name of this device contains its code"

**Cause.** Someone gave the new device that name so that you would copy the code from it.

**Fix.** Reject the request and change your password: whoever made the request knows it.

### "Update the app to approve devices." or "Failed to approve device."

**Cause.** The approving app or browser tab is older than the server and doesn't ask for the code. An old browser tab only
says "Failed to approve device."

**Fix.** Reload the browser tab, or update the app.

### "This device needs approval" on a brand-new, single-device account

**Cause.** The device created at registration time is auto-approved —
this only happens when the login-time device doesn't match that one.
Almost always: the browser already had a `deviceId` cached in
`localStorage` from an earlier test (that ID persists independently of
the server DB — wiping the server database does **not** clear it), so
after a fresh registration a subsequent login presents that old,
unrecognized ID and the server creates it as a new `Pending` device.
Device approval is only reachable from Settings on an *already-approved*
device, which a solo, single-device account doesn't have — this can
look like a lockout.

**Fix.** For a genuine "test a fresh device" scenario, clear the
browser's local storage for the site (or use a Private/Incognito
window) in addition to resetting the server DB. For a real user stuck
in this state with no second device, walk them through **recover with
a code** (the recovery codes shown once at registration) rather than
expecting the first device to auto-approve itself — that's the
intended bootstrap path, not a first-device auto-approve.

### Android passkey: "No passkeys available" / "No credentials"

**Cause.** Credential Manager couldn't match any stored credential to
the RP ID. Usually:

- `assetlinks.json` isn't reachable at the **apex** domain (it has to
  be at `https://example.com/.well-known/assetlinks.json`, not under
  the `BasePath` prefix).
- The `Android.CertFingerprints` on the server doesn't match the
  signing certificate of the installed APK (debug cert differs from
  release cert).
- The RP ID doesn't match (user registered the passkey against a
  different hostname before you migrated).

**Fix.**

- Confirm `curl https://<apex>/.well-known/assetlinks.json` returns
  the expected JSON with your SHA-256 cert fingerprints.
- Confirm the fingerprint in config matches `keytool -printcert
  -jarfile <apk>` (or `gradlew signingReport`).
- If you changed RP IDs, users have to register fresh passkeys.

### Web passkey: "The operation either timed out or was not allowed"

**Cause.** Usually RP-ID / origin mismatch between browser and server,
or the user cancelled the Credential Manager / Windows Hello prompt.

**Fix.** Check `Fido2:ServerDomain` equals the bare hostname in the
browser URL, and `Fido2:Origins` contains the full origin. If it's
a user cancellation, their next attempt should work; a repeat
failure on a fresh attempt points at config.

### Safari: login succeeds, then immediately bounces back to the login screen

**Cause.** `login`/`login/complete` return 200 (credentials really are
fine) but the very next call (`GET /api/vault`, refresh) 401s, every
time. The auth cookies are `Secure`-flagged; Safari refuses to store
`Secure` cookies over plain `http://`, and — unlike Chrome — has no
exception for `localhost`/`127.0.0.1`. Looks exactly like a credentials
bug; it isn't.

**Fix.** Serve over real HTTPS. See the mkcert recipe in
`docs/DEPLOY.md` under "HTTPS directly on the server" for a
single-machine/self-hosted setup with a locally-trusted cert (a
reverse proxy with a real cert also works, of course).

### Tokens accepted in one browser tab, rejected in another

**Cause.** `__Host-` cookies are scoped strictly — they require
`Secure`, no `Domain=`, and `Path=/`. If one tab is at the origin root
and another is at a subpath served by a different app, cookies from
one won't reach the other.

**Fix.** Both tabs need to be at the PsTotp origin. If you're serving
multiple apps under one domain, use separate hostnames
(`totp.example.com`, not `example.com/totp` when both apps set
`__Host-` cookies).

## Vault

### "Vault key mismatch: N of M entries could not be decrypted"

**Cause.** The vault key in memory opens none of the stored entries, so
it doesn't match the key that encrypted them. Common triggers:

- Admin-restored a backup from a different server, and the user's
  device still has the old vault key cached.
- User's device envelope was rewritten (password change on another
  device, recovery) and this device's copy is stale.
- Actual key mismatch after a multi-device re-key where one device
  didn't sync.

**Fix.** On the affected device: lock the vault and unlock again to
force a fresh key fetch (password login, or passkey). If the error
persists, the device is out of sync; sign out fully and sign back in.
If it happens to *every* device at once, check that you restored a
matching backup — server data and device-wrapped keys need to be from
the same snapshot.

### "N accounts in your vault can't be opened with your vault key"

**Cause.** Some entries were encrypted with another key, or are damaged.
The others are not affected, so the vault opens without them.

**Fix.** Compare your accounts with your other devices. If one that is
missing here opens there, this device has the wrong key for it or a
damaged copy: sign out and in again with the account password (on
Android, disconnect in Settings, then connect). If it opens nowhere, it
can't be recovered: delete it through the notice, then add it again.

Android fetches the server's copies again before it deletes any. While
disconnected it deletes them on the phone only. If most accounts can't be
opened it doesn't offer to delete them, since the key is then more likely
wrong than the accounts damaged.

### Vault appears empty after sync even though entries exist on another device

**Cause.** Historically this was a silent-drop bug (wrong-key entries
were silently filtered out and the vault appeared empty). Current code
reports a vault key mismatch if nothing opens, and shows a notice if only
some entries don't. If you see neither, something else is going on.

**Fix.** Check the entries exist on the server side (admin-list the
user's vault count — the user detail panel shows it). If the count
looks right, check sync status / network. If the count is zero too,
the issue is upstream of sync — maybe a deletion that's propagated.

### Sync fails with HTTP 409 Conflict repeatedly

**Cause.** Optimistic-concurrency collision: the server has a newer
`entryVersion` than the client is trying to push. The client should
pull-then-retry.

**Fix.** Trigger a **Sync Now** in Settings → Server Sync (web:
Settings → Account panel has a similar control). If conflicts persist,
the client's local state has diverged — lock and re-unlock to re-pull
from the server as the source of truth.

### Drag-to-reorder doesn't persist

**Cause.** Drag is only active in **Manual** sort mode. In any other
mode the drag handle is hidden, and if you forced it visible somehow,
the reorder wouldn't apply.

**Fix.** Switch sort mode to **Manual** (sort menu in the top bar),
then rearrange.

## Android

### Biometric unlock fails with "Biometric unlock failed: null"

**Cause.** Historical bug: cached IV went stale after biometric was
disabled and re-enabled, so the decrypt cipher was built with the old
IV. Fixed in recent builds — the ViewModel now refreshes the cached
IV in `completeBiometricEnrollment` and clears it in `disableBiometric`.

**Fix.** Update the client. If reproduction persists on a current
build, disable biometric in Settings, lock the vault, re-enable it —
that forces a fresh enrollment.

### App launches but every server call fails with "Could not reach the server"

**Cause.** Typed server URL is wrong, server is actually down, or the
device is offline. The message wraps `ConnectException` /
`UnknownHostException` into a friendly string.

**Fix.** Tap **Sync Now** in Settings → Server Sync — the error
message there shows the specific cause ("Server not found. Check the
URL" vs "Could not reach the server" vs "Secure connection failed").
Common gotcha: the server URL in the Android app is expected to
include `/api` (e.g. `https://host/totp/api`), because the client
appends endpoint paths to that base.

### "Could not reach the server on your local network" (Android 17 and later)

**Cause.** Android 17 blocks an app from the local network until the
user allows it. Without the permission, connections time out. The app
asks when the server's address is a local one, but Android stops
showing the question after it has been refused twice.

**Fix.** In Android's settings, open Apps → PsTotp → Permissions →
**Nearby devices** and allow it, then tap **Sync Now**.

### Tokens stay revoked after switching networks / airplane mode

**Cause.** If an access token expires mid-flight and the refresh call
fails because the network is out, the client is meant to preserve the
session and let the user retry. A `NetworkException` during refresh
is specifically re-thrown without clearing tokens.

**Fix.** Wait for the network to come back, then re-trigger whatever
you were doing. If the session really is invalidated (server-side
logout or session expiry), you'll be routed to the login screen with
"Session expired — please reconnect".

### `FLAG_SECURE` blocks legitimate screen sharing

**Cause.** Not a bug — `FLAG_SECURE` is set on the main activity
unconditionally to prevent screenshots, screen recorders, and
screen-share tools from capturing your vault. This is deliberate
authenticator hygiene.

**Fix.** None. If you need to demonstrate the app on a video call,
describe it or use a separate screen-capture mode in the OS that
explicitly bypasses `FLAG_SECURE` (most don't).

## Web

### Session disappears on browser restart

**Cause.** JWT access token lives in an httpOnly cookie, refresh token
in another. Both are session cookies (no explicit Max-Age), so they
go away when the browser closes. This is intentional — it keeps a
locked vault locked.

**Fix.** Nothing to fix. Sign in again.

### "Failed to fetch" after server was briefly down

**Cause.** Native `fetch()` throws `TypeError("Failed to fetch")` on
network failure. The client wraps this into a friendlier `NetworkError`
("Could not reach the server") for display, and does **not** log the
user out on refresh failures — see `docs/architecture/PLAN.md` for
the rationale.

**Fix.** If the user is shown "Could not reach the server", wait for
the server to come back and retry. The session isn't invalidated by
the network blip.

### Device-key-store unavailable / IndexedDB blocked

**Cause.** User is in private browsing (IndexedDB is either ephemeral
or disabled depending on the browser) or has disabled cross-site
storage in a way that affects the PsTotp origin.

**Fix.** Use a normal browser profile. PsTotp needs IndexedDB for the
device ECDH private key; without it, passkey-driven login can't
rebuild envelopes.

### Testing against a freshly wiped server DB still shows the old account/device

**Cause.** The client persists `deviceId`/`userId`/`email`/`role` in
`localStorage`, scoped to the origin. Wiping the server-side database
doesn't touch the browser's storage, so it keeps presenting identity
the fresh DB has never seen — see also ["This device needs
approval" on a brand-new, single-device account](#this-device-needs-approval-on-a-brand-new-single-device-account)
above, which is usually the same root cause.

**Fix.** Clear local storage for the site (DevTools → Application →
Local Storage), or use a Private/Incognito window, whenever you need a
truly clean "fresh device" test.

### TOTP codes are consistently wrong by one interval

**Cause.** Device clock is drifting.

**Fix.** Enable system-level time sync on the device displaying the
codes. TOTP is clock-based — PsTotp doesn't apply a drift correction
window beyond what RFC 6238 specifies.

## Recovery

### User panics that recovery is taking "24 hours"

**Cause.** The hold period is deliberate: after redeeming a recovery
code, material isn't released until a configurable delay elapses
(`Recovery:HoldPeriodHours`, default 24). This gives a legitimate
owner time to notice a hostile recovery attempt.

**Fix.** Explain that it's by design. If you need to shorten it for
a trusted user (e.g. locked-out admin), change the config and
restart. Don't set it to zero in anything resembling production —
you'd lose the defence-in-depth against stolen recovery codes.

### Recovery session expired mid-flow

**Cause.** A recovery has to be finished within 48 hours after the hold
period ends.

**Fix.** Start recovery over with an unused code.

### Recovery code rejected

**Cause.** Either the code is wrong (typo, transposed digits, wrong
slot), or the code was already used, or the rate limit hit.

**Fix.** Double-check the code. Audit the `recovery_code_failed` vs
`recovery_code_redeemed` events — if a redeemed event happened for the
same code, it was used successfully on a different attempt. A used code
works again only to continue the recovery it started, while that is
active; a different code is refused until then without being spent. If 3
failures already happened in the hour, wait it out.

### "Recovery codes can't open this vault"

**Cause.** The password was reset or changed with an older version that
didn't renew the recovery data, so recovery would fail after the hold.
The server refuses to start it, and no code is used. A recovery that was
already waiting is held up in the same way.

**Fix.** Sign in on a device or browser that can still open the vault and
regenerate the recovery codes in the settings. A waiting recovery can then
be finished on the device it was started on.

Without such a device, neither the old password nor an administrator can
repair the account, and the vault is lost. The one thing left is a server
backup from before the reset: it still holds the recovery data that
belongs to the old password and the codes of that time. Restore it on a
separate server, never over the live one, which would replace every
account. This way out has not been tested.

## Common HTTP responses

### 403 Forbidden from /api/admin/*

**Cause.** The caller's JWT doesn't carry the `Admin` role claim. This
happens when a non-admin unhides the Admin tab in DevTools and tries
to use the buttons; it also happens when someone is removed from the
`Admins` config but still holds a pre-removal token.

**Fix.** If the user is supposed to be admin, verify their email is
in the `Admins` array (remember: `Admins__0` syntax when passed via
environment variables), then have them sign out and back in. Role is
stamped at login time.

### 429 Too Many Requests

**Cause.** One of two limiters: login (5/15min) or recovery start
(3/hour).

**Fix.** Wait, or restart the server to reset the in-memory counters.

### 404 from /.well-known/assetlinks.json

**Cause.** Reverse proxy doesn't have a matching location for it, or
proxies it under the wrong prefix.

**Fix.** Add a top-level `location = /.well-known/assetlinks.json`
that forwards to `http://<kestrel>/.well-known/assetlinks.json`. See
`docs/DEPLOY.md` → *nginx* → at-prefix example.
