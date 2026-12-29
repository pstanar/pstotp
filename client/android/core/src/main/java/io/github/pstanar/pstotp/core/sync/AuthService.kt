package io.github.pstanar.pstotp.core.sync

import io.github.pstanar.pstotp.core.api.AuthApi
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.crypto.ApprovalCode
import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.ClientProof
import io.github.pstanar.pstotp.core.crypto.DeviceProofs
import io.github.pstanar.pstotp.core.crypto.Ecdh
import io.github.pstanar.pstotp.core.crypto.EnvelopeHelper
import io.github.pstanar.pstotp.core.crypto.LocalKdf
import io.github.pstanar.pstotp.core.crypto.RecoveryCodes
import io.github.pstanar.pstotp.core.crypto.RecoveryEnvelope
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.crypto.StepUpProof
import io.github.pstanar.pstotp.core.model.PendingRecovery
import androidx.room.withTransaction
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.api.RecoveryApi
import io.github.pstanar.pstotp.core.api.WebAuthnApi
import io.github.pstanar.pstotp.core.model.api.DeviceChallenge
import io.github.pstanar.pstotp.core.model.api.DeviceDto
import io.github.pstanar.pstotp.core.model.api.DeviceProof
import io.github.pstanar.pstotp.core.model.api.LoginCompleteResponse
import io.github.pstanar.pstotp.core.model.api.LoginEnvelopes
import io.github.pstanar.pstotp.core.model.api.Envelope
import io.github.pstanar.pstotp.core.model.api.KdfConfig
import io.github.pstanar.pstotp.core.model.api.PasswordVerifierDto
import io.github.pstanar.pstotp.core.model.api.RecoveryDto
import io.github.pstanar.pstotp.core.model.api.RecoveryMaterialResponse
import io.github.pstanar.pstotp.core.model.api.RecoveryRedeemResponse
import io.github.pstanar.pstotp.core.model.api.WebAuthnBeginResponse
import io.github.pstanar.pstotp.core.repository.AccountKeyMismatchException
import io.github.pstanar.pstotp.core.repository.AccountKeyStore
import io.github.pstanar.pstotp.core.repository.LocalPassword
import io.github.pstanar.pstotp.core.repository.SessionDetails
import io.github.pstanar.pstotp.core.repository.UnsavedRecoveryCodes
import io.github.pstanar.pstotp.core.session.AccountGate
import io.github.pstanar.pstotp.core.session.SignInCancelledException
import io.github.pstanar.pstotp.core.session.VaultLockedException
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.util.optStringOrNull
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.security.KeyPair
import java.util.Base64

/**
 * Orchestrates server authentication: login, token storage, ECDH key management.
 *
 * Login flow:
 * 1. Generate/load ECDH key pair
 * 2. Request login challenge (nonce + KDF config)
 * 3. Derive password verifier via Argon2id + HKDF
 * 4. Compute client proof (HMAC-SHA256)
 * 5. Complete login → receive tokens + envelopes
 * 6. Decrypt vault key from the password envelope
 */
class AuthService(
    private val context: android.content.Context,
    private val db: AppDatabase,
    private val apiClient: ApiClient,
    private val authApi: AuthApi,
    private val session: VaultSession,
    private val gate: AccountGate = AccountGate.shared,
) {
    private val settingsDao = db.settingsDao()
    private val keyStore = AccountKeyStore(db)

    /**
     * The key the local password envelope is built from. Offline unlock (and the local verifier) always derive the
     * password key with the pinned Argon2 parameters, so when the account's own parameters differ (the server
     * accepts others within its bounds) the server-parameter key would never match at the lock screen: "Incorrect
     * password", with no way back in. Derive a second key with the pinned parameters for the local envelope; the
     * server-parameter key is still the one for the login proof and the server's envelopes.
     */
    private suspend fun localEnvelopeAuthKey(
        password: String,
        salt: ByteArray,
        kdf: KdfConfig,
        serverAuthKey: ByteArray,
    ): ByteArray =
        if (LocalKdf.isPinnedDefault(kdf.memoryMb, kdf.iterations, kdf.parallelism)) serverAuthKey
        else Argon2.hash(password, salt)

    /** Remembers whether account recovery would fail, for the notice that asks for new recovery codes. */
    private suspend fun saveRecoveryOutdated(outdated: Boolean) {
        settingsDao.set(SettingsEntity(SettingsKeys.RECOVERY_OUTDATED, outdated.toString()))
    }

    /**
     * Makes [vaultKey] this device's vault key, in the database and in memory, then starts the account's session. What
     * is stored under the [ticket]'s key moves to the new one.
     *
     * The tokens come after the key: with them, a sync could push entries that are still under the old key.
     *
     * Call it inside [AccountGate.change], and not cancellable, so that it doesn't stop half-way.
     *
     * @param cancelOnLock whether a lock since the [ticket] cancels it.
     * @param password null if nothing proves where [vaultKey] came from. Then it has to be this device's key already, and
     *   the local password stays as it is.
     * @param recoveryCodes the account's new recovery codes, if it has any. They need a [password].
     * @throws SignInCancelledException if a lock cancelled it. Nothing has changed.
     * @throws AccountKeyMismatchException if the vault would not open with [vaultKey], or if it had to be this device's key
     *   and isn't. Nothing has changed.
     */
    private suspend fun adoptAccount(
        ticket: VaultSession.Ticket,
        vaultKey: ByteArray,
        cancelOnLock: Boolean,
        password: LocalPassword?,
        details: SessionDetails,
        accessToken: String?,
        refreshToken: String?,
        forcePasswordReset: Boolean = false,
        recoveryCodes: List<String>? = null,
    ) {
        session.adopt(ticket, vaultKey, cancelOnLock) { beforeCommit ->
            if (password != null) keyStore.replace(ticket.key, vaultKey, password, details, recoveryCodes, beforeCommit)
            else keyStore.keep(vaultKey, details, beforeCommit)
        }
        // Without tokens there is no session to connect with, and an earlier account's must not be used for this one.
        if (accessToken == null || refreshToken == null) {
            forgetTokens()
            return
        }
        // An earlier account's tokens must only go to the server that issued them, and its forced password change is over.
        apiClient.clearTokens()
        apiClient.baseUrl = details.serverUrl
        persistTokens(accessToken, refreshToken)
        if (forcePasswordReset) apiClient.requirePasswordReset()
        keyStore.markConnected()
    }

    /**
     * The end of a sign-in with a password, once [vaultKey] is open: the device moves to the account.
     *
     * @return null, or why it was refused. Then nothing has changed here, and the sign-in's session is ended on the server.
     */
    private suspend fun finishSignIn(
        server: AuthApi,
        serverUrl: String,
        email: String,
        signIn: LoginCompleteResponse,
        ticket: VaultSession.Ticket,
        vaultKey: ByteArray,
        password: LocalPassword,
        ecdhKeyPair: KeyPair,
    ): String? {
        val refusal = try {
            adoptSignIn(serverUrl, email, signIn, ticket, vaultKey, password, ecdhKeyPair)
            null
        } catch (e: SignInCancelledException) {
            e.message
        } catch (e: AccountKeyMismatchException) {
            e.message
        }
        if (refusal != null) server.logout(signIn.refreshToken)
        return refusal
    }

    /** [adoptAccount] for a sign-in. Locking the vault meanwhile cancels it. */
    private suspend fun adoptSignIn(
        serverUrl: String,
        email: String,
        signIn: LoginCompleteResponse,
        ticket: VaultSession.Ticket,
        vaultKey: ByteArray,
        password: LocalPassword?,
        ecdhKeyPair: KeyPair,
    ) {
        val details = SessionDetails(
            serverUrl = serverUrl,
            userId = signIn.userId,
            deviceId = signIn.device.deviceId,
            email = email,
            recoveryOutdated = signIn.envelopes?.recoveryOutdated == true,
        )
        withContext(NonCancellable) {
            gate.change {
                adoptAccount(
                    ticket, vaultKey, cancelOnLock = true, password, details,
                    signIn.accessToken, signIn.refreshToken, signIn.forcePasswordReset,
                )
                // For future passkey sign-ins, which have no password.
                rebuildDeviceEnvelope(vaultKey, ecdhKeyPair)
            }
        }
    }

    /** Write both tokens atomically to SecureStore and update in-memory client. */
    private fun persistTokens(accessToken: String, refreshToken: String) {
        apiClient.setTokens(accessToken, refreshToken)
        SecureStore.setAll(
            context,
            mapOf(SecureStore.ACCESS_TOKEN to accessToken, SecureStore.REFRESH_TOKEN to refreshToken),
        )
    }

    private fun forgetTokens() {
        apiClient.clearTokens()
        SecureStore.remove(context, SecureStore.ACCESS_TOKEN)
        SecureStore.remove(context, SecureStore.REFRESH_TOKEN)
    }

    suspend fun isConnected(): Boolean =
        settingsDao.get(SettingsKeys.MODE) == SettingsKeys.MODE_CONNECTED && SecureStore.get(context, SecureStore.ACCESS_TOKEN) != null

    suspend fun getServerUrl(): String? = settingsDao.get(SettingsKeys.SERVER_URL)

    /** This device's id on the server, or null when it is not connected. */
    suspend fun getDeviceId(): String? = settingsDao.get(SettingsKeys.DEVICE_ID)

    /**
     * Log in to the server and move this device to the account's vault key.
     *
     * @param serverUrl Base URL (e.g., "https://totp.example.com/api")
     * @param email User's email
     * @param password User's password
     * @param ticket Taken when the user asked to connect. What is stored under its key moves to the account's key, and
     *   locking the vault after it was taken cancels the sign-in
     * @return Approved once the account's key and session are in use
     */
    suspend fun login(
        serverUrl: String,
        email: String,
        password: String,
        ticket: VaultSession.Ticket,
    ): LoginResult {
        val server = AuthApi(apiClient.withoutSession(serverUrl))

        // Load or generate ECDH key pair
        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()
        val device = deviceDto(ecdhKeyPair)

        // Step 1: Request login challenge
        val challenge = server.requestLoginChallenge(email, device)
        val kdf = challenge.challenge.kdf
        val nonce = Base64.getDecoder().decode(challenge.challenge.nonce)
        val salt = Base64.getDecoder().decode(kdf.salt)

        // Step 2: Derive auth key using server's KDF config
        val authKey = Argon2.hash(password, salt, kdf.memoryMb, kdf.iterations, kdf.parallelism)

        // Step 3: Derive verifier and compute proof
        val verifier = KeyDerivation.deriveVerifier(authKey)
        val proof = ClientProof.compute(verifier, nonce, challenge.loginSessionId)
        val proofB64 = Base64.getEncoder().encodeToString(proof)

        // Step 4: Complete login
        val result = server.completeLogin(
            challenge.loginSessionId, proofB64,
            deviceProof(ecdhKeyPair, challenge.deviceChallenge, DeviceProofs.LOGIN, challenge.loginSessionId),
        )

        // Step 5: Handle device status. A pending sign-in stores nothing: with the new account's session and
        // this device's own vault key, the next sync or new recovery codes would damage the account.
        if (result.device.status == "pending") {
            return LoginResult.PendingApproval(ApprovalCode.compute(email, device.devicePublicKey))
        }

        // Step 6: Decrypt the vault key
        val serverVaultKey = openPasswordEnvelope(result.envelopes, authKey)
        if (serverVaultKey == null) {
            server.logout(result.refreshToken)
            return LoginResult.Error("No envelope available to decrypt vault key")
        }

        // Step 7: Offline password and biometric unlocks have to give the key that synced entries are encrypted with.
        // A device that had its own local vault gets a different key from the server than it has now.
        try {
            val localPassword = LocalPassword(salt, localEnvelopeAuthKey(password, salt, kdf, authKey))
            val refusal = finishSignIn(server, serverUrl, email, result, ticket, serverVaultKey, localPassword, ecdhKeyPair)
            return if (refusal == null) LoginResult.Approved else LoginResult.Error(refusal)
        } finally {
            serverVaultKey.fill(0)
        }
    }

    // --- Passkey login ---

    /** Starts the ceremony that [passkeyLogin] completes. */
    suspend fun beginPasskeyLogin(serverUrl: String, email: String): WebAuthnBeginResponse =
        WebAuthnApi(apiClient.withoutSession(serverUrl)).beginAssertion(email = email)

    /**
     * Complete a passkey login after the Credential Manager ceremony.
     *
     * Unlike password login, passkey login has no authKey, so the vault key
     * can only come from the ECDH device envelope. Anyone who knows the
     * device's public key can make one, so that key is only used if it is this
     * device's own already. Otherwise returns NeedPassword so the UI can
     * prompt. Nothing is stored unless the result is Adopted.
     *
     * @param serverUrl Base URL
     * @param email User's email (used to persist settings)
     * @param assertionResponseJson JSON from Credential Manager getPasskey()
     * @param ticket As in [login], except that it may come from a locked vault, which is then unlocked
     * @param deviceChallenge From [beginPasskeyLogin]
     * @return PasskeyLoginResult with the outcome
     */
    suspend fun passkeyLogin(
        serverUrl: String,
        email: String,
        assertionResponseJson: String,
        ceremonyId: String,
        ticket: VaultSession.Ticket,
        deviceChallenge: DeviceChallenge?,
    ): PasskeyLoginResult {
        val server = apiClient.withoutSession(serverUrl)

        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()
        val device = deviceDto(ecdhKeyPair)

        val result = WebAuthnApi(server).completeAssertionForLogin(
            ceremonyId, assertionResponseJson, device,
            deviceProof(ecdhKeyPair, deviceChallenge, DeviceProofs.PASSKEY, ceremonyId),
        )

        // Device pending — needs approval from an existing device
        if (result.device.status == "pending") {
            return PasskeyLoginResult.PendingApproval(ApprovalCode.compute(email, device.devicePublicKey))
        }

        // Try device envelope (ECDH — no password needed)
        val deviceVaultKey = result.envelopes?.device?.let { envelope ->
            try {
                Ecdh.unpackDeviceEnvelope(envelope.ciphertext, envelope.nonce, ecdhKeyPair.private)
            } catch (_: Exception) { null }
        }

        if (deviceVaultKey != null) {
            try {
                adoptSignIn(serverUrl, email, result, ticket, deviceVaultKey, password = null, ecdhKeyPair)
                return PasskeyLoginResult.Adopted
            } catch (e: SignInCancelledException) {
                AuthApi(server).logout(result.refreshToken)
                return PasskeyLoginResult.Error(e.message!!, signInOver = true)
            } catch (_: AccountKeyMismatchException) {
                // Not this device's key: the password has to prove it.
            } finally {
                deviceVaultKey.fill(0)
            }
        }

        if (result.envelopes?.password != null) {
            return PasskeyLoginResult.NeedPassword(result)
        }

        AuthApi(server).logout(result.refreshToken)
        return PasskeyLoginResult.Error("No envelope available to decrypt vault key")
    }

    /**
     * Complete passkey login when user provides password for password envelope decryption.
     * Called with the response from PasskeyLoginResult.NeedPassword.
     *
     * @param ticket As in [login], except that it may come from a locked vault. The device's own key is unknown then, so
     *   the account's key has to open the vault as it is.
     */
    suspend fun passkeyUnlockWithPassword(
        serverUrl: String,
        email: String,
        password: String,
        signIn: LoginCompleteResponse,
        ticket: VaultSession.Ticket,
    ): PasskeyLoginResult {
        val server = AuthApi(apiClient.withoutSession(serverUrl))

        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()
        val device = deviceDto(ecdhKeyPair)

        // Get KDF config from server
        val challenge = server.requestLoginChallenge(email, device)
        val kdf = challenge.challenge.kdf
        val salt = Base64.getDecoder().decode(kdf.salt)

        val authKey = Argon2.hash(password, salt, kdf.memoryMb, kdf.iterations, kdf.parallelism)
        val vaultKey = openPasswordEnvelope(signIn.envelopes, authKey)
            ?: return PasskeyLoginResult.Error("Incorrect password")

        try {
            val localPassword = LocalPassword(salt, localEnvelopeAuthKey(password, salt, kdf, authKey))
            val refusal = finishSignIn(server, serverUrl, email, signIn, ticket, vaultKey, localPassword, ecdhKeyPair)
            return if (refusal == null) PasskeyLoginResult.Adopted else PasskeyLoginResult.Error(refusal, signInOver = true)
        } finally {
            vaultKey.fill(0)
        }
    }

    /** Starts the ceremony that [recoveryWebAuthnStepUp] completes. */
    suspend fun beginRecoveryStepUp(serverUrl: String, recoverySessionId: String): WebAuthnBeginResponse =
        WebAuthnApi(apiClient.withoutSession(serverUrl)).beginAssertion(recoverySessionId = recoverySessionId)

    /**
     * Complete the WebAuthn step-up during recovery.
     * Called after getting "webauthn_required" from getRecoveryMaterial.
     */
    suspend fun recoveryWebAuthnStepUp(
        serverUrl: String,
        ceremonyId: String,
        assertionResponseJson: String,
    ) {
        WebAuthnApi(apiClient.withoutSession(serverUrl)).completeAssertionForRecovery(ceremonyId, assertionResponseJson)
    }

    /**
     * Runs [requestAndAdopt], which makes a change that the server can't undo and then calls [adoptAccount]. A sync that
     * is running ends before the request: once the server has the new recovery codes, nothing may hold up storing them.
     *
     * Can be cancelled until the request is sent, but not after: the caller would never see the answer.
     *
     * @throws AccountKeyMismatchException without sending anything, if the vault can't move to [vaultKey].
     */
    private suspend fun moveToAccount(
        ticket: VaultSession.Ticket,
        vaultKey: ByteArray,
        requestAndAdopt: suspend () -> Unit,
    ) = gate.change {
        keyStore.checkReplace(ticket.key, vaultKey)
        currentCoroutineContext().ensureActive()
        withContext(NonCancellable) { requestAndAdopt() }
    }

    /**
     * Register a new account on the server.
     *
     * Generates all cryptographic material: vault key, password verifier,
     * password envelope, device envelope, recovery codes + envelope. When it
     * returns, the new account's vault key is this device's key, and the codes are in [UnsavedRecoveryCodes].
     *
     * Neither a lock nor leaving the screen stops it once the request is sent: the server may already have the account.
     *
     * @param ticket What is stored under its key moves to the new account's key
     * @throws AccountKeyMismatchException if the vault can't move. Nothing was sent.
     */
    suspend fun register(
        serverUrl: String,
        email: String,
        password: String,
        registrationSessionId: String?,
        ticket: VaultSession.Ticket,
    ) {
        // Generate vault key and salt
        val vaultKey = KeyDerivation.generateVaultKey()
        try {
            val salt = KeyDerivation.generateSalt()

            // Derive password material
            val authKey = KeyDerivation.derivePasswordAuthKey(password, salt)
            val verifier = KeyDerivation.deriveVerifier(authKey)
            val envelopeKey = KeyDerivation.deriveEnvelopeKey(authKey)

            val kdfConfig = KdfConfig.default(Base64.getEncoder().encodeToString(salt))

            val passwordVerifier = PasswordVerifierDto(
                verifier = Base64.getEncoder().encodeToString(verifier),
                kdf = kdfConfig,
            )

            // Password envelope: encrypt vault key with envelope key
            val passwordEnvelope = EnvelopeHelper.encrypt(envelopeKey, vaultKey)

            // ECDH device envelope
            val ecdhKeyPair = Ecdh.generateKeyPair()
            val deviceEnvelopeParts = Ecdh.packDeviceEnvelope(vaultKey, ecdhKeyPair.public)
            val deviceEnvelope = Envelope(deviceEnvelopeParts.ciphertext, deviceEnvelopeParts.nonce)

            val device = deviceDto(ecdhKeyPair)

            // Recovery codes (hashed under their own salt, not the password's) and the recovery envelope. The
            // envelope is wrapped under a key derived from the password, so recovery can open it with the same
            // password (proven via step-up auth during the recovery flow).
            val recoveryCodeSet = RecoveryCodes.generate()
            val recovery = recoveryCodeSet.toDto(RecoveryEnvelope.build(authKey, vaultKey))

            moveToAccount(ticket, vaultKey) {
                val result = AuthApi(apiClient.withoutSession(serverUrl)).register(
                    registrationSessionId = registrationSessionId,
                    email = email,
                    passwordVerifier = passwordVerifier,
                    passwordEnvelope = passwordEnvelope,
                    device = device,
                    deviceEnvelope = deviceEnvelope,
                    recovery = recovery,
                )
                // First of all: without the device's key, a later sign-in from this phone would be a new device that waits
                // for an approval nobody can give.
                persistEcdhKeyPair(ecdhKeyPair)
                adoptAccount(
                    ticket, vaultKey, cancelOnLock = false, LocalPassword(salt, authKey),
                    SessionDetails(serverUrl, result.userId, result.deviceId, email, recoveryOutdated = false),
                    result.accessToken, result.refreshToken, recoveryCodes = recoveryCodeSet.codes,
                )
            }
        } finally {
            vaultKey.fill(0)
        }
    }

    /**
     * Change password on the server.
     *
     * Requires step-up authentication: a fresh login challenge + proof using the
     * current password, then sends the new verifier and password envelope.
     * Cancelling the caller doesn't stop it once the request is sent: the
     * server may already have the new password.
     *
     * @throws AccountKeyMismatchException if the device moved to another account meanwhile. Nothing was sent.
     */
    suspend fun changePassword(
        email: String,
        currentPassword: String,
        newPassword: String,
        vaultKey: ByteArray,
    ): ChangePasswordResult {
        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()

        // Step 1: Prove the current password with a fresh login challenge
        val (currentProof, _) = requestStepUp(authApi, email, currentPassword, ecdhKeyPair)

        // Step 2: Derive new password material
        val newSalt = KeyDerivation.generateSalt()
        val newAuthKey = KeyDerivation.derivePasswordAuthKey(newPassword, newSalt)
        val newVerifier = KeyDerivation.deriveVerifier(newAuthKey)
        val newEnvelopeKey = KeyDerivation.deriveEnvelopeKey(newAuthKey)

        val newKdfConfig = KdfConfig.default(Base64.getEncoder().encodeToString(newSalt))

        val newVerifierDto = org.json.JSONObject().apply {
            put("verifier", Base64.getEncoder().encodeToString(newVerifier))
            put("kdf", newKdfConfig.toJson())
        }

        val newEnvelope = EnvelopeHelper.encrypt(newEnvelopeKey, vaultKey).toJson()

        // The recovery envelope is wrapped under a key derived from the password as well, so it has
        // to move with it (same request, same transaction on the server); otherwise recovery after
        // a password change would open nothing.
        val newRecoveryEnvelope = RecoveryEnvelope.build(newAuthKey, vaultKey).toJson()

        whileStillIn(vaultKey) {
            // Step 3: Call server
            val response = authApi.changePassword(currentProof, newVerifierDto, newEnvelope, newRecoveryEnvelope)

            // Step 4: Persist local password material FIRST (must succeed before tokens update)
            // If this fails after the server accepted the change, offline unlock would be
            // out of sync. By writing credentials before tokens, we ensure the critical
            // path completes atomically before updating the session.
            // vault key is UNCHANGED by password change, only the password-derived
            // wrapper rotates — so biometric (which wraps the raw key) stays valid.
            keyStore.changePassword(LocalPassword(newSalt, newAuthKey), vaultKey)
            // The request replaced the recovery envelope along with the password.
            saveRecoveryOutdated(false)

            // Step 5: Now safe to update tokens
            val newAccessToken = if (response.isNull("accessToken")) null else response.getString("accessToken")
            val newRefreshToken = if (response.isNull("refreshToken")) null else response.getString("refreshToken")
            if (newAccessToken != null && newRefreshToken != null) {
                persistTokens(newAccessToken, newRefreshToken)
            }

            // The server refused the device envelope while a reset was forced, so it is made now.
            if (apiClient.passwordResetRequired.value) {
                apiClient.passwordResetDone()
                rebuildDeviceEnvelope(vaultKey, ecdhKeyPair)
            }
        }

        return ChangePasswordResult.Success
    }

    // --- Recovery ---

    /**
     * Step 1: Redeem a recovery code. Proves password knowledge via step-up auth.
     * Returns the recovery session ID and hold period info.
     */
    suspend fun redeemRecoveryCode(
        serverUrl: String,
        email: String,
        password: String,
        recoveryCode: String,
    ): RecoveryRedeemResponse {
        val server = apiClient.withoutSession(serverUrl)

        // Use persisted ECDH key pair for consistent device identity across recovery steps
        val (verifierProof, _) = requestStepUp(AuthApi(server), email, password, loadOrGenerateEcdhKeyPair())

        return RecoveryApi(server).redeemRecoveryCode(email, recoveryCode, verifierProof)
    }

    // --- Pending recovery (survives leaving the screen during the hold period) ---

    suspend fun savePendingRecovery(pending: PendingRecovery) {
        settingsDao.set(SettingsEntity(SettingsKeys.PENDING_RECOVERY, pending.toJson()))
    }

    suspend fun loadPendingRecovery(): PendingRecovery? =
        PendingRecovery.fromJson(settingsDao.get(SettingsKeys.PENDING_RECOVERY))

    suspend fun clearPendingRecovery() {
        settingsDao.delete(SettingsKeys.PENDING_RECOVERY)
    }

    /**
     * Step 2: Check if recovery material is ready (after hold period).
     * Uses the persisted ECDH key pair so the replacement device identity
     * matches what completeRecovery will use.
     */
    suspend fun getRecoveryMaterial(
        serverUrl: String,
        sessionId: String,
    ): RecoveryMaterialResponse {
        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()
        val device = deviceDto(ecdhKeyPair)

        return RecoveryApi(apiClient.withoutSession(serverUrl)).getRecoveryMaterial(sessionId, device)
    }

    /**
     * Step 3: Complete recovery — decrypt vault key from recovery envelope,
     * generate new recovery codes, create replacement device. When it returns,
     * the account's vault key is this device's key.
     *
     * Neither a lock nor leaving the screen stops it once the request is sent: the server completes a recovery only
     * once, and replaces the recovery codes with it.
     *
     * When it returns, the new recovery codes are in [UnsavedRecoveryCodes].
     *
     * @param ticket What is stored under its key moves to the account's key
     * @param deviceChallenge From [getRecoveryMaterial]
     * @throws AccountKeyMismatchException if the vault can't move. The recovery is not completed.
     */
    suspend fun completeRecovery(
        serverUrl: String,
        email: String,
        password: String,
        sessionId: String,
        recoveryEnvelope: Envelope,
        replacementDeviceId: String,
        ticket: VaultSession.Ticket,
        deviceChallenge: DeviceChallenge?,
    ) {
        val server = apiClient.withoutSession(serverUrl)

        // Use the SAME persisted ECDH key pair that getRecoveryMaterial registered
        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()
        val device = deviceDto(ecdhKeyPair)

        // Get KDF config from server to derive authKey
        val challenge = AuthApi(server).requestLoginChallenge(email, device)
        val kdf = challenge.challenge.kdf
        val salt = Base64.getDecoder().decode(kdf.salt)

        val authKey = Argon2.hash(password, salt, kdf.memoryMb, kdf.iterations, kdf.parallelism)
        val recoveryUnlockKey = KeyDerivation.deriveRecoveryUnlockKey(authKey)

        // Decrypt recovery envelope
        val vaultKey = EnvelopeHelper.decrypt(recoveryUnlockKey, recoveryEnvelope)
        try {
            val localPassword = LocalPassword(salt, localEnvelopeAuthKey(password, salt, kdf, authKey))

            // New recovery codes, and a new recovery envelope encrypted with the password-derived key
            val newCodeSet = RecoveryCodes.generate()
            val rotatedRecovery = newCodeSet.toDto(RecoveryEnvelope.build(authKey, vaultKey))

            // Device envelope for the replacement device (same key pair as getRecoveryMaterial)
            val deviceEnvelopeParts = Ecdh.packDeviceEnvelope(vaultKey, ecdhKeyPair.public)
            val deviceEnvelope = Envelope(deviceEnvelopeParts.ciphertext, deviceEnvelopeParts.nonce)

            val deviceProof = deviceProof(ecdhKeyPair, deviceChallenge, DeviceProofs.RECOVERY, sessionId)

            moveToAccount(ticket, vaultKey) {
                val response = RecoveryApi(server)
                    .completeRecovery(sessionId, replacementDeviceId, deviceEnvelope, rotatedRecovery, deviceProof)
                // The server no longer knows the session, so there is nothing left to resume.
                clearPendingRecovery()
                adoptAccount(
                    ticket, vaultKey, cancelOnLock = false, localPassword,
                    SessionDetails(
                        serverUrl = serverUrl,
                        userId = response.optStringOrNull("userId") ?: replacementDeviceId,
                        deviceId = replacementDeviceId,
                        email = email,
                        recoveryOutdated = false,
                    ),
                    accessToken = response.optStringOrNull("accessToken"),
                    refreshToken = response.optStringOrNull("refreshToken"),
                    forcePasswordReset = response.optBoolean("forcePasswordReset"),
                    recoveryCodes = newCodeSet.codes,
                )
            }
        } finally {
            vaultKey.fill(0)
        }
    }

    /**
     * Answers a fresh login challenge with [password]: the step-up proof the server verifies in the request
     * that carries it, plus the password's key under the server's KDF (what the recovery envelope derives from).
     */
    private suspend fun requestStepUp(
        server: AuthApi,
        email: String,
        password: String,
        ecdhKeyPair: KeyPair,
    ): Pair<org.json.JSONObject, ByteArray> {
        val device = deviceDto(ecdhKeyPair)
        val challenge = server.requestLoginChallenge(email, device)
        val kdf = challenge.challenge.kdf
        val salt = Base64.getDecoder().decode(kdf.salt)
        val authKey = Argon2.hash(password, salt, kdf.memoryMb, kdf.iterations, kdf.parallelism)
        return StepUpProof.build(authKey, challenge.challenge.nonce, challenge.loginSessionId) to authKey
    }

    /**
     * Replaces the recovery codes; the new ones are then in [UnsavedRecoveryCodes]. Requires the password to derive the
     * recovery unlock key. Neither a lock nor cancelling the caller stops it once the request is sent: the server may
     * already have replaced the codes.
     */
    suspend fun regenerateRecoveryCodes(email: String, password: String, ticket: VaultSession.Ticket) {
        val vaultKey = ticket.key ?: throw VaultLockedException()
        // The server verifies the password proof before it replaces the codes, so a typo can no longer
        // produce codes whose recovery envelope could never be opened.
        val (currentProof, authKey) = requestStepUp(authApi, email, password, loadOrGenerateEcdhKeyPair())

        val codeSet = RecoveryCodes.generate()
        val recovery = codeSet.toDto(RecoveryEnvelope.build(authKey, vaultKey))
        whileStillIn(vaultKey) {
            RecoveryApi(apiClient).regenerateCodes(recovery, currentProof)
            UnsavedRecoveryCodes(db).store(codeSet.codes, vaultKey)
            saveRecoveryOutdated(false)
        }
    }

    /**
     * Sends a change to the account that [vaultKey] belongs to and stores the outcome, without the device moving to
     * another account in between. Can be cancelled until it starts.
     *
     * @throws AccountKeyMismatchException without running [block], if the device has moved already.
     */
    private suspend fun whileStillIn(vaultKey: ByteArray, block: suspend () -> Unit) = gate.work {
        if (keyStore.isReplaced(vaultKey)) {
            throw AccountKeyMismatchException("This phone has moved to another account meanwhile. Nothing was changed.")
        }
        currentCoroutineContext().ensureActive()
        withContext(NonCancellable) { block() }
    }

    /** Begin registration — request verification code. */
    suspend fun registerBegin(serverUrl: String, email: String) =
        AuthApi(apiClient.withoutSession(serverUrl)).registerBegin(email)

    /** Verify email during registration. */
    suspend fun verifyEmail(serverUrl: String, registrationSessionId: String, code: String) =
        AuthApi(apiClient.withoutSession(serverUrl)).verifyEmail(registrationSessionId, code)

    /** Ends the session on the server (best effort) and forgets it here. Is carried out even if the caller is cancelled. */
    suspend fun logout() = withContext(NonCancellable) {
        gate.change {
            authApi.logout(apiClient.refreshToken)
            forgetTokens()

            db.withTransaction {
                settingsDao.set(SettingsEntity(SettingsKeys.MODE, SettingsKeys.MODE_STANDALONE))
                // The icon library's server version goes too: the next account (or the same one, later) has to count
                // as "never synced", so its first sync merges instead of replacing the server's library.
                for (key in listOf(
                    SettingsKeys.SERVER_URL, SettingsKeys.DEVICE_ID, SettingsKeys.USER_ID, SettingsKeys.LAST_SYNC_AT,
                    SettingsKeys.ICON_LIBRARY_SERVER_VERSION, SettingsKeys.RECOVERY_OUTDATED,
                )) {
                    settingsDao.delete(key)
                }
            }
        }
    }

    /** Restore API client tokens from persisted settings (called on app startup). */
    suspend fun restoreSession() {
        val serverUrl = settingsDao.get(SettingsKeys.SERVER_URL) ?: return
        val accessToken = SecureStore.get(context, SecureStore.ACCESS_TOKEN) ?: return
        val refreshToken = SecureStore.get(context, SecureStore.REFRESH_TOKEN) ?: return
        apiClient.baseUrl = serverUrl
        apiClient.setTokens(accessToken, refreshToken)
    }

    // --- ECDH key management ---

    /**
     * Load or generate ECDH key pair.
     * Keys are stored in SecureStore (Keystore-backed),
     * NOT wrapped with the vault key — this breaks the circular dependency
     * so the device envelope can decrypt without the password.
     */
    private fun loadOrGenerateEcdhKeyPair(): KeyPair {
        val existingPubB64 = SecureStore.get(context, SecureStore.ECDH_PUBLIC_KEY)
        val existingPrivB64 = SecureStore.get(context, SecureStore.ECDH_PRIVATE_KEY)

        if (existingPubB64 != null && existingPrivB64 != null) {
            try {
                val privateKey = Ecdh.importPrivateKey(Base64.getDecoder().decode(existingPrivB64))
                val publicKey = Ecdh.importPublicKey(Base64.getDecoder().decode(existingPubB64))
                return KeyPair(publicKey, privateKey)
            } catch (_: Exception) {
                // Key corrupted — regenerate
            }
        }

        val keyPair = Ecdh.generateKeyPair()
        persistEcdhKeyPair(keyPair)
        return keyPair
    }

    /** This device, as the server knows it. */
    private fun deviceDto(keyPair: KeyPair): DeviceDto =
        DeviceDto.android(Base64.getEncoder().encodeToString(Ecdh.exportPublicKey(keyPair.public)))

    /** Null if the server sent no [challenge]: it is older than the proofs and doesn't ask for one. */
    private fun deviceProof(
        keyPair: KeyPair,
        challenge: DeviceChallenge?,
        purpose: String,
        sessionId: String,
    ): DeviceProof? = challenge?.let { DeviceProofs.compute(keyPair, it, purpose, sessionId) }

    private fun persistEcdhKeyPair(keyPair: KeyPair) {
        val pubBytes = Ecdh.exportPublicKey(keyPair.public)
        val privBytes = Ecdh.exportPrivateKey(keyPair.private)

        SecureStore.set(context, SecureStore.ECDH_PUBLIC_KEY, Base64.getEncoder().encodeToString(pubBytes))
        SecureStore.set(context, SecureStore.ECDH_PRIVATE_KEY, Base64.getEncoder().encodeToString(privBytes))
    }

    /**
     * The vault key from the password envelope, or null when it is missing or doesn't open.
     *
     * Only the password proves where the key came from. A device envelope can be made by anyone who knows the
     * device's public key, so its key must never replace the local one.
     */
    private fun openPasswordEnvelope(envelopes: LoginEnvelopes?, authKey: ByteArray): ByteArray? {
        val envelope = envelopes?.password ?: return null
        return try {
            EnvelopeHelper.decrypt(KeyDerivation.deriveEnvelopeKey(authKey), envelope)
        } catch (_: Exception) {
            null
        }
    }

    private suspend fun rebuildDeviceEnvelope(vaultKey: ByteArray, keyPair: KeyPair) {
        try {
            val envelope = Ecdh.packDeviceEnvelope(vaultKey, keyPair.public)
            val devicesApi = io.github.pstanar.pstotp.core.api.DevicesApi(apiClient)
            devicesApi.updateSelfEnvelope(Envelope(envelope.ciphertext, envelope.nonce))
        } catch (_: Exception) {
            // Best-effort — will retry on next login
        }
    }
}

sealed class LoginResult {
    /** The account's vault key and session are in use. */
    data object Approved : LoginResult()
    /** @param code the user enters it on the device that approves this one. */
    data class PendingApproval(val code: String) : LoginResult()
    data class Error(val message: String) : LoginResult()
}

sealed class ChangePasswordResult {
    data object Success : ChangePasswordResult()
    data class Error(val message: String) : ChangePasswordResult()
}

sealed class PasskeyLoginResult {
    /** The account's vault key and session are in use. */
    data object Adopted : PasskeyLoginResult()
    data class NeedPassword(val signIn: LoginCompleteResponse) : PasskeyLoginResult()
    /** @param code as in [LoginResult.PendingApproval]. */
    data class PendingApproval(val code: String) : PasskeyLoginResult()

    /** @param signInOver its session was ended on the server, so trying again needs a new passkey sign-in. */
    data class Error(val message: String, val signInOver: Boolean = false) : PasskeyLoginResult()
}
