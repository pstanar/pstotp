package io.github.pstanar.pstotp.core.sync

import io.github.pstanar.pstotp.core.api.AuthApi
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.crypto.AesGcm
import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.ClientProof
import io.github.pstanar.pstotp.core.crypto.Ecdh
import io.github.pstanar.pstotp.core.crypto.EnvelopeHelper
import io.github.pstanar.pstotp.core.crypto.KeystoreHelper
import io.github.pstanar.pstotp.core.crypto.LocalKdf
import io.github.pstanar.pstotp.core.crypto.RecoveryCodes
import io.github.pstanar.pstotp.core.crypto.RecoveryEnvelope
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.crypto.StepUpProof
import io.github.pstanar.pstotp.core.crypto.VaultKeyChange
import io.github.pstanar.pstotp.core.model.PendingRecovery
import androidx.room.withTransaction
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.api.RecoveryApi
import io.github.pstanar.pstotp.core.api.WebAuthnApi
import io.github.pstanar.pstotp.core.model.api.DeviceDto
import io.github.pstanar.pstotp.core.model.api.LoginCompleteResponse
import io.github.pstanar.pstotp.core.model.api.LoginEnvelopes
import io.github.pstanar.pstotp.core.model.api.Envelope
import io.github.pstanar.pstotp.core.model.api.KdfConfig
import io.github.pstanar.pstotp.core.model.api.PasswordVerifierDto
import io.github.pstanar.pstotp.core.model.api.RecoveryDto
import io.github.pstanar.pstotp.core.model.api.RecoveryMaterialResponse
import io.github.pstanar.pstotp.core.model.api.RecoveryRedeemResponse
import io.github.pstanar.pstotp.core.repository.AccountKeyMismatchException
import io.github.pstanar.pstotp.core.repository.AccountKeyStore
import io.github.pstanar.pstotp.core.repository.LocalPassword
import io.github.pstanar.pstotp.core.repository.SessionDetails
import io.github.pstanar.pstotp.core.session.SignInCancelledException
import io.github.pstanar.pstotp.core.session.VaultSession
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
    private fun localEnvelopeAuthKey(password: String, salt: ByteArray, kdf: KdfConfig, serverAuthKey: ByteArray): ByteArray =
        if (LocalKdf.isPinnedDefault(kdf.memoryMb, kdf.iterations, kdf.parallelism)) serverAuthKey
        else Argon2.hash(password, salt)

    /** Write multiple settings atomically inside a Room transaction. */
    private suspend fun persistSettings(vararg entries: SettingsEntity) {
        db.withTransaction {
            for (entry in entries) settingsDao.set(entry)
        }
    }

    /** Remembers whether account recovery would fail, for the notice that asks for new recovery codes. */
    private suspend fun saveRecoveryOutdated(outdated: Boolean) {
        settingsDao.set(SettingsEntity(SettingsKeys.RECOVERY_OUTDATED, outdated.toString()))
    }

    /**
     * Persist the session metadata of a passkey-only sign-in or a recovery:
     * server URL + user/device IDs + email + MODE. Only for a sign-in whose
     * vault key is open: before that (pending approval, need password) nothing
     * may be stored, or this device's vault key would be used with the new
     * account by the next sync or new recovery codes.
     */
    private suspend fun persistSession(
        serverUrl: String,
        userId: String,
        deviceId: String,
        email: String,
        mode: String = SettingsKeys.MODE_CONNECTED,
    ) {
        persistSettings(
            SettingsEntity(SettingsKeys.SERVER_URL, serverUrl),
            SettingsEntity(SettingsKeys.USER_ID, userId),
            SettingsEntity(SettingsKeys.DEVICE_ID, deviceId),
            SettingsEntity(SettingsKeys.EMAIL, email),
            SettingsEntity(SettingsKeys.MODE, mode),
        )
    }

    /**
     * Persist the local password envelope (KDF_SALT, PASSWORD_VERIFIER,
     * ENCRYPTED_VAULT_KEY) so future offline password unlocks return
     * exactly this vaultKey. Clears any previously-enrolled biometric by
     * default since its Keystore-wrapped copy of the old key would silently
     * disagree with the new one.
     *
     * `clearBiometric = false` is only correct when the vault key itself is
     * unchanged (e.g. password change where only the password-derived wrapper
     * is rotated). Any flow that *replaces* the vault key must clear biometric.
     */
    private suspend fun persistPasswordEnvelope(
        salt: ByteArray,
        authKey: ByteArray,
        vaultKey: ByteArray,
        clearBiometric: Boolean = true,
    ) {
        val verifier = KeyDerivation.deriveVerifier(authKey)
        val envelopeKey = KeyDerivation.deriveEnvelopeKey(authKey)
        val localEncryptedVaultKey = AesGcm.encrypt(envelopeKey, vaultKey)
        persistSettings(
            SettingsEntity(SettingsKeys.KDF_SALT, Base64.getEncoder().encodeToString(salt)),
            SettingsEntity(SettingsKeys.PASSWORD_VERIFIER, Base64.getEncoder().encodeToString(verifier)),
            SettingsEntity(SettingsKeys.ENCRYPTED_VAULT_KEY, Base64.getEncoder().encodeToString(localEncryptedVaultKey)),
        )
        if (clearBiometric) disableBiometricMaterial()
    }

    /**
     * Makes [vaultKey] this device's vault key, in the database and in memory, then starts the account's session. What
     * is stored under the [ticket]'s key moves to the new one.
     *
     * The tokens come after the key: with them, a sync could push entries that are still under the old key. Once
     * started, the caller being cancelled doesn't stop it half-way.
     *
     * @param cancelOnLock whether a lock since the [ticket] cancels it.
     * @throws SignInCancelledException if a lock cancelled it. Nothing has changed.
     * @throws AccountKeyMismatchException if the vault would not open with [vaultKey]. Nothing has changed.
     */
    private suspend fun adoptAccount(
        ticket: VaultSession.Ticket,
        vaultKey: ByteArray,
        cancelOnLock: Boolean,
        password: LocalPassword,
        details: SessionDetails,
        accessToken: String?,
        refreshToken: String?,
        forcePasswordReset: Boolean = false,
    ) = withContext(NonCancellable) {
        session.adopt(ticket, vaultKey, cancelOnLock) { beforeCommit ->
            keyStore.replace(ticket.key, vaultKey, password, details, beforeCommit)
        }
        if (accessToken != null && refreshToken != null) {
            // Another sign-in may have changed it meanwhile, and the tokens must only go to the server that issued them.
            apiClient.baseUrl = details.serverUrl.trimEnd('/')
            persistTokens(accessToken, refreshToken)
        }
        if (forcePasswordReset) apiClient.requirePasswordReset()
        keyStore.markConnected()
    }

    /**
     * The end of a sign-in with a password, once [vaultKey] is open: the device moves to the account.
     *
     * @return null, or why it was refused. Then nothing has changed here, and the sign-in's session is ended on the server.
     */
    private suspend fun finishSignIn(
        serverUrl: String,
        email: String,
        signIn: LoginCompleteResponse,
        ticket: VaultSession.Ticket,
        vaultKey: ByteArray,
        password: LocalPassword,
        ecdhKeyPair: KeyPair,
    ): String? {
        val details = SessionDetails(
            serverUrl = serverUrl,
            userId = signIn.userId,
            deviceId = signIn.device.deviceId,
            email = email,
            recoveryOutdated = signIn.envelopes?.recoveryOutdated == true,
        )
        val refusal = try {
            adoptAccount(
                ticket, vaultKey, cancelOnLock = true, password, details,
                signIn.accessToken, signIn.refreshToken, signIn.forcePasswordReset,
            )
            null
        } catch (e: SignInCancelledException) {
            e.message
        } catch (e: AccountKeyMismatchException) {
            e.message
        }
        if (refusal != null) {
            authApi.logout(signIn.refreshToken)
        } else {
            // For future passkey sign-ins, which have no password.
            rebuildDeviceEnvelope(vaultKey, ecdhKeyPair)
        }
        return refusal
    }

    /**
     * Clear any previously enrolled biometric material. Called after the vault
     * key we store locally is replaced by a key pulled from the server, since
     * a stale Keystore-wrapped key would decrypt to the old key and silently
     * break entry decryption after a local biometric unlock.
     */
    private suspend fun disableBiometricMaterial() {
        try { KeystoreHelper.deleteKey() } catch (_: Exception) { /* key may not exist */ }
        persistSettings(
            SettingsEntity(SettingsKeys.BIOMETRIC_ENABLED, "false"),
            SettingsEntity(SettingsKeys.BIOMETRIC_IV, ""),
            SettingsEntity(SettingsKeys.BIOMETRIC_ENCRYPTED_KEY, ""),
        )
    }

    /** Write both tokens atomically to SecureStore and update in-memory client. */
    private fun persistTokens(accessToken: String, refreshToken: String) {
        apiClient.setTokens(accessToken, refreshToken)
        SecureStore.setAll(
            context,
            mapOf(SecureStore.ACCESS_TOKEN to accessToken, SecureStore.REFRESH_TOKEN to refreshToken),
        )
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
        apiClient.baseUrl = serverUrl.trimEnd('/')

        // Load or generate ECDH key pair
        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()
        val publicKeyBytes = Ecdh.exportPublicKey(ecdhKeyPair.public)
        val publicKeyB64 = Base64.getEncoder().encodeToString(publicKeyBytes)

        val device = DeviceDto.android(publicKeyB64)

        // Step 1: Request login challenge
        val challenge = authApi.requestLoginChallenge(email, device)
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
        val result = authApi.completeLogin(challenge.loginSessionId, proofB64)

        // Step 5: Handle device status. A pending sign-in stores nothing (see persistSession).
        if (result.device.status == "pending") {
            return LoginResult.PendingApproval(result.approvalRequestId ?: result.device.deviceId)
        }

        // Step 6: Decrypt the vault key
        val serverVaultKey = openPasswordEnvelope(result.envelopes, authKey)
        if (serverVaultKey == null) {
            authApi.logout(result.refreshToken)
            return LoginResult.Error("No envelope available to decrypt vault key")
        }

        // Step 7: Offline password and biometric unlocks have to give the key that synced entries are encrypted with.
        // A device that had its own local vault gets a different key from the server than it has now.
        try {
            val localPassword = LocalPassword(salt, localEnvelopeAuthKey(password, salt, kdf, authKey))
            val refusal = finishSignIn(serverUrl, email, result, ticket, serverVaultKey, localPassword, ecdhKeyPair)
            return if (refusal == null) LoginResult.Approved else LoginResult.Error(refusal)
        } finally {
            serverVaultKey.fill(0)
        }
    }

    // --- Passkey login ---

    val webAuthnApi = WebAuthnApi(apiClient)

    /**
     * Complete a passkey login after the Credential Manager ceremony.
     *
     * Unlike password login, passkey login has no authKey, so the vault key
     * can only come from the ECDH device envelope. If only the password
     * envelope is available, returns NeedPassword so the UI can prompt.
     * Nothing is stored unless the result is Approved (see persistSession).
     *
     * @param serverUrl Base URL
     * @param email User's email (used to persist settings)
     * @param assertionResponseJson JSON from Credential Manager getPasskey()
     * @return PasskeyLoginResult with the outcome
     */
    suspend fun passkeyLogin(
        serverUrl: String,
        email: String,
        assertionResponseJson: String,
        ceremonyId: String,
    ): PasskeyLoginResult {
        apiClient.baseUrl = serverUrl.trimEnd('/')

        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()
        val publicKeyBytes = Ecdh.exportPublicKey(ecdhKeyPair.public)
        val device = DeviceDto.android(Base64.getEncoder().encodeToString(publicKeyBytes))

        val result = webAuthnApi.completeAssertionForLogin(ceremonyId, assertionResponseJson, device)

        // Device pending — needs approval from an existing device
        if (result.device.status == "pending") {
            return PasskeyLoginResult.PendingApproval(result.approvalRequestId ?: result.device.deviceId)
        }

        // Try device envelope (ECDH — no password needed)
        val deviceVaultKey = result.envelopes?.device?.let { envelope ->
            try {
                Ecdh.unpackDeviceEnvelope(envelope.ciphertext, envelope.nonce, ecdhKeyPair.private)
            } catch (_: Exception) { null }
        }

        if (deviceVaultKey != null) {
            startSession(serverUrl, email, result)
            rebuildDeviceEnvelope(deviceVaultKey, ecdhKeyPair)
            return PasskeyLoginResult.Approved(deviceVaultKey)
        }

        // No device envelope — need password to decrypt password envelope
        if (result.envelopes?.password != null) {
            return PasskeyLoginResult.NeedPassword(result)
        }

        return PasskeyLoginResult.Error("No envelope available to decrypt vault key")
    }

    /** Stores the session of a passkey-only sign-in, once its vault key is open. */
    private suspend fun startSession(serverUrl: String, email: String, result: LoginCompleteResponse) {
        if (result.accessToken != null && result.refreshToken != null) {
            persistTokens(result.accessToken, result.refreshToken)
        }
        if (result.forcePasswordReset) apiClient.requirePasswordReset()
        persistSession(serverUrl, result.userId, result.device.deviceId, email)
        saveRecoveryOutdated(result.envelopes?.recoveryOutdated == true)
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
        apiClient.baseUrl = serverUrl.trimEnd('/')

        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()
        val publicKeyBytes = Ecdh.exportPublicKey(ecdhKeyPair.public)
        val device = DeviceDto.android(Base64.getEncoder().encodeToString(publicKeyBytes))

        // Get KDF config from server
        val challenge = authApi.requestLoginChallenge(email, device)
        val kdf = challenge.challenge.kdf
        val salt = Base64.getDecoder().decode(kdf.salt)

        val authKey = Argon2.hash(password, salt, kdf.memoryMb, kdf.iterations, kdf.parallelism)
        val vaultKey = openPasswordEnvelope(signIn.envelopes, authKey)
            ?: return PasskeyLoginResult.Error("Incorrect password")

        try {
            val localPassword = LocalPassword(salt, localEnvelopeAuthKey(password, salt, kdf, authKey))
            val refusal = finishSignIn(serverUrl, email, signIn, ticket, vaultKey, localPassword, ecdhKeyPair)
            return if (refusal == null) PasskeyLoginResult.Adopted else PasskeyLoginResult.Error(refusal, signInOver = true)
        } finally {
            vaultKey.fill(0)
        }
    }

    /**
     * Complete the WebAuthn step-up during recovery.
     * Called after getting "webauthn_required" from getRecoveryMaterial.
     */
    suspend fun recoveryWebAuthnStepUp(
        serverUrl: String,
        ceremonyId: String,
        assertionResponseJson: String,
    ) {
        apiClient.baseUrl = serverUrl.trimEnd('/')
        webAuthnApi.completeAssertionForRecovery(ceremonyId, assertionResponseJson)
    }

    /**
     * Register a new account on the server.
     *
     * Generates all cryptographic material: vault key, password verifier,
     * password envelope, device envelope, recovery codes + envelope. When it
     * returns, the new account's vault key is this device's key.
     *
     * Neither a lock nor leaving the screen stops it once the request is sent: the server may already have the account.
     *
     * @param ticket What is stored under its key moves to the new account's key
     * @return RegistrationResult with recovery codes to display to the user
     */
    suspend fun register(
        serverUrl: String,
        email: String,
        password: String,
        registrationSessionId: String?,
        ticket: VaultSession.Ticket,
    ): RegistrationResult {
        apiClient.baseUrl = serverUrl.trimEnd('/')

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
            val publicKeyBytes = Ecdh.exportPublicKey(ecdhKeyPair.public)
            val deviceEnvelopeParts = Ecdh.packDeviceEnvelope(vaultKey, ecdhKeyPair.public)
            val deviceEnvelope = Envelope(deviceEnvelopeParts.ciphertext, deviceEnvelopeParts.nonce)

            val device = DeviceDto.android(Base64.getEncoder().encodeToString(publicKeyBytes))

            // Recovery codes (hashed under their own salt, not the password's) and the recovery envelope. The
            // envelope is wrapped under a key derived from the password, so recovery can open it with the same
            // password (proven via step-up auth during the recovery flow).
            val recoveryCodeSet = RecoveryCodes.generate()
            val recovery = recoveryCodeSet.toDto(RecoveryEnvelope.build(authKey, vaultKey))

            currentCoroutineContext().ensureActive()
            // The request is inside as well: a caller that was cancelled while waiting would never see the answer.
            withContext(NonCancellable) {
                val result = authApi.register(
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
                    result.accessToken, result.refreshToken,
                )
            }

            return RegistrationResult(recoveryCodeSet.codes)
        } finally {
            vaultKey.fill(0)
        }
    }

    /**
     * Change password on the server.
     *
     * Requires step-up authentication: a fresh login challenge + proof using the
     * current password, then sends the new verifier and password envelope.
     */
    suspend fun changePassword(
        email: String,
        currentPassword: String,
        newPassword: String,
        vaultKey: ByteArray,
    ): ChangePasswordResult {
        // Load ECDH key pair for device info (and to re-encrypt at the end)
        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()

        // Step 1: Prove the current password with a fresh login challenge
        val (currentProof, _) = requestStepUp(email, currentPassword, ecdhKeyPair)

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

        // Step 3: Call server
        val response = authApi.changePassword(currentProof, newVerifierDto, newEnvelope, newRecoveryEnvelope)

        // Step 4: Persist local password material FIRST (must succeed before tokens update)
        // If this fails after the server accepted the change, offline unlock would be
        // out of sync. By writing credentials before tokens, we ensure the critical
        // path completes atomically before updating the session.
        // vault key is UNCHANGED by password change, only the password-derived
        // wrapper rotates — so biometric (which wraps the raw key) stays valid.
        persistPasswordEnvelope(newSalt, newAuthKey, vaultKey, clearBiometric = false)
        // The request replaced the recovery envelope along with the password.
        saveRecoveryOutdated(false)

        // Step 5: Now safe to update tokens
        val newAccessToken = if (response.isNull("accessToken")) null else response.getString("accessToken")
        val newRefreshToken = if (response.isNull("refreshToken")) null else response.getString("refreshToken")
        if (newAccessToken != null && newRefreshToken != null) {
            persistTokens(newAccessToken, newRefreshToken)
        }

        // Re-encrypt ECDH private key with new vault key
        persistEcdhKeyPair(ecdhKeyPair)

        // The server refused the device envelope while a reset was forced, so it is made now.
        if (apiClient.passwordResetRequired.value) {
            apiClient.passwordResetDone()
            rebuildDeviceEnvelope(vaultKey, ecdhKeyPair)
        }

        return ChangePasswordResult.Success
    }

    // --- Recovery ---

    private val recoveryApi = RecoveryApi(apiClient)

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
        apiClient.baseUrl = serverUrl.trimEnd('/')

        // Use persisted ECDH key pair for consistent device identity across recovery steps
        val (verifierProof, _) = requestStepUp(email, password, loadOrGenerateEcdhKeyPair())

        return recoveryApi.redeemRecoveryCode(email, recoveryCode, verifierProof)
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
        apiClient.baseUrl = serverUrl.trimEnd('/')

        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()
        val publicKeyBytes = Ecdh.exportPublicKey(ecdhKeyPair.public)
        val device = DeviceDto.android(Base64.getEncoder().encodeToString(publicKeyBytes))

        return recoveryApi.getRecoveryMaterial(sessionId, device)
    }

    /**
     * Step 3: Complete recovery — decrypt vault key from recovery envelope,
     * generate new recovery codes, create replacement device.
     */
    suspend fun completeRecovery(
        serverUrl: String,
        email: String,
        password: String,
        sessionId: String,
        recoveryEnvelope: Envelope,
        replacementDeviceId: String,
    ): RecoveryResult {
        apiClient.baseUrl = serverUrl.trimEnd('/')

        // Use the SAME persisted ECDH key pair that getRecoveryMaterial registered
        val ecdhKeyPair = loadOrGenerateEcdhKeyPair()
        val publicKeyBytes = Ecdh.exportPublicKey(ecdhKeyPair.public)
        val device = DeviceDto.android(Base64.getEncoder().encodeToString(publicKeyBytes))

        // Get KDF config from server to derive authKey
        val challenge = authApi.requestLoginChallenge(email, device)
        val kdf = challenge.challenge.kdf
        val salt = Base64.getDecoder().decode(kdf.salt)

        val authKey = Argon2.hash(password, salt, kdf.memoryMb, kdf.iterations, kdf.parallelism)
        val recoveryUnlockKey = KeyDerivation.deriveRecoveryUnlockKey(authKey)

        // Decrypt recovery envelope
        val vaultKey = EnvelopeHelper.decrypt(recoveryUnlockKey, recoveryEnvelope)

        // New recovery codes, and a new recovery envelope encrypted with the password-derived key
        val newCodeSet = RecoveryCodes.generate()
        val rotatedRecovery = newCodeSet.toDto(RecoveryEnvelope.build(authKey, vaultKey))

        // Device envelope for the replacement device (same key pair as getRecoveryMaterial)
        val deviceEnvelopeParts = Ecdh.packDeviceEnvelope(vaultKey, ecdhKeyPair.public)
        val deviceEnvelope = Envelope(deviceEnvelopeParts.ciphertext, deviceEnvelopeParts.nonce)

        // Complete on server — returns auth tokens in the response
        val completeResponse = recoveryApi.completeRecovery(sessionId, replacementDeviceId, deviceEnvelope, rotatedRecovery)
        saveRecoveryOutdated(false)

        val userId = if (completeResponse.isNull("userId")) null else completeResponse.getString("userId")
        val accessToken = if (completeResponse.isNull("accessToken")) null else completeResponse.getString("accessToken")
        val refreshToken = if (completeResponse.isNull("refreshToken")) null else completeResponse.getString("refreshToken")
        val hasTokens = accessToken != null && refreshToken != null
        if (hasTokens) {
            persistTokens(accessToken, refreshToken)
        }

        // Persist ECDH key pair used for the replacement device envelope
        persistEcdhKeyPair(ecdhKeyPair)

        // Only mark connected if we got tokens
        persistSession(
            serverUrl = serverUrl,
            userId = userId ?: replacementDeviceId,
            deviceId = replacementDeviceId,
            email = email,
            mode = if (hasTokens) SettingsKeys.MODE_CONNECTED else SettingsKeys.MODE_STANDALONE,
        )
        // Recovery gives the account's vault key, which is not necessarily the one this device already uses: a
        // device that had set up its own local vault holds a biometric copy of that other key, and a biometric
        // unlock would hand it back and silently break every entry. The old key is not known here (recovery runs
        // because the password was lost), so the biometric copy is always cleared and has to be enrolled again.
        // Local entries under the unknown old key cannot be moved either, and pushing them would hand unreadable
        // data to the other devices: an unsent change the recovered key cannot read is dropped, one it can read
        // (the same key as before) is kept.
        db.withTransaction {
            persistPasswordEnvelope(salt, localEnvelopeAuthKey(password, salt, kdf, authKey), vaultKey, clearBiometric = true)
            val entryDao = db.vaultEntryDao()
            for (entity in entryDao.getPendingSync()) {
                if (!VaultKeyChange.decryptsWith(entity.id, entity.encryptedPayload, vaultKey)) {
                    entryDao.upsert(entity.copy(pendingSync = false))
                }
            }
        }

        return RecoveryResult(
            vaultKey = vaultKey,
            recoveryCodes = newCodeSet.codes,
        )
    }

    /**
     * Answers a fresh login challenge with [password]: the step-up proof the server verifies in the request
     * that carries it, plus the password's key under the server's KDF (what the recovery envelope derives from).
     */
    private suspend fun requestStepUp(email: String, password: String, ecdhKeyPair: KeyPair): Pair<org.json.JSONObject, ByteArray> {
        val device = DeviceDto.android(Base64.getEncoder().encodeToString(Ecdh.exportPublicKey(ecdhKeyPair.public)))
        val challenge = authApi.requestLoginChallenge(email, device)
        val kdf = challenge.challenge.kdf
        val salt = Base64.getDecoder().decode(kdf.salt)
        val authKey = Argon2.hash(password, salt, kdf.memoryMb, kdf.iterations, kdf.parallelism)
        return StepUpProof.build(authKey, challenge.challenge.nonce, challenge.loginSessionId) to authKey
    }

    /** Regenerate recovery codes. Requires password to derive the recovery unlock key. */
    suspend fun regenerateRecoveryCodes(email: String, password: String, vaultKey: ByteArray): List<String> {
        // The server verifies the password proof before it replaces the codes, so a typo can no longer
        // produce codes whose recovery envelope could never be opened.
        val (currentProof, authKey) = requestStepUp(email, password, loadOrGenerateEcdhKeyPair())

        val codeSet = RecoveryCodes.generate()
        recoveryApi.regenerateCodes(codeSet.toDto(RecoveryEnvelope.build(authKey, vaultKey)), currentProof)
        saveRecoveryOutdated(false)
        return codeSet.codes
    }

    /** Begin registration — request verification code. */
    suspend fun registerBegin(serverUrl: String, email: String) =
        authApi.also { apiClient.baseUrl = serverUrl.trimEnd('/') }.registerBegin(email)

    /** Verify email during registration. */
    suspend fun verifyEmail(registrationSessionId: String, code: String) =
        authApi.verifyEmail(registrationSessionId, code)

    /** Ends the session on the server (best effort) and forgets it here. */
    suspend fun logout() {
        authApi.logout(apiClient.refreshToken)
        apiClient.clearTokens()
        SecureStore.remove(context, SecureStore.ACCESS_TOKEN)
        SecureStore.remove(context, SecureStore.REFRESH_TOKEN)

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

    /** Restore API client tokens from persisted settings (called on app startup). */
    suspend fun restoreSession() {
        val serverUrl = settingsDao.get(SettingsKeys.SERVER_URL) ?: return
        val accessToken = SecureStore.get(context, SecureStore.ACCESS_TOKEN) ?: return
        val refreshToken = SecureStore.get(context, SecureStore.REFRESH_TOKEN) ?: return
        apiClient.baseUrl = serverUrl.trimEnd('/')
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
    data class PendingApproval(val approvalRequestId: String) : LoginResult()
    data class Error(val message: String) : LoginResult()
}

sealed class ChangePasswordResult {
    data object Success : ChangePasswordResult()
    data class Error(val message: String) : ChangePasswordResult()
}

data class RecoveryResult(
    val vaultKey: ByteArray,
    val recoveryCodes: List<String>,
)

data class RegistrationResult(
    val recoveryCodes: List<String>,
)

sealed class PasskeyLoginResult {
    /** Signed in with the passkey alone: the vault still has to be opened with this key. */
    data class Approved(val serverVaultKey: ByteArray) : PasskeyLoginResult()

    /** Signed in with the passkey and the password: the account's vault key and session are in use. */
    data object Adopted : PasskeyLoginResult()
    data class NeedPassword(val signIn: LoginCompleteResponse) : PasskeyLoginResult()
    data class PendingApproval(val approvalRequestId: String) : PasskeyLoginResult()

    /** @param signInOver its session was ended on the server, so trying again needs a new passkey sign-in. */
    data class Error(val message: String, val signInOver: Boolean = false) : PasskeyLoginResult()
}
