package io.github.pstanar.pstotp.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import io.github.pstanar.pstotp.core.crypto.ApprovalCode
import io.github.pstanar.pstotp.core.api.AuthApi
import io.github.pstanar.pstotp.core.api.DevicesApi
import io.github.pstanar.pstotp.core.api.VaultApi
import io.github.pstanar.pstotp.core.api.isRejectedPasswordProof
import io.github.pstanar.pstotp.core.api.isThrottled
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.api.WebAuthnApi
import io.github.pstanar.pstotp.core.model.api.DeviceChallenge
import io.github.pstanar.pstotp.core.model.api.DeviceInfoDto
import io.github.pstanar.pstotp.core.model.api.LoginCompleteResponse
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.sync.AuthService
import io.github.pstanar.pstotp.core.sync.DeviceApproval
import io.github.pstanar.pstotp.core.sync.LoginResult
import io.github.pstanar.pstotp.core.sync.PasskeyLoginResult
import io.github.pstanar.pstotp.core.sync.SyncResult
import io.github.pstanar.pstotp.core.sync.SyncService

/**
 * ViewModel for server authentication and sync state.
 * Separate from VaultViewModel to keep concerns isolated.
 */
class AuthViewModel(application: Application) : AndroidViewModel(application) {

    private val db = AppDatabase.getInstance(application)
    private val repository = VaultRepository(db)
    val apiClient = AppApiClient.get(application)
    private val authApi = AuthApi(apiClient)
    private val vaultApi = VaultApi(apiClient)
    private val session = VaultSession.shared
    val authService = AuthService(application, db, apiClient, authApi, session)
    val devicesApi = DevicesApi(apiClient)
    private val deviceApproval = DeviceApproval(devicesApi::approveDevice)
    val iconLibraryApi = io.github.pstanar.pstotp.core.api.IconLibraryApi(apiClient)
    val syncService = SyncService(db, apiClient, vaultApi, session)

    private val _connectionState = MutableStateFlow(ConnectionState.Disconnected)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _syncState = MutableStateFlow<SyncState>(SyncState.Idle)
    val syncState: StateFlow<SyncState> = _syncState.asStateFlow()

    /** An administrator requires a new password; sync is refused until there is one. */
    val passwordResetRequired: StateFlow<Boolean> = apiClient.passwordResetRequired

    private val _serverUrl = MutableStateFlow("")
    val serverUrl: StateFlow<String> = _serverUrl.asStateFlow()

    private val _email = MutableStateFlow("")
    val email: StateFlow<String> = _email.asStateFlow()

    private val _lastSyncAt = MutableStateFlow<String?>(null)
    val lastSyncAt: StateFlow<String?> = _lastSyncAt.asStateFlow()

    private val _conflictCopies = MutableStateFlow<List<String>>(emptyList())

    /** The accounts that syncs added because of a conflict, until the user has seen the names. */
    val conflictCopies: StateFlow<List<String>> = _conflictCopies.asStateFlow()

    /**
     * Account recovery would fail until new codes are made. The setting is also there while not connected (an
     * expired session), when there is nothing to ask for.
     */
    val recoveryOutdated: StateFlow<Boolean> =
        combine(repository.observeSetting(SettingsKeys.RECOVERY_OUTDATED), connectionState) { outdated, connection ->
            outdated == "true" && connection == ConnectionState.Connected
        }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)

    /** Set by MainActivity to reload vault entries after sync. */
    var onSyncComplete: (() -> Unit)? = null

    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error.asStateFlow()

    private val _pendingApproval = MutableStateFlow<PendingApproval?>(null)

    /** What to show while this device waits for approval. */
    val pendingApproval: StateFlow<PendingApproval?> = _pendingApproval.asStateFlow()

    /** The user went back while a sign-in was running, so its code is of no use any more. */
    private var signInLeft = false

    init {
        viewModelScope.launch {
            if (authService.isConnected()) {
                // Another window may have done so, and may have newer tokens by now than the stored ones read here.
                if (!apiClient.hasTokens()) authService.restoreSession()
                _connectionState.value = ConnectionState.Connected
                _serverUrl.value = authService.getServerUrl() ?: ""
                _email.value = repository.getSetting(SettingsKeys.EMAIL) ?: ""
                _lastSyncAt.value = repository.getSetting(SettingsKeys.LAST_SYNC_AT)
            }
        }
    }

    /**
     * Signs in with the password and moves the vault to the account's key. Locking the vault meanwhile cancels it.
     *
     * @param onAdopted runs once the account's key is in use, to show the vault again. The vault may be locked by then.
     * @param onSuccess runs only if the vault is unlocked at the end.
     */
    fun connect(
        serverUrl: String,
        email: String,
        password: String,
        onAdopted: suspend () -> Unit,
        onSuccess: () -> Unit,
        onComplete: () -> Unit = {},
    ) {
        val ticket = session.begin()
        if (ticket.key == null) {
            ticket.close()
            _error.value = UNLOCK_FIRST
            onComplete()
            return
        }
        val before = startConnecting()

        viewModelScope.launch {
            try {
                when (val result = authService.login(serverUrl, email, password, ticket)) {
                    is LoginResult.Approved -> finishConnecting(serverUrl, email, onAdopted, onSuccess)
                    is LoginResult.PendingApproval -> waitForApproval(before, email, result.code)
                    is LoginResult.Error -> signInFailed(before, result.message)
                }
            } catch (e: Exception) {
                signInFailed(before, passwordError(e, "Connection failed"))
            } finally {
                ticket.close()
                onComplete()
            }
        }
    }

    /** @return the state to go back to if the sign-in fails. */
    private fun startConnecting(): ConnectionState {
        val before = _connectionState.value
        _connectionState.value = ConnectionState.Connecting
        _error.value = null
        _pendingApproval.value = null
        signInLeft = false
        return before
    }

    /** A sign-in that isn't finished has stored nothing, so an earlier session still counts. */
    private fun nothingStored(before: ConnectionState) {
        _connectionState.value = if (before == ConnectionState.Connected) before else ConnectionState.Disconnected
    }

    private fun waitForApproval(before: ConnectionState, email: String, code: String) {
        nothingStored(before)
        if (!signInLeft) _pendingApproval.value = PendingApproval(email, ApprovalCode.format(code))
    }

    /** Call when the user goes back from signing in. Not when the vault locks: the code is still needed then. */
    fun leaveSignIn() {
        signInLeft = true
        _pendingApproval.value = null
    }

    /** @param vaultKey as for [DeviceApproval.approve]. */
    suspend fun approveDevice(device: DeviceInfoDto, typedCode: String, vaultKey: () -> ByteArray?): DeviceApproval.Result =
        deviceApproval.approve(device, email.value, typedCode, vaultKey)

    /** A sign-in that fails leaves an earlier session as it was, so the app is still connected if it was before. */
    private fun signInFailed(before: ConnectionState, message: String) {
        _connectionState.value = if (before == ConnectionState.Connected) before else ConnectionState.Error
        _error.value = message
        resumeSync()
    }

    /** Makes up for a sync that a failed change of account has stopped. */
    private fun resumeSync() {
        if (_connectionState.value == ConnectionState.Connected) syncNow()
    }

    /** The account's key and session are in use, whatever happens to the screen or the vault from here on. */
    private suspend fun finishConnecting(
        serverUrl: String,
        email: String,
        onAdopted: suspend () -> Unit,
        onSuccess: () -> Unit,
        onLocked: () -> Unit = {},
    ) {
        onAdopted()
        markConnected(serverUrl, email)
        if (session.isUnlocked.value) onSuccess() else onLocked()
    }

    private fun markConnected(serverUrl: String, email: String) {
        _connectionState.value = ConnectionState.Connected
        _serverUrl.value = serverUrl
        _email.value = email
        _pendingApproval.value = null
    }

    private val _disconnecting = MutableStateFlow(false)

    /** It can take a while: a sync that is running stops first, and the server is told. */
    val disconnecting: StateFlow<Boolean> = _disconnecting.asStateFlow()

    fun disconnect() {
        if (_disconnecting.value) return
        _disconnecting.value = true
        viewModelScope.launch {
            try {
                authService.logout()
                _connectionState.value = ConnectionState.Disconnected
                _serverUrl.value = ""
                _lastSyncAt.value = null
                _error.value = null
            } finally {
                _disconnecting.value = false
            }
        }
    }

    // --- Passkey login ---

    val webAuthnApi = WebAuthnApi(apiClient)

    /**
     * Signs in with the passkey alone, if its key is the phone's own. A locked vault is unlocked with it.
     *
     * @param onAdopted runs once the session is in use, to show the vault. The vault may be locked again by then.
     * @param onSuccess runs only if the vault is unlocked at the end.
     * @param onNeedPassword the account has another key, or none was sent: finish with [passkeyUnlockWithPassword].
     */
    fun passkeyLogin(
        serverUrl: String,
        email: String,
        ceremonyId: String,
        assertionResponseJson: String,
        deviceChallenge: DeviceChallenge?,
        onAdopted: suspend () -> Unit,
        onSuccess: () -> Unit,
        onNeedPassword: (signIn: LoginCompleteResponse) -> Unit,
        onComplete: () -> Unit = {},
    ) {
        val ticket = session.begin()
        val before = startConnecting()

        viewModelScope.launch {
            try {
                val result = authService.passkeyLogin(
                    serverUrl, email, assertionResponseJson, ceremonyId, ticket, deviceChallenge,
                )
                when (result) {
                    is PasskeyLoginResult.Adopted -> finishConnecting(serverUrl, email, onAdopted, onSuccess)
                    is PasskeyLoginResult.NeedPassword -> {
                        nothingStored(before)
                        onNeedPassword(result.signIn)
                    }
                    is PasskeyLoginResult.PendingApproval -> waitForApproval(before, email, result.code)
                    is PasskeyLoginResult.Error -> signInFailed(before, result.message)
                }
            } catch (e: Exception) {
                signInFailed(before, friendlyError(e, "Passkey login failed"))
            } finally {
                ticket.close()
                onComplete()
            }
        }
    }

    /**
     * Finishes a passkey sign-in that needs the password, as [connect] does. From a locked vault it also unlocks it.
     *
     * @param onSignInOver runs if there is nothing left to do with [signIn]: it was refused for good, or it succeeded but
     *   the vault was locked again. The next password is for unlocking the vault.
     */
    fun passkeyUnlockWithPassword(
        serverUrl: String,
        email: String,
        password: String,
        signIn: LoginCompleteResponse,
        onAdopted: suspend () -> Unit,
        onSuccess: () -> Unit,
        onSignInOver: () -> Unit = {},
        onComplete: () -> Unit = {},
    ) {
        val ticket = session.begin()
        val before = startConnecting()

        viewModelScope.launch {
            try {
                when (val result = authService.passkeyUnlockWithPassword(serverUrl, email, password, signIn, ticket)) {
                    is PasskeyLoginResult.Adopted ->
                        finishConnecting(serverUrl, email, onAdopted, onSuccess, onLocked = onSignInOver)
                    is PasskeyLoginResult.Error -> {
                        signInFailed(before, result.message)
                        if (result.signInOver) onSignInOver()
                    }
                    else -> signInFailed(before, "Unexpected result")
                }
            } catch (e: Exception) {
                signInFailed(before, passwordError(e, "Password unlock failed"))
            } finally {
                ticket.close()
                onComplete()
            }
        }
    }

    fun syncNow(onComplete: (() -> Unit)? = null) {
        if (_syncState.value == SyncState.Syncing) return // Already syncing
        _syncState.value = SyncState.Syncing
        viewModelScope.launch { if (runSync()) onComplete?.invoke() }
    }

    /**
     * Syncs once more if a sync is already running, since that one may have missed the latest changes. Tells whether the
     * server's state was fetched.
     */
    suspend fun syncAndWait(): Boolean {
        _syncState.first { it != SyncState.Syncing }
        _syncState.value = SyncState.Syncing
        // Not in the caller's scope: if it were cancelled half-way, the state would stay at Syncing.
        return viewModelScope.async { runSync() }.await()
    }

    private suspend fun runSync(): Boolean {
        val result = syncService.fullSync()
        when (result) {
            is SyncResult.Success -> {
                _conflictCopies.value += result.conflictCopies
                if (result.sessionExpired) {
                    showSessionExpired()
                } else {
                    _syncState.value = result.failure?.let { SyncState.Error(it) } ?: SyncState.Idle
                }
                _lastSyncAt.value = repository.getSetting(SettingsKeys.LAST_SYNC_AT)
                onSyncComplete?.invoke()
            }
            is SyncResult.Error -> {
                _syncState.value = SyncState.Error(result.message)
            }
            is SyncResult.SessionExpired -> showSessionExpired()
            is SyncResult.NotConnected, is SyncResult.Stopped -> {
                _syncState.value = SyncState.Idle
            }
        }
        return result is SyncResult.Success
    }

    private fun showSessionExpired() {
        _connectionState.value = ConnectionState.Disconnected
        _syncState.value = SyncState.Error("Session expired — please reconnect")
    }

    fun confirmConflictCopiesSeen() {
        _conflictCopies.value = emptyList()
    }

    fun clearError() {
        _error.value = null
    }

    fun setError(message: String) {
        _error.value = message
    }

    /** @param refused what a refused password proof means. At sign-in, the email can be wrong too. */
    private fun passwordError(
        e: Exception,
        fallback: String,
        refused: String = "Incorrect email or password",
    ): String = when {
        e.isRejectedPasswordProof() -> refused
        e.isThrottled() -> "Too many attempts. Please try again later."
        else -> friendlyError(e, fallback)
    }

    /** Translate common network exceptions into user-facing messages. */
    private fun friendlyError(e: Exception, fallback: String): String = when (e) {
        is java.net.UnknownHostException -> "Server not found. Check the URL and your connection."
        is java.net.SocketTimeoutException -> "Server did not respond in time."
        is java.net.ConnectException -> "Could not reach the server."
        is javax.net.ssl.SSLException -> "Secure connection failed (TLS/certificate issue)."
        else -> e.message?.takeIf { it.isNotBlank() } ?: fallback
    }

    // --- Registration ---

    /**
     * Creates the account and moves the vault to its key. Once the request is sent, neither a lock nor cancelling the
     * caller stops it, the update of the connection state included.
     *
     * @param onAdopted runs once the account's key is in use, to show the vault again, and the recovery codes with it. The
     *   vault may be locked by then.
     */
    suspend fun register(
        serverUrl: String,
        email: String,
        password: String,
        registrationSessionId: String?,
        onAdopted: suspend () -> Unit,
    ) = session.begin().use { ticket ->
        // Without the old key the accounts on this phone could not move, and the new account would exist all the same.
        check(ticket.key != null) { UNLOCK_FIRST }
        try {
            authService.register(serverUrl, email, password, registrationSessionId, ticket)
        } catch (e: Exception) {
            resumeSync()
            throw e
        }
        withContext(NonCancellable) {
            onAdopted()
            markConnected(serverUrl.trimEnd('/'), email)
        }
    }

    // --- Recovery ---

    private var completingRecovery = false

    /**
     * Finishes the recovery and moves the vault to the account's key. As with [register], a lock doesn't stop it. Does
     * nothing while an earlier one is running: the server completes a recovery only once. Its outcome is shown as usual.
     *
     * @param onAdopted as for [register].
     */
    fun completeRecovery(
        serverUrl: String, email: String, password: String,
        sessionId: String, envelope: io.github.pstanar.pstotp.core.model.api.Envelope,
        replacementDeviceId: String,
        deviceChallenge: DeviceChallenge?,
        onAdopted: suspend () -> Unit,
    ) {
        if (completingRecovery) return
        val ticket = session.begin()
        // Without the old key the accounts on this phone could not move.
        if (ticket.key == null) {
            ticket.close()
            _error.value = UNLOCK_FIRST
            return
        }
        completingRecovery = true
        viewModelScope.launch {
            try {
                authService.completeRecovery(
                    serverUrl, email, password, sessionId, envelope, replacementDeviceId, ticket, deviceChallenge,
                )
                onAdopted()
                markConnected(serverUrl.trimEnd('/'), email)
            } catch (e: Exception) {
                _error.value = e.message ?: "Recovery failed"
                resumeSync()
            } finally {
                completingRecovery = false
                ticket.close()
            }
        }
    }

    private val _codesRegeneration = MutableStateFlow(CodesRegeneration())

    /** Kept here and not in the screen, which may be closed and opened again while the request is running. */
    val codesRegeneration: StateFlow<CodesRegeneration> = _codesRegeneration.asStateFlow()

    fun clearCodesRegenerationError() = _codesRegeneration.update { it.copy(error = null) }

    /**
     * Replaces the recovery codes. Leaving the screen or a lock doesn't stop it. Does nothing while an earlier one is
     * running: if their answers came in the wrong order, the codes kept here would not be the server's.
     *
     * @param onStored runs once the new codes are stored, to show them. The vault may be locked by then.
     */
    fun regenerateRecoveryCodes(password: String, onStored: suspend () -> Unit) {
        if (_codesRegeneration.value.running) return
        _codesRegeneration.value = CodesRegeneration(running = true)
        val ticket = session.begin()
        viewModelScope.launch {
            var error: String? = null
            try {
                authService.regenerateRecoveryCodes(email.value, password, ticket)
                onStored()
            } catch (e: Exception) {
                error = passwordError(e, "Failed to regenerate codes", refused = "Incorrect password")
            } finally {
                ticket.close()
                _codesRegeneration.value = CodesRegeneration(error = error)
            }
        }
    }

    private companion object {
        const val UNLOCK_FIRST = "Vault is locked. Unlock it first."
    }
}

/** @param error why the last one failed. */
data class CodesRegeneration(val running: Boolean = false, val error: String? = null)

enum class ConnectionState { Disconnected, Connecting, Connected, Error }

/** @param code as it is shown. It is only right for this email. */
data class PendingApproval(val email: String, val code: String)

sealed class SyncState {
    data object Idle : SyncState()
    data object Syncing : SyncState()
    data class Error(val message: String) : SyncState()
}
