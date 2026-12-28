package io.github.pstanar.pstotp.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import io.github.pstanar.pstotp.core.api.IconLibraryApi
import io.github.pstanar.pstotp.core.crypto.KeystoreHelper
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.EntryUsageEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.model.EntryOrdering
import io.github.pstanar.pstotp.core.model.ImportAction
import io.github.pstanar.pstotp.core.model.ImportCandidate
import io.github.pstanar.pstotp.core.model.LayoutMode
import io.github.pstanar.pstotp.core.model.LibraryIcon
import io.github.pstanar.pstotp.core.model.LockTimeout
import io.github.pstanar.pstotp.core.model.SortMode
import io.github.pstanar.pstotp.core.model.VaultEntry
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.model.VaultExport
import io.github.pstanar.pstotp.core.util.IconFetch
import javax.crypto.Cipher
import io.github.pstanar.pstotp.core.repository.IconLibraryRepository
import io.github.pstanar.pstotp.core.repository.IconLibrarySync
import io.github.pstanar.pstotp.core.repository.UnsavedRecoveryCodes
import io.github.pstanar.pstotp.core.repository.VaultContents
import io.github.pstanar.pstotp.core.repository.VaultKeyMismatchException
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultLockedException
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.util.AppLifecycleObserver

/**
 * Main ViewModel — holds vault state, handles setup/unlock/CRUD.
 * Like useAuthStore + useVaultStore combined in the web app.
 *
 * StateFlow is the Kotlin equivalent of React useState — UI observes it
 * and re-renders when it changes.
 */
class VaultViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = VaultRepository(AppDatabase.getInstance(application))
    private val session = VaultSession.shared
    private val iconLibraryRepo = IconLibraryRepository(AppDatabase.getInstance(application), session)

    /**
     * Optional IconLibraryApi — set by AuthViewModel once the session is
     * connected. Null in standalone mode (local-first library still works,
     * just no server sync). Mutations fall back to local-only when null.
     */
    var iconLibraryApi: IconLibraryApi? = null

    private val _isSetUp = MutableStateFlow<Boolean?>(null) // null = loading
    val isSetUp: StateFlow<Boolean?> = _isSetUp.asStateFlow()

    private val _useSystemColors = MutableStateFlow(true)
    val useSystemColors: StateFlow<Boolean> = _useSystemColors.asStateFlow()

    private val _showNextCode = MutableStateFlow(false)
    val showNextCode: StateFlow<Boolean> = _showNextCode.asStateFlow()

    private val _sortMode = MutableStateFlow(SortMode.MANUAL)
    val sortMode: StateFlow<SortMode> = _sortMode.asStateFlow()

    /** When true, flip the natural direction of the current sort mode. */
    private val _sortReversed = MutableStateFlow(false)
    val sortReversed: StateFlow<Boolean> = _sortReversed.asStateFlow()

    private val _layoutMode = MutableStateFlow(LayoutMode.LIST)
    val layoutMode: StateFlow<LayoutMode> = _layoutMode.asStateFlow()

    /** Per-entry usage metadata loaded from the local db (local-only, not synced). */
    private val _usage = MutableStateFlow<Map<String, EntryUsageEntity>>(emptyMap())
    val usage: StateFlow<Map<String, EntryUsageEntity>> = _usage.asStateFlow()

    /**
     * Reactive unlock state. Anyone who needs to react to lock() flipping
     * the vault closed (e.g. nav redirecting away from /vault on auto-lock)
     * collects this. Synchronous callers can still read `.value`.
     */
    val isUnlocked: StateFlow<Boolean> = session.isUnlocked

    /** A copy of the vault key, or null when locked. The caller wipes it. */
    fun getVaultKey(): ByteArray? = session.begin().use { it.key?.copyOf() }

    /**
     * Launches [block] with a ticket that is taken now and closed when [block] ends. So a lock from here on doesn't take
     * the key away from it.
     */
    private fun launchWithTicket(block: suspend (VaultSession.Ticket) -> Unit) {
        val ticket = session.begin()
        viewModelScope.launch { ticket.use { block(it) } }
    }

    private val _lockTimeoutMs = MutableStateFlow(SettingsKeys.DEFAULT_LOCK_TIMEOUT_MS)
    val lockTimeoutMs: StateFlow<Long> = _lockTimeoutMs.asStateFlow()

    private val _entries = MutableStateFlow<List<VaultEntry>>(emptyList())
    val entries: StateFlow<List<VaultEntry>> = _entries.asStateFlow()

    private val _unreadableIds = MutableStateFlow<List<String>>(emptyList())

    /** The entries that the vault key doesn't open. They are not in [entries]. */
    val unreadableIds: StateFlow<List<String>> = _unreadableIds.asStateFlow()

    private val unsavedCodes = UnsavedRecoveryCodes(AppDatabase.getInstance(application))
    private val _recoveryCodesToSave = MutableStateFlow<List<String>>(emptyList())

    /** New recovery codes to show until [confirmRecoveryCodesSaved]. Empty while the vault is locked. */
    val recoveryCodesToSave: StateFlow<List<String>> = _recoveryCodesToSave.asStateFlow()

    private val _isBiometricEnabled = MutableStateFlow(false)
    val isBiometricEnabled: StateFlow<Boolean> = _isBiometricEnabled.asStateFlow()

    private val _libraryIcons = MutableStateFlow<List<LibraryIcon>>(emptyList())
    val libraryIcons: StateFlow<List<LibraryIcon>> = _libraryIcons.asStateFlow()

    /** Set by MainActivity to trigger sync after CRUD operations in connected mode. */
    var onSyncNeeded: (() -> Unit)? = null

    /** Set by MainActivity: runs a sync and tells whether it worked. */
    var syncAndWait: (suspend () -> Boolean)? = null

    /** Goes up when a change to the entries is stored, or shown if that comes first. Used on the main thread only. */
    private var entryChanges = 0

    /** How many new orders are on screen but not stored yet. */
    private val unsavedOrders = MutableStateFlow(0)

    /** Reads the vault again if an entry was changed meanwhile: showing the older state would undo the change on screen. */
    private suspend fun readLatestVault(key: ByteArray): VaultContents {
        while (true) {
            unsavedOrders.first { it == 0 }
            val before = entryChanges
            val vault = repository.readVault(key)
            if (entryChanges == before) return vault
        }
    }

    /**
     * Reload entries from the database (call after sync pulls new data).
     *
     * If nothing opens any more, the server almost certainly pushed entries
     * encrypted with a different vault key — exactly the silent-drop class
     * of bug we've been chasing. Surface it via _error instead of swallowing.
     */
    fun reloadEntries() = launchWithTicket { ticket ->
        val key = ticket.key ?: return@launchWithTicket
        try {
            val vault = readLatestVault(key)
            if (session.isUnlocked.value) showEntries(vault)
        } catch (e: VaultKeyMismatchException) {
            _error.value = keyMismatchMessage(e)
        } catch (e: Exception) {
            _error.value = "Failed to reload vault: ${e.message}"
        }
    }

    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error.asStateFlow()

    /**
     * Belongs to the view model and not to the activity: after a rotation in the background it still knows since when the
     * app was there, and once the screen is closed it no longer locks the shared session by this view model's timeout.
     */
    private val autoLock = AppLifecycleObserver(
        onBackground = { /* timestamp recorded automatically */ },
        onForeground = ::lockAfterTimeout,
    )

    private fun lockAfterTimeout() {
        if (autoLock.getBackgroundDurationMs() > _lockTimeoutMs.value && isUnlocked.value) lock()
    }

    init {
        // Another screen may have left the shared session open. This one has no entries to show yet, and would pass for
        // an empty vault.
        session.lock()
        ProcessLifecycleOwner.get().lifecycle.addObserver(autoLock)
        // The session is shared, so another screen may lock or unlock it. The current state is skipped: nothing is shown
        // yet, and this runs at once, when the properties declared further down don't exist.
        viewModelScope.launch {
            session.isUnlocked.drop(1).collect { unlocked ->
                if (!unlocked) {
                    hideVault()
                } else {
                    yield() // An unlock by this screen first shows the vault itself.
                    if (!showsVault) reloadAfterKeyChange()
                }
            }
        }
        viewModelScope.launch {
            _isSetUp.value = repository.isSetUp()
            _useSystemColors.value = repository.getSetting(SettingsKeys.USE_SYSTEM_COLORS) != "false"
            _showNextCode.value = repository.getSetting(SettingsKeys.SHOW_NEXT_CODE) == "true"
            _sortMode.value = SortMode.fromStorageKey(repository.getSetting(SettingsKeys.SORT_MODE))
            _sortReversed.value = repository.getSetting(SettingsKeys.SORT_REVERSED) == "true"
            _layoutMode.value = LayoutMode.fromStorageKey(repository.getSetting(SettingsKeys.LAYOUT_MODE))
            _isBiometricEnabled.value = repository.isBiometricEnabled()
            cachedBiometricIv = repository.getBiometricIv()
            _lockTimeoutMs.value = repository.getSetting(SettingsKeys.LOCK_TIMEOUT_MS)?.toLongOrNull()
                ?: SettingsKeys.DEFAULT_LOCK_TIMEOUT_MS
            _usage.value = repository.getAllUsage().associateBy { it.entryId }
        }
    }

    fun setUseSystemColors(value: Boolean) {
        _useSystemColors.value = value
        viewModelScope.launch {
            repository.setSetting(SettingsKeys.USE_SYSTEM_COLORS, value.toString())
        }
    }

    fun setShowNextCode(value: Boolean) {
        _showNextCode.value = value
        viewModelScope.launch {
            repository.setSetting(SettingsKeys.SHOW_NEXT_CODE, value.toString())
        }
    }

    fun setSortMode(mode: SortMode) {
        _sortMode.value = mode
        viewModelScope.launch {
            repository.setSetting(SettingsKeys.SORT_MODE, mode.storageKey)
        }
    }

    fun setSortReversed(reversed: Boolean) {
        _sortReversed.value = reversed
        viewModelScope.launch {
            repository.setSetting(SettingsKeys.SORT_REVERSED, reversed.toString())
        }
    }

    fun setLayoutMode(mode: LayoutMode) {
        _layoutMode.value = mode
        viewModelScope.launch {
            repository.setSetting(SettingsKeys.LAYOUT_MODE, mode.storageKey)
        }
    }

    fun setLockTimeout(timeout: LockTimeout) {
        _lockTimeoutMs.value = timeout.millis
        viewModelScope.launch {
            repository.setSetting(SettingsKeys.LOCK_TIMEOUT_MS, timeout.millis.toString())
        }
    }

    fun recordEntryUse(entryId: String) {
        viewModelScope.launch {
            repository.recordEntryUse(entryId)
            _usage.value = repository.getAllUsage().associateBy { it.entryId }
        }
    }

    // --- Icon library ---
    //
    // Local-first: all mutations write to local settings immediately and —
    // if we're connected — are then pushed to the server. Standalone callers
    // just don't wire `iconLibraryApi`; the library remains device-local.
    // Last-write-wins on concurrent edits, matching the web client.

    /**
     * True once the in-memory library is an authoritative base for mutations:
     * either we're standalone (local IS the source of truth), or we've pulled
     * the server copy this session. completeUnlock only warms from local cache,
     * so until a connected device hydrates, an empty/stale cache must not be
     * used as a mutation base — it would overwrite the server's real library.
     * Reset on lock/unlock.
     */
    private var iconLibraryHydrated = false

    /**
     * Held while the library is read, changed and stored, but not during the
     * upload. Without it, two quick changes would start from the same icons
     * and the second would undo the first.
     */
    private val iconEdits = Mutex()

    /**
     * Stores what [edit] makes of the library, shows it, and then uploads it.
     *
     * @return false, with nothing changed, if the vault is locked or the
     * account's library could not be fetched first.
     */
    private suspend fun editIconLibrary(
        ticket: VaultSession.Ticket,
        edit: suspend (List<LibraryIcon>) -> List<LibraryIcon>,
    ): Boolean {
        val key = ticket.key ?: return false
        iconEdits.withLock {
            val base = iconLibraryBase(key) ?: return false
            _libraryIcons.showIfUnlocked(edit(base))
        }
        iconLibraryApi?.let { iconLibraryRepo.push(ticket, it) }
        return true
    }

    /** @param failed the message for an error that has none. */
    private fun launchIconEdit(
        failed: String,
        onError: (String) -> Unit,
        edit: suspend (VaultSession.Ticket, List<LibraryIcon>) -> List<LibraryIcon>,
    ) {
        launchWithTicket { ticket ->
            if (ticket.key == null) return@launchWithTicket
            try {
                if (!editIconLibrary(ticket) { edit(ticket, it) }) {
                    onError("Couldn't sync icon library — check your connection and try again.")
                }
            } catch (e: Exception) {
                onError(e.message ?: failed)
            }
        }
    }

    /**
     * The icons to build a library mutation on. Standalone (no api): local is
     * the source of truth. Connected: push any local changes, then pull the
     * server copy once per session. Returns null (fail closed) if that sync
     * fails or a lock has cleared the icons, so callers refuse to mutate rather
     * than risk replacing the server library from a stale/empty local base.
     * Don't read [libraryIcons] instead: a lock during the pull empties it.
     */
    private suspend fun iconLibraryBase(key: ByteArray): List<LibraryIcon>? {
        val api = iconLibraryApi
        val outcome = IconLibrarySync.hydrateIfNeeded(
            connected = api != null,
            hydrated = iconLibraryHydrated,
        ) {
            val connectedApi = api!! // the pull only runs in the connected branch
            iconLibraryRepo.pushIfDirty(connectedApi, key)
            iconLibraryRepo.pullFromServer(key, connectedApi).icons
        }
        outcome.icons?.let { _libraryIcons.showIfUnlocked(it) }
        iconLibraryHydrated = outcome.hydrated && isUnlocked.value
        if (!outcome.authoritative) return null
        return outcome.icons ?: _libraryIcons.value.takeIf { isUnlocked.value }
    }

    /**
     * Reconcile the local library with the server. Offline edits go up
     * first — otherwise pullFromServer would overwrite the local
     * ciphertext and clear the dirty flag before the push ever ran,
     * silently dropping the user's offline changes. A 409 during the
     * push is resolved inside pushCiphertext via refetch-and-retry
     * (last-write-wins per project policy).
     */
    fun refreshIconLibraryFromServer() {
        val api = iconLibraryApi ?: return
        launchWithTicket { ticket ->
            val key = ticket.key ?: return@launchWithTicket
            runCatching {
                iconEdits.withLock {
                    iconLibraryRepo.pushIfDirty(api, key)
                    val blob = iconLibraryRepo.pullFromServer(key, api)
                    _libraryIcons.showIfUnlocked(blob.icons)
                    iconLibraryHydrated = isUnlocked.value
                }
            }
        }
    }

    fun addLibraryIcon(
        label: String,
        dataUrl: String,
        sourceBytes: ByteArray? = null,
        onError: (String) -> Unit = {},
    ) = launchIconEdit("Could not save icon", onError) { ticket, icons ->
        // Repository de-dups on content and enforces the count/byte caps.
        iconLibraryRepo.addIcon(ticket, icons, label, dataUrl, sourceBytes)
    }

    fun removeLibraryIcon(id: String, onError: (String) -> Unit = {}) =
        launchIconEdit("Could not remove icon", onError) { ticket, icons ->
            iconLibraryRepo.save(ticket, icons.filterNot { it.id == id }).icons
        }

    fun renameLibraryIcon(id: String, label: String, onError: (String) -> Unit = {}) =
        launchIconEdit("Could not rename icon", onError) { ticket, icons ->
            val renamed = icons.map { if (it.id == id) it.copy(label = label.ifBlank { it.label }) else it }
            iconLibraryRepo.save(ticket, renamed).icons
        }

    fun setupPassword(password: String, onComplete: () -> Unit) {
        launchWithTicket { ticket ->
            try {
                val vaultKey = repository.setupPassword(password)
                try {
                    openSession(ticket, vaultKey)
                } finally {
                    vaultKey.fill(0)
                    // Also when locked meanwhile: the password is stored, so the vault can be unlocked.
                    _isSetUp.value = true
                }
                showVault(VaultContents(emptyList(), emptyList()), emptyList())
                onComplete()
            } catch (e: Exception) {
                _error.value = failureMessage("Setup failed", e)
            }
        }
    }

    /**
     * @throws VaultLockedException if the vault was locked after the [ticket] was taken. It may have been opened again
     * since, but with another key.
     */
    private fun openSession(ticket: VaultSession.Ticket, vaultKey: ByteArray) {
        if (session.open(ticket, vaultKey)) return
        // Also refused when another unlock with the same key got there first. Then the vault is open, as asked.
        val sameKey = session.begin().use { it.key?.contentEquals(vaultKey) == true }
        if (!sameKey) throw VaultLockedException()
    }

    /**
     * The end of a password or biometric unlock (a passkey sign-in opens the session itself). Reads the vault BEFORE opening the
     * session, so a wrong-key failure (surfaced as VaultKeyMismatchException
     * from repository.readVault) doesn't leave the UI in a "unlocked with
     * no entries" state, and a lock in the meantime is not undone. On any
     * exception the state is untouched.
     */
    private suspend fun completeUnlock(ticket: VaultSession.Ticket, vaultKey: ByteArray) {
        val vault = repository.readVault(vaultKey)
        val icons = iconLibraryRepo.loadLocal(vaultKey).icons
        val codes = unsavedCodes.load(vaultKey)
        openSession(ticket, vaultKey)
        _recoveryCodesToSave.value = codes
        showVault(vault, icons)
    }

    private var showsVault = false

    private fun showEntries(vault: VaultContents) {
        _entries.value = vault.entries
        _unreadableIds.value = vault.unreadableIds
    }

    private fun showVault(vault: VaultContents, icons: List<LibraryIcon>) {
        showsVault = true
        showEntries(vault)
        _error.value = null
        // Warm up the icon library from local storage so the picker is
        // populated without waiting on the network. Server pull is opt-in
        // via refreshIconLibraryFromServer() once connected — until then the
        // local cache is NOT authoritative for connected mutations.
        _libraryIcons.value = icons
        iconLibraryHydrated = false
    }

    fun unlock(password: String, onSuccess: () -> Unit, onComplete: () -> Unit = {}) =
        unlockWith({ repository.unlockVault(password) }, "Incorrect password", "Unlock failed", onSuccess, onComplete)

    /** @param readKey gives the vault key, or null if it was refused, which shows [refused]. */
    private fun unlockWith(
        readKey: suspend () -> ByteArray?,
        refused: String,
        failed: String,
        onSuccess: () -> Unit,
        onComplete: () -> Unit,
    ) {
        launchWithTicket { ticket ->
            try {
                val vaultKey = readKey()
                if (vaultKey == null) {
                    _error.value = refused
                    return@launchWithTicket
                }
                try {
                    completeUnlock(ticket, vaultKey)
                } finally {
                    vaultKey.fill(0)
                }
                onSuccess()
            } catch (e: Exception) {
                _error.value = failureMessage(failed, e)
            } finally {
                onComplete()
            }
        }
    }

    fun lock() {
        session.lock()
        hideVault() // At once, and also when the listener for locks has already ended with this view model.
    }

    /** Wipes what this screen shows from the vault. */
    private fun hideVault() {
        showsVault = false
        _entries.value = emptyList()
        _unreadableIds.value = emptyList()
        _libraryIcons.value = emptyList()
        _recoveryCodesToSave.value = emptyList()
        _importCandidates.value = null
        iconLibraryHydrated = false
    }

    /** For work that may still be running when the vault is locked: it must not bring decrypted data back. */
    private fun <T> MutableStateFlow<T>.showIfUnlocked(value: T) {
        if (session.isUnlocked.value) this.value = value
    }

    /** The session is shared, so without this its key would outlive the screens. */
    override fun onCleared() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(autoLock)
        lock()
        super.onCleared()
    }

    /**
     * Shows the vault again after a sign-in, registration or recovery, which may have replaced its key or unlocked it.
     * The session already has the right key; if it was locked meanwhile there is nothing to show.
     */
    suspend fun reloadAfterKeyChange(): Unit = session.begin().use { ticket ->
        val key = ticket.key ?: return
        // Even if reading fails: the library now belongs to an account whose copy hasn't been pulled.
        iconLibraryHydrated = false
        try {
            // First: the user needs them even if the entries can't be read.
            showNewRecoveryCodes()
            // Before the entries: nothing may come between reading and showing those.
            val icons = iconLibraryRepo.loadLocal(key).icons
            val vault = readLatestVault(key)
            if (session.isUnlocked.value) showVault(vault, icons)
        } catch (e: VaultKeyMismatchException) {
            _error.value = keyMismatchMessage(e)
        } catch (e: Exception) {
            _error.value = "Failed to reload vault: ${e.message}"
        }
    }

    /** Shows recovery codes that were just stored. If the vault was locked meanwhile, the next unlock shows them. */
    suspend fun showNewRecoveryCodes(): Unit = session.begin().use { ticket ->
        val codes = unsavedCodes.load(ticket.key ?: return)
        _recoveryCodesToSave.showIfUnlocked(codes)
    }

    /** The user has saved the codes: forgets them for good, then runs [onDone]. */
    fun confirmRecoveryCodesSaved(onDone: () -> Unit) {
        viewModelScope.launch {
            unsavedCodes.clear()
            _recoveryCodesToSave.value = emptyList()
            onDone()
        }
    }

    private fun keyMismatchMessage(e: VaultKeyMismatchException): String =
        "Vault key mismatch: ${e.failed} of ${e.total} entries could not be decrypted."

    /** A locked vault explains itself. */
    private fun failureMessage(what: String, e: Exception): String? =
        if (e is VaultLockedException) e.message else "$what: ${e.message}"

    // --- Biometric ---

    private var cachedBiometricIv: ByteArray? = null

    /** Pre-load biometric IV so we don't need runBlocking later. */
    fun preloadBiometricIv() {
        viewModelScope.launch {
            cachedBiometricIv = repository.getBiometricIv()
        }
    }

    /** Get the decrypt cipher for biometric unlock. Returns null if not enrolled. */
    fun getBiometricDecryptCipher(): Cipher? {
        return try {
            val iv = cachedBiometricIv ?: return null
            KeystoreHelper.getDecryptCipher(iv)
        } catch (_: Exception) {
            null
        }
    }

    /** Complete biometric unlock using the authenticated cipher from BiometricPrompt. */
    fun unlockWithBiometric(
        cipher: Cipher,
        onSuccess: () -> Unit,
        onComplete: () -> Unit = {},
    ) = unlockWith(
        { repository.unlockWithBiometric(cipher) }, "Biometric unlock failed", "Biometric unlock failed", onSuccess, onComplete,
    )

    /** Enable biometric: generate Keystore key, prompt for encrypt, store wrapped vault key. */
    fun getEnableBiometricCipher(): Cipher? {
        return try {
            KeystoreHelper.generateKey()
            KeystoreHelper.getEncryptCipher()
        } catch (e: Exception) {
            _error.value = "Failed to set up biometric key: ${e.message}"
            null
        }
    }

    /** Store the vault key wrapped by the authenticated encrypt cipher. */
    fun completeBiometricEnrollment(cipher: Cipher) {
        launchWithTicket { ticket ->
            if (ticket.key == null) {
                _error.value = "Vault is locked"
                return@launchWithTicket
            }
            try {
                session.write(ticket) { key -> repository.storeBiometricKey(cipher, key) }
                cachedBiometricIv = repository.getBiometricIv()
                _isBiometricEnabled.value = true
            } catch (e: Exception) {
                _error.value = failureMessage("Failed to enable biometric", e)
            }
        }
    }

    fun disableBiometric() {
        viewModelScope.launch {
            repository.disableBiometric()
            cachedBiometricIv = null
            _isBiometricEnabled.value = false
        }
    }

    fun addEntry(plaintext: VaultEntryPlaintext, onComplete: () -> Unit) {
        launchWithTicket { ticket ->
            if (ticket.key == null) {
                _error.value = "Vault is locked"
                return@launchWithTicket
            }
            try {
                val entry = session.write(ticket) { key -> repository.addEntry(key, plaintext) }
                entryChanges++
                _entries.showIfUnlocked(_entries.value + entry)
                onComplete()
                onSyncNeeded?.invoke()
            } catch (e: Exception) {
                _error.value = failureMessage("Failed to add entry", e)
            }
        }
    }

    /** @param opened the entry as it was when the user began to edit it. */
    fun updateEntry(opened: VaultEntry, edited: VaultEntry, onComplete: () -> Unit) {
        launchWithTicket { ticket ->
            if (ticket.key == null) {
                _error.value = "Vault is locked"
                return@launchWithTicket
            }
            try {
                val saved = session.write(ticket) { key -> repository.editEntry(key, opened, edited) }
                entryChanges++
                _entries.value = _entries.value.let { shown ->
                    // A sync may have deleted it while it was being edited.
                    if (shown.any { it.id == saved.id }) shown.map { if (it.id == saved.id) saved else it } else shown + saved
                }
                onComplete()
                onSyncNeeded?.invoke()
            } catch (e: Exception) {
                _error.value = failureMessage("Failed to update entry", e)
            }
        }
    }

    fun deleteEntry(id: String, onComplete: (() -> Unit)? = null) {
        viewModelScope.launch {
            try {
                repository.deleteEntry(id)
                entryChanges++
                _entries.value = _entries.value.filter { it.id != id }
                onSyncNeeded?.invoke()
            } catch (e: Exception) {
                _error.value = "Failed to delete entry: ${e.message}"
            } finally {
                onComplete?.invoke()
            }
        }
    }

    /**
     * Deletes the entries [ids], which the vault key doesn't open. While connected, the server's copies are fetched first,
     * and only those that don't open either are deleted, everywhere. Otherwise they are deleted on this phone only.
     *
     * @param onComplete is told whether it worked. If not, nothing was deleted.
     */
    fun deleteUnreadableEntries(ids: List<String>, onComplete: (Boolean) -> Unit) = launchWithTicket { ticket ->
        val deleted = try {
            val connected = repository.getSetting(SettingsKeys.MODE) == SettingsKeys.MODE_CONNECTED
            if (connected) {
                session.write(ticket) { key -> repository.fetchUnreadableAgain(key, ids) }
                check(syncAndWait?.invoke() == true)
            }
            val vault = session.write(ticket) { key -> repository.deleteUnreadable(key, ids, onServer = connected) }
            entryChanges++
            if (session.isUnlocked.value) showEntries(vault)
            onSyncNeeded?.invoke()
            true
        } catch (_: Exception) {
            false
        }
        onComplete(deleted)
    }

    /**
     * [visibleNewOrder] is what the user reordered: all the entries, or only those a search is showing. The visible
     * ones are written back into the slots the visible entries occupied and the hidden ones keep theirs
     * (EntryOrdering), instead of every hidden entry being moved to the end.
     */
    fun reorderEntries(visibleNewOrder: List<String>) {
        val byId = _entries.value.associateBy { it.id }
        val fullOrder = EntryOrdering.reordered(_entries.value.map { it.id }, visibleNewOrder)
        _entries.value = fullOrder.mapNotNull { byId[it] }
        entryChanges++
        unsavedOrders.update { it + 1 }
        viewModelScope.launch {
            try {
                repository.reorderEntries(fullOrder)
                onSyncNeeded?.invoke()
            } catch (_: Exception) {
                reloadEntries()
            } finally {
                unsavedOrders.update { it - 1 }
            }
        }
    }

    fun getEntry(id: String): VaultEntry? = _entries.value.find { it.id == id }

    fun clearError() {
        _error.value = null
    }

    /**
     * Makes an export file of the entries shown now; neither a lock nor leaving the screen stops it.
     *
     * @param onReady gets the file's content. If it throws, the export has failed.
     * @param onFailed gets a message for the user.
     */
    fun exportVault(format: String, password: String?, onReady: (String) -> Unit, onFailed: (String) -> Unit) {
        val entries = _entries.value
        viewModelScope.launch {
            try {
                val content = when (format) {
                    "encrypted" -> {
                        if (password.isNullOrEmpty()) { onFailed("Password required"); return@launch }
                        VaultExport.exportEncrypted(entries, password)
                    }
                    "plain" -> VaultExport.exportPlain(entries)
                    "otpauth" -> VaultExport.exportOtpauthUris(entries)
                    else -> return@launch
                }
                onReady(content)
            } catch (e: Exception) {
                onFailed("Export failed: ${e.message}")
            }
        }
    }

    // --- Import with conflict resolution ---

    private val _importCandidates = MutableStateFlow<List<ImportCandidate>?>(null)
    val importCandidates: StateFlow<List<ImportCandidate>?> = _importCandidates.asStateFlow()

    private val _duplicateAction = MutableStateFlow(ImportAction.OVERWRITE)
    val duplicateAction: StateFlow<ImportAction> = _duplicateAction.asStateFlow()

    /** (done, total) when downloading URL icons during import, or null when not active. */
    private val _iconProgress = MutableStateFlow<Pair<Int, Int>?>(null)
    val iconProgress: StateFlow<Pair<Int, Int>?> = _iconProgress.asStateFlow()

    /** User opt-in: add imported entry icons to the icon library. */
    private val _addIconsToLibrary = MutableStateFlow(true)
    val addIconsToLibrary: StateFlow<Boolean> = _addIconsToLibrary.asStateFlow()
    fun setAddIconsToLibrary(value: Boolean) { _addIconsToLibrary.value = value }

    /**
     * Original pre-resize bytes for icons resolved during the current import,
     * keyed by the normalised data URL — used for sourceHash at confirm time.
     */
    private val importIconSourceBytes = mutableMapOf<String, ByteArray>()

    /** Summary returned to the UI after a confirmed import. */
    data class ImportSummary(
        val entries: Int,
        val iconsAdded: Int,
        val iconDuplicates: Int,
        val iconsOverLimit: Int,
    )

    /**
     * Parse an import file and build candidates with duplicate detection.
     * Sets importCandidates for the UI to display, or sets error to "NEEDS_PASSWORD".
     */
    fun prepareImport(content: String, password: String? = null) {
        viewModelScope.launch {
            try {
                val parsed = if (password != null) {
                    VaultExport.importEncrypted(content, password)
                } else {
                    when (val result = VaultExport.importAutoDetect(content)) {
                        is VaultExport.ImportResult.Success -> result.entries
                        is VaultExport.ImportResult.NeedsPassword -> {
                            _error.value = "NEEDS_PASSWORD"
                            return@launch
                        }
                        is VaultExport.ImportResult.Error -> {
                            _error.value = result.message
                            return@launch
                        }
                    }
                }

                val resolved = resolveIcons(parsed)
                _importCandidates.showIfUnlocked(ImportCandidate.buildCandidates(resolved, _entries.value))
            } catch (e: Exception) {
                _error.value = "Import failed: ${e.message}"
            }
        }
    }

    private fun needsResolve(icon: String?): Boolean =
        IconFetch.isUrl(icon) || (icon?.startsWith("data:") == true)

    /**
     * Normalise every entry icon to a 64×64 PNG data URL: URL icons are
     * downloaded; embedded data: icons (Aegis/2FAS) are decoded and resized.
     * The original pre-resize bytes are recorded in [importIconSourceBytes]
     * (keyed by the resulting data URL) for a stable sourceHash at confirm
     * time. Icons that fail to resolve become null.
     */
    private suspend fun resolveIcons(entries: List<VaultEntryPlaintext>): List<VaultEntryPlaintext> {
        importIconSourceBytes.clear()
        val originals = entries.mapNotNull { it.icon }.filter { needsResolve(it) }.distinct()
        if (originals.isEmpty()) return entries

        _iconProgress.value = 0 to originals.size
        val resolvedByOriginal = mutableMapOf<String, String?>()
        originals.forEachIndexed { index, original ->
            resolvedByOriginal[original] = resolveOneIcon(original)
            _iconProgress.value = (index + 1) to originals.size
        }
        _iconProgress.value = null

        return entries.map { e ->
            if (needsResolve(e.icon)) e.copy(icon = resolvedByOriginal[e.icon!!]) else e
        }
    }

    private suspend fun resolveOneIcon(original: String): String? {
        return if (IconFetch.isUrl(original)) {
            val fetched = IconFetch.downloadAsDataUrl(original) ?: return null
            importIconSourceBytes[fetched.dataUrl] = fetched.sourceBytes
            fetched.dataUrl
        } else {
            val bytes = decodeDataUrlBytes(original) ?: return null
            val dataUrl = withContext(Dispatchers.IO) { IconFetch.resizeBytesToDataUrl(bytes) } ?: return null
            importIconSourceBytes[dataUrl] = bytes
            dataUrl
        }
    }

    /** Decode the raw bytes carried by a data: URL (base64 or percent-encoded). */
    private fun decodeDataUrlBytes(dataUrl: String): ByteArray? {
        val comma = dataUrl.indexOf(',')
        if (comma < 0) return null
        val meta = dataUrl.substring("data:".length, comma)
        val payload = dataUrl.substring(comma + 1)
        return try {
            if (meta.contains(";base64")) {
                java.util.Base64.getDecoder().decode(payload)
            } else {
                java.net.URLDecoder.decode(payload, "UTF-8").toByteArray(Charsets.UTF_8)
            }
        } catch (_: Exception) {
            null
        }
    }

    /** Set the global action for all duplicate entries. */
    fun setDuplicateAction(action: ImportAction) {
        _duplicateAction.value = action
        _importCandidates.value = _importCandidates.value?.map { c ->
            if (c.isDuplicate) c.copy(action = action) else c
        }
    }

    /** Override the action for a single import candidate by index. */
    fun setImportCandidateAction(index: Int, action: ImportAction) {
        _importCandidates.value = _importCandidates.value?.mapIndexed { i, c ->
            if (i == index) c.copy(action = action) else c
        }
    }

    /** Cancel the pending import. */
    fun cancelImport() {
        _importCandidates.value = null
    }

    /**
     * Execute the import according to each candidate's chosen action.
     * Overwrites update existing entries; add-copies create new entries with deduplicated names.
     */
    fun confirmImport(onComplete: (ImportSummary) -> Unit) {
        val candidates = _importCandidates.value ?: return
        launchWithTicket { ticket ->
            if (ticket.key == null) return@launchWithTicket
            try {
                var imported = 0
                val allEntries = _entries.value.toMutableList() // Track additions for name deduplication
                // All or nothing: a failure part-way used to leave some accounts imported and report only
                // "Import failed". Reading the result back is part of it, or a retry would add the accounts again.
                val entries = session.write(ticket) { key ->
                    repository.inTransaction {
                        for (candidate in candidates) {
                            if (candidate.action == ImportAction.SKIP) continue

                            val match = candidate.existingMatch
                            if (candidate.action == ImportAction.OVERWRITE && match != null) {
                                val updated = match.copy(
                                    issuer = candidate.imported.issuer,
                                    accountName = candidate.imported.accountName,
                                    secret = candidate.imported.secret,
                                    algorithm = candidate.imported.algorithm,
                                    digits = candidate.imported.digits,
                                    period = candidate.imported.period,
                                    icon = candidate.imported.icon,
                                )
                                repository.updateEntry(key, updated)
                            } else {
                                val plaintext = if (match != null) {
                                    candidate.imported.copy(
                                        accountName = ImportCandidate.makeUniqueName(
                                            candidate.imported.accountName,
                                            candidate.imported.issuer,
                                            allEntries,
                                        )
                                    )
                                } else {
                                    candidate.imported
                                }
                                val entry = repository.addEntry(key, plaintext)
                                allEntries.add(entry)
                            }
                            imported++
                        }
                        repository.getAllEntries(key)
                    }
                }
                entryChanges++
                _entries.showIfUnlocked(entries)

                val iconResult = maybeAddImportedIconsToLibrary(ticket, candidates)

                _importCandidates.value = null
                onComplete(
                    ImportSummary(
                        entries = imported,
                        iconsAdded = iconResult?.added ?: 0,
                        iconDuplicates = iconResult?.duplicates ?: 0,
                        iconsOverLimit = iconResult?.overflow ?: 0,
                    ),
                )
                onSyncNeeded?.invoke()
            } catch (e: Exception) {
                _error.value = failureMessage("Import failed", e)
            }
        }
    }

    /**
     * Opt-in: add the imported entries' icons to the library in one batched
     * write. Non-fatal — the entries are already imported, so a library
     * failure just yields a null result.
     */
    private suspend fun maybeAddImportedIconsToLibrary(
        ticket: VaultSession.Ticket,
        candidates: List<ImportCandidate>,
    ): IconLibraryRepository.BatchResult? {
        if (!_addIconsToLibrary.value) return null
        val seen = mutableSetOf<String>()
        val items = mutableListOf<IconLibraryRepository.IconInput>()
        for (c in candidates) {
            val icon = c.imported.icon
            if (c.action == ImportAction.SKIP || icon == null || !icon.startsWith("data:") || !seen.add(icon)) {
                continue
            }
            items.add(
                IconLibraryRepository.IconInput(
                    // makeIcon owns the blank-label fallback.
                    label = c.imported.issuer,
                    dataUrl = icon,
                    sourceBytes = importIconSourceBytes[icon],
                ),
            )
        }
        if (items.isEmpty()) return null
        // Fail closed: never build the batch on a non-authoritative base, or a
        // stale/empty local cache could overwrite the server's real library.
        // Non-fatal — the entries are already imported.
        var result: IconLibraryRepository.BatchResult? = null
        runCatching {
            editIconLibrary(ticket) { base ->
                val (icons, batch) = iconLibraryRepo.addIconsBatch(ticket, base, items)
                result = batch
                icons
            }
        }
        return result
    }
}
