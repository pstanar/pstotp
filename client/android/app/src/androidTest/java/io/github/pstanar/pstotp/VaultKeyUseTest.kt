package io.github.pstanar.pstotp

import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewModelScope
import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.ViewModelTests.app
import io.github.pstanar.pstotp.ViewModelTests.clean
import io.github.pstanar.pstotp.ViewModelTests.finish
import io.github.pstanar.pstotp.ViewModelTests.onMain
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.IconLibraryApi
import io.github.pstanar.pstotp.core.crypto.IconLibraryCrypto
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.model.IconLibraryBlob
import io.github.pstanar.pstotp.core.model.LibraryIcon
import io.github.pstanar.pstotp.core.model.VaultEntry
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.model.VaultExport
import io.github.pstanar.pstotp.core.repository.AccountKeyStore
import io.github.pstanar.pstotp.core.repository.IconLibraryRepository
import io.github.pstanar.pstotp.core.repository.LocalPassword
import io.github.pstanar.pstotp.core.repository.SessionDetails
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.ui.VaultViewModel
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * What the vault view model does with the key while the vault is locked, closed or moved to another key.
 *
 * Run on an emulator only: it uses the app's own database, and Gradle uninstalls the app afterwards.
 */
class VaultKeyUseTest {

    private val db = AppDatabase.getInstance(app)
    private val repository = VaultRepository(db)
    private val session = VaultSession.shared
    private lateinit var vault: VaultViewModel

    /** An open, empty vault. */
    @Before
    fun setUp() {
        clean()
        onMain {
            vault = VaultViewModel(app)
            vault.setupPassword(PASSWORD) {}
        }
        until("the vault is set up") { vault.isUnlocked.value }
    }

    @After
    fun tearDown() {
        onMain { vault.viewModelScope.cancel() }
        clean()
    }

    @Test
    fun anImportSurvivesALock() {
        prepareImport(50)
        var imported = false
        onMain {
            vault.confirmImport { imported = true }
            vault.lock()
        }
        until("the import ends") { imported }

        assertFalse(vault.isUnlocked.value)
        assertTrue(vault.entries.value.isEmpty())
        assertEquals(50, entriesAfterUnlocking())
    }

    @Test
    fun anAddedAccountSurvivesALock() {
        var added = false
        onMain {
            vault.addEntry(ACCOUNT) { added = true }
            vault.lock()
        }
        until("the account is added") { added }

        assertFalse(vault.isUnlocked.value)
        assertTrue(vault.entries.value.isEmpty())
        assertEquals(1, entriesAfterUnlocking())
    }

    @Test
    fun anExportSurvivesALock() = runBlocking {
        vault.viewModelScope.finish { vault.addEntry(ACCOUNT) {} }
        var file: String? = null

        vault.viewModelScope.finish {
            vault.exportVault("encrypted", PASSWORD, onReady = { file = it }, onFailed = {})
            vault.lock()
        }

        val imported = VaultExport.importEncrypted(file!!, PASSWORD) as VaultExport.ImportResult.Success
        assertEquals(listOf(ACCOUNT), imported.entries)
    }

    /** Otherwise the user would believe there is a backup. */
    @Test
    fun anExportThatCannotBeWrittenIsReported() = runBlocking {
        val failures = mutableListOf<String>()

        vault.viewModelScope.finish {
            vault.exportVault("plain", null, onReady = { error("disk full") }, onFailed = failures::add)
        }

        assertEquals(listOf("Export failed: disk full"), failures)
        assertNull(vault.error.value)
    }

    /** Decrypting a large vault takes a while, and what it read may be out of date by then. */
    @Test
    fun aReloadDoesNotUndoChangesMadeMeanwhile() = runBlocking {
        val key = showLargeVault()

        repeat(10) {
            val removed = vault.entries.value.first().id
            vault.viewModelScope.finish {
                vault.reloadEntries()
                vault.addEntry(ACCOUNT) {}
                vault.deleteEntry(removed)
            }
            assertShowsWhatIsStored(key)
        }
    }

    @Test
    fun aReloadDoesNotUndoAReorderMadeMeanwhile() = runBlocking {
        val key = showLargeVault()

        repeat(10) {
            val order = vault.entries.value.map { it.id }.reversed()
            vault.viewModelScope.finish {
                vault.reloadEntries()
                vault.reorderEntries(order)
            }
            assertShowsWhatIsStored(key)
        }
    }

    /** @return the vault key. */
    private suspend fun showLargeVault(): ByteArray {
        val key = vault.getVaultKey()!!
        repository.inTransaction { repeat(300) { repository.addEntry(key, ACCOUNT) } }
        vault.viewModelScope.finish { vault.reloadEntries() }
        return key
    }

    /** Compared before the assertion, whose message would list hundreds of IDs. */
    private suspend fun assertShowsWhatIsStored(key: ByteArray) {
        val same = repository.getAllEntries(key).map { it.id } == vault.entries.value.map { it.id }
        assertTrue("the list differs from what is stored", same)
    }

    /** Each open screen has its own copy of the accounts. */
    @Test
    fun aLockFromAnotherScreenHidesTheAccounts() {
        onMain { vault.addEntry(ACCOUNT) {} }
        until("the account is added") { vault.entries.value.size == 1 }
        lateinit var second: VaultViewModel
        onMain { second = VaultViewModel(app) }
        until("the new screen's lock reaches this one") { vault.entries.value.isEmpty() }

        assertEquals(1, entriesAfterUnlocking())
        prepareImport(2)
        onMain { second.lock() }
        until("the lock reaches this screen") { vault.entries.value.isEmpty() }

        assertNull(vault.importCandidates.value)
        onMain { second.unlock(PASSWORD, {}) }
        // It is open too now, and must not pass for an empty vault.
        until("this screen shows the accounts again") { vault.entries.value.size == 1 }
        onMain { second.viewModelScope.cancel() }
    }

    /** The preview holds the secrets from the file. */
    @Test
    fun aLockDropsAnImportThatWasNotConfirmed() {
        prepareImport(2)

        onMain { vault.lock() }

        assertNull(vault.importCandidates.value)
    }

    /** An icon that has to be downloaded keeps the import busy until after the lock. */
    @Test
    fun anImportThatIsReadAfterALockIsNotShown() {
        val account = VaultEntry("1", "Bank", "me", "JBSWY3DPEHPK3PXP", icon = "https://127.0.0.1:1/a.png")
        onMain {
            vault.prepareImport(VaultExport.exportPlain(listOf(account)))
            vault.lock()
        }
        assertNotNull(vault.iconProgress.value)
        until("the file is read") { vault.iconProgress.value == null }
        onMain {}

        assertNull(vault.importCandidates.value)
    }

    @Test
    fun closingTheScreenLocksTheVault() {
        val store = ViewModelStore()
        onMain {
            store.put("vault", vault)
            store.clear()
        }

        assertFalse(session.isUnlocked.value)
    }

    /** It has no entries yet, so an open vault would look like an empty one. */
    @Test
    fun aNewScreenStartsLocked() {
        lateinit var second: VaultViewModel
        onMain { second = VaultViewModel(app) }

        assertFalse(second.isUnlocked.value)
        assertFalse(session.isUnlocked.value)
        onMain { second.viewModelScope.cancel() }
    }

    @Test
    fun whatIsSavedDuringAKeyChangeGetsTheNewKey() = runBlocking {
        prepareImport(2)
        onMain { vault.addEntry(ACCOUNT) {} }
        until("the account is added") { vault.entries.value.size == 1 }
        val old = vault.entries.value.single()
        val wrappingKey = SecretKeySpec(ByteArray(32), "AES")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, wrappingKey) }
        val newKey = KeyDerivation.generateVaultKey()

        duringAKeyChange(newKey) {
            vault.updateEntry(old, old.copy(issuer = "Renamed")) {}
            vault.addEntry(ACCOUNT) {}
            vault.confirmImport {}
            vault.addLibraryIcon("Logo", ICON)
            vault.completeBiometricEnrollment(cipher)
        }
        until("everything is saved") { vault.isBiometricEnabled.value }

        assertNull(vault.error.value)
        assertEquals(4, vault.entries.value.size)
        val stored = repository.getAllEntries(newKey)
        assertEquals(4, stored.size)
        assertEquals("Renamed", stored.single { it.id == old.id }.issuer)
        assertEquals(1, library.loadLocal(newKey).icons.size)
        val unwrap = Cipher.getInstance("AES/GCM/NoPadding")
        unwrap.init(Cipher.DECRYPT_MODE, wrappingKey, GCMParameterSpec(128, cipher.iv))
        val wrapped = Base64.getDecoder().decode(repository.getSetting(SettingsKeys.BIOMETRIC_ENCRYPTED_KEY))
        assertArrayEquals(newKey, unwrap.doFinal(wrapped))
    }

    @Test
    fun aLockedVaultRefusesToSave() = runBlocking {
        onMain {
            vault.lock()
            vault.addEntry(ACCOUNT) {}
        }

        assertEquals("Vault is locked", vault.error.value)
        assertEquals(0, entriesAfterUnlocking())
    }

    /** The key was replaced and the vault is locked, so there is nothing to save with. */
    @Test
    fun aRefusedSaveSaysThatTheVaultIsLocked() = runBlocking {
        val newKey = KeyDerivation.generateVaultKey()
        duringAKeyChange(newKey) {
            vault.addEntry(ACCOUNT) {}
            vault.lock()
        }
        until("the save is refused") { vault.error.value != null }

        assertEquals("Vault is locked", vault.error.value)
        assertTrue(repository.getAllEntries(newKey).isEmpty())
    }

    /** The second account can't be stored here, and trying again must not add the first one twice. */
    @Test
    fun anImportThatFailsAddsNothing() = runBlocking {
        prepareImport(2)
        val database = db.openHelper.writableDatabase
        database.execSQL(
            "CREATE TRIGGER only_one BEFORE INSERT ON vault_entries WHEN (SELECT COUNT(*) FROM vault_entries) > 0 " +
                "BEGIN SELECT RAISE(ABORT, 'full'); END",
        )
        try {
            onMain { vault.confirmImport {} }
            until("the import fails") { vault.error.value != null }
        } finally {
            database.execSQL("DROP TRIGGER only_one")
        }

        assertTrue("was ${vault.error.value}", vault.error.value!!.startsWith("Import failed: "))
        assertTrue(db.vaultEntryDao().getAll().isEmpty())
    }

    /** A slow server must not hold up other saves. */
    @Test
    fun theIconLibraryIsPushedOutsideTheSave() = withIconServer {
        var otherSaveRan = false
        onPush = {
            otherSaveRan = runBlocking {
                withTimeoutOrNull(5_000) { session.begin().use { ticket -> session.write(ticket) { true } } }
            } == true
        }
        session.begin().use {
            library.addIcon(it, emptyList(), "Logo", ICON, null)
            library.push(it, iconApi)
        }

        assertEquals(1, pushed.size)
        assertTrue(otherSaveRan)
        assertFalse(library.hasUnpushedChanges())
    }

    /** The old key can't read the account's library, which must not pass for an empty one. */
    @Test
    fun anIconAddedDuringAKeyChangeLeavesTheAccountsIconsAlone() = withIconServer {
        val newKey = KeyDerivation.generateVaultKey()
        serverHas(newKey, "Account")
        onMain { vault.iconLibraryApi = iconApi }
        val errors = CopyOnWriteArrayList<String>()
        duringAKeyChange(newKey) { vault.addLibraryIcon("Logo", ICON, onError = errors::add) }
        until("the icon is refused or pushed") { errors.isNotEmpty() || pushed.isNotEmpty() }

        assertEquals(listOf("Couldn't sync icon library — check your connection and try again."), errors)
        assertTrue(pushed.isEmpty())
        assertEquals(listOf(null, null, null), iconSettings())

        // The next one starts from the account's library, so the failed attempt did not count as having read it.
        onMain { vault.addLibraryIcon("Logo", ICON, onError = errors::add) }
        until("the icon is pushed") { pushed.isNotEmpty() || errors.size > 1 }
        assertEquals(listOf("Account", "Logo"), labels(newKey, pushed.single()))
    }

    /** A lock clears the icons on the screen. The change must not be built on that empty list. */
    @Test
    fun anIconAddedDuringALockKeepsTheAccountsIcons() = withIconServer {
        val key = session.begin().key!!
        serverHas(key, "Account")

        onMain {
            vault.iconLibraryApi = iconApi
            vault.addLibraryIcon("Logo", ICON)
            vault.lock()
        }
        until("the icon is pushed") { pushed.isNotEmpty() }

        assertEquals(listOf("Account", "Logo"), labels(key, pushed.single()))
        assertTrue(vault.libraryIcons.value.isEmpty())
    }

    /** The upload is slow, so the last icon is added before the server has the one before it. */
    @Test
    fun iconsAddedQuicklyAreShownAtOnceAndAllPushed() = withIconServer {
        val key = session.begin().key!!
        val answer = CountDownLatch(1)
        onMain {
            vault.iconLibraryApi = iconApi
            vault.addLibraryIcon("First", ICON)
        }
        until("the first icon is pushed") { vault.libraryIcons.value.size == 1 && isPushed() }

        onPush = { answer.await(20, TimeUnit.SECONDS) }
        onMain {
            vault.addLibraryIcon("Second", "data:image/png;base64,BBBB")
            vault.addLibraryIcon("Third", "data:image/png;base64,CCCC")
        }
        until("the next upload starts") { pushed.size == 2 }
        val shown = runCatching {
            withTimeout(5_000) { vault.libraryIcons.first { it.size == 3 } }
        }
        answer.countDown()
        until("everything is pushed") { isPushed() }

        assertEquals(listOf("First", "Second", "Third"), labels(key, pushed.last()))
        assertEquals(listOf("First", "Second", "Third"), library.loadLocal(key).icons.map { it.label })
        assertTrue("not shown during the upload", shown.isSuccess)
    }

    @Test
    fun anIconRemovedDuringALockKeepsTheOthers() = withIconServer {
        val key = session.begin().key!!
        serverHas(key, "Account")

        onMain {
            vault.iconLibraryApi = iconApi
            vault.removeLibraryIcon("another icon")
            vault.lock()
        }
        until("the library is pushed") { pushed.isNotEmpty() }

        assertEquals(listOf("Account"), labels(key, pushed.single()))
    }

    @Test
    fun pullingALibraryThatTheKeyCannotReadChangesNothing() = withIconServer {
        session.begin().use { library.save(it, listOf(icon("Local"))) }
        library.clearDirtyFlag()
        repository.setSetting(SettingsKeys.ICON_LIBRARY_SERVER_VERSION, "3")
        val before = iconSettings()
        serverHas(KeyDerivation.generateVaultKey(), "Account")

        val pull = runCatching { session.begin().use { library.pullFromServer(it.key!!, iconApi) } }

        assertTrue(pull.isFailure)
        assertEquals(before, iconSettings())
    }

    /** Another key may still read it: the one that replaced this key, or the one the vault opens with. */
    @Test
    fun aLibraryThatAReplacedOrLockedKeyCannotReadStaysAsItIs() = withIconServer {
        val key = session.begin().use { it.key!!.copyOf() }
        val newKey = KeyDerivation.generateVaultKey()
        storeLibrary(newKey, "Local")
        val before = iconSettings()

        session.lock()
        assertTrue(runCatching { library.pushIfDirty(iconApi, key) }.isFailure)
        assertTrue(runCatching { library.pullFromServer(key, iconApi) }.isFailure)
        session.begin().use { session.open(it, newKey) }
        assertTrue(runCatching { library.pushIfDirty(iconApi, key) }.isFailure)
        assertTrue(runCatching { library.pullFromServer(key, iconApi) }.isFailure)

        assertEquals(before, iconSettings())
        assertTrue("was $pushed", pushed.isEmpty())
    }

    /** By then the stored library is under the new key, while the old one is still in memory. */
    @Test
    fun aLibraryReadAtTheEndOfAKeyChangeIsNotTakenForLost() = withIconServer {
        val key = session.begin().use { it.key!!.copyOf() }
        val newKey = KeyDerivation.generateVaultKey()
        lateinit var pull: Deferred<Result<IconLibraryBlob>>
        coroutineScope {
            session.begin().use { ticket ->
                session.adopt(ticket, newKey, cancelOnLock = false) {
                    storeLibrary(newKey, "Local")
                    pull = this@coroutineScope.async(Dispatchers.Default) {
                        runCatching { library.pullFromServer(key, iconApi) }
                    }
                    withTimeoutOrNull(1_000) { pull.join() }
                }
            }
        }

        assertTrue("was ${pull.await()}", pull.await().isFailure)
        assertEquals(listOf("Local"), library.loadLocal(newKey).icons.map { it.label })
    }

    @Test
    fun aLostLibraryIsNotPushedAndIconsCanBeAddedAgain() = withIconServer {
        addAnIconToALostLibrary()

        assertEquals(listOf("Logo"), labels(session.begin().key!!, pushed.single()))
    }

    @Test
    fun aLostLibraryIsReplacedByTheServers() = withIconServer {
        serverHas(session.begin().key!!, "Account")

        addAnIconToALostLibrary()

        assertEquals(listOf("Account", "Logo"), labels(session.begin().key!!, pushed.single()))
    }

    /** Its list is from before the key change, so it may lack the account's icons. The next sync merges them. */
    @Test
    fun aLibrarySavedWithATicketFromBeforeAKeyChangeIsNotPushed() = withIconServer {
        val newKey = KeyDerivation.generateVaultKey()
        session.begin().use { ticket ->
            session.adopt(ticket, newKey, cancelOnLock = false) {}
            library.save(ticket, listOf(icon("Local")))
            library.push(ticket, iconApi)
        }

        assertEquals(listOf("Local"), library.loadLocal(newKey).icons.map { it.label })
        assertTrue(library.hasUnpushedChanges())
        assertTrue("was $pushed", pushed.isEmpty())
    }

    /** The stored version is the earlier account's, so it says nothing about the new account's library. */
    @Test
    fun aPushAfterAKeyChangeKeepsTheNewAccountsIcons() = withIconServer {
        val newKey = KeyDerivation.generateVaultKey()
        val password = LocalPassword(KeyDerivation.generateSalt(), ByteArray(32))
        val account = SessionDetails("https://new.example.com/api", "u", "d", "a@example.com", recoveryOutdated = false)
        session.begin().use { library.addIcon(it, emptyList(), "Local", ICON, null) }
        repository.setSetting(SettingsKeys.ICON_LIBRARY_SERVER_VERSION, "3")
        serverHas(newKey, "Account")

        session.begin().use { ticket ->
            session.adopt(ticket, newKey, cancelOnLock = true) { beforeCommit ->
                AccountKeyStore(db).replace(ticket.key, newKey, password, account, beforeCommit = beforeCommit)
            }
        }
        assertTrue(library.pushIfDirty(iconApi, newKey))

        assertEquals(listOf("Account", "Local"), labels(newKey, pushed.single()))
        assertEquals(listOf("Account", "Local"), library.loadLocal(newKey).icons.map { it.label })
    }

    /** The vault's own key can't read the library, as after an account recovery. */
    private suspend fun addAnIconToALostLibrary() {
        storeLibrary(KeyDerivation.generateVaultKey(), "Lost")
        session.begin().use { assertFalse(library.pushIfDirty(iconApi, it.key!!)) }
        assertTrue("was $pushed", pushed.isEmpty())

        val errors = CopyOnWriteArrayList<String>()
        onMain {
            vault.iconLibraryApi = iconApi
            vault.addLibraryIcon("Logo", ICON, onError = errors::add)
        }
        until("the icon is pushed") { pushed.isNotEmpty() || errors.isNotEmpty() }
        assertTrue("was $errors", errors.isEmpty())
    }

    /** Synced before, and changed since. */
    private suspend fun storeLibrary(key: ByteArray, label: String) {
        repository.setSetting(SettingsKeys.ICON_LIBRARY_CIPHERTEXT, encrypted(key, label))
        repository.setSetting(SettingsKeys.ICON_LIBRARY_SERVER_VERSION, "3")
        repository.setSetting(SettingsKeys.ICON_LIBRARY_DIRTY, "true")
    }

    // --- The server's icon library ---

    private val library = IconLibraryRepository(db, session)
    private lateinit var iconApi: IconLibraryApi
    private var serverLibrary = JSONObject().put("encryptedPayload", "").put("version", 0)
    private val pushed = CopyOnWriteArrayList<String>()
    private var onPush = {}

    private fun withIconServer(test: suspend () -> Unit) = runBlocking {
        val server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                if (request.method == "GET") return ok(serverLibrary)
                pushed.add(JSONObject(request.body!!.utf8()).getString("encryptedPayload"))
                onPush()
                return ok(JSONObject().put("version", 6).put("updatedAt", "2026-01-01T00:00:00Z"))
            }
        }
        server.start()
        iconApi = IconLibraryApi(ApiClient("http://127.0.0.1:${server.port}/api"))
        server.use { test() }
    }

    private fun isPushed(): Boolean = pushed.isNotEmpty() && !runBlocking { library.hasUnpushedChanges() }

    private fun serverHas(key: ByteArray, label: String) {
        serverLibrary = JSONObject().put("encryptedPayload", encrypted(key, label)).put("version", 5)
    }

    private fun encrypted(key: ByteArray, label: String): String =
        FakeAuthServer.base64(
            runBlocking { IconLibraryCrypto.encrypt(key, IconLibraryBlob(version = 1, icons = listOf(icon(label)))) },
        )

    private fun icon(label: String) = LibraryIcon(label, label, "data:image/png;base64,BBBB", "2026-01-01T00:00:00Z")

    private fun labels(key: ByteArray, payload: String): List<String> =
        runBlocking { IconLibraryCrypto.decrypt(key, Base64.getDecoder().decode(payload)) }.icons.map { it.label }

    private suspend fun iconSettings(): List<String?> = listOf(
        SettingsKeys.ICON_LIBRARY_CIPHERTEXT, SettingsKeys.ICON_LIBRARY_SERVER_VERSION, SettingsKeys.ICON_LIBRARY_DIRTY,
    ).map { repository.getSetting(it) }

    /** Runs [block] on the main thread while the vault moves to [newKey]. */
    private suspend fun duringAKeyChange(newKey: ByteArray, block: () -> Unit) = runBlocking {
        val started = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        val change = async(Dispatchers.Default) {
            session.begin().use { ticket ->
                session.adopt(ticket, newKey, cancelOnLock = false) {
                    started.complete(Unit)
                    finish.await()
                }
            }
        }
        started.await()
        onMain(block)
        finish.complete(Unit)
        change.await()
    }

    @Test
    fun anImportLeavesOutAccountsItCannotUseAndListsThem() {
        val links = "otpauth://totp/Bank:me?secret=JBSWY3DPEHPK3PXP\notpauth://hotp/Old:me?secret=JBSWY3DPEHPK3PXP"

        onMain { vault.prepareImport(links) }
        until("the import is ready") { vault.importCandidates.value?.size == 1 }

        assertEquals(listOf("Link 2"), vault.importSkipped.value.map { it.name })
        onMain { vault.lock() }
        assertEquals(emptyList<String>(), vault.importSkipped.value.map { it.name })
    }

    private fun prepareImport(count: Int) {
        val accounts = (1..count).joinToString("\n") { "otpauth://totp/Bank$it:me?secret=JBSWY3DPEHPK3PXP&issuer=Bank$it" }
        onMain { vault.prepareImport(accounts) }
        until("the import is ready") { vault.importCandidates.value?.size == count }
    }

    private fun entriesAfterUnlocking(): Int {
        var unlocked = false
        onMain { vault.unlock(PASSWORD, { unlocked = true }) }
        until("the vault is unlocked") { unlocked }
        return vault.entries.value.size
    }

    private fun until(what: String, condition: () -> Boolean) =
        ViewModelTests.until(what, { vault.error.value }, condition)

    private companion object {
        const val PASSWORD = "Local-Passw0rd"
        const val ICON = "data:image/png;base64,AAAA"
        val ACCOUNT = VaultEntryPlaintext("Mail", "me", "JBSWY3DPEHPK3PXP")
    }
}
