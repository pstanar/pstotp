package io.github.pstanar.pstotp

import android.database.Cursor
import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.FakeAuthServer.COULD_BE_LOST
import io.github.pstanar.pstotp.core.crypto.AesGcm
import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.KeystoreHelper
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.model.LibraryIcon
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.repository.AccountKeyMismatchException
import io.github.pstanar.pstotp.core.repository.AccountKeyStore
import io.github.pstanar.pstotp.core.repository.IconLibraryRepository
import io.github.pstanar.pstotp.core.repository.LocalPassword
import io.github.pstanar.pstotp.core.repository.SessionDetails
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.SignInCancelledException
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.util.BiometricHelper
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test

/**
 * Replacing the vault key in the database: everything moves to the new key, or nothing changes at all.
 *
 * Run on an emulator only: it replaces the app's biometric key, and Gradle uninstalls the app afterwards.
 */
class AccountKeyStoreTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val repository = VaultRepository(db)
    private val session = VaultSession()
    private val icons = IconLibraryRepository(db, session)
    private val store = AccountKeyStore(db)

    private val newKey = KeyDerivation.generateVaultKey()
    private val salt = KeyDerivation.generateSalt()
    private val password = LocalPassword(salt, runBlocking { Argon2.hash(NEW_PASSWORD, salt) })
    private lateinit var oldKey: ByteArray

    /**
     * A connected vault that the server already has: two entries, a deleted one and an icon library. Biometric unlock is
     * enabled.
     */
    @Before
    fun setUp() = runBlocking {
        oldKey = repository.setupPassword("Old-Passw0rd")
        addSyncedEntry("Bank")
        addSyncedEntry("Mail")
        val deleted = addSyncedEntry("Shop")
        repository.deleteEntry(deleted)
        db.vaultEntryDao().markSynced(deleted, 2, "2026-01-02T00:00:00Z")
        val icon = LibraryIcon("i", "Logo", "data:image/png;base64,AAAA", "2026-01-01T00:00:00Z")
        session.open(session.begin(), oldKey)
        session.begin().use { icons.save(it, listOf(icon)) }
        icons.clearDirtyFlag()
        for ((key, value) in EARLIER_SETTINGS) db.settingsDao().set(SettingsEntity(key, value))
    }

    @After
    fun tearDown() {
        db.close()
        KeystoreHelper.deleteKey()
    }

    @Test
    fun entriesAndIconsMoveToTheNewKey() = runBlocking {
        replace(oldKey)

        assertEquals(listOf("Bank", "Mail"), repository.getAllEntries(newKey).map { it.issuer })
        val stored = db.vaultEntryDao().getAllIncludingDeleted()
        // The deleted one stays behind: its deletion belongs to the earlier account.
        assertEquals(2, stored.size)
        // Throws if one is not under the new key.
        for (entry in stored) AesGcm.decrypt(newKey, entry.encryptedPayload, entry.id.toByteArray())
        assertTrue(stored.all { it.pendingSync && it.entryVersion == 0 && it.serverUpdatedAt == null })
        assertEquals("true", setting(SettingsKeys.PENDING_REORDER))
        assertEquals("Logo", icons.loadLocal(newKey).icons.single().label)
        assertEquals("true", setting(SettingsKeys.ICON_LIBRARY_DIRTY))
        assertArrayEquals(newKey, repository.unlockVault(NEW_PASSWORD))
        assertEquals("false", setting(SettingsKeys.BIOMETRIC_ENABLED))
        assertEquals("", setting(SettingsKeys.BIOMETRIC_IV))
        assertEquals("", setting(SettingsKeys.BIOMETRIC_ENCRYPTED_KEY))
    }

    /** It counts the earlier account's library. With it, the next push would replace the new account's icons. */
    @Test
    fun aKeyChangeForgetsTheIconLibrarysServerVersion() = runBlocking {
        replace(oldKey)

        assertNull(setting(SettingsKeys.ICON_LIBRARY_SERVER_VERSION))
    }

    @Test
    fun aKeyChangeForgetsTheServerVersionAlsoWithoutAnIconLibrary() = runBlocking {
        db.settingsDao().delete(SettingsKeys.ICON_LIBRARY_CIPHERTEXT)

        replace(oldKey)

        assertNull(setting(SettingsKeys.ICON_LIBRARY_SERVER_VERSION))
    }

    @Test
    fun anUnknownOldKeyKeepsTheIconLibrarysServerVersion() = runBlocking {
        store.replace(null, oldKey, password, SESSION) {}

        assertEquals("3", setting(SettingsKeys.ICON_LIBRARY_SERVER_VERSION))
    }

    @Test
    fun theSameKeyKeepsTheBiometricRowsAndQueuesNothing() = runBlocking {
        store.replace(oldKey, oldKey, password, SESSION) {}

        assertArrayEquals(oldKey, repository.unlockVault(NEW_PASSWORD))
        assertEquals("true", setting(SettingsKeys.BIOMETRIC_ENABLED))
        assertEquals("wrapped", setting(SettingsKeys.BIOMETRIC_ENCRYPTED_KEY))
        assertTrue(db.vaultEntryDao().getPendingSync().isEmpty())
        assertEquals("3", setting(SettingsKeys.ICON_LIBRARY_SERVER_VERSION))
    }

    @Test
    fun anUnreadableEntryIsLeftAsItIsAndNotQueued() = runBlocking {
        val id = addSyncedEntry("Broken")
        val broken = db.vaultEntryDao().getById(id)!!.copy(encryptedPayload = ByteArray(40) { 7 })
        db.vaultEntryDao().upsert(broken)

        replace(oldKey)

        val stored = db.vaultEntryDao().getById(id)!!
        assertArrayEquals(broken.encryptedPayload, stored.encryptedPayload)
        assertFalse(stored.pendingSync)
        assertEquals(listOf("Bank", "Mail"), repository.getAllEntries(newKey).map { it.issuer })
    }

    @Test
    fun severalUnreadableEntriesDoNotStopAMoveFromAKnownKey() = runBlocking {
        addForeignEntries(3)

        replace(oldKey)

        assertEquals(listOf("Bank", "Mail"), repository.getAllEntries(newKey).map { it.issuer })
    }

    /** It could be fine under the key this device has now, which would be gone. */
    @Test
    fun anEntryThatCouldBeLostStopsAMoveFromAnUnknownKey() = runBlocking {
        val accountKey = addForeignEntries(3)
        db.vaultEntryDao().hardDelete(repository.getAllEntries(oldKey).first().id)
        db.settingsDao().delete(SettingsKeys.UNREADABLE_ENTRIES)
        val before = snapshot()

        val error = runCatching { store.replace(null, accountKey, password, SESSION) {} }.exceptionOrNull()

        assertEquals(COULD_BE_LOST, error?.message)
        assertEquals(before, snapshot())
    }

    @Test
    fun anEntryKnownToBeUnreadableDoesNotStopAMoveFromAnUnknownKey() = runBlocking {
        val accountKey = addForeignEntries(3)
        for (entry in repository.getAllEntries(oldKey)) setPayload(entry.id, ByteArray(40) { 7 })
        val last = repository.addEntry(oldKey, VaultEntryPlaintext("Last", "me", "JBSWY3DPEHPK3PXP")).id
        repository.readVault(oldKey)
        db.vaultEntryDao().hardDelete(last)

        store.replace(null, accountKey, password, SESSION) {}

        assertArrayEquals(accountKey, repository.unlockVault(NEW_PASSWORD))
    }

    /** They would reach the account's other devices, and could overwrite a good copy on the server. */
    @Test
    fun unreadableEntriesAreFetchedAgainAndNotPushed() = runBlocking {
        val ids = db.vaultEntryDao().getAll().map { it.id }
        for (id in ids) setPayload(id, ByteArray(40) { 7 })
        db.vaultEntryDao().markPendingSync(ids[0])
        val good = repository.addEntry(oldKey, VaultEntryPlaintext("Good", "me", "JBSWY3DPEHPK3PXP")).id

        replace(oldKey)

        val stored = db.vaultEntryDao().getAll()
        assertEquals(listOf(good), stored.filter { it.pendingSync }.map { it.id })
        assertTrue(stored.filter { it.id in ids }.all { it.entryVersion == 0 })
    }

    @Test
    fun severalUnreadableEntriesDoNotStopASignInWithTheDevicesOwnKey() = runBlocking {
        addForeignEntries(3)

        store.replace(null, oldKey, password, SESSION) {}
        store.keep(oldKey, SESSION) {}

        assertArrayEquals(oldKey, repository.unlockVault(NEW_PASSWORD))
    }

    @Test
    fun theModeIsStandaloneUntilMarkedConnected() = runBlocking {
        replace(oldKey)

        assertEquals(SettingsKeys.MODE_STANDALONE, setting(SettingsKeys.MODE))
        assertEquals(SESSION.serverUrl, setting(SettingsKeys.SERVER_URL))
        assertEquals(SESSION.userId, setting(SettingsKeys.USER_ID))
        assertEquals(SESSION.deviceId, setting(SettingsKeys.DEVICE_ID))
        assertEquals(SESSION.email, setting(SettingsKeys.EMAIL))
        assertEquals("true", setting(SettingsKeys.RECOVERY_OUTDATED))

        store.markConnected()

        assertEquals(SettingsKeys.MODE_CONNECTED, setting(SettingsKeys.MODE))
    }

    @Test
    fun aKeyThatDoesNotOpenTheVaultChangesNothing() = runBlocking {
        assertMismatchChangesNothing(oldKey = null)
    }

    @Test
    fun aWrongOldKeyChangesNothing() = runBlocking {
        assertMismatchChangesNothing(oldKey = ByteArray(32))
    }

    @Test
    fun aRefusalBeforeCommitChangesNothing() = runBlocking {
        val before = snapshot()

        val error = runCatching { replace(oldKey) { throw SignInCancelledException() } }.exceptionOrNull()

        assertTrue("was $error", error is SignInCancelledException)
        assertEquals(before, snapshot())
    }

    @Test
    fun leavingTheScreenDoesNotMakeACommittedChangeFail() = runBlocking {
        var result: Result<Unit>? = null

        launch(Dispatchers.Default) {
            result = runCatching { replace(oldKey) { this@launch.cancel() } }
        }.join()

        assertEquals(Result.success(Unit), result)
        assertArrayEquals(newKey, repository.unlockVault(NEW_PASSWORD))
    }

    @Test
    fun anEnrolledFingerprintSurvivesARefusal() = runBlocking {
        assumeTrue("no fingerprint is enrolled", BiometricHelper.isAvailable(context))
        KeystoreHelper.generateKey()

        runCatching { replace(oldKey) { throw SignInCancelledException() } }
        assertTrue(KeystoreHelper.hasValidKey())

        replace(oldKey)
        assertFalse(KeystoreHelper.hasValidKey())
    }

    private suspend fun assertMismatchChangesNothing(oldKey: ByteArray?) {
        val before = snapshot()

        val error = runCatching { replace(oldKey) }.exceptionOrNull()

        assertTrue("was $error", error is AccountKeyMismatchException)
        val expected = if (oldKey == null) COULD_BE_LOST
        else "This account's key does not open the accounts on this phone. Nothing was changed."
        assertEquals(expected, error?.message)
        assertEquals(before, snapshot())
    }

    private suspend fun replace(oldKey: ByteArray?, beforeCommit: () -> Unit = {}) =
        store.replace(oldKey, newKey, password, SESSION, beforeCommit = beforeCommit)

    private suspend fun setPayload(id: String, payload: ByteArray) =
        db.vaultEntryDao().upsert(db.vaultEntryDao().getById(id)!!.copy(encryptedPayload = payload))

    /** Entries under a key that isn't this device's. Returns that key. */
    private suspend fun addForeignEntries(count: Int): ByteArray {
        val key = KeyDerivation.generateVaultKey()
        repeat(count) { repository.addEntry(key, VaultEntryPlaintext("Foreign $it", "me", "JBSWY3DPEHPK3PXP")) }
        return key
    }

    private suspend fun addSyncedEntry(issuer: String): String {
        val id = repository.addEntry(oldKey, VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP")).id
        db.vaultEntryDao().markSynced(id, 1, "2026-01-01T00:00:00Z")
        return id
    }

    private suspend fun setting(key: String): String? = db.settingsDao().get(key)

    /** Every column of every settings row and entry. */
    private fun snapshot(): List<String> =
        listOf("SELECT * FROM settings ORDER BY `key`", "SELECT * FROM vault_entries ORDER BY id").flatMap { sql ->
            db.query(sql, null).use { cursor ->
                buildList { while (cursor.moveToNext()) add(row(cursor)) }
            }
        }

    private fun row(cursor: Cursor): String = (0 until cursor.columnCount).joinToString { column ->
        val value = when (cursor.getType(column)) {
            Cursor.FIELD_TYPE_BLOB -> Base64.getEncoder().encodeToString(cursor.getBlob(column))
            else -> cursor.getString(column)
        }
        "${cursor.getColumnName(column)}=$value"
    }

    private companion object {
        const val NEW_PASSWORD = "Account-Passw0rd"

        val SESSION = SessionDetails("https://new.example.com/api", "new user", "new device", "new@example.com", recoveryOutdated = true)

        val EARLIER_SETTINGS = mapOf(
            SettingsKeys.MODE to SettingsKeys.MODE_CONNECTED,
            SettingsKeys.SERVER_URL to "https://earlier.example.com/api",
            SettingsKeys.USER_ID to "earlier user",
            SettingsKeys.DEVICE_ID to "earlier device",
            SettingsKeys.EMAIL to "earlier@example.com",
            SettingsKeys.RECOVERY_OUTDATED to "false",
            SettingsKeys.BIOMETRIC_ENABLED to "true",
            SettingsKeys.BIOMETRIC_IV to "iv",
            SettingsKeys.BIOMETRIC_ENCRYPTED_KEY to "wrapped",
            SettingsKeys.ICON_LIBRARY_SERVER_VERSION to "3",
        )
    }
}
