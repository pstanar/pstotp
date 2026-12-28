package io.github.pstanar.pstotp

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.FakeVaultServer.Stored
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.VaultApi
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.model.VaultEntry
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.sync.SyncResult
import io.github.pstanar.pstotp.core.sync.SyncService
import kotlinx.coroutines.runBlocking
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** An account that was changed here and on another device: neither version may be lost. */
class SyncConflictTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()

    /** Encrypts what the other device sends. */
    private val otherDb = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val repository = VaultRepository(db)
    private val session = VaultSession()
    private val client = ApiClient("")
    private val syncService = SyncService(db, client, VaultApi(client), session)
    private val fake = FakeVaultServer()
    private val server = MockWebServer()
    private val account = fake.first
    private lateinit var bank: String

    /** The phone and the server both have one account. */
    @Before
    fun setUp() = runBlocking {
        server.dispatcher = fake
        server.start()
        unlock()
        client.baseUrl = "http://127.0.0.1:${server.port}/api"
        client.setTokens(account.name, "refresh")
        repository.setSetting(SettingsKeys.MODE, SettingsKeys.MODE_CONNECTED)
        bank = repository.addEntry(account.key, VaultEntryPlaintext("Bank", "me", OLD)).id
        sync()
        assertEquals(1, account.vault.getValue(bank).version)
    }

    @After
    fun tearDown() {
        server.close()
        db.close()
        otherDb.close()
    }

    @Test
    fun bothVersionsAreKept() = runBlocking {
        changeOnAnotherDevice { it.copy(secret = THEIRS) }
        changeHere { it.copy(secret = MINE) }

        val result = sync()

        assertEquals(mapOf("Bank" to THEIRS, "Bank (conflict)" to MINE), secrets())
        assertEquals(listOf("Bank (conflict) – me"), result.conflictCopies)
        assertEquals("the copy is sent too", 2, account.vault.size)
        assertTrue(db.vaultEntryDao().getPendingSync().isEmpty())
    }

    @Test
    fun theCopyIsMadeOnlyOnce() = runBlocking {
        changeOnAnotherDevice { it.copy(secret = THEIRS) }
        changeHere { it.copy(secret = MINE) }
        sync()

        assertEquals(emptyList<String>(), sync().conflictCopies)

        assertEquals(2, secrets().size)
    }

    /** The server had taken the change, but its answer was lost. So the phone sends it again, with the old version. */
    @Test
    fun theSameChangeIsNoConflict() = runBlocking {
        changeOnAnotherDevice { it.copy(secret = MINE) }
        changeHere { it.copy(secret = MINE) }

        val result = sync()

        assertEquals(mapOf("Bank" to MINE), secrets())
        assertEquals(emptyList<String>(), result.conflictCopies)
        assertTrue(db.vaultEntryDao().getPendingSync().isEmpty())
    }

    @Test
    fun aChangeToAnAccountThatWasDeletedElsewhereIsKept() = runBlocking {
        deleteOnAnotherDevice()
        changeHere { it.copy(secret = MINE) }

        val result = sync()

        assertEquals(mapOf("Bank (conflict)" to MINE), secrets())
        assertEquals(1, result.conflictCopies.size)
        assertTrue(account.vault.getValue(bank).deleted)
    }

    /** It is refused for another reason first, so the pull is what finds the deletion. */
    @Test
    fun aChangeThatCouldNotBeSentSurvivesADeletionElsewhere() = runBlocking {
        deleteOnAnotherDevice()
        changeHere { it.copy(secret = MINE) }
        fake.refused[bank] = 500

        sync()

        assertEquals(mapOf("Bank (conflict)" to MINE), secrets())
    }

    @Test
    fun anUnchangedAccountIsDeletedAsBefore() = runBlocking {
        deleteOnAnotherDevice()

        assertEquals(emptyList<String>(), sync().conflictCopies)

        assertTrue(secrets().isEmpty())
    }

    /** Without the key the versions can't be compared, so the change has to wait. */
    @Test
    fun whileTheVaultIsLockedTheChangeStaysPending() = runBlocking {
        changeOnAnotherDevice { it.copy(secret = THEIRS) }
        changeHere { it.copy(secret = MINE) }
        session.lock()

        sync()

        assertEquals(mapOf("Bank" to MINE), secrets())
        unlock()
        sync()
        assertEquals(mapOf("Bank" to THEIRS, "Bank (conflict)" to MINE), secrets())
    }

    @Test
    fun aChangeWhileTheRefusedOneIsSentIsKept() = runBlocking {
        changeOnAnotherDevice { it.copy(secret = THEIRS) }
        changeHere { it.copy(secret = OLD, issuer = "Bank 2") }
        var changed = false
        fake.beforeAnswer = {
            if (it.method == "PUT" && !changed) {
                changed = true
                runBlocking { changeHere { entry -> entry.copy(secret = MINE) } }
            }
        }

        sync()

        assertEquals(mapOf("Bank" to THEIRS, "Bank 2 (conflict)" to MINE), secrets())
    }

    @Test
    fun aSecondConflictGetsAnotherName() = runBlocking {
        for (secret in listOf(MINE, OLD)) {
            changeOnAnotherDevice { it.copy(secret = THEIRS) }
            changeHere { it.copy(secret = secret) }
            sync()
        }

        assertEquals(mapOf("Bank" to THEIRS, "Bank (conflict)" to MINE, "Bank (conflict 2)" to OLD), secrets())
    }

    @Test
    fun theCopyDoesNotGetTheNameOfTheServersVersion() = runBlocking {
        changeOnAnotherDevice { it.copy(issuer = "Bank (conflict)", secret = THEIRS) }
        changeHere { it.copy(secret = MINE) }

        sync()

        assertEquals(mapOf("Bank (conflict)" to THEIRS, "Bank (conflict 2)" to MINE), secrets())
    }

    /** The edit form was open while a sync took the other device's version. It must not bring the old secret back. */
    @Test
    fun savingAFormKeepsWhatASyncChangedMeanwhile() = runBlocking {
        val opened = entry()
        changeOnAnotherDevice { it.copy(secret = THEIRS, accountName = "new") }
        sync()

        val saved = repository.editEntry(account.key, opened, opened.copy(issuer = "Renamed"))
        sync()

        assertEquals("Renamed" to "new", saved.issuer to saved.accountName)
        assertEquals(mapOf("Renamed" to THEIRS), secrets())
        assertEquals(3, account.vault.getValue(bank).version)
    }

    @Test
    fun savingAFormOfAnAccountThatASyncDeletedKeepsIt() = runBlocking {
        val opened = entry()
        deleteOnAnotherDevice()
        sync()

        repository.editEntry(account.key, opened, opened.copy(issuer = "Renamed"))
        val result = sync()

        assertEquals(mapOf("Renamed (conflict)" to OLD), secrets())
        assertEquals(1, result.conflictCopies.size)
    }

    @Test
    fun anExpiredSessionIsReportedAlongWithTheCopies() = runBlocking {
        changeOnAnotherDevice { it.copy(secret = THEIRS) }
        changeHere { it.copy(secret = MINE) }
        fake.other = { MockResponse.Builder().code(401).build() }
        fake.beforeAnswer = {
            if (it.method == "PUT" && !it.target.endsWith(bank)) fake.refused[it.target.substringAfterLast('/')] = 401
        }

        val result = sync()

        assertEquals(1, result.conflictCopies.size)
        assertTrue(result.sessionExpired)
    }

    @Test
    fun aServerCopyThatCannotBeReadDoesNotCostTheChange() = runBlocking {
        account.vault[bank] = Stored(FakeAuthServer.base64(ByteArray(60)), 2)
        changeHere { it.copy(secret = MINE) }

        sync()

        assertEquals(mapOf("Bank (conflict)" to MINE), secrets())
    }

    /** The conflict is settled by then, so the user has to hear of it. The copy is sent at the next sync. */
    @Test
    fun aCopyThatCannotBeSentYetIsStillReported() = runBlocking {
        changeOnAnotherDevice { it.copy(secret = THEIRS) }
        changeHere { it.copy(secret = MINE) }
        fake.beforeAnswer = {
            if (it.method == "PUT" && !it.target.endsWith(bank)) fake.refused[it.target.substringAfterLast('/')] = 429
        }

        val result = sync()

        assertEquals(1, result.conflictCopies.size)
        assertTrue("was ${result.failure}", result.failure != null)
        fake.beforeAnswer = {}
        fake.refused.clear()
        sync()
        assertEquals(2, account.vault.size)
    }

    private suspend fun sync(): SyncResult.Success {
        val result = syncService.fullSync()
        assertTrue("was $result", result is SyncResult.Success)
        return result as SyncResult.Success
    }

    private fun unlock() = session.begin().use { assertTrue(session.open(it, account.key)) }

    /** By name. */
    private suspend fun secrets(): Map<String, String> =
        repository.getAllEntriesOrNone().associate { it.issuer to it.secret }

    /** An entry that can't be read is left out here, even if it is the only one. */
    private suspend fun VaultRepository.getAllEntriesOrNone(): List<VaultEntry> =
        runCatching { getAllEntries(account.key) }.getOrDefault(emptyList())

    private suspend fun entry(): VaultEntry = repository.getAllEntries(account.key).single { it.id == bank }

    private suspend fun changeHere(change: (VaultEntry) -> VaultEntry) {
        repository.updateEntry(account.key, change(entry()))
    }

    private suspend fun changeOnAnotherDevice(change: (VaultEntry) -> VaultEntry) {
        val dao = otherDb.vaultEntryDao()
        val other = VaultRepository(otherDb)
        val stored = account.vault.getValue(bank)
        dao.upsert(db.vaultEntryDao().getById(bank)!!.copy(encryptedPayload = java.util.Base64.getDecoder().decode(stored.payload)))
        other.updateEntry(account.key, change(other.getAllEntries(account.key).single()))
        account.vault[bank] = Stored(FakeAuthServer.base64(dao.getById(bank)!!.encryptedPayload), stored.version + 1)
    }

    private fun deleteOnAnotherDevice() {
        val stored = account.vault.getValue(bank)
        account.vault[bank] = Stored(stored.payload, stored.version + 1, deleted = true)
    }

    private companion object {
        const val OLD = "JBSWY3DPEHPK3PXP"
        const val MINE = "MFRGGZDFMZTWQ2LK"
        const val THEIRS = "NBSWY3DPO5XXE3DE"
    }
}
