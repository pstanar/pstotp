package io.github.pstanar.pstotp

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.FakeVaultServer.Account
import io.github.pstanar.pstotp.FakeVaultServer.Stored
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.VaultApi
import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.model.VaultEntry
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.repository.AccountKeyStore
import io.github.pstanar.pstotp.core.repository.LocalPassword
import io.github.pstanar.pstotp.core.repository.SessionDetails
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.sync.SyncResult
import io.github.pstanar.pstotp.core.sync.SyncService
import kotlinx.coroutines.runBlocking
import mockwebserver3.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A phone that moves between two accounts on one server, and entries that the server refuses.
 */
class SyncBetweenAccountsTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val repository = VaultRepository(db)
    private val store = AccountKeyStore(db)
    private val session = VaultSession()
    private val client = ApiClient("")
    private val syncService = SyncService(db, client, VaultApi(client), session)
    private val fake = FakeVaultServer()
    private val server = MockWebServer()
    private val first = fake.first
    private val second = fake.second
    private val refused = fake.refused

    private val salt = KeyDerivation.generateSalt()
    private val password = LocalPassword(salt, runBlocking { Argon2.hash("Account-Passw0rd", salt) })
    private lateinit var phoneKey: ByteArray

    @Before
    fun setUp() {
        server.dispatcher = fake
        server.start()
        phoneKey = runBlocking { repository.setupPassword("Local-Passw0rd") }
        session.begin().use { assertTrue(session.open(it, phoneKey)) }
    }

    @After
    fun tearDown() {
        server.close()
        db.close()
    }

    @Test
    fun movingToAnotherAccountTakesTheEntriesAlong() = runBlocking {
        val bank = add("Bank")
        connect(first)

        connect(second)

        assertEquals(setOf(bank), second.vault.keys)
        assertEquals(1, first.vault.getValue(bank).version)
    }

    /** They were made in the other account, whose entries may have the same IDs. */
    @Test
    fun deletionsStayInTheAccountTheyWereMadeIn() = runBlocking {
        val bank = add("Bank")
        val mail = add("Mail")
        connect(first)
        connect(second)
        // One is deleted on another device, the other one here and offline.
        second.vault[bank] = Stored(second.vault.getValue(bank).payload, 2, deleted = true)
        sync()
        repository.deleteEntry(mail)

        connect(first)

        assertFalse(first.vault.getValue(bank).deleted)
        assertFalse(first.vault.getValue(mail).deleted)
        assertEquals(setOf("Bank", "Mail"), shown().map { it.issuer }.toSet())
    }

    @Test
    fun goingBackToAnAccountTakesItsOwnCopy() = runBlocking {
        val bank = add("Bank")
        connect(first)
        connect(second)
        repeat(3) { edit("Edited in second $it"); sync() }

        connect(first)

        assertEquals(listOf("Bank"), shown().map { it.issuer })
        assertEquals(1, first.vault.getValue(bank).version)
        // It is in step again: the next edit arrives.
        edit("Edited in first")
        sync()
        assertEquals(2, first.vault.getValue(bank).version)
    }

    /** The versions of two accounts have nothing to do with each other, so equal ones mean nothing. */
    @Test
    fun anEqualVersionInTheOtherAccountDoesNotOverwriteIt() = runBlocking {
        val bank = add("Bank")
        connect(first)
        connect(second)
        edit("Edited in second")
        sync()
        first.vault[bank] = Stored(first.vault.getValue(bank).payload, second.vault.getValue(bank).version)
        val payload = first.vault.getValue(bank).payload

        connect(first)

        assertEquals(payload, first.vault.getValue(bank).payload)
    }

    /** What the server has is older than what this phone had synced, so taking it could bring back an old secret. */
    @Test
    fun afterTheServerWasRestoredFromABackupThePhonesCopyWins() = runBlocking {
        val bank = add("Bank")
        connect(first)
        val older = first.vault.getValue(bank)
        repeat(3) { edit("Later $it"); sync() }
        first.vault[bank] = older
        edit("Latest")

        sync()

        assertEquals(listOf("Latest"), shown().map { it.issuer })
        assertEquals(older.version + 1, first.vault.getValue(bank).version)
        assertEquals(storedPayload(bank), first.vault.getValue(bank).payload)
        assertTrue(db.vaultEntryDao().getPendingSync().isEmpty())
    }

    /** The change was made offline and reached no account. */
    @Test
    fun aChangeThatWasNeverSentIsNotLostInAMove() = runBlocking {
        val bank = add("Bank")
        connect(first)
        connect(second)
        edit("Edited offline")

        val result = connect(first)

        assertEquals(setOf("Bank", "Edited offline (conflict)"), shown().map { it.issuer }.toSet())
        assertEquals(1, (result as SyncResult.Success).conflictCopies.size)
        assertEquals(1, first.vault.getValue(bank).version)
        assertEquals(2, first.vault.size)
    }

    @Test
    fun aDeletionDuringAConflictingPushIsStillSent() = runBlocking {
        val bank = add("Bank")
        connect(first)
        first.vault[bank] = Stored(first.vault.getValue(bank).payload, 5)
        edit("Edited here")
        fake.beforeAnswer = { request -> if (request.method == "PUT") runBlocking { repository.deleteEntry(bank) } }

        sync()
        sync()

        assertTrue(first.vault.getValue(bank).deleted)
    }

    @Test
    fun aRefusedDeletionIsReportedAndSentAgain() = runBlocking {
        val bank = add("Bank")
        connect(first)
        refused[bank] = 500
        repository.deleteEntry(bank)

        assertEquals("1 account could not be synced: Server error (HTTP 500)", (sync() as SyncResult.Success).failure)
        assertTrue(shown().isEmpty())

        refused.clear()
        sync()

        assertTrue(first.vault.getValue(bank).deleted)
    }

    @Test
    fun anEntryTheServerRefusesDoesNotStopTheOthers() = runBlocking {
        val bank = add("Bank")
        val mail = add("Mail")
        refused[bank] = 500
        val shop = addToServer(first, "Shop")

        val result = connect(first)

        assertEquals("1 account could not be synced: Server error (HTTP 500)", (result as SyncResult.Success).failure)
        assertEquals(setOf(mail, shop), first.vault.keys)
        assertEquals(setOf("Bank", "Mail", "Shop"), shown().map { it.issuer }.toSet())
        assertEquals(listOf(bank), db.vaultEntryDao().getPendingSync().map { it.id })

        refused.clear()

        assertEquals(null, (sync() as SyncResult.Success).failure)
        assertTrue(first.vault.containsKey(bank))
    }

    @Test
    fun aDeletedEntryTheServerNeverHadIsForgotten() = runBlocking {
        connect(first)
        repository.deleteEntry(add("Bank"))

        assertEquals(null, (sync() as SyncResult.Success).failure)
        assertTrue(db.vaultEntryDao().getAllIncludingDeleted().isEmpty())
    }

    @Test
    fun aThrottledPushStopsTheSync() = runBlocking {
        for (issuer in listOf("Bank", "Mail", "Shop")) refused[add(issuer)] = 429

        val result = connect(first)

        assertTrue("was $result", result is SyncResult.Error)
        assertEquals(1, fake.pushedIds.size)
        assertEquals(3, db.vaultEntryDao().getPendingSync().size)
    }

    /** What a sign-in does with the phone's data, and the sync after it. */
    private suspend fun connect(account: Account): SyncResult {
        val url = "http://127.0.0.1:${server.port}/api"
        session.begin().use { ticket ->
            session.adopt(ticket, account.key, cancelOnLock = false) { beforeCommit ->
                store.replace(
                    phoneKey, account.key, password,
                    SessionDetails(url, account.name, "device", "me@example.com", false),
                    beforeCommit = beforeCommit,
                )
            }
        }
        phoneKey = account.key
        client.baseUrl = url
        client.setTokens(account.name, "refresh")
        store.markConnected()
        return syncService.fullSync()
    }

    private suspend fun sync(): SyncResult = syncService.fullSync()

    private suspend fun shown(): List<VaultEntry> = repository.getAllEntries(phoneKey)

    private suspend fun add(issuer: String): String =
        repository.addEntry(phoneKey, VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP")).id

    private suspend fun edit(issuer: String) = repository.updateEntry(phoneKey, shown().single().copy(issuer = issuer))

    /** An entry that another device of the [account] made. */
    private suspend fun addToServer(account: Account, issuer: String): String {
        val id = repository.addEntry(account.key, VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP")).id
        account.vault[id] = Stored(storedPayload(id), 1)
        db.vaultEntryDao().hardDelete(id)
        return id
    }

    private suspend fun storedPayload(id: String) = FakeAuthServer.base64(db.vaultEntryDao().getById(id)!!.encryptedPayload)
}
