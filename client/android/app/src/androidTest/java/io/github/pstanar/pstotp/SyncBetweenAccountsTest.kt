package io.github.pstanar.pstotp

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.FakeAuthServer.ok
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
import io.github.pstanar.pstotp.core.sync.SyncResult
import io.github.pstanar.pstotp.core.sync.SyncService
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A phone that moves between two accounts on one server, and entries that the server refuses. The fake server keeps a
 * vault per account and checks versions as the real one does.
 */
class SyncBetweenAccountsTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val repository = VaultRepository(db)
    private val store = AccountKeyStore(db)
    private val client = ApiClient("")
    private val syncService = SyncService(db, client, VaultApi(client), repository)
    private val server = MockWebServer()

    private class Stored(val payload: String, val version: Int, val deleted: Boolean = false)

    private inner class Account(val name: String) {
        val key = KeyDerivation.generateVaultKey()
        val vault = ConcurrentHashMap<String, Stored>()
    }

    private val first = Account("first")
    private val second = Account("second")
    private val pushedIds = CopyOnWriteArrayList<String>()
    private val refused = ConcurrentHashMap<String, Int>()
    @Volatile private var duringNextPush: (suspend () -> Unit)? = null

    private val salt = KeyDerivation.generateSalt()
    private val password = LocalPassword(salt, runBlocking { Argon2.hash("Account-Passw0rd", salt) })
    private lateinit var phoneKey: ByteArray

    @Before
    fun setUp() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val account = if (request.headers["Authorization"] == "Bearer first") first else second
                val id = request.target.substringAfterLast('/')
                val stored = account.vault[id]
                return when (request.method) {
                    "GET" -> ok(JSONObject().put("serverTime", TIME).put("entries", JSONArray(account.vault.map { (key, entry) ->
                        JSONObject().put("id", key).put("entryPayload", entry.payload).put("entryVersion", entry.version)
                            .put("sortOrder", 0).put("updatedAt", TIME).put("deletedAt", if (entry.deleted) TIME else JSONObject.NULL)
                    })))
                    "PUT" -> {
                        pushedIds += id
                        val body = JSONObject(request.body!!.utf8())
                        duringNextPush?.let { change ->
                            duringNextPush = null
                            runBlocking { change() }
                        }
                        val refusal = refused[id]
                        when {
                            refusal != null -> MockResponse.Builder().code(refusal).build()
                            stored != null && (stored.deleted || stored.version != body.getInt("entryVersion")) ->
                                MockResponse.Builder().code(409).addHeader("Content-Type", "application/json")
                                    .body(JSONObject().put("error", "Version conflict").put("currentVersion", stored.version).toString())
                                    .build()
                            else -> {
                                val version = (stored?.version ?: 0) + 1
                                account.vault[id] = Stored(body.getString("entryPayload"), version)
                                ok(JSONObject().put("id", id).put("entryVersion", version).put("updatedAt", TIME))
                            }
                        }
                    }
                    "DELETE" -> {
                        refused[id]?.let { return MockResponse.Builder().code(it).build() }
                        if (stored == null) return MockResponse.Builder().code(404).build()
                        account.vault[id] = Stored(stored.payload, stored.version + 1, deleted = true)
                        ok(JSONObject())
                    }
                    else -> ok(JSONObject())
                }
            }
        }
        server.start()
        phoneKey = runBlocking { repository.setupPassword("Local-Passw0rd") }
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

    @Test
    fun aConflictTakesTheNewerCopyOfTheServer() = runBlocking {
        val bank = add("Bank")
        connect(first)
        val newer = first.vault.getValue(bank)
        first.vault[bank] = Stored(newer.payload, 5)
        edit("Edited here")

        sync()

        assertEquals(listOf("Bank"), shown().map { it.issuer })
        assertEquals(5, first.vault.getValue(bank).version)
    }

    @Test
    fun aDeletionDuringAConflictingPushIsStillSent() = runBlocking {
        val bank = add("Bank")
        connect(first)
        first.vault[bank] = Stored(first.vault.getValue(bank).payload, 5)
        edit("Edited here")
        duringNextPush = { repository.deleteEntry(bank) }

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
        assertEquals(1, pushedIds.size)
        assertEquals(3, db.vaultEntryDao().getPendingSync().size)
    }

    /** What a sign-in does with the phone's data, and the sync after it. */
    private suspend fun connect(account: Account): SyncResult {
        val url = "http://127.0.0.1:${server.port}/api"
        store.replace(phoneKey, account.key, password, SessionDetails(url, account.name, "device", "me@example.com", false)) {}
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

    private companion object {
        const val TIME = "2026-01-01T00:00:00Z"
    }
}
