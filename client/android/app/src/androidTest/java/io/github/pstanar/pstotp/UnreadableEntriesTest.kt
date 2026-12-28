package io.github.pstanar.pstotp

import androidx.lifecycle.viewModelScope
import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.ViewModelTests.app
import io.github.pstanar.pstotp.ViewModelTests.clean
import io.github.pstanar.pstotp.ViewModelTests.onMain
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.VaultApi
import io.github.pstanar.pstotp.core.crypto.AesGcm
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.sync.SyncResult
import io.github.pstanar.pstotp.core.sync.SyncService
import io.github.pstanar.pstotp.ui.VaultViewModel
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.cancel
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
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A vault with entries that its key doesn't open.
 *
 * Run on an emulator only: it uses the app's own database, and Gradle uninstalls the app afterwards.
 */
class UnreadableEntriesTest {

    private val db = AppDatabase.getInstance(app)
    private val repository = VaultRepository(db)
    private lateinit var vault: VaultViewModel
    private lateinit var ids: Map<String, String>

    /** A locked vault with three entries. */
    @Before
    fun setUp() = runBlocking {
        clean()
        val key = repository.setupPassword(PASSWORD)
        ids = listOf("Bank", "Mail", "Shop").associateWith {
            repository.addEntry(key, VaultEntryPlaintext(it, "me", "JBSWY3DPEHPK3PXP")).id
        }
        onMain { vault = VaultViewModel(app) }
    }

    @After
    fun tearDown() {
        onMain { vault.viewModelScope.cancel() }
        clean()
    }

    @Test
    fun theVaultOpensAndTellsWhichEntriesDoNot() {
        damage("Bank", "Shop")

        unlock()

        assertTrue(vault.isUnlocked.value)
        assertEquals(listOf("Mail"), shown())
        assertEquals(setOf(ids["Bank"], ids["Shop"]), vault.unreadableIds.value.toSet())
        onMain { vault.lock() }
        assertTrue(vault.unreadableIds.value.isEmpty())
    }

    @Test
    fun entriesThatASyncMadeUnreadableAreReported() {
        unlock()
        damage("Bank", "Shop")

        onMain { vault.reloadEntries() }
        until("the entries are read again") { vault.unreadableIds.value.size == 2 }

        assertEquals(listOf("Mail"), shown())
        assertNull(vault.error.value)
    }

    @Test
    fun aKeyThatOpensNothingIsRefused() {
        damage("Bank", "Mail", "Shop")

        unlock()

        assertFalse(vault.isUnlocked.value)
        assertEquals(
            "Unlock failed: Vault key mismatch: 3 of 3 entries failed to decrypt", vault.error.value,
        )
    }

    /** Otherwise the vault would stay closed for good. */
    @Test
    fun theVaultStillOpensOnceTheLastReadableEntryIsDeleted() {
        damage("Bank", "Shop")
        unlock()
        var deleted = false
        onMain { vault.deleteEntry(ids.getValue("Mail")) { deleted = true } }
        until("the entry is deleted") { deleted }
        onMain { vault.lock() }

        unlock()

        assertTrue("error: ${vault.error.value}", vault.isUnlocked.value)
        assertEquals(2, vault.unreadableIds.value.size)
    }

    /** Older web imports stored whatever the file held, and the web client shows such an entry. */
    @Test
    fun anEntryWithMissingFieldsIsShown() {
        runBlocking {
            val key = repository.unlockVault(PASSWORD)!!
            val id = ids.getValue("Bank").toByteArray()
            setPayload("Bank", AesGcm.encrypt(key, """{"secret":"JBSWY3DPEHPK3PXP","issuer":null}""".toByteArray(), id))
        }

        unlock()

        val entry = vault.entries.value.single { it.id == ids["Bank"] }
        assertEquals(listOf("", "", "JBSWY3DPEHPK3PXP"), listOf(entry.issuer, entry.accountName, entry.secret))
        assertTrue(vault.unreadableIds.value.isEmpty())
    }

    /** The server still has the good copy of one entry. Of the other, its copy is damaged as well. */
    @Test
    fun whileConnectedTheServersCopiesAreFetchedBeforeDeleting() = withServer {
        markSynced()
        val good = payload("Shop")
        damage("Bank", "Shop")
        serverEntries = mapOf("Bank" to payload("Bank"), "Shop" to good)
        unlock()

        assertTrue(delete())

        assertEquals(listOf("Mail", "Shop"), shown())
        assertTrue(vault.unreadableIds.value.isEmpty())
        assertTrue(stored("Bank")!!.let { it.deletedAt != null && it.pendingSync })
        runBlocking { sync.fullSync() }
        assertEquals(listOf(ids["Bank"]), deletedOnServer)
    }

    @Test
    fun nothingIsDeletedIfTheServerCannotBeReached() = withServer {
        markSynced()
        damage("Bank")
        failing = true
        unlock()

        assertFalse(delete())

        assertNull(stored("Bank")!!.deletedAt)
        assertEquals(listOf(ids["Bank"]), vault.unreadableIds.value)
    }

    /** With a deletion left over for the server, connecting again would remove the server's good copy. */
    @Test
    fun whileDisconnectedOnlyThisPhonesCopyIsDeleted() {
        damage("Bank")
        unlock()

        assertTrue(delete())

        assertNull(stored("Bank"))
        assertEquals(listOf("Mail", "Shop"), shown())
    }

    /** Then the key is more likely wrong than the entries damaged. */
    @Test
    fun mostEntriesAreNeverDeleted() {
        damage("Bank", "Shop")
        unlock()

        assertFalse(delete())

        assertEquals(2, vault.unreadableIds.value.size)
        assertNull(stored("Bank")!!.deletedAt)
    }

    /** A sync can bring more of them while the dialog is open. */
    @Test
    fun onlyTheConfirmedEntriesAreDeleted() {
        damage("Bank")
        unlock()
        val confirmed = vault.unreadableIds.value
        damage("Shop")
        runBlocking {
            val key = repository.unlockVault(PASSWORD)!!
            repository.addEntry(key, VaultEntryPlaintext("Good", "me", "JBSWY3DPEHPK3PXP"))
        }

        assertTrue(delete(confirmed))

        assertNull(stored("Bank"))
        assertEquals(listOf(ids["Shop"]), vault.unreadableIds.value)
    }

    @Volatile private var serverEntries: Map<String, ByteArray> = emptyMap()
    @Volatile private var failing = false
    private val deletedOnServer = CopyOnWriteArrayList<String>()
    private val client = ApiClient("")
    private val sync = SyncService(db, client, VaultApi(client), VaultSession.shared)

    /** Runs [test] while connected to a server that has the [serverEntries] at version 1. */
    private fun withServer(test: () -> Unit) {
        val server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                if (failing) return MockResponse.Builder().code(500).build()
                if (request.method == "DELETE") {
                    deletedOnServer += request.target.substringAfterLast('/')
                    return ok(JSONObject())
                }
                val entries = serverEntries.map { (issuer, payload) ->
                    JSONObject().put("id", ids.getValue(issuer)).put("entryPayload", FakeAuthServer.base64(payload))
                        .put("entryVersion", 1).put("sortOrder", ids.keys.indexOf(issuer)).put("updatedAt", TIME).put("deletedAt", JSONObject.NULL)
                }
                return ok(JSONObject().put("entries", JSONArray(entries)).put("serverTime", TIME))
            }
        }
        server.start()
        server.use {
            client.baseUrl = "http://127.0.0.1:${server.port}/api"
            client.setTokens("a", "r")
            runBlocking { repository.setSetting(SettingsKeys.MODE, SettingsKeys.MODE_CONNECTED) }
            vault.syncAndWait = { sync.fullSync() is SyncResult.Success }
            test()
        }
    }

    private fun markSynced() = runBlocking { for (id in ids.values) db.vaultEntryDao().markSynced(id, 1, TIME) }

    private fun unlock() {
        var ended = false
        onMain { vault.unlock(PASSWORD, onSuccess = {}, onComplete = { ended = true }) }
        until("the unlock ends") { ended }
    }

    private fun delete(entries: List<String> = vault.unreadableIds.value): Boolean {
        var result: Boolean? = null
        onMain { vault.deleteUnreadableEntries(entries) { result = it } }
        until("the entries are deleted") { result != null }
        return result!!
    }

    private fun shown() = vault.entries.value.map { it.issuer }

    private fun damage(vararg issuers: String) = issuers.forEach { setPayload(it, ByteArray(40) { 7 }) }

    private fun stored(issuer: String) = runBlocking { db.vaultEntryDao().getById(ids.getValue(issuer)) }

    private fun payload(issuer: String) = stored(issuer)!!.encryptedPayload

    private fun setPayload(issuer: String, payload: ByteArray) = runBlocking {
        val dao = db.vaultEntryDao()
        dao.upsert(dao.getById(ids.getValue(issuer))!!.copy(encryptedPayload = payload))
    }

    private fun until(what: String, condition: () -> Boolean) =
        ViewModelTests.until(what, { vault.error.value }, condition)

    private companion object {
        const val PASSWORD = "Local-Passw0rd"
        const val TIME = "2026-01-01T00:00:00Z"
    }
}
