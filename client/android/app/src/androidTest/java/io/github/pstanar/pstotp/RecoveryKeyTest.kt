package io.github.pstanar.pstotp

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.FakeAuthServer.challenge
import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.AuthApi
import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.RecoveryCodes
import io.github.pstanar.pstotp.core.crypto.RecoveryEnvelope
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.model.PendingRecovery
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.repository.AccountKeyMismatchException
import io.github.pstanar.pstotp.core.repository.UnsavedRecoveryCodes
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.sync.AuthService
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * What recovering an account does to a phone that already has accounts of its own, against a fake server.
 *
 * Run on an emulator only: it replaces the app's stored tokens and device key, and Gradle uninstalls the app afterwards.
 */
class RecoveryKeyTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val repository = VaultRepository(db)
    private val client = ApiClient("")
    private val session = VaultSession()
    private val auth = AuthService(context, db, client, AuthApi(client), session)

    private val salt = KeyDerivation.generateSalt()
    private val accountKey = KeyDerivation.generateVaultKey()

    private val completing = CountDownLatch(1)
    private val answer = CountDownLatch(1)
    @Volatile private var refuse = false
    @Volatile private var sendsTokens = true

    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.target) {
                "/api/auth/login" -> ok(challenge(salt))
                "/api/recovery/session/s/complete" -> {
                    completing.countDown()
                    answer.await(30, TimeUnit.SECONDS)
                    if (refuse) MockResponse.Builder().code(404).build()
                    else ok(recovered())
                }
                else -> ok(JSONObject())
            }
        }
    }

    private val url by lazy { "http://127.0.0.1:${server.port}/api" }

    /** An open vault with two entries. */
    @Before
    fun setUp() = runBlocking {
        SecureStore.clear(context)
        server.start()
        val localKey = repository.setupPassword(LOCAL_PASSWORD)
        for (issuer in ISSUERS) repository.addEntry(localKey, VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP"))
        session.begin().use { assertTrue(session.open(it, localKey)) }
        auth.savePendingRecovery(PendingRecovery("s", url, EMAIL, null))
    }

    @After
    fun tearDown() {
        answer.countDown()
        server.close()
        db.close()
        SecureStore.clear(context)
    }

    @Test
    fun theLocalAccountsMoveToTheRecoveredKey() = runBlocking {
        answer.countDown()

        recover()

        assertMoved()
        assertEquals(RecoveryCodes.COUNT, UnsavedRecoveryCodes(db).load(accountKey).size)
        assertArrayEquals(accountKey, session.begin().key)
        assertEquals(2, db.vaultEntryDao().getPendingSync().size)
        assertNull(auth.loadPendingRecovery())
    }

    @Test
    fun unreadableEntriesDoNotStopARecovery() = runBlocking {
        val foreignKey = KeyDerivation.generateVaultKey()
        for (issuer in listOf("X", "Y")) repository.addEntry(foreignKey, VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP"))
        answer.countDown()

        recover()

        assertMoved()
        assertEquals(RecoveryCodes.COUNT, UnsavedRecoveryCodes(db).load(accountKey).size)
    }

    /** Afterwards would be too late: the server would have replaced the recovery codes. */
    @Test
    fun aVaultThatCannotMoveIsRefusedBeforeTheRecoveryIsCompleted() = runBlocking {
        for (entry in db.vaultEntryDao().getAll()) db.vaultEntryDao().upsert(entry.copy(encryptedPayload = ByteArray(40)))
        answer.countDown()

        val error = runCatching { recover() }.exceptionOrNull()

        assertTrue("was $error", error is AccountKeyMismatchException)
        assertEquals("the recovery was completed", 1, completing.count)
        assertEquals("s", auth.loadPendingRecovery()?.sessionId)
    }

    /** The server completes a recovery only once and has replaced the codes by then, so there is no way back. */
    @Test
    fun aLockDoesNotStopARecovery() = runBlocking {
        val recovery = async(Dispatchers.Default) { recover() }
        assertTrue(completing.await(30, TimeUnit.SECONDS))

        session.lock()
        answer.countDown()
        recovery.await()

        assertFalse(session.isUnlocked.value)
        assertMoved()
    }

    @Test
    fun cancellingTheCallerDoesNotStopARecovery() = runBlocking {
        val recovery = async(Dispatchers.Default) { recover() }
        assertTrue(completing.await(30, TimeUnit.SECONDS))

        recovery.cancel()
        answer.countDown()
        recovery.join()

        assertMoved()
        assertArrayEquals(accountKey, session.begin().key)
    }

    /** The client is shared, and a sign-in started meanwhile has its own server. */
    @Test
    fun theTokensStayWithTheServerThatIssuedThem() = runBlocking {
        val recovery = async(Dispatchers.Default) { recover() }
        assertTrue(completing.await(30, TimeUnit.SECONDS))

        client.baseUrl = "https://other.example.com/api"
        answer.countDown()
        recovery.await()

        assertEquals(url, client.baseUrl)
        assertEquals("a", client.accessToken)
    }

    @Test
    fun aRefusedRecoveryChangesNothing() = runBlocking {
        refuse = true
        answer.countDown()

        assertTrue(runCatching { recover() }.isFailure)

        val stored = repository.unlockVault(LOCAL_PASSWORD)!!
        assertArrayEquals(stored, session.begin().key)
        assertEquals(ISSUERS, repository.getAllEntries(stored).map { it.issuer })
        assertFalse(auth.isConnected())
        assertEquals("s", auth.loadPendingRecovery()?.sessionId)
    }

    /** The earlier session belongs to another account, and must not be used with the recovered one's key. */
    @Test
    fun withoutTokensAnEarlierSessionIsNotUsed() = runBlocking {
        SecureStore.set(context, SecureStore.ACCESS_TOKEN, "earlier")
        client.setTokens("earlier", "earlier")
        sendsTokens = false
        answer.countDown()

        recover()

        assertFalse(auth.isConnected())
        assertFalse(client.hasTokens())
        assertNull(SecureStore.get(context, SecureStore.ACCESS_TOKEN))
        assertArrayEquals(accountKey, repository.unlockVault(PASSWORD))
    }

    private fun recovered() = JSONObject().put("userId", "u").apply {
        if (sendsTokens) put("accessToken", "a").put("refreshToken", "r")
    }

    private suspend fun assertMoved() {
        val stored = repository.unlockVault(PASSWORD)!!
        assertArrayEquals(accountKey, stored)
        assertEquals(ISSUERS, repository.getAllEntries(stored).map { it.issuer })
        assertNull(repository.unlockVault(LOCAL_PASSWORD))
        assertTrue(auth.isConnected())
    }

    private suspend fun recover() = session.begin().use { ticket ->
        val envelope = RecoveryEnvelope.build(Argon2.hash(PASSWORD, salt), accountKey)
        auth.completeRecovery(url, EMAIL, PASSWORD, "s", envelope, "d", ticket, null)
    }

    private companion object {
        const val EMAIL = "a@example.com"
        const val PASSWORD = "Account-Passw0rd"
        const val LOCAL_PASSWORD = "Local-Passw0rd"
        val ISSUERS = listOf("Bank", "Mail")
    }
}
