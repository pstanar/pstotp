package io.github.pstanar.pstotp

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.AuthApi
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.RecoveryCodes
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.db.AppDatabase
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
 * Which vault key is in use after a registration, against a fake server.
 *
 * Run on an emulator only: it replaces the app's stored tokens and device key, and Gradle uninstalls the app afterwards.
 */
class RegistrationKeyTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val repository = VaultRepository(db)
    private val client = ApiClient("")
    private val session = VaultSession()
    private val auth = AuthService(context, db, client, AuthApi(client), session)

    private val registering = CountDownLatch(1)
    private val answer = CountDownLatch(1)

    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.target) {
                "/api/auth/register" -> {
                    registering.countDown()
                    answer.await(30, TimeUnit.SECONDS)
                    ok(JSONObject().put("userId", "u").put("deviceId", "d").put("accessToken", "a").put("refreshToken", "r"))
                }
                else -> ok(JSONObject())
            }
        }
    }

    /** An open vault with one entry. */
    @Before
    fun setUp() = runBlocking {
        SecureStore.clear(context)
        server.start()
        val localKey = repository.setupPassword(LOCAL_PASSWORD)
        repository.addEntry(localKey, plaintext("Bank"))
        session.begin().use { assertTrue(session.open(it, localKey)) }
    }

    @After
    fun tearDown() {
        answer.countDown()
        server.close()
        db.close()
        SecureStore.clear(context)
    }

    @Test
    fun theNewKeyIsInUseAsSoonAsRegisterReturns() = runBlocking {
        answer.countDown()

        register()

        val stored = repository.unlockVault(PASSWORD)!!
        assertArrayEquals(stored, session.begin().key)
        session.begin().use { ticket -> session.write(ticket) { key -> repository.addEntry(key, plaintext("Mail")) } }
        assertEquals(listOf("Bank", "Mail"), repository.getAllEntries(stored).map { it.issuer })
        assertTrue(auth.isConnected())
    }

    @Test
    fun unreadableEntriesDoNotStopARegistration() = runBlocking {
        val foreignKey = KeyDerivation.generateVaultKey()
        for (issuer in listOf("X", "Y")) repository.addEntry(foreignKey, plaintext(issuer))
        answer.countDown()

        register()

        val stored = repository.unlockVault(PASSWORD)!!
        assertEquals("Bank", repository.getAllEntries(stored).single().issuer)
        assertEquals(RecoveryCodes.COUNT, UnsavedRecoveryCodes(db).load(stored).size)
        assertEquals("only the readable entry is uploaded", 1, db.vaultEntryDao().getPendingSync().size)
    }

    /** Afterwards would be too late: the account would exist. */
    @Test
    fun aVaultThatCannotMoveIsRefusedBeforeTheAccountIsMade() = runBlocking {
        for (entry in db.vaultEntryDao().getAll()) db.vaultEntryDao().upsert(entry.copy(encryptedPayload = ByteArray(40)))
        answer.countDown()

        val error = runCatching { register() }.exceptionOrNull()

        assertTrue("was $error", error is AccountKeyMismatchException)
        assertEquals("the account was made", 1, registering.count)
    }

    @Test
    fun aLockDoesNotStopARegistration() = runBlocking {
        val registration = async(Dispatchers.Default) { register() }
        assertTrue(registering.await(30, TimeUnit.SECONDS))

        session.lock()
        answer.countDown()

        registration.await()
        assertFalse(session.isUnlocked.value)
        val stored = repository.unlockVault(PASSWORD)!!
        assertEquals("Bank", repository.getAllEntries(stored).single().issuer)
        assertEquals(RecoveryCodes.COUNT, UnsavedRecoveryCodes(db).load(stored).size)
        assertNull(repository.unlockVault(LOCAL_PASSWORD))
        assertTrue(auth.isConnected())
    }

    /** The client is shared, and a sign-in started meanwhile has its own server. */
    @Test
    fun theTokensStayWithTheServerThatIssuedThem() = runBlocking {
        val registration = async(Dispatchers.Default) { register() }
        assertTrue(registering.await(30, TimeUnit.SECONDS))

        client.baseUrl = "https://other.example.com/api"
        answer.countDown()
        registration.await()

        assertEquals("http://127.0.0.1:${server.port}/api", client.baseUrl)
        assertEquals("a", client.accessToken)
        assertEquals("r", client.refreshToken)
    }

    private suspend fun register() = session.begin().use { ticket ->
        auth.register("http://127.0.0.1:${server.port}/api", "a@example.com", PASSWORD, null, ticket)
    }

    private fun plaintext(issuer: String) = VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP")

    private companion object {
        const val PASSWORD = "Account-Passw0rd"
        const val LOCAL_PASSWORD = "Local-Passw0rd"
    }
}
