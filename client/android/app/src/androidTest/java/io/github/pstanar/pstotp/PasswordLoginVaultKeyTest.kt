package io.github.pstanar.pstotp

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.FakeAuthServer.challenge
import io.github.pstanar.pstotp.FakeAuthServer.deviceEnvelope
import io.github.pstanar.pstotp.FakeAuthServer.json
import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.FakeAuthServer.passwordEnvelope
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.AuthApi
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.model.api.Envelope
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.sync.AuthService
import io.github.pstanar.pstotp.core.sync.LoginResult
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Which vault key a password login accepts, against a fake server.
 *
 * Run on an emulator only: it replaces the app's stored tokens and device key, and Gradle uninstalls the app afterwards.
 */
class PasswordLoginVaultKeyTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val repository = VaultRepository(db)
    private val client = ApiClient("")
    private val session = VaultSession()
    private val auth = AuthService(context, db, client, AuthApi(client), session)

    private val salt = KeyDerivation.generateSalt()
    private var passwordEnvelope: Envelope? = null
    private var deviceEnvelopeKey: ByteArray? = null
    private var devicePublicKey = ""
    @Volatile private var revokedRefreshToken: String? = null

    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.target) {
                "/api/auth/login" -> {
                    devicePublicKey = JSONObject(request.body!!.utf8()).getJSONObject("device").getString("devicePublicKey")
                    ok(challenge(salt))
                }
                "/api/auth/login/complete" -> ok(loginResponse())
                "/api/auth/logout" -> {
                    revokedRefreshToken = JSONObject(request.body!!.utf8()).optString("refreshToken")
                    ok(JSONObject())
                }
                else -> ok(JSONObject())
            }
        }
    }

    @Before
    fun setUp() {
        SecureStore.clear(context)
        server.start()
    }

    @After
    fun tearDown() {
        server.close()
        db.close()
        SecureStore.clear(context)
    }

    @Test
    fun theKeyComesFromThePasswordEnvelope() = runBlocking {
        val accountKey = KeyDerivation.generateVaultKey()
        passwordEnvelope = passwordEnvelope(PASSWORD, salt, accountKey)
        deviceEnvelopeKey = KeyDerivation.generateVaultKey()
        localVault()

        val result = login()

        assertEquals(LoginResult.Approved, result)
        assertArrayEquals(accountKey, session.begin().key)
        assertEquals("Bank", repository.getAllEntries(accountKey).single().issuer)
    }

    @Test
    fun theKeyIsNeverTakenFromADeviceEnvelope() = runBlocking {
        deviceEnvelopeKey = KeyDerivation.generateVaultKey()

        assertLoginIsRefused()
    }

    @Test
    fun aPasswordEnvelopeThatDoesNotOpenIsRefused() = runBlocking {
        passwordEnvelope = passwordEnvelope("another password", salt, KeyDerivation.generateVaultKey())
        deviceEnvelopeKey = KeyDerivation.generateVaultKey()

        assertLoginIsRefused()
    }

    private suspend fun assertLoginIsRefused() {
        val localKey = localVault()
        // Left over from an earlier session.
        SecureStore.setAll(context, mapOf(SecureStore.ACCESS_TOKEN to "old", SecureStore.REFRESH_TOKEN to "old"))

        val result = login()

        assertTrue("expected a refusal, got $result", result is LoginResult.Error)
        assertEquals("Bank", repository.getAllEntries(localKey).single().issuer)
        assertArrayEquals(localKey, repository.unlockVault(LOCAL_PASSWORD))
        assertArrayEquals(localKey, session.begin().key)
        // The refused session is left neither here nor on the server, and the earlier one is still stored.
        assertEquals("r", revokedRefreshToken)
        assertEquals("old", SecureStore.get(context, SecureStore.ACCESS_TOKEN))
        assertEquals("old", SecureStore.get(context, SecureStore.REFRESH_TOKEN))
        assertFalse(client.hasTokens())
        assertFalse(auth.isConnected())
    }

    private suspend fun localVault(): ByteArray {
        val key = repository.setupPassword(LOCAL_PASSWORD)
        repository.addEntry(key, VaultEntryPlaintext("Bank", "me", "JBSWY3DPEHPK3PXP"))
        session.begin().use { session.open(it, key) }
        return key
    }

    private suspend fun login() = session.begin().use { ticket ->
        auth.login("http://127.0.0.1:${server.port}/api", "a@example.com", PASSWORD, ticket)
    }

    private fun loginResponse(): JSONObject {
        val envelopes = JSONObject()
        passwordEnvelope?.let { envelopes.put("password", json(it)) }
        // Anyone who knows the device's public key, the server included, can seal a key of their choice to it.
        deviceEnvelopeKey?.let { envelopes.put("device", json(deviceEnvelope(it, devicePublicKey))) }
        return JSONObject().put("userId", "u").put("accessToken", "a").put("refreshToken", "r")
            .put("device", JSONObject().put("deviceId", "d").put("status", "approved"))
            .put("envelopes", envelopes)
    }

    private companion object {
        const val PASSWORD = "Account-Passw0rd"
        const val LOCAL_PASSWORD = "Local-Passw0rd"
    }
}
