package io.github.pstanar.pstotp

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.AuthApi
import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.Ecdh
import io.github.pstanar.pstotp.core.crypto.EnvelopeHelper
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.model.api.Envelope
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.sync.AuthService
import io.github.pstanar.pstotp.core.sync.LoginResult
import java.util.Base64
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
 * Which vault key a password login accepts, against a fake server.
 *
 * Run on an emulator only: it replaces the app's stored tokens and device key, and Gradle uninstalls the app afterwards.
 */
class PasswordLoginVaultKeyTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val repository = VaultRepository(db)
    private val client = ApiClient("")
    private val auth = AuthService(context, db, client, AuthApi(client))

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
                    ok(challenge())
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
        passwordEnvelope = envelopeFor(PASSWORD, accountKey)
        deviceEnvelopeKey = KeyDerivation.generateVaultKey()
        val localKey = localVault()

        val result = login(localKey)

        assertArrayEquals(accountKey, (result as LoginResult.Approved).serverVaultKey)
        assertEquals("Bank", repository.getAllEntries(accountKey).single().issuer)
    }

    @Test
    fun theKeyIsNeverTakenFromADeviceEnvelope() = runBlocking {
        deviceEnvelopeKey = KeyDerivation.generateVaultKey()

        assertLoginIsRefused()
    }

    @Test
    fun aPasswordEnvelopeThatDoesNotOpenIsRefused() = runBlocking {
        passwordEnvelope = envelopeFor("another password", KeyDerivation.generateVaultKey())
        deviceEnvelopeKey = KeyDerivation.generateVaultKey()

        assertLoginIsRefused()
    }

    private suspend fun assertLoginIsRefused() {
        val localKey = localVault()
        // Left over from an earlier sign-in that is still waiting for approval.
        SecureStore.setAll(context, mapOf(SecureStore.ACCESS_TOKEN to "old", SecureStore.REFRESH_TOKEN to "old"))

        val result = login(localKey)

        assertTrue("expected a refusal, got $result", result is LoginResult.Error)
        assertEquals("Bank", repository.getAllEntries(localKey).single().issuer)
        assertArrayEquals(localKey, repository.unlockVault(LOCAL_PASSWORD))
        // No session is left behind either, here or on the server.
        assertEquals("r", revokedRefreshToken)
        assertNull(SecureStore.get(context, SecureStore.ACCESS_TOKEN))
        assertFalse(client.hasTokens())
        assertFalse(auth.isConnected())
    }

    private fun envelopeFor(password: String, vaultKey: ByteArray) =
        EnvelopeHelper.encrypt(KeyDerivation.deriveEnvelopeKey(Argon2.hash(password, salt)), vaultKey)

    private suspend fun localVault(): ByteArray {
        val key = repository.setupPassword(LOCAL_PASSWORD)
        repository.addEntry(key, VaultEntryPlaintext("Bank", "me", "JBSWY3DPEHPK3PXP"))
        return key
    }

    private suspend fun login(localKey: ByteArray) =
        auth.login("http://127.0.0.1:${server.port}/api", "a@example.com", PASSWORD, localKey)

    private fun challenge() = JSONObject()
        .put("loginSessionId", "0f8fad5b-d9cb-469f-a165-70867728950e")
        .put("challenge", JSONObject()
            .put("nonce", base64(ByteArray(32)))
            .put("kdf", JSONObject().put("algorithm", "argon2id").put("memoryMb", 64).put("iterations", 3)
                .put("parallelism", 4).put("salt", base64(salt))))

    private fun loginResponse(): JSONObject {
        val envelopes = JSONObject()
        passwordEnvelope?.let { envelopes.put("password", json(it.ciphertext, it.nonce)) }
        // Anyone who knows the device's public key, the server included, can seal a key of their choice to it.
        deviceEnvelopeKey?.let { key ->
            val sealed = Ecdh.packDeviceEnvelope(key, Ecdh.importPublicKey(Base64.getDecoder().decode(devicePublicKey)))
            envelopes.put("device", json(sealed.ciphertext, sealed.nonce))
        }
        return JSONObject().put("userId", "u").put("accessToken", "a").put("refreshToken", "r")
            .put("device", JSONObject().put("deviceId", "d").put("status", "approved"))
            .put("envelopes", envelopes)
    }

    private fun json(ciphertext: String, nonce: String) =
        JSONObject().put("ciphertext", ciphertext).put("nonce", nonce).put("version", 1)

    private fun base64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun ok(body: JSONObject) =
        MockResponse.Builder().code(200).addHeader("Content-Type", "application/json").body(body.toString()).build()

    private companion object {
        const val PASSWORD = "Account-Passw0rd"
        const val LOCAL_PASSWORD = "Local-Passw0rd"
    }
}
