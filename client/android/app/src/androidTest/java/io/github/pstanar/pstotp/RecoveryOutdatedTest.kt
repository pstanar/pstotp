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
import io.github.pstanar.pstotp.core.api.isRejectedPasswordProof
import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.RecoveryEnvelope
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.sync.AuthService
import io.github.pstanar.pstotp.core.sync.LoginResult
import io.github.pstanar.pstotp.core.sync.PasskeyLoginResult
import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * When the app remembers that the recovery codes no longer work, against a fake server.
 *
 * Run on an emulator only: it replaces the app's stored tokens and device key, and Gradle uninstalls the app afterwards.
 */
class RecoveryOutdatedTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val client = ApiClient("")
    private val auth = AuthService(context, db, client, AuthApi(client))

    private val salt = KeyDerivation.generateSalt()
    private val vaultKey = KeyDerivation.generateVaultKey()

    /** What the server says at sign-in; null is a server that doesn't send the field. */
    private var serverSaysOutdated: Boolean? = null
    private var refuseProof = false

    /** Makes a passkey sign-in return a device envelope too, sealed to the key the app sends. */
    private var sendsDeviceEnvelope = false
    private var devicePublicKey: String? = null

    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.target) {
                "/api/auth/login" -> ok(challenge(salt))
                "/api/auth/login/complete" -> ok(loginResponse())
                "/api/webauthn/assert/complete" -> {
                    if (sendsDeviceEnvelope) {
                        devicePublicKey = JSONObject(request.body!!.utf8()).getJSONObject("device").getString("devicePublicKey")
                    }
                    ok(loginResponse())
                }
                "/api/auth/register" -> ok(tokens().put("deviceId", "d"))
                "/api/auth/refresh" -> ok(tokens())
                "/api/account/password/change", "/api/recovery/codes/regenerate" ->
                    if (refuseProof) MockResponse.Builder().code(401).build() else ok(JSONObject())
                "/api/recovery/session/s/complete" -> ok(tokens())
                else -> ok(JSONObject())
            }
        }
    }

    private val url by lazy { "http://127.0.0.1:${server.port}/api" }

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
    fun signInSavesTheFlag() = runBlocking {
        serverSaysOutdated = true

        signIn()

        assertEquals("true", flag())
    }

    @Test
    fun signInClearsAnEarlierFlag() = runBlocking {
        earlierFlag()
        serverSaysOutdated = false

        signIn()

        assertEquals("false", flag())
    }

    @Test
    fun anOlderServerMeansNoNotice() = runBlocking {
        signIn()

        assertEquals("false", flag())
    }

    @Test
    fun passkeySignInFinishedWithThePasswordSavesTheFlag() = runBlocking {
        serverSaysOutdated = true

        val waiting = auth.passkeyLogin(url, EMAIL, "{}", "c") as PasskeyLoginResult.NeedPassword
        val result = auth.passkeyUnlockWithPassword(url, EMAIL, PASSWORD, waiting.signIn, vaultKey)

        assertTrue("expected Approved, got $result", result is PasskeyLoginResult.Approved)
        assertEquals("true", flag())
    }

    @Test
    fun passkeySignInWithADeviceEnvelopeSavesTheFlag() = runBlocking {
        serverSaysOutdated = true
        sendsDeviceEnvelope = true

        val result = auth.passkeyLogin(url, EMAIL, "{}", "c")

        assertTrue("expected Approved, got $result", result is PasskeyLoginResult.Approved)
        assertEquals("true", flag())
    }

    @Test
    fun changingThePasswordClearsIt() = runBlocking {
        earlierFlag()
        connect()

        auth.changePassword(EMAIL, PASSWORD, NEW_PASSWORD, vaultKey)

        assertNotEquals("true", flag())
    }

    @Test
    fun regeneratingCodesClearsIt() = runBlocking {
        earlierFlag()
        connect()

        auth.regenerateRecoveryCodes(EMAIL, PASSWORD, vaultKey)

        assertNotEquals("true", flag())
    }

    @Test
    fun completingRecoveryClearsIt() = runBlocking {
        earlierFlag()
        val envelope = RecoveryEnvelope.build(Argon2.hash(PASSWORD, salt), vaultKey)

        auth.completeRecovery(url, EMAIL, PASSWORD, "s", envelope, "d")

        assertNotEquals("true", flag())
    }

    @Test
    fun registeringClearsIt() = runBlocking {
        earlierFlag()

        auth.register(url, EMAIL, PASSWORD, null)

        assertNotEquals("true", flag())
    }

    @Test
    fun aRefusedRegenerationKeepsIt() = runBlocking {
        earlierFlag()
        connect()
        refuseProof = true

        assertRefused { auth.regenerateRecoveryCodes(EMAIL, PASSWORD, vaultKey) }

        assertEquals("true", flag())
    }

    @Test
    fun aRefusedPasswordChangeKeepsIt() = runBlocking {
        earlierFlag()
        connect()
        refuseProof = true

        assertRefused { auth.changePassword(EMAIL, PASSWORD, NEW_PASSWORD, vaultKey) }

        assertEquals("true", flag())
    }

    @Test
    fun disconnectingForgetsIt() = runBlocking {
        earlierFlag()
        connect()

        auth.logout()

        assertNull(flag())
    }

    private suspend fun signIn() {
        val result = auth.login(url, EMAIL, PASSWORD, vaultKey)
        assertTrue("expected Approved, got $result", result is LoginResult.Approved)
    }

    /** A signed-in client, without going through a sign-in that would write the flag itself. */
    private fun connect() {
        client.baseUrl = url
        client.setTokens("a", "r")
    }

    private suspend fun assertRefused(block: suspend () -> Unit) {
        val failure = runCatching { block() }.exceptionOrNull()
        assertTrue("expected a refused proof, got $failure", failure?.isRejectedPasswordProof() == true)
    }

    private suspend fun earlierFlag() = db.settingsDao().set(SettingsEntity(SettingsKeys.RECOVERY_OUTDATED, "true"))

    private suspend fun flag() = db.settingsDao().get(SettingsKeys.RECOVERY_OUTDATED)

    private fun loginResponse(): JSONObject {
        val envelopes = JSONObject().put("password", json(passwordEnvelope(PASSWORD, salt, vaultKey)))
        devicePublicKey?.let { envelopes.put("device", json(deviceEnvelope(vaultKey, it))) }
        serverSaysOutdated?.let { envelopes.put("recoveryOutdated", it) }
        return tokens()
            .put("device", JSONObject().put("deviceId", "d").put("status", "approved"))
            .put("envelopes", envelopes)
    }

    private fun tokens() = JSONObject().put("userId", "u").put("accessToken", "a").put("refreshToken", "r")

    private companion object {
        const val EMAIL = "a@example.com"
        const val PASSWORD = "Account-Passw0rd"
        const val NEW_PASSWORD = "Another-Passw0rd"
    }
}
