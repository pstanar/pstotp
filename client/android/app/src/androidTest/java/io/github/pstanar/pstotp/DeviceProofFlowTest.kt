package io.github.pstanar.pstotp

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.FakeAuthServer.SESSION_ID
import io.github.pstanar.pstotp.FakeAuthServer.json
import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.AuthApi
import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.RecoveryEnvelope
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.model.api.DeviceChallenge
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Signing in and recovering prove that this phone holds its device key, against a fake server that checks the proof.
 *
 * Run on an emulator only: it replaces the app's stored tokens and device key, and Gradle uninstalls the app afterwards.
 */
class DeviceProofFlowTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val client = ApiClient("")
    private val session = VaultSession()
    private val auth = AuthService(context, db, client, AuthApi(client), session)

    private val salt = KeyDerivation.generateSalt()
    private val accountKey = KeyDerivation.generateVaultKey()

    /** False for a server that is older than the proofs. */
    @Volatile private var asksForProof = true

    /** The request that finished the sign-in or the recovery. */
    @Volatile private lateinit var finished: JSONObject

    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.target) {
                "/api/auth/login" -> ok(FakeAuthServer.challenge(salt, asksForProof))
                "/api/auth/login/complete", "/api/webauthn/assert/complete", "/api/recovery/session/$SESSION_ID/complete" -> {
                    finished = JSONObject(request.body!!.utf8())
                    ok(signIn())
                }
                else -> ok(JSONObject())
            }
        }
    }

    private val url by lazy { "http://127.0.0.1:${server.port}/api" }

    @Before
    fun setUp() = runBlocking {
        SecureStore.clear(context)
        server.start()
        val localKey = VaultRepository(db).setupPassword("Local-Passw0rd")
        session.begin().use { assertTrue(session.open(it, localKey)) }
    }

    @After
    fun tearDown() {
        server.close()
        db.close()
        SecureStore.clear(context)
    }

    @Test
    fun aPasswordSignInSendsAProof() = assertProves("login") { login() }

    @Test
    fun aPasskeySignInSendsAProof() = assertProves("passkey") { passkeyLogin(challenge()) }

    @Test
    fun aRecoverySendsAProof() = assertProves("recovery") { recover(challenge()) }

    @Test
    fun anOlderServerGetsNoProof() = runBlocking {
        asksForProof = false
        for (finish in listOf<suspend () -> Unit>({ login() }, { passkeyLogin(null) }, { recover(null) })) {
            finish()
            assertFalse("$finished", finished.has("deviceProof"))
        }
    }

    private fun assertProves(purpose: String, finish: suspend () -> Unit) = runBlocking {
        finish()

        val devicePublicKey = SecureStore.get(context, SecureStore.ECDH_PUBLIC_KEY)!!
        assertTrue("$finished", FakeAuthServer.provesDevice(finished, purpose, devicePublicKey))
    }

    private fun challenge() = DeviceChallenge.fromJson(FakeAuthServer.deviceChallenge())

    private suspend fun login() = session.begin().use {
        assertEquals(LoginResult.Approved, auth.login(url, EMAIL, PASSWORD, it))
    }

    private suspend fun passkeyLogin(challenge: DeviceChallenge?) = session.begin().use {
        val result = auth.passkeyLogin(url, EMAIL, "{}", SESSION_ID, it, challenge)
        assertTrue("$result", result is PasskeyLoginResult.NeedPassword)
    }

    private suspend fun recover(challenge: DeviceChallenge?) = session.begin().use {
        val envelope = RecoveryEnvelope.build(Argon2.hash(PASSWORD, salt), accountKey)
        auth.completeRecovery(url, EMAIL, PASSWORD, SESSION_ID, envelope, "d", it, challenge)
    }

    private fun signIn() = JSONObject()
        .put("userId", "u").put("accessToken", "a").put("refreshToken", "r")
        .put("device", JSONObject().put("deviceId", "d").put("status", "approved"))
        .put("envelopes", JSONObject().put("password", json(FakeAuthServer.passwordEnvelope(PASSWORD, salt, accountKey))))

    private companion object {
        const val EMAIL = "a@example.com"
        const val PASSWORD = "Account-Passw0rd"
    }
}
