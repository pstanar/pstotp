package io.github.pstanar.pstotp

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.FakeAuthServer.COULD_BE_LOST
import io.github.pstanar.pstotp.FakeAuthServer.challenge
import io.github.pstanar.pstotp.FakeAuthServer.json
import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.FakeAuthServer.passwordEnvelope
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.AuthApi
import io.github.pstanar.pstotp.core.api.VaultApi
import io.github.pstanar.pstotp.core.crypto.ApprovalCode
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.sync.AuthService
import io.github.pstanar.pstotp.core.sync.LoginResult
import io.github.pstanar.pstotp.core.sync.PasskeyLoginResult
import io.github.pstanar.pstotp.core.sync.SyncResult
import io.github.pstanar.pstotp.core.sync.SyncService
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
 * A sign-in that stops before the account's vault key is in use must leave the earlier session as it was: with the new
 * account's session and the old vault key, a sync or new recovery codes would damage the new account.
 *
 * Run on an emulator only: it replaces the app's stored tokens and device key, and Gradle uninstalls the app afterwards.
 */
class UnfinishedSignInTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val client = ApiClient("")
    private val session = VaultSession()
    private val auth = AuthService(context, db, client, AuthApi(client), session)
    private val sync = SyncService(db, client, VaultApi(client), session)

    private val salt = KeyDerivation.generateSalt()
    private val accountKey = KeyDerivation.generateVaultKey()
    private var deviceStatus = "approved"
    private var sendsEnvelope = true
    private var forcePasswordReset = false
    @Volatile private var revokedRefreshToken: String? = null

    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.target) {
                "/api/auth/login" -> ok(challenge(salt))
                "/api/auth/login/complete", "/api/webauthn/assert/complete" -> ok(loginResponse())
                "/api/auth/logout" -> {
                    revokedRefreshToken = JSONObject(request.body!!.utf8()).optString("refreshToken")
                    ok(JSONObject())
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
        for ((key, value) in EARLIER_SESSION) db.settingsDao().set(SettingsEntity(key, value))
        SecureStore.setAll(context, EARLIER_TOKENS)
        session.begin().use { assertTrue(session.open(it, KeyDerivation.generateVaultKey())) }
    }

    @After
    fun tearDown() {
        server.close()
        db.close()
        SecureStore.clear(context)
    }

    @Test
    fun aPasskeySignInWaitingForThePasswordChangesNothing() = runBlocking {
        val result = passkeyLogin()

        assertTrue("expected NeedPassword, got $result", result is PasskeyLoginResult.NeedPassword)
        assertEarlierSession()
    }

    @Test
    fun aPasskeySignInWaitingForApprovalChangesNothing() = runBlocking {
        deviceStatus = "pending"

        val result = passkeyLogin()

        assertTrue("expected PendingApproval, got $result", result is PasskeyLoginResult.PendingApproval)
        assertEquals(codeOfThisDevice(), (result as PasskeyLoginResult.PendingApproval).code)
        assertEarlierSession()
    }

    @Test
    fun aPasskeySignInWithoutAnyEnvelopeChangesNothing() = runBlocking {
        sendsEnvelope = false

        val result = passkeyLogin()

        assertTrue("expected Error, got $result", result is PasskeyLoginResult.Error)
        assertEquals("r", revokedRefreshToken)
        assertEarlierSession()
    }

    @Test
    fun aWrongPasswordAfterThePasskeyChangesNothing() = runBlocking {
        val waiting = passkeyLogin() as PasskeyLoginResult.NeedPassword

        val result = passkeyUnlock("wrong", waiting)

        assertTrue("expected Error, got $result", result is PasskeyLoginResult.Error)
        assertEarlierSession()
    }

    @Test
    fun aKeyThatDoesNotOpenTheVaultKeepsTheEarlierSession() = runBlocking {
        val repository = VaultRepository(db)
        val otherKey = KeyDerivation.generateVaultKey()
        for (issuer in listOf("Bank", "Mail")) {
            repository.addEntry(otherKey, VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP"))
        }
        session.lock()
        val waiting = passkeyLogin() as PasskeyLoginResult.NeedPassword

        val result = passkeyUnlock(PASSWORD, waiting)

        assertTrue("expected Error, got $result", result is PasskeyLoginResult.Error)
        assertEquals(
            COULD_BE_LOST,
            (result as PasskeyLoginResult.Error).message,
        )
        assertEquals("r", revokedRefreshToken)
        assertFalse(session.isUnlocked.value)
        assertEquals(2, repository.getAllEntries(otherKey).size)
        assertEarlierSession()
    }

    @Test
    fun theRightPasswordAfterThePasskeyStartsTheNewSession() = runBlocking {
        forcePasswordReset = true
        val waiting = passkeyLogin() as PasskeyLoginResult.NeedPassword

        val result = passkeyUnlock(PASSWORD, waiting)

        assertEquals(PasskeyLoginResult.Adopted, result)
        assertArrayEquals(accountKey, session.begin().key)
        assertTrue(auth.isConnected())
        assertEquals(url, auth.getServerUrl())
        assertEquals("d", auth.getDeviceId())
        assertEquals("a", SecureStore.get(context, SecureStore.ACCESS_TOKEN))
        assertEquals("r", client.refreshToken)
        assertTrue(client.passwordResetRequired.value)
    }

    @Test
    fun aForcedPasswordChangeEndsWithItsAccount() = runBlocking {
        client.baseUrl = url
        client.setTokens("earlier", "earlier")
        client.requirePasswordReset()

        val result = session.begin().use { auth.login(url, EMAIL, PASSWORD, it) }

        assertEquals(LoginResult.Approved, result)
        assertFalse(client.passwordResetRequired.value)
    }

    @Test
    fun theRightPasswordAfterThePasskeyOpensALockedVault() = runBlocking {
        val repository = VaultRepository(db)
        repository.addEntry(accountKey, VaultEntryPlaintext("Bank", "me", "JBSWY3DPEHPK3PXP"))
        session.lock()
        val waiting = passkeyLogin() as PasskeyLoginResult.NeedPassword

        val result = passkeyUnlock(PASSWORD, waiting)

        assertEquals(PasskeyLoginResult.Adopted, result)
        assertTrue(session.isUnlocked.value)
        assertArrayEquals(accountKey, session.begin().key)
        assertArrayEquals(accountKey, repository.unlockVault(PASSWORD))
        assertEquals("Bank", repository.getAllEntries(accountKey).single().issuer)
        assertTrue(auth.isConnected())
        assertEquals("r", client.refreshToken)
    }

    @Test
    fun aPasswordSignInWaitingForApprovalChangesNothing() = runBlocking {
        deviceStatus = "pending"

        val result = session.begin().use { auth.login(url, EMAIL, PASSWORD, it) }

        assertTrue("expected PendingApproval, got $result", result is LoginResult.PendingApproval)
        assertEquals(codeOfThisDevice(), (result as LoginResult.PendingApproval).code)
        assertEarlierSession()
    }

    @Test
    fun aPasswordSignInWithoutAnEnvelopeChangesNothing() = runBlocking {
        sendsEnvelope = false

        val result = session.begin().use { auth.login(url, EMAIL, PASSWORD, it) }

        assertTrue("expected Error, got $result", result is LoginResult.Error)
        assertEarlierSession()
    }

    @Test
    fun anUnfinishedSignInOnTheSameServerKeepsTheTokensInUse() = runBlocking {
        client.baseUrl = url
        client.setTokens("earlier", "earlier")

        passkeyLogin()

        assertEquals("earlier", client.accessToken)
        assertEquals("earlier", client.refreshToken)
    }

    /** The phone has the account's key by then, but the client may still have an earlier account's tokens. */
    @Test
    fun nothingSyncsWhileTheModeIsStandalone() = runBlocking {
        client.baseUrl = url
        client.setTokens("earlier", "earlier")
        db.settingsDao().set(SettingsEntity(SettingsKeys.MODE, SettingsKeys.MODE_STANDALONE))

        val synced = sync.fullSync()

        assertTrue("expected no sync, got $synced", synced is SyncResult.NotConnected)
    }

    /** For the email typed here and the key stored here, whatever the server says. */
    private suspend fun codeOfThisDevice() =
        ApprovalCode.compute(EMAIL, SecureStore.get(context, SecureStore.ECDH_PUBLIC_KEY)!!)

    private suspend fun passkeyLogin() = session.begin().use { auth.passkeyLogin(url, EMAIL, "{}", "c", it, null) }

    private suspend fun passkeyUnlock(password: String, waiting: PasskeyLoginResult.NeedPassword) =
        session.begin().use { auth.passkeyUnlockWithPassword(url, EMAIL, password, waiting.signIn, it) }

    /** On the device, and in the client that sync uses until the app restarts. */
    private suspend fun assertEarlierSession() {
        assertEquals(EARLIER_SESSION, EARLIER_SESSION.keys.associateWith { db.settingsDao().get(it) })
        assertEquals(EARLIER_TOKENS, EARLIER_TOKENS.keys.associateWith { SecureStore.get(context, it) })
        val synced = sync.fullSync()
        assertTrue("expected no sync, got $synced", synced is SyncResult.NotConnected)
    }

    private fun loginResponse(): JSONObject {
        val envelopes = JSONObject().put("recoveryOutdated", true)
        if (sendsEnvelope) envelopes.put("password", json(passwordEnvelope(PASSWORD, salt, accountKey)))
        return JSONObject().put("userId", "u").put("accessToken", "a").put("refreshToken", "r")
            .put("device", JSONObject().put("deviceId", "d").put("status", deviceStatus))
            .put("envelopes", envelopes).put("forcePasswordReset", forcePasswordReset)
    }

    private companion object {
        const val EMAIL = "a@example.com"
        const val PASSWORD = "Account-Passw0rd"

        val EARLIER_SESSION = mapOf(
            SettingsKeys.MODE to SettingsKeys.MODE_CONNECTED,
            SettingsKeys.SERVER_URL to "https://earlier.example.com/api",
            SettingsKeys.USER_ID to "earlier user",
            SettingsKeys.DEVICE_ID to "earlier device",
            SettingsKeys.EMAIL to "earlier@example.com",
            SettingsKeys.RECOVERY_OUTDATED to "false",
        )
        val EARLIER_TOKENS = mapOf(SecureStore.ACCESS_TOKEN to "earlier", SecureStore.REFRESH_TOKEN to "earlier")
    }
}
