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
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.sync.AuthService
import io.github.pstanar.pstotp.core.sync.PasskeyLoginResult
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
 * When the key from a device envelope is enough to finish a passkey sign-in, against a fake server. Anyone who knows the
 * device's public key can make that envelope, so its key may only be used if it is the phone's own already.
 *
 * Run on an emulator only: it replaces the app's stored tokens and device key, and Gradle uninstalls the app afterwards.
 */
class PasskeyKeyTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val repository = VaultRepository(db)
    private val client = ApiClient("")
    private val session = VaultSession()
    private val auth = AuthService(context, db, client, AuthApi(client), session)

    private val salt = KeyDerivation.generateSalt()
    private lateinit var localKey: ByteArray

    /** What both envelopes hold. */
    private lateinit var accountKey: ByteArray

    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.target) {
                "/api/auth/login" -> ok(challenge(salt))
                "/api/webauthn/assert/complete" -> {
                    val device = JSONObject(request.body!!.utf8()).getJSONObject("device")
                    ok(signIn(device.getString("devicePublicKey")))
                }
                else -> ok(JSONObject())
            }
        }
    }

    private val url by lazy { "http://127.0.0.1:${server.port}/api" }

    /** An open, empty vault with a biometric enrolment. The account has another key. */
    @Before
    fun setUp() = runBlocking {
        SecureStore.clear(context)
        server.start()
        localKey = repository.setupPassword(LOCAL_PASSWORD)
        accountKey = KeyDerivation.generateVaultKey()
        db.settingsDao().set(SettingsEntity(SettingsKeys.BIOMETRIC_ENABLED, "true"))
        session.begin().use { assertTrue(session.open(it, localKey)) }
    }

    @After
    fun tearDown() {
        server.close()
        db.close()
        SecureStore.clear(context)
    }

    @Test
    fun anotherKeyNeedsThePasswordAndThenReplacesTheLocalOne() = runBlocking {
        val waiting = passkeyLogin()

        assertWaitsForThePassword(waiting)
        assertArrayEquals(localKey, session.begin().key)

        assertEquals(PasskeyLoginResult.Adopted, finish(waiting))
        assertArrayEquals(accountKey, session.begin().key)
        assertArrayEquals(accountKey, repository.unlockVault(PASSWORD))
        assertNull(repository.unlockVault(LOCAL_PASSWORD))
        assertTrue(auth.isConnected())
    }

    @Test
    fun theLocalAccountsMoveToTheAccountsKey() = runBlocking {
        addEntries()

        val waiting = passkeyLogin()

        assertWaitsForThePassword(waiting)
        assertEquals(PasskeyLoginResult.Adopted, finish(waiting))
        assertEquals(ISSUERS, repository.getAllEntries(repository.unlockVault(PASSWORD)!!).map { it.issuer })
    }

    @Test
    fun thePhonesOwnKeyNeedsNoPassword() = runBlocking {
        accountKey = localKey

        assertEquals(PasskeyLoginResult.Adopted, passkeyLogin())

        assertOwnKeyInUse()
    }

    @Test
    fun aLockedVaultOpensWithTheKeyOfItsAccounts() = runBlocking {
        accountKey = localKey
        addEntries()
        session.lock()

        assertEquals(PasskeyLoginResult.Adopted, passkeyLogin())

        assertOwnKeyInUse()
    }

    /** Any key opens an empty vault, so only the stored hash can tell. */
    @Test
    fun aLockedEmptyVaultOpensOnlyWithThePhonesOwnKey() = runBlocking {
        session.lock()

        assertWaitsForThePassword(passkeyLogin())
        assertFalse(session.isUnlocked.value)

        accountKey = localKey
        assertEquals(PasskeyLoginResult.Adopted, passkeyLogin())
        assertOwnKeyInUse()
    }

    /** After an upgrade the hash is missing until the password was used once. */
    @Test
    fun withoutAHashThePasswordIsNeededOnce() = runBlocking {
        accountKey = localKey
        addEntries()
        session.lock()
        forgetHash()

        assertWaitsForThePassword(passkeyLogin())
        repository.unlockVault(LOCAL_PASSWORD)

        assertEquals(PasskeyLoginResult.Adopted, passkeyLogin())
        assertOwnKeyInUse()
    }

    /** What an earlier version left behind: synced entries, and a password envelope that still has the phone's first key. */
    @Test
    fun thePasswordRepairsAVaultWhoseEnvelopeHasAnotherKey() = runBlocking {
        for (issuer in ISSUERS) repository.addEntry(accountKey, VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP"))
        for (triedLocalPassword in listOf(false, true)) {
            session.lock()
            forgetHash()
            if (triedLocalPassword) repository.unlockVault(LOCAL_PASSWORD)

            assertWaitsForThePassword(passkeyLogin())
        }

        assertEquals(PasskeyLoginResult.Adopted, finish(passkeyLogin()))

        assertEquals(ISSUERS, repository.getAllEntries(repository.unlockVault(PASSWORD)!!).map { it.issuer })
        session.lock()
        assertEquals(PasskeyLoginResult.Adopted, passkeyLogin())
        assertArrayEquals(accountKey, session.begin().key)
    }

    @Test
    fun aLockedVaultStaysLockedForAnotherKey() = runBlocking {
        addEntries()
        session.lock()

        assertWaitsForThePassword(passkeyLogin())

        assertFalse(session.isUnlocked.value)
        assertEquals(ISSUERS, repository.getAllEntries(repository.unlockVault(LOCAL_PASSWORD)!!).map { it.issuer })
    }

    /** Sync stores what the server sends, so the server can put an entry here that opens with a key of its choice. */
    @Test
    fun anEntryFromTheServerDoesNotProveTheKey() = runBlocking {
        repository.addEntry(localKey, VaultEntryPlaintext("Bank", "me", "JBSWY3DPEHPK3PXP"))
        repository.addEntry(accountKey, VaultEntryPlaintext("Planted", "me", "JBSWY3DPEHPK3PXP"))
        session.lock()

        assertWaitsForThePassword(passkeyLogin())

        assertFalse(session.isUnlocked.value)
    }

    private suspend fun forgetHash() = db.settingsDao().delete(SettingsKeys.VAULT_KEY_HASH)

    private suspend fun assertWaitsForThePassword(result: PasskeyLoginResult) {
        assertTrue("expected NeedPassword, got $result", result is PasskeyLoginResult.NeedPassword)
        assertFalse(auth.isConnected())
        assertFalse(client.hasTokens())
        assertNull(auth.getServerUrl())
    }

    private suspend fun assertOwnKeyInUse() {
        assertArrayEquals(localKey, session.begin().key)
        assertArrayEquals(localKey, repository.unlockVault(LOCAL_PASSWORD))
        assertEquals("true", db.settingsDao().get(SettingsKeys.BIOMETRIC_ENABLED))
        assertTrue(auth.isConnected())
        assertEquals(url, auth.getServerUrl())
        assertEquals("r", client.refreshToken)
    }

    private suspend fun addEntries() {
        for (issuer in ISSUERS) repository.addEntry(localKey, VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP"))
    }

    private suspend fun passkeyLogin() = session.begin().use { auth.passkeyLogin(url, EMAIL, "{}", "c", it, null) }

    private suspend fun finish(waiting: PasskeyLoginResult) = session.begin().use {
        auth.passkeyUnlockWithPassword(url, EMAIL, PASSWORD, (waiting as PasskeyLoginResult.NeedPassword).signIn, it)
    }

    private fun signIn(devicePublicKey: String) = JSONObject()
        .put("userId", "u").put("accessToken", "a").put("refreshToken", "r")
        .put("device", JSONObject().put("deviceId", "d").put("status", "approved"))
        .put("envelopes", JSONObject()
            .put("password", json(passwordEnvelope(PASSWORD, salt, accountKey)))
            .put("device", json(deviceEnvelope(accountKey, devicePublicKey))))

    private companion object {
        const val EMAIL = "a@example.com"
        const val PASSWORD = "Account-Passw0rd"
        const val LOCAL_PASSWORD = "Local-Passw0rd"
        val ISSUERS = listOf("Bank", "Mail")
    }
}
