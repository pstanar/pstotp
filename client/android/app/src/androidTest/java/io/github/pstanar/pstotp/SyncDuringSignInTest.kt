package io.github.pstanar.pstotp

import androidx.room.Room
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.FakeAuthServer.challenge
import io.github.pstanar.pstotp.FakeAuthServer.json
import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.FakeAuthServer.passwordEnvelope
import io.github.pstanar.pstotp.FakeVaultServer.Account
import io.github.pstanar.pstotp.FakeVaultServer.Stored
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.AuthApi
import io.github.pstanar.pstotp.core.api.IconLibraryApi
import io.github.pstanar.pstotp.core.api.VaultApi
import io.github.pstanar.pstotp.core.crypto.AesGcm
import io.github.pstanar.pstotp.core.crypto.IconLibraryCrypto
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.model.IconLibraryBlob
import io.github.pstanar.pstotp.core.model.LibraryIcon
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.repository.IconLibraryRepository
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.AccountGate
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.sync.AuthService
import io.github.pstanar.pstotp.core.sync.LoginResult
import io.github.pstanar.pstotp.core.sync.SyncService
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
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
 * A sign-in to another account while the earlier account is still being synced: neither may touch the other's data.
 *
 * Run on an emulator only: it replaces the app's stored tokens and device key, and Gradle uninstalls the app afterwards.
 */
class SyncDuringSignInTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    private val repository = VaultRepository(db)
    private val client = ApiClient("")
    private val session = VaultSession()
    private val auth = AuthService(context, db, client, AuthApi(client), session)
    private val syncService = SyncService(db, client, VaultApi(client), repository)
    private val icons = IconLibraryRepository(db, session)
    private val iconApi = IconLibraryApi(client)

    private val salt = KeyDerivation.generateSalt()
    private val fake = FakeVaultServer()
    private val server = MockWebServer()
    private val first = fake.first
    private val second = fake.second
    private val envelopes = listOf(first, second).associateWith { passwordEnvelope(PASSWORD, salt, it.key) }
    @Volatile private var signingIn = first

    @Before
    fun setUp() = runBlocking {
        SecureStore.clear(context)
        fake.other = { request ->
            when (request.target) {
                "/api/auth/login" -> ok(challenge(salt))
                "/api/auth/login/complete" -> ok(loginResponse(signingIn))
                "/api/auth/refresh" -> ok(JSONObject().put("accessToken", "first").put("refreshToken", "refreshed first"))
                else -> ok(JSONObject())
            }
        }
        server.dispatcher = fake
        server.start()
        val phoneKey = repository.setupPassword("Local-Passw0rd")
        session.begin().use { assertTrue(session.open(it, phoneKey)) }
        signIn(first)
    }

    @After
    fun tearDown() {
        server.close()
        db.close()
        SecureStore.clear(context)
    }

    @Test
    fun aLateAnswerOfTheEarlierAccountDeletesNothingInTheNewOne() = runBlocking {
        val bank = add("Bank")
        sync()
        signIn(second)
        sync()
        signIn(first)
        sync()
        first.vault[bank] = Stored(first.vault.getValue(bank).payload, 2, deleted = true)
        duringAnswer({ it.method == "GET" }, running = { sync() }) { signIn(second) }

        sync()

        assertFalse(second.vault.getValue(bank).deleted)
    }

    @Test
    fun entriesOfTheEarlierAccountAreNotPushedToTheNewOne() = runBlocking {
        val ids = listOf(add("Bank"), add("Mail"), add("Shop"))

        duringAnswer({ it.method == "PUT" }, running = { sync() }) { signIn(second) }
        assertEquals("pushed before the sign-in", 1, first.vault.size)
        assertTrue("pushed to the wrong account", second.vault.isEmpty())
        sync()

        assertEquals(ids.toSet(), second.vault.keys)
        for ((id, stored) in second.vault) {
            // Throws if it isn't under the new account's key.
            AesGcm.decrypt(second.key, Base64.getDecoder().decode(stored.payload), id.toByteArray())
        }
        assertEquals(3, repository.getAllEntries(second.key).size)
    }

    @Test
    fun anIconUploadForTheEarlierAccountDoesNotReachTheNewOnesLibrary() = runBlocking {
        second.icons = Stored(encrypted(second, icon("Theirs")), 1)

        duringAnswer(
            { it.method == "PUT" && it.target.endsWith("icon-library") },
            running = {
                session.begin().use {
                    icons.save(it, listOf(icon("Mine")))
                    icons.push(it, iconApi)
                }
            },
        ) { signIn(second) }
        icons.pushIfDirty(iconApi, second.key)

        assertEquals(setOf("Mine", "Theirs"), labels(second))
        assertEquals(setOf("Mine"), labels(first))
    }

    @Test
    fun aTokenRefreshOfTheEarlierAccountDoesNotReplaceTheNewTokens() = runBlocking {
        client.setTokens("expired", "refresh first")

        duringAnswer({ it.target.endsWith("/auth/refresh") }, running = { sync() }) { signIn(second) }

        assertEquals("second", client.accessToken)
        assertEquals("refresh second", client.refreshToken)
    }

    @Test
    fun aTokenRefreshDoesNotUndoADisconnect() = runBlocking {
        client.setTokens("expired", "refresh first")

        duringAnswer({ it.target.endsWith("/auth/refresh") }, running = { sync() }) { auth.logout() }

        assertFalse(client.hasTokens())
    }

    /** As when its screen is closed while the disconnect waits for a sync. */
    @Test
    fun aCancelledDisconnectIsStillCarriedOut() = runBlocking {
        val screen = CoroutineScope(Dispatchers.Default)
        var disconnect: Job? = null

        duringAnswer({ it.method == "GET" }, running = { sync() }) {
            disconnect = screen.launch { auth.logout() }
            while (!AccountGate.shared.isChanging) delay(5)
            screen.cancel()
        }
        disconnect!!.join()

        assertFalse(auth.isConnected())
        assertFalse(client.hasTokens())
    }

    /** The server is behind, as after a restore, so the entry is sent a second time. */
    @Test
    fun anEntryIsNotSentAgainOnceTheAccountIsAboutToChange() = runBlocking {
        val bank = add("Bank")
        sync()
        first.vault[bank] = Stored(first.vault.getValue(bank).payload, 0)
        session.begin().use {
            repository.updateEntry(it.key!!, repository.getAllEntries(it.key!!).single().copy(issuer = "Bank 2"))
        }
        fake.pushedIds.clear()

        duringAnswer({ it.method == "PUT" }, running = { sync() }) { signIn(second) }

        assertEquals(listOf(bank), fake.pushedIds)
    }

    /**
     * Starts [running], and [meanwhile] while the server holds back its answer to the first request that matches. The
     * answer comes once [meanwhile] is done or waits for [running].
     */
    private suspend fun duringAnswer(
        match: (RecordedRequest) -> Boolean,
        running: suspend () -> Unit,
        meanwhile: suspend () -> Unit,
    ) = coroutineScope {
        val arrived = CountDownLatch(1)
        val answer = CountDownLatch(1)
        fake.beforeAnswer = { request ->
            if (arrived.count > 0 && match(request)) {
                arrived.countDown()
                answer.await(20, TimeUnit.SECONDS)
            }
        }
        val work = async(Dispatchers.Default) { running() }
        assertTrue("the request never came", arrived.await(10, TimeUnit.SECONDS))
        val other = async(Dispatchers.Default) { meanwhile() }
        withTimeoutOrNull(10_000) { while (other.isActive && !AccountGate.shared.isChanging) delay(5) }
        answer.countDown()
        work.await()
        other.await()
    }

    private suspend fun signIn(account: Account) {
        signingIn = account
        val result = session.begin().use { auth.login("http://127.0.0.1:${server.port}/api", "me@example.com", PASSWORD, it) }
        assertTrue("was $result", result is LoginResult.Approved)
    }

    private suspend fun sync() {
        syncService.fullSync()
    }

    private suspend fun add(issuer: String): String = session.begin().use {
        repository.addEntry(it.key!!, VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP")).id
    }

    private fun loginResponse(account: Account): JSONObject = JSONObject().put("userId", account.name)
        .put("accessToken", account.name).put("refreshToken", "refresh ${account.name}")
        .put("device", JSONObject().put("deviceId", "d").put("status", "approved").put("persistentKeyAllowed", true))
        .put("envelopes", JSONObject().put("password", json(envelopes.getValue(account))))

    private fun icon(label: String) =
        LibraryIcon("id-$label", label, "data:image/png;base64," + FakeAuthServer.base64(label.toByteArray()), FakeVaultServer.TIME)

    private suspend fun encrypted(account: Account, icon: LibraryIcon): String =
        FakeAuthServer.base64(IconLibraryCrypto.encrypt(account.key, IconLibraryBlob(version = 1, icons = listOf(icon))))

    /** Throws if the account's library isn't under its key. */
    private suspend fun labels(account: Account): Set<String> =
        IconLibraryCrypto.decrypt(account.key, Base64.getDecoder().decode(account.icons.payload)).icons.map { it.label }.toSet()

    private companion object {
        const val PASSWORD = "Account-Passw0rd"
    }
}
