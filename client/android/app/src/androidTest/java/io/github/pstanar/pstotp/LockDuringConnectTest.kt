package io.github.pstanar.pstotp

import androidx.lifecycle.viewModelScope
import io.github.pstanar.pstotp.FakeAuthServer.COULD_BE_LOST
import io.github.pstanar.pstotp.FakeAuthServer.challenge
import io.github.pstanar.pstotp.FakeAuthServer.deviceEnvelope
import io.github.pstanar.pstotp.FakeAuthServer.json
import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.FakeAuthServer.passwordEnvelope
import io.github.pstanar.pstotp.ViewModelTests.app
import io.github.pstanar.pstotp.ViewModelTests.clean
import io.github.pstanar.pstotp.ViewModelTests.finish
import io.github.pstanar.pstotp.ViewModelTests.onMain
import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.RecoveryCodes
import io.github.pstanar.pstotp.core.crypto.RecoveryEnvelope
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.model.LibraryIcon
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.model.api.LoginCompleteResponse
import io.github.pstanar.pstotp.core.repository.IconLibraryRepository
import io.github.pstanar.pstotp.core.repository.UnsavedRecoveryCodes
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.ui.AuthViewModel
import io.github.pstanar.pstotp.ui.ConnectionState
import io.github.pstanar.pstotp.ui.VaultViewModel
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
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
 * Connecting, registering and recovering through the view models, with a lock at the worst moment, against a fake server.
 *
 * Run on an emulator only: it uses the app's own database, tokens and device key, and Gradle uninstalls the app
 * afterwards.
 */
class LockDuringConnectTest {

    private val db = AppDatabase.getInstance(app)
    private val repository = VaultRepository(db)
    private val session = VaultSession.shared

    private val salt = KeyDerivation.generateSalt()
    private val accountKey = KeyDerivation.generateVaultKey()
    private val requests = CopyOnWriteArrayList<String>()
    @Volatile private var revokedRefreshToken: String? = null

    /** The first request of a sign-in and `/auth/register` wait for [answer]. */
    private val reached = CountDownLatch(1)
    private val answer = CountDownLatch(1)

    /** While [holdUpload], the device envelope upload waits for [uploadAnswer]. It is the last step of a sign-in. */
    @Volatile private var holdUpload = false
    private val uploading = CountDownLatch(1)
    private val uploadAnswer = CountDownLatch(1)

    @Volatile private var holdLogout = false
    private val logoutAnswer = CountDownLatch(1)

    @Volatile private var refuseRegeneration = false
    @Volatile private var refuseAccount = false

    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                requests.add(request.target)
                if (refuseAccount && (request.target == "/api/auth/register" || request.target.endsWith("/complete"))) {
                    return MockResponse.Builder().code(404).build()
                }
                return when (request.target) {
                    "/api/auth/login" -> held(challenge(salt))
                    "/api/auth/login/complete" -> ok(loginResponse())
                    "/api/webauthn/assert/complete" -> {
                        val device = JSONObject(request.body!!.utf8()).getJSONObject("device")
                        held(loginResponse(device.getString("devicePublicKey")))
                    }
                    "/api/auth/register" -> held(tokens().put("deviceId", "d"))
                    "/api/recovery/session/s/complete" -> ok(tokens())
                    "/api/recovery/codes/regenerate" ->
                        if (refuseRegeneration) MockResponse.Builder().code(401).build() else ok(JSONObject())
                    "/api/auth/refresh" -> ok(tokens())
                    "/api/devices/self/envelope" -> {
                        if (holdUpload) {
                            uploading.countDown()
                            uploadAnswer.await(30, TimeUnit.SECONDS)
                        }
                        ok(JSONObject())
                    }
                    "/api/auth/logout" -> {
                        if (holdLogout) logoutAnswer.await(30, TimeUnit.SECONDS)
                        revokedRefreshToken = JSONObject(request.body!!.utf8()).optString("refreshToken")
                        ok(JSONObject())
                    }
                    else -> ok(JSONObject())
                }
            }
        }
    }

    private val url by lazy { "http://127.0.0.1:${server.port}/api" }

    private lateinit var vault: VaultViewModel
    private lateinit var auth: AuthViewModel

    /** Which of the screens' callbacks have run, in order. */
    private val events = CopyOnWriteArrayList<String>()

    /** An open vault with two entries. */
    @Before
    fun setUp() {
        clean()
        server.start()
        onMain {
            vault = VaultViewModel(app)
            auth = AuthViewModel(app)
            vault.setupPassword(LOCAL_PASSWORD) {}
        }
        until("the vault is set up") { vault.isUnlocked.value }
        for (issuer in listOf("Bank", "Mail")) {
            onMain { vault.addEntry(VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP")) {} }
        }
        until("the entries are added") { vault.entries.value.size == 2 }
    }

    @After
    fun tearDown() {
        answer.countDown()
        uploadAnswer.countDown()
        logoutAnswer.countDown()
        onMain {
            vault.viewModelScope.cancel()
            auth.viewModelScope.cancel()
        }
        server.close()
        clean()
    }

    @Test
    fun aLockCancelsTheConnect() = runBlocking {
        connect()
        lockThenAnswer()

        assertEquals(listOf("complete"), events)
        assertEquals("The vault was locked, so connecting was cancelled.", auth.error.value)
        assertEquals(ConnectionState.Error, auth.connectionState.value)
        assertFalse(vault.isUnlocked.value)
        assertEquals(2, entriesOpenedWith(LOCAL_PASSWORD))
        assertNull(entriesOpenedWith(PASSWORD))
        assertFalse(auth.authService.isConnected())
        assertFalse(auth.apiClient.hasTokens())
        assertEquals("r", revokedRefreshToken)
    }

    @Test
    fun withoutALockTheEntriesMove() = runBlocking {
        connectToTheEnd()

        assertEquals(listOf("adopted", "success", "complete"), events)
        assertNull(auth.error.value)
        assertEquals(ConnectionState.Connected, auth.connectionState.value)
        assertEquals(url, auth.serverUrl.value)
        assertEquals(EMAIL, auth.email.value)
        assertArrayEquals(accountKey, session.begin().key)
        assertEquals(2, vault.entries.value.size)
        assertEquals(2, entriesOpenedWith(PASSWORD))
        assertNull(entriesOpenedWith(LOCAL_PASSWORD))
        assertTrue(auth.authService.isConnected())
    }

    @Test
    fun aLockAfterTheKeyChangeLeavesTheVaultLockedAndConnected() = runBlocking {
        holdUpload = true
        connect()
        answer.countDown()

        lockDuringUpload()

        assertEquals(listOf("adopted", "complete"), events)
        assertConnectedAndLocked()
    }

    /** The password now in force opens the vault, so the unlock screen must not send the next one to the server. */
    @Test
    fun aLockAfterThePasskeySignInsKeyChangeEndsThatSignIn() = runBlocking {
        connectToTheEnd()
        onMain { vault.lock() }
        holdUpload = true
        startFinishingPasskeySignIn(PASSWORD)

        lockDuringUpload()

        assertEquals(listOf("adopted", "over", "complete"), events)
        assertConnectedAndLocked()
    }

    /** The empty vault opens with any key, so only the session can tell that it is open with another one. */
    @Test
    fun aPasskeySignInDoesNotConnectAVaultReopenedWithAnotherKey() = runBlocking {
        for (entry in vault.entries.value) onMain { vault.deleteEntry(entry.id) }
        until("the vault is empty") { vault.entries.value.isEmpty() }
        val localKey = repository.unlockVault(LOCAL_PASSWORD)
        passkeyLogin()
        assertTrue(reached.await(30, TimeUnit.SECONDS))
        onMain {
            vault.lock()
            vault.unlock(LOCAL_PASSWORD, {})
        }
        until("the vault is open again") { vault.isUnlocked.value }
        val icon = LibraryIcon("i", "Logo", "data:image/png;base64,AAAA", "2026-01-01T00:00:00Z")
        val accountSession = VaultSession().apply { open(begin(), accountKey) }
        accountSession.begin().use { IconLibraryRepository(db, accountSession).save(it, listOf(icon)) }

        answer.countDown()
        until("the sign-in ends") { "complete" in events }

        assertEquals(listOf("complete"), events)
        assertEquals("The vault was locked, so connecting was cancelled.", auth.error.value)
        assertEquals(ConnectionState.Error, auth.connectionState.value)
        assertArrayEquals(localKey, session.begin().key)
        assertTrue(vault.entries.value.isEmpty())
        assertTrue(vault.libraryIcons.value.isEmpty())
        assertFalse(auth.authService.isConnected())
        assertFalse(auth.apiClient.hasTokens())
        assertEquals("r", revokedRefreshToken)
    }

    @Test
    fun aLockedVaultDoesNotConnect() {
        onMain { vault.lock() }

        connect()

        assertEquals(listOf("complete"), events)
        assertEquals("Vault is locked. Unlock it first.", auth.error.value)
        assertEquals(ConnectionState.Disconnected, auth.connectionState.value)
        assertTrue("was $requests", requests.isEmpty())
    }

    @Test
    fun aRegistrationFinishesAlthoughTheLockClosesItsScreen() = runBlocking {
        val screen = CoroutineScope(Dispatchers.Main)
        screen.launch {
            val result = runCatching { auth.register(url, EMAIL, PASSWORD, null, ::adopted) }
            events.add(result.fold({ "registered" }, { "failed: $it" }))
        }
        assertTrue(reached.await(30, TimeUnit.SECONDS))

        onMain {
            vault.lock()
            screen.cancel()
        }
        answer.countDown()
        until("the registration ends") { events.any { it != "adopted" } }

        assertEquals(listOf("adopted", "registered"), events)
        assertEquals(ConnectionState.Connected, auth.connectionState.value)
        assertEquals(EMAIL, auth.email.value)
        assertFalse(vault.isUnlocked.value)
        assertTrue(vault.entries.value.isEmpty())
        assertTrue(vault.recoveryCodesToSave.value.isEmpty())
        assertEquals(2, entriesOpenedWith(PASSWORD))
        assertTrue(auth.authService.isConnected())
        unlock()
        assertEquals(RecoveryCodes.COUNT, vault.recoveryCodesToSave.value.size)
    }

    @Test
    fun aRecoveryKeepsTheVaultOpenWithItsAccounts() = runBlocking {
        recover()
        until("the recovery ends") { auth.connectionState.value == ConnectionState.Connected }

        assertEquals(listOf("adopted"), events)
        assertEquals(RecoveryCodes.COUNT, vault.recoveryCodesToSave.value.size)
        assertArrayEquals(accountKey, session.begin().key)
        assertEquals(2, vault.entries.value.size)
        assertEquals(2, entriesOpenedWith(PASSWORD))
    }

    @Test
    fun newCodesComeBackAfterAnUnlockUntilTheyAreSaved() {
        recover()
        until("the codes are shown") { vault.recoveryCodesToSave.value.isNotEmpty() }
        val codes = vault.recoveryCodesToSave.value

        onMain { vault.lock() }
        assertTrue(vault.recoveryCodesToSave.value.isEmpty())
        unlock()
        assertEquals(codes, vault.recoveryCodesToSave.value)

        onMain { vault.confirmRecoveryCodesSaved { events.add("saved") } }
        until("the codes are forgotten") { "saved" in events }
        assertTrue(vault.recoveryCodesToSave.value.isEmpty())
        onMain { vault.lock() }
        unlock()
        assertTrue(vault.recoveryCodesToSave.value.isEmpty())
    }

    /** As when Android closes the app while the user is in a password manager. */
    @Test
    fun newCodesSurviveARestartOfTheApp() {
        recover()
        until("the codes are shown") { vault.recoveryCodesToSave.value.isNotEmpty() }
        val codes = vault.recoveryCodesToSave.value

        onMain {
            vault.viewModelScope.cancel()
            vault = VaultViewModel(app)
        }
        unlock()

        assertEquals(codes, vault.recoveryCodesToSave.value)
    }

    @Test
    fun aRegenerationFinishesAlthoughTheVaultIsLocked() {
        connectToTheEnd()

        onMain {
            auth.regenerateRecoveryCodes(PASSWORD, { vault.showNewRecoveryCodes(); events.add("stored") })
            vault.lock()
        }
        until("the regeneration ends") { !auth.codesRegeneration.value.running }

        assertEquals("stored", events.last())
        assertTrue(vault.recoveryCodesToSave.value.isEmpty())
        unlock()
        assertEquals(RecoveryCodes.COUNT, vault.recoveryCodesToSave.value.size)
    }

    @Test
    fun aRefusedRegenerationKeepsNoCodes() {
        connectToTheEnd()
        refuseRegeneration = true

        onMain { auth.regenerateRecoveryCodes(PASSWORD) { events.add("stored") } }
        until("the regeneration ends") { !auth.codesRegeneration.value.running }

        assertFalse("stored" in events)
        assertEquals("Incorrect password", auth.codesRegeneration.value.error)
        onMain { vault.lock() }
        unlock()
        assertTrue(vault.recoveryCodesToSave.value.isEmpty())
    }

    /** As when the screen was left and opened again: the later answer could be for the codes the server replaced first. */
    @Test
    fun aSecondRegenerationWaitsForTheFirst() {
        connectToTheEnd()

        onMain { repeat(2) { auth.regenerateRecoveryCodes(PASSWORD) { events.add("stored") } } }
        until("the regeneration ends") { !auth.codesRegeneration.value.running }

        assertEquals(1, events.count { it == "stored" })
        assertEquals(1, requests.count { it == "/api/recovery/codes/regenerate" })
    }

    @Test
    fun newCodesAreShownEvenIfTheEntriesCannotBeRead() = runBlocking {
        val codes = listOf("ABCDEFGHJK", "LMNPQRSTUV")
        UnsavedRecoveryCodes(db).store(codes, session.begin().key!!)
        for (entry in db.vaultEntryDao().getAllIncludingDeleted()) {
            db.vaultEntryDao().upsert(entry.copy(encryptedPayload = ByteArray(40)))
        }

        vault.reloadAfterKeyChange()

        assertEquals("Vault key mismatch: 2 of 2 entries could not be decrypted.", vault.error.value)
        assertEquals(codes, vault.recoveryCodesToSave.value)
    }

    /** The screen can be left and opened again meanwhile. The server completes a recovery only once. */
    @Test
    fun aSecondRecoveryWaitsForTheFirst() = runBlocking {
        answer.countDown()
        val envelope = RecoveryEnvelope.build(Argon2.hash(PASSWORD, salt), accountKey)

        auth.viewModelScope.finish {
            repeat(2) { auth.completeRecovery(url, EMAIL, PASSWORD, "s", envelope, "d", null, ::adopted) }
        }

        assertEquals(1, requests.count { it == "/api/recovery/session/s/complete" })
        assertEquals(ConnectionState.Connected, auth.connectionState.value)
        assertNull(auth.error.value)
    }

    @Test
    fun aLockedVaultIsNotRecovered() {
        onMain { vault.lock() }

        recover()

        assertEquals("Vault is locked. Unlock it first.", auth.error.value)
        assertTrue("was $requests", requests.isEmpty())
    }

    /** Otherwise the second window would go on with the tokens of the account that the app has left. */
    @Test
    fun aSignInInOneWindowCountsInAnother() {
        lateinit var otherWindow: AuthViewModel
        onMain { otherWindow = AuthViewModel(app) }

        connectToTheEnd()

        assertEquals("r", otherWindow.apiClient.refreshToken)
        assertEquals(auth.apiClient.baseUrl, otherWindow.apiClient.baseUrl)
        onMain { otherWindow.viewModelScope.cancel() }
    }

    @Test
    fun aDisconnectShowsThatItIsUnderWay() {
        connectToTheEnd()
        holdLogout = true

        onMain { repeat(2) { auth.disconnect() } }
        until("the server is told") { "/api/auth/logout" in requests }
        assertTrue(auth.disconnecting.value)
        assertEquals(ConnectionState.Connected, auth.connectionState.value)
        logoutAnswer.countDown()
        until("the disconnect ends") { !auth.disconnecting.value }

        assertEquals(ConnectionState.Disconnected, auth.connectionState.value)
        assertEquals(1, requests.count { it == "/api/auth/logout" })
    }

    /** It may have stopped a sync of the account that the app stays with. */
    @Test
    fun aRefusedSignInIsFollowedByASync() {
        connectToTheEnd()
        assertFalse(synced())

        finishPasskeySignIn("wrong")

        until("the sync starts") { synced() }
    }

    @Test
    fun aRefusedRecoveryIsFollowedByASync() {
        connectToTheEnd()
        refuseAccount = true

        recover()

        until("the sync starts") { synced() }
    }

    @Test
    fun aRefusedRegistrationIsFollowedByASync() = runBlocking {
        connectToTheEnd()
        refuseAccount = true

        assertTrue(runCatching { auth.register(url, EMAIL, PASSWORD, null, ::adopted) }.isFailure)

        until("the sync starts") { synced() }
    }

    private fun synced() = requests.any { it.startsWith("/api/vault") }

    @Test
    fun aWrongPasswordKeepsAnEarlierConnection() = runBlocking {
        connectToTheEnd()

        finishPasskeySignIn("wrong")

        assertEquals("Incorrect password", auth.error.value)
        assertEquals(ConnectionState.Connected, auth.connectionState.value)
        assertEquals(listOf("complete"), events)
        assertEquals("r", auth.apiClient.refreshToken)
    }

    @Test
    fun aPasskeySignInWithThePhonesOwnKeyUnlocksTheVault() = runBlocking {
        connectToTheEnd()
        onMain { vault.lock() }

        passkeyLogin()
        until("the sign-in ends") { "complete" in events }

        assertEquals(listOf("adopted", "success", "complete"), events)
        assertEquals(ConnectionState.Connected, auth.connectionState.value)
        assertTrue(vault.isUnlocked.value)
        assertEquals(2, vault.entries.value.size)
        assertEquals(2, entriesOpenedWith(PASSWORD))
    }

    @Test
    fun aPasskeySignInWithAnotherKeyAsksForThePassword() = runBlocking {
        answer.countDown()

        passkeyLogin()
        until("the sign-in ends") { "complete" in events }

        assertEquals(listOf("password", "complete"), events)
        assertEquals(ConnectionState.Disconnected, auth.connectionState.value)
        assertFalse(auth.authService.isConnected())
        assertEquals(2, entriesOpenedWith(LOCAL_PASSWORD))
    }

    /** Its session was ended on the server, so the same passkey sign-in can't be tried again. */
    @Test
    fun aSignInWithAKeyThatDoesNotFitIsOver() = runBlocking {
        answer.countDown()
        onMain { vault.lock() }

        finishPasskeySignIn(PASSWORD)

        assertEquals(listOf("over", "complete"), events)
        assertEquals(COULD_BE_LOST, auth.error.value)
        assertEquals("r", revokedRefreshToken)
        assertFalse(vault.isUnlocked.value)
        assertEquals(2, entriesOpenedWith(LOCAL_PASSWORD))
    }

    /** Still connected, so the unlock screen goes on offering the passkey. */
    @Test
    fun aPasskeySignInWithAKeyThatDoesNotFitKeepsAnEarlierConnection() = runBlocking {
        connectToTheEnd()
        onMain { vault.lock() }

        finishPasskeySignIn(PASSWORD, vaultKey = KeyDerivation.generateVaultKey())

        assertEquals(listOf("over", "complete"), events)
        assertEquals(COULD_BE_LOST, auth.error.value)
        assertEquals(ConnectionState.Connected, auth.connectionState.value)
        assertTrue(auth.authService.isConnected())
        assertFalse(vault.isUnlocked.value)
        assertEquals(2, entriesOpenedWith(PASSWORD))
    }

    private fun passkeyLogin() {
        events.clear()
        onMain {
            auth.passkeyLogin(
                url, EMAIL, "c", "{}", null, ::adopted,
                onSuccess = { events.add("success") },
                onNeedPassword = { events.add("password") },
                onComplete = { events.add("complete") },
            )
        }
    }

    private fun unlock() {
        val done = CountDownLatch(1)
        onMain { vault.unlock(PASSWORD, onSuccess = {}, onComplete = { done.countDown() }) }
        assertTrue(done.await(60, TimeUnit.SECONDS))
        assertTrue("error: ${vault.error.value}", vault.isUnlocked.value)
    }

    private fun recover() {
        answer.countDown()
        val envelope = RecoveryEnvelope.build(runBlocking { Argon2.hash(PASSWORD, salt) }, accountKey)
        onMain { auth.completeRecovery(url, EMAIL, PASSWORD, "s", envelope, "d", null, ::adopted) }
    }

    private fun connect() = onMain {
        auth.connect(url, EMAIL, PASSWORD, ::adopted, { events.add("success") }, { events.add("complete") })
    }

    private fun connectToTheEnd() {
        connect()
        answer.countDown()
        until("the connect ends") { "complete" in events }
    }

    private fun lockThenAnswer() {
        assertTrue(reached.await(30, TimeUnit.SECONDS))
        onMain { vault.lock() }
        answer.countDown()
        until("the connect ends") { "complete" in events }
    }

    private fun lockDuringUpload() {
        assertTrue(uploading.await(30, TimeUnit.SECONDS))
        onMain { vault.lock() }
        uploadAnswer.countDown()
        until("the sign-in ends") { "complete" in events }
    }

    private suspend fun assertConnectedAndLocked() {
        assertNull(auth.error.value)
        assertEquals(ConnectionState.Connected, auth.connectionState.value)
        assertTrue(auth.authService.isConnected())
        assertFalse(vault.isUnlocked.value)
        assertTrue(vault.entries.value.isEmpty())
        assertEquals(2, entriesOpenedWith(PASSWORD))
    }

    private fun finishPasskeySignIn(password: String, vaultKey: ByteArray = accountKey) {
        startFinishingPasskeySignIn(password, vaultKey)
        until("the sign-in ends") { "complete" in events }
    }

    /** @param vaultKey what the server's password envelope holds. */
    private fun startFinishingPasskeySignIn(password: String, vaultKey: ByteArray = accountKey) {
        events.clear()
        val signIn = LoginCompleteResponse.fromJson(loginResponse(vaultKey = vaultKey))
        onMain {
            auth.passkeyUnlockWithPassword(
                url, EMAIL, password, signIn, ::adopted,
                onSuccess = { events.add("success") },
                onSignInOver = { events.add("over") },
                onComplete = { events.add("complete") },
            )
        }
    }

    private suspend fun adopted() {
        vault.reloadAfterKeyChange()
        events.add("adopted")
    }

    /** How many entries unlocking with [password] shows; null if it is refused. */
    private suspend fun entriesOpenedWith(password: String): Int? =
        repository.unlockVault(password)?.let { repository.getAllEntries(it).size }

    private fun held(body: JSONObject): MockResponse {
        reached.countDown()
        answer.await(30, TimeUnit.SECONDS)
        return ok(body)
    }

    /** With a [devicePublicKey], the passkey alone gives the account's key. */
    private fun loginResponse(devicePublicKey: String? = null, vaultKey: ByteArray = accountKey): JSONObject {
        val envelopes = JSONObject().put("password", json(passwordEnvelope(PASSWORD, salt, vaultKey)))
        devicePublicKey?.let { envelopes.put("device", json(deviceEnvelope(accountKey, it))) }
        return tokens()
            .put("device", JSONObject().put("deviceId", "d").put("status", "approved"))
            .put("envelopes", envelopes)
    }

    private fun tokens() = JSONObject().put("userId", "u").put("accessToken", "a").put("refreshToken", "r")

    private fun until(what: String, condition: () -> Boolean) =
        ViewModelTests.until(what, { auth.error.value }, condition)

    private companion object {
        const val EMAIL = "a@example.com"
        const val PASSWORD = "Account-Passw0rd"
        const val LOCAL_PASSWORD = "Local-Passw0rd"
    }
}
