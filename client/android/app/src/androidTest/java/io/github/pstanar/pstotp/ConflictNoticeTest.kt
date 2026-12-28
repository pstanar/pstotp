package io.github.pstanar.pstotp

import androidx.lifecycle.viewModelScope
import io.github.pstanar.pstotp.FakeVaultServer.Stored
import io.github.pstanar.pstotp.ViewModelTests.app
import io.github.pstanar.pstotp.ViewModelTests.clean
import io.github.pstanar.pstotp.ViewModelTests.onMain
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.ui.AppApiClient
import io.github.pstanar.pstotp.ui.AuthViewModel
import io.github.pstanar.pstotp.ui.SyncState
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** The user is told which accounts a sync added because of a conflict. */
class ConflictNoticeTest {

    private val fake = FakeVaultServer()
    private val server = MockWebServer()
    private val repository = VaultRepository(AppDatabase.getInstance(app))
    private lateinit var auth: AuthViewModel

    @Before
    fun setUp() {
        clean()
        server.dispatcher = fake
        server.start()
        onMain { auth = AuthViewModel(app) }
        AppApiClient.get(app).apply {
            baseUrl = "http://127.0.0.1:${server.port}/api"
            setTokens(fake.first.name, "refresh")
        }
    }

    @After
    fun tearDown() {
        onMain { auth.viewModelScope.cancel() }
        server.close()
        clean()
    }

    private suspend fun open(): ByteArray {
        val key = repository.setupPassword("Local-Passw0rd")
        VaultSession.shared.begin().use { assertTrue(VaultSession.shared.open(it, key)) }
        repository.setSetting(SettingsKeys.MODE, SettingsKeys.MODE_CONNECTED)
        return key
    }

    /** Adds an account that the server has another version of. */
    private suspend fun addWithConflict(key: ByteArray, issuer: String): String {
        val id = repository.addEntry(key, VaultEntryPlaintext(issuer, "me", "JBSWY3DPEHPK3PXP")).id
        fake.first.vault[id] = Stored(FakeAuthServer.base64(ByteArray(60)), 5)
        return id
    }

    @Test
    fun anExpiredSessionIsShownAlongWithTheNames() = runBlocking {
        val id = addWithConflict(open(), "Bank")
        fake.other = { MockResponse.Builder().code(401).build() }
        fake.beforeAnswer = {
            if (it.method == "PUT" && !it.target.endsWith(id)) fake.refused[it.target.substringAfterLast('/')] = 401
        }

        assertTrue(auth.syncAndWait())

        assertEquals(1, auth.conflictCopies.value.size)
        assertEquals(SyncState.Error("Session expired — please reconnect"), auth.syncState.value)
    }

    @Test
    fun theNamesStayUntilTheUserHasSeenThem() = runBlocking {
        val key = open()
        for (issuer in listOf("Bank", "Mail")) {
            addWithConflict(key, issuer)
            assertTrue(auth.syncAndWait())
        }
        assertTrue(auth.syncAndWait())

        assertEquals(listOf("Bank (conflict) – me", "Mail (conflict) – me"), auth.conflictCopies.value)
        onMain { auth.confirmConflictCopiesSeen() }
        assertEquals(emptyList<String>(), auth.conflictCopies.value)
    }
}
