package io.github.pstanar.pstotp

import androidx.lifecycle.viewModelScope
import io.github.pstanar.pstotp.FakeAuthServer.challenge
import io.github.pstanar.pstotp.FakeAuthServer.json
import io.github.pstanar.pstotp.FakeAuthServer.ok
import io.github.pstanar.pstotp.FakeAuthServer.passwordEnvelope
import io.github.pstanar.pstotp.ViewModelTests.app
import io.github.pstanar.pstotp.ViewModelTests.clean
import io.github.pstanar.pstotp.ViewModelTests.finish
import io.github.pstanar.pstotp.ViewModelTests.onMain
import io.github.pstanar.pstotp.core.crypto.ApprovalCode
import io.github.pstanar.pstotp.core.crypto.Ecdh
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.model.api.DeviceInfoDto
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.core.sync.DeviceApproval
import io.github.pstanar.pstotp.ui.AuthViewModel
import io.github.pstanar.pstotp.ui.ConnectionState
import io.github.pstanar.pstotp.ui.PendingApproval
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * What the app shows while the device waits for approval, and how it approves another one.
 *
 * Run on an emulator only: it uses the app's own database, tokens and device key.
 */
class PendingApprovalTest {

    @Volatile private var down = false
    @Volatile private var deviceStatus = "pending"
    @Volatile private var holdAnswer = false
    private val reached = CountDownLatch(1)
    private val answer = CountDownLatch(1)
    private val approvals = CopyOnWriteArrayList<JSONObject>()

    private val salt = KeyDerivation.generateSalt()
    private val accountKey = KeyDerivation.generateVaultKey()

    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when {
                down -> MockResponse.Builder().code(503).build()
                request.target == "/api/auth/login" -> {
                    if (holdAnswer) {
                        reached.countDown()
                        answer.await(30, TimeUnit.SECONDS)
                    }
                    ok(challenge(salt))
                }
                request.target == "/api/auth/login/complete" -> ok(loginResponse())
                request.target.endsWith("/approve") -> {
                    approvals += JSONObject(request.body!!.utf8())
                    ok(JSONObject())
                }
                else -> ok(JSONObject())
            }
        }
    }

    private lateinit var auth: AuthViewModel

    @Before
    fun setUp() = runBlocking {
        clean()
        server.start()
        VaultSession.shared.begin().use { assertTrue(VaultSession.shared.open(it, KeyDerivation.generateVaultKey())) }
        onMain { auth = AuthViewModel(app) }
    }

    @After
    fun tearDown() {
        answer.countDown()
        onMain { auth.viewModelScope.cancel() }
        server.close()
        clean()
    }

    @Test
    fun theCodeIsShownUntilTheNextAttempt() = runBlocking {
        connect()

        val key = SecureStore.get(app, SecureStore.ECDH_PUBLIC_KEY)!!
        assertEquals(PendingApproval(EMAIL, ApprovalCode.format(ApprovalCode.compute(EMAIL, key))), auth.pendingApproval.value)
        assertEquals(ConnectionState.Disconnected, auth.connectionState.value)
        assertNull(auth.error.value)

        down = true
        connect()

        assertNull(auth.pendingApproval.value)
        assertEquals(ConnectionState.Error, auth.connectionState.value)
    }

    @Test
    fun anEarlierSessionStaysConnected() = runBlocking {
        deviceStatus = "approved"
        connect()
        assertEquals(ConnectionState.Connected, auth.connectionState.value)
        deviceStatus = "pending"

        connect()

        assertEquals(EMAIL, auth.pendingApproval.value?.email)
        assertEquals(ConnectionState.Connected, auth.connectionState.value)
    }

    @Test
    fun aCodeThatArrivesAfterTheUserLeftIsNotShown() = runBlocking {
        holdAnswer = true
        auth.viewModelScope.finish {
            startConnect()
            Thread {
                reached.await(30, TimeUnit.SECONDS)
                onMain { auth.leaveSignIn() }
                answer.countDown()
            }.start()
        }

        assertNull(auth.pendingApproval.value)
        assertEquals(ConnectionState.Disconnected, auth.connectionState.value)
    }

    /** A server that could choose the email could look for a key of its own with the same code. */
    @Test
    fun theCodeIsCheckedWithTheEmailTypedHere() = runBlocking {
        deviceStatus = "approved"
        connect()
        val publicKey = Base64.getEncoder().encodeToString(Ecdh.exportPublicKey(Ecdh.generateKeyPair().public))
        val device = DeviceInfoDto("p", "Phone", "android", "pending", publicKey, "p", null, null)

        val forServersEmail = auth.approveDevice(device, ApprovalCode.compute(SERVERS_EMAIL, publicKey)) { accountKey.copyOf() }
        assertEquals(DeviceApproval.Result.WRONG_CODE, forServersEmail)
        assertTrue(approvals.isEmpty())

        val forTypedEmail = auth.approveDevice(device, ApprovalCode.compute(EMAIL, publicKey)) { accountKey.copyOf() }
        assertEquals(DeviceApproval.Result.APPROVED, forTypedEmail)
        assertEquals("code", approvals.single().getJSONObject("approvalAuth").getString("type"))
    }

    private fun startConnect() =
        auth.connect("http://127.0.0.1:${server.port}/api", EMAIL, PASSWORD, onAdopted = {}, onSuccess = {})

    private suspend fun connect() = auth.viewModelScope.finish { startConnect() }

    private fun loginResponse(): JSONObject = JSONObject()
        .put("userId", "u").put("email", SERVERS_EMAIL).put("approvalRequestId", "request")
        .put("accessToken", "a").put("refreshToken", "r")
        .put("device", JSONObject().put("deviceId", "d").put("status", deviceStatus))
        .put("envelopes", JSONObject().put("password", json(passwordEnvelope(PASSWORD, salt, accountKey))))

    private companion object {
        const val EMAIL = "me@example.com"
        const val SERVERS_EMAIL = "other@example.com"
        const val PASSWORD = "Account-Passw0rd"
    }
}
