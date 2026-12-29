package io.github.pstanar.pstotp.core.sync

import io.github.pstanar.pstotp.core.crypto.Ecdh
import io.github.pstanar.pstotp.core.model.api.DeviceInfoDto
import io.github.pstanar.pstotp.core.model.api.Envelope
import io.github.pstanar.pstotp.core.sync.DeviceApproval.Result
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class DeviceApprovalTest {

    private val keyPair = Ecdh.generateKeyPair()
    private val publicKey = Base64.getEncoder().encodeToString(Ecdh.exportPublicKey(keyPair.public))
    private val device = DeviceInfoDto("d", "Phone", "android", "pending", publicKey, "request", null, null)
    private val vaultKey = ByteArray(32) { 7 }

    private val sent = mutableListOf<Triple<String, String, Envelope>>()
    private var copy: ByteArray? = null

    private val approval = DeviceApproval(
        send = { deviceId, requestId, envelope -> sent += Triple(deviceId, requestId, envelope) },
        computeCode = { email, key ->
            assertEquals("me@example.com", email)
            assertEquals(publicKey, key)
            "7K3FQ2MX"
        },
    )

    private fun approve(code: String, device: DeviceInfoDto = this.device) =
        runBlocking { approval.approve(device, "me@example.com", code) { vaultKey.copyOf().also { copy = it } } }

    @Test
    fun `the right code sends the vault key to the device`() {
        assertEquals(Result.APPROVED, approve("7k3f-q2mx"))

        val (deviceId, requestId, envelope) = sent.single()
        assertEquals("d", deviceId)
        assertEquals("request", requestId)
        assertArrayEquals(vaultKey, Ecdh.unpackDeviceEnvelope(envelope.ciphertext, envelope.nonce, keyPair.private))
        assertArrayEquals("the copy is wiped", ByteArray(32), copy)
    }

    @Test
    fun `a wrong code sends nothing and leaves the vault key alone`() {
        assertEquals(Result.WRONG_CODE, approve("7K3F-Q2MY"))

        assertTrue(sent.isEmpty())
        assertEquals(null, copy)
    }

    @Test
    fun `a device whose name gives its code is refused`() {
        assertEquals(Result.CODE_IN_NAME, approve("7K3F-Q2MX", device.copy(deviceName = "Chrome (code 7K3F-Q2MX)")))

        assertTrue(sent.isEmpty())
        assertEquals(null, copy)
    }

    @Test
    fun `a locked vault sends nothing`() {
        val result = runBlocking { approval.approve(device, "me@example.com", "7K3FQ2MX") { null } }

        assertEquals(Result.LOCKED, result)
        assertTrue(sent.isEmpty())
    }

    @Test
    fun `a device without a key can't be approved`() {
        assertThrows(IllegalStateException::class.java) { approve("7K3FQ2MX", device.copy(devicePublicKey = null)) }
        assertTrue(sent.isEmpty())
    }
}
