package io.github.pstanar.pstotp.core.model.api

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ApiTypesTest {

    @Test
    fun `KdfConfig default factory uses standard parameters`() {
        val config = KdfConfig.default("c2FsdA==")
        assertEquals("argon2id", config.algorithm)
        assertEquals(64, config.memoryMb)
        assertEquals(3, config.iterations)
        assertEquals(4, config.parallelism)
        assertEquals("c2FsdA==", config.salt)
    }

    @Test
    fun `DeviceDto android factory sets correct values`() {
        val device = DeviceDto.android("pubkey_b64")
        assertEquals("PsTotp on Android", device.deviceName)
        assertEquals("android", device.platform)
        assertEquals("android", device.clientType)
        assertEquals("pubkey_b64", device.devicePublicKey)
    }

    @Test
    fun `Envelope default version is 1`() {
        val envelope = Envelope("ct", "nc")
        assertEquals(1, envelope.version)
    }

    @Test
    fun `RecoveryDto default version is 1`() {
        val dto = RecoveryDto("ct", "nc", recoveryCodeHashes = listOf("h1"))
        assertEquals(1, dto.recoveryEnvelopeVersion)
    }

    /** Servers older than the device proofs send no challenge. */
    @Test
    fun `the device challenge is optional`() {
        val login = JSONObject("""{"loginSessionId":"s","challenge":{"nonce":"n","kdf":{"algorithm":"argon2id","memoryMb":64,"iterations":3,"parallelism":4,"salt":"s"}}}""")
        val passkey = JSONObject("""{"ceremonyId":"c","publicKeyOptions":{}}""")
        val recovery = JSONObject("""{"status":"ready"}""")
        assertNull(LoginChallengeResponse.fromJson(login).deviceChallenge)
        assertNull(WebAuthnBeginResponse.fromJson(passkey).deviceChallenge)
        assertNull(RecoveryMaterialResponse.fromJson(recovery).deviceChallenge)

        for (json in listOf(login, passkey, recovery)) {
            json.put("deviceChallenge", JSONObject().put("version", 1).put("publicKey", "AAEC"))
        }
        val expected = DeviceChallenge(1, "AAEC")
        assertEquals(expected, LoginChallengeResponse.fromJson(login).deviceChallenge)
        assertEquals(expected, WebAuthnBeginResponse.fromJson(passkey).deviceChallenge)
        assertEquals(expected, RecoveryMaterialResponse.fromJson(recovery).deviceChallenge)
    }
}
