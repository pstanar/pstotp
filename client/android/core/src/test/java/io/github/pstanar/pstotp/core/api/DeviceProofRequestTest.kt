package io.github.pstanar.pstotp.core.api

import io.github.pstanar.pstotp.core.model.api.DeviceDto
import io.github.pstanar.pstotp.core.model.api.DeviceProof
import io.github.pstanar.pstotp.core.model.api.Envelope
import io.github.pstanar.pstotp.core.model.api.RecoveryDto
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.util.concurrent.atomic.AtomicReference

/** The requests that finish a sign-in or a recovery carry the device's proof, if there is one. */
class DeviceProofRequestTest {

    private val requests: List<Pair<String, suspend (ApiClient, DeviceProof?) -> Unit>> = listOf(
        "login" to { client, proof -> AuthApi(client).completeLogin("s", "p", proof) },
        "passkey" to { client, proof ->
            WebAuthnApi(client).completeAssertionForLogin("c", "{}", DeviceDto.android("k"), proof)
        },
        "recovery" to { client, proof ->
            RecoveryApi(client).completeRecovery("s", "d", Envelope("c", "n"), RecoveryDto("c", "n", recoveryCodeHashes = emptyList()), proof)
        },
    )

    private fun sent(proof: DeviceProof?, request: suspend (ApiClient, DeviceProof?) -> Unit): JSONObject {
        val body = AtomicReference<String>()
        val answer = """{"userId":"u","device":{"deviceId":"d","status":"approved"}}"""
        runBlocking { request(clientOfServerAnswering(200, answer, onRequest = body::set), proof) }
        return JSONObject(body.get())
    }

    @Test
    fun `the proof is sent`() {
        for ((name, request) in requests) {
            val proof = sent(DeviceProof(1, "AAEC"), request).optJSONObject("deviceProof")
            assertEquals(name, "AAEC", proof?.getString("proof"))
            assertEquals(name, 1, proof?.getInt("version"))
        }
    }

    @Test
    fun `without a proof the field is left out`() {
        for ((name, request) in requests) assertFalse(name, sent(null, request).has("deviceProof"))
    }
}
