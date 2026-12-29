package io.github.pstanar.pstotp.core.crypto

import io.github.pstanar.pstotp.core.model.api.DeviceChallenge
import io.github.pstanar.pstotp.core.model.api.DeviceProof
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyPair
import java.util.Base64

/** The proof that a device holds its private key, checked with the vectors of the server and the web client. */
class DeviceProofTest {

    private val vectors = JSONObject(
        checkNotNull(javaClass.classLoader?.getResourceAsStream("device-identity-vectors.json")) { "vectors missing" }
            .bufferedReader().readText(),
    ).getJSONArray("proofs").let { a -> (0 until a.length()).map(a::getJSONObject) }

    private fun decode(text: String) = Base64.getDecoder().decode(text)

    private fun keyPair(v: JSONObject, side: String) = KeyPair(
        Ecdh.importPublicKey(decode(v.getString("${side}Public"))),
        Ecdh.importPrivateKey(decode(v.getString("${side}Private"))),
    )

    @Test
    fun `matches the shared vectors`() {
        assertEquals(4, vectors.size)
        for (v in vectors) {
            val challenge = DeviceChallenge(1, v.getString("serverPublic"))
            val proof = DeviceProofs.compute(keyPair(v, "device"), challenge, v.getString("purpose"), v.getString("sessionId"))
            assertEquals(v.getString("purpose"), DeviceProof(1, v.getString("proof")), proof)
        }
    }

    @Test
    fun `refuses a challenge of another version`() {
        val v = vectors.first()
        val error = assertThrows(IllegalStateException::class.java) {
            DeviceProofs.compute(keyPair(v, "device"), DeviceChallenge(2, v.getString("serverPublic")), DeviceProofs.LOGIN, v.getString("sessionId"))
        }
        assertEquals("This server needs a newer version of the app.", error.message)
    }

    @Test
    fun `reads the challenge and writes the proof`() {
        assertEquals(DeviceChallenge(1, "AAEC"), DeviceChallenge.fromJson(JSONObject("""{"version":1,"publicKey":"AAEC"}""")))
        val json = DeviceProof(1, "AAEC").toJson()
        assertEquals(1, json.getInt("version"))
        assertEquals("AAEC", json.getString("proof"))
    }
}
