package io.github.pstanar.pstotp

import io.github.pstanar.pstotp.core.crypto.Argon2
import io.github.pstanar.pstotp.core.crypto.Ecdh
import io.github.pstanar.pstotp.core.crypto.EnvelopeHelper
import io.github.pstanar.pstotp.core.crypto.GuidBytes
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.model.api.Envelope
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.runBlocking
import mockwebserver3.MockResponse
import org.json.JSONObject

/** What the tests' fake servers answer with when signing in. Each test has its own routes. */
internal object FakeAuthServer {

    /** Why a sign-in on a locked phone is refused if the account's key doesn't open all the accounts there. */
    const val COULD_BE_LOST = "This account's key does not open all the accounts on this phone. Nothing was changed. " +
        "Unlock with this phone's password first, then connect in Settings."

    const val SESSION_ID = "0f8fad5b-d9cb-469f-a165-70867728950e"

    private val challengeKey = Ecdh.generateKeyPair()

    fun deviceChallenge(): JSONObject = JSONObject().put("version", 1).put("publicKey", challengePublicKey())

    private fun challengePublicKey() = base64(Ecdh.exportPublicKey(challengeKey.public))

    /** Whether [request] proves the key of the device that signs in, for [SESSION_ID] and [purpose]. */
    fun provesDevice(request: JSONObject, purpose: String, devicePublicKey: String): Boolean {
        val decoder = Base64.getDecoder()
        val devicePublic = decoder.decode(devicePublicKey)
        val key = Ecdh.deriveKey(challengeKey.private, Ecdh.importPublicKey(devicePublic), "device-proof-v1")
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }
        mac.update(purpose.toByteArray() + 0 + GuidBytes.guidToBytes(SESSION_ID))
        mac.update(decoder.decode(challengePublicKey()) + devicePublic)
        val proof = request.optJSONObject("deviceProof") ?: return false
        return proof.getInt("version") == 1 && mac.doFinal().contentEquals(decoder.decode(proof.getString("proof")))
    }

    fun challenge(salt: ByteArray, withDeviceChallenge: Boolean = true): JSONObject = JSONObject()
        .put("loginSessionId", SESSION_ID)
        .also { if (withDeviceChallenge) it.put("deviceChallenge", deviceChallenge()) }
        .put("challenge", JSONObject()
            .put("nonce", base64(ByteArray(32)))
            .put("kdf", JSONObject().put("algorithm", "argon2id").put("memoryMb", 64).put("iterations", 3)
                .put("parallelism", 4).put("salt", base64(salt))))

    fun passwordEnvelope(password: String, salt: ByteArray, vaultKey: ByteArray): Envelope {
        val authKey = runBlocking { Argon2.hash(password, salt) }
        return EnvelopeHelper.encrypt(KeyDerivation.deriveEnvelopeKey(authKey), vaultKey)
    }

    /** [vaultKey] sealed to a device's public key, which anyone who knows that key can do. */
    fun deviceEnvelope(vaultKey: ByteArray, devicePublicKey: String): Envelope {
        val sealed = Ecdh.packDeviceEnvelope(vaultKey, Ecdh.importPublicKey(Base64.getDecoder().decode(devicePublicKey)))
        return Envelope(sealed.ciphertext, sealed.nonce)
    }

    fun json(envelope: Envelope): JSONObject =
        JSONObject().put("ciphertext", envelope.ciphertext).put("nonce", envelope.nonce).put("version", 1)

    fun base64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    fun ok(body: JSONObject): MockResponse =
        MockResponse.Builder().code(200).addHeader("Content-Type", "application/json").body(body.toString()).build()
}
