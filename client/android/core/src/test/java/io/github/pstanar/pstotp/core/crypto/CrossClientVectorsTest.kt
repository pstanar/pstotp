package io.github.pstanar.pstotp.core.crypto

import io.github.pstanar.pstotp.core.model.ExternalImports
import io.github.pstanar.pstotp.core.model.api.Envelope
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.util.Base64

/**
 * Checks this client against the vectors the iOS client is tested with (crypto-vectors.json, generated from the
 * web client's algorithms), so the clients cannot drift apart on the wire formats: a vault written by one has to
 * open on the others.
 *
 * The Argon2id vectors are not run here (the native library cannot be loaded on the JVM), so the key-derivation
 * check starts from the Argon2 output.
 */
class CrossClientVectorsTest {

    private val vectors = JSONObject(
        checkNotNull(javaClass.classLoader?.getResourceAsStream("crypto-vectors.json")) { "vectors missing" }
            .bufferedReader().use { it.readText() },
    )

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }

    @Test
    fun `hkdf matches`() {
        for (v in vectors.getJSONArray("hkdf").objects()) {
            assertEquals(
                v.getString("okmHex"),
                Hkdf.derive(hex(v.getString("ikmHex")), v.getString("info"), v.getInt("length")).toHex(),
            )
        }
    }

    @Test
    fun `hmac sha256 matches`() {
        for (v in vectors.getJSONArray("hmacSha256").objects()) {
            assertEquals(
                v.getString("macHex"),
                Hkdf.hmacSha256(hex(v.getString("keyHex")), hex(v.getString("messageHex"))).toHex(),
            )
        }
    }

    @Test
    fun `sha256 matches`() {
        for (v in vectors.getJSONArray("sha256").objects()) {
            assertEquals(v.getString("digestHex"), Hash.sha256Hex(hex(v.getString("inputHex"))))
        }
    }

    @Test
    fun `base32 matches both ways`() {
        for (v in vectors.getJSONArray("base32").objects()) {
            val bytes = hex(v.getString("inputHex"))
            assertEquals(v.getString("encoded"), Base32.encode(bytes))
            assertArrayEquals(bytes, Base32.decode(v.getString("encoded")))
        }
    }

    @Test
    fun `totp codes match`() {
        for (v in vectors.getJSONArray("totp").objects()) {
            assertEquals(
                "$v",
                v.getString("code"),
                TotpGenerator.generate(
                    v.getString("secretBase32"), v.getString("algorithm"),
                    v.getInt("digits"), v.getInt("period"), v.getLong("timestamp"),
                ),
            )
        }
    }

    @Test
    fun `keys derived from the auth key match`() {
        val v = vectors.getJSONObject("keyDerivation")
        val authKey = hex(v.getString("authKeyHex"))
        assertEquals(v.getString("verifierHex"), KeyDerivation.deriveVerifier(authKey).toHex())
        assertEquals(v.getString("envelopeKeyHex"), KeyDerivation.deriveEnvelopeKey(authKey).toHex())
        // The recovery unlock key is derived from the recovery seed; the vector reuses the auth key as the seed.
        assertEquals(v.getString("recoveryUnlockKeyHex"), KeyDerivation.deriveRecoveryUnlockKey(authKey).toHex())
    }

    @Test
    fun `guid bytes and the client proof match`() {
        val v = vectors.getJSONObject("clientProof")
        assertEquals(v.getString("guidBytesHex"), GuidBytes.guidToBytes(v.getString("loginSessionId")).toHex())
        assertEquals(
            v.getString("proofHex"),
            ClientProof.compute(hex(v.getString("verifierHex")), hex(v.getString("nonceHex")), v.getString("loginSessionId")).toHex(),
        )
    }

    @Test
    fun `an envelope from another client opens and ours has the same shape`() {
        val v = vectors.getJSONObject("envelope")
        val key = hex(v.getString("keyHex"))
        val e = v.getJSONObject("envelope")
        val envelope = Envelope(ciphertext = e.getString("ciphertext"), nonce = e.getString("nonce"))
        assertEquals(v.getString("plaintextHex"), EnvelopeHelper.decrypt(key, envelope).toHex())

        val ours = EnvelopeHelper.encrypt(key, hex(v.getString("plaintextHex")))
        assertEquals(v.getString("plaintextHex"), EnvelopeHelper.decrypt(key, ours).toHex())
    }

    @Test
    fun `a vault entry from another client opens with its id as associated data`() {
        val v = vectors.getJSONObject("vaultEntry")
        val payload = Base64.getDecoder().decode(v.getString("payloadBase64"))
        val plain = AesGcm.decrypt(hex(v.getString("vaultKeyHex")), payload, v.getString("id").toByteArray(Charsets.UTF_8))
        val expected = v.getJSONObject("plaintext")
        val actual = JSONObject(String(plain, Charsets.UTF_8))
        for (key in expected.keys()) assertEquals(key, expected.get(key), actual.get(key))
    }

    @Test
    fun `a google migration link yields the same secrets`() {
        val fixtures = vectors.getJSONObject("exportFixtures")
        val parsed = ExternalImports.tryParseGoogleAuthMigration(fixtures.getString("googleMigrationUri"))
        assertNotNull(parsed)
        val expected = fixtures.getJSONArray("entries").objects()
        assertEquals(expected.size, parsed!!.size)
        // The migration payload carries no period, so only what it does carry is compared.
        for ((want, got) in expected.zip(parsed)) {
            assertEquals(want.getString("secret"), got.secret)
            assertEquals(want.getString("algorithm"), got.algorithm)
            assertEquals(want.getInt("digits"), got.digits)
        }
    }
}
