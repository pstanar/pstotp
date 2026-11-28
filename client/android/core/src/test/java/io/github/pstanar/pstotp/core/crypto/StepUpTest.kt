package io.github.pstanar.pstotp.core.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.Base64

class StepUpTest {

    private val sessionId = "0b1f6c3e-8d2a-4c8e-9b7a-1e2d3c4b5a69"
    private val nonce = ByteArray(16) { (it + 40).toByte() }
    private val nonceBase64 = Base64.getEncoder().encodeToString(nonce)
    private val authKey = ByteArray(32) { (it * 3).toByte() }

    // --- StepUpProof ---

    @Test
    fun `the proof carries the session id and the HMAC of the nonce and session under the verifier`() {
        val json = StepUpProof.build(authKey, nonceBase64, sessionId)

        assertEquals(sessionId, json.getString("loginSessionId"))
        val expected = ClientProof.compute(KeyDerivation.deriveVerifier(authKey), nonce, sessionId)
        assertArrayEquals(expected, Base64.getDecoder().decode(json.getString("clientProof")))
    }

    @Test
    fun `a different password key gives a different proof`() {
        val other = ByteArray(32) { 0x55 }

        val proof = StepUpProof.build(authKey, nonceBase64, sessionId).getString("clientProof")
        val otherProof = StepUpProof.build(other, nonceBase64, sessionId).getString("clientProof")

        assertNotEquals(proof, otherProof)
    }

    @Test
    fun `a malformed nonce is rejected rather than silently proved`() {
        assertThrows(IllegalArgumentException::class.java) { StepUpProof.build(authKey, "not base64!!", sessionId) }
    }

    // --- RecoveryEnvelope ---

    @Test
    fun `the recovery envelope opens with the key recovery derives from the password`() {
        val vaultKey = ByteArray(32) { (it + 1).toByte() }

        val envelope = RecoveryEnvelope.build(authKey, vaultKey)

        val opened = EnvelopeHelper.decrypt(KeyDerivation.deriveRecoveryUnlockKey(authKey), envelope)
        assertArrayEquals(vaultKey, opened)
    }

    @Test
    fun `the recovery envelope cannot be opened with another password's key`() {
        val envelope = RecoveryEnvelope.build(authKey, ByteArray(32) { 1 })
        val otherKey = KeyDerivation.deriveRecoveryUnlockKey(ByteArray(32) { 0x55 })

        assertThrows(Exception::class.java) { EnvelopeHelper.decrypt(otherKey, envelope) }
    }

    @Test
    fun `the recovery envelope is not the password envelope`() {
        // The two are wrapped under different derived keys: opening one with the other's key must fail, so a
        // password change that rotated only one of them would be caught by recovery.
        val vaultKey = ByteArray(32) { 7 }
        val recovery = RecoveryEnvelope.build(authKey, vaultKey)

        val opensWithPasswordKey = runCatching {
            EnvelopeHelper.decrypt(KeyDerivation.deriveEnvelopeKey(authKey), recovery)
        }.isSuccess

        assertFalse(opensWithPasswordKey)
    }
}
