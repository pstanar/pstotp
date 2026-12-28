package io.github.pstanar.pstotp.core.crypto

import io.github.pstanar.pstotp.core.model.api.Envelope
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class RecoveryCodesTest {

    // Stand-in for Argon2 (a native library the JVM unit tests cannot load): salted SHA-256.
    private val fakeHash: (String, ByteArray) -> ByteArray = { code, salt ->
        MessageDigest.getInstance("SHA-256").digest(salt + code.toByteArray())
    }

    private val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

    @Test
    fun `a set has the fixed number of distinct codes of the fixed length and alphabet`() = runBlocking {
        val set = RecoveryCodes.generate(fakeHash)

        assertEquals(RecoveryCodes.COUNT, set.codes.size)
        assertEquals(RecoveryCodes.COUNT, set.codes.toSet().size)
        assertTrue(set.codes.all { it.length == RecoveryCodes.LENGTH && it.all { c -> c in alphabet } })
    }

    @Test
    fun `the dto carries the envelope and one hash per code under the set's own salt`() = runBlocking {
        val set = RecoveryCodes.generate(fakeHash)
        val envelope = Envelope("ciphertext", "nonce", 1)

        val dto = set.toDto(envelope)

        assertEquals("ciphertext", dto.recoveryEnvelopeCiphertext)
        assertEquals("nonce", dto.recoveryEnvelopeNonce)
        assertEquals(1, dto.recoveryEnvelopeVersion)
        assertEquals(RecoveryCodes.COUNT, dto.recoveryCodeHashes.size)
        val salt = Base64.getDecoder().decode(dto.recoveryCodeSalt)
        val expected = Base64.getEncoder().encodeToString(fakeHash(set.codes[3], salt))
        assertEquals(expected, dto.recoveryCodeHashes[3])
    }

    @Test
    fun `every set gets a fresh salt`() = runBlocking {
        val a = RecoveryCodes.generate(fakeHash).toDto(Envelope("c", "n"))
        val b = RecoveryCodes.generate(fakeHash).toDto(Envelope("c", "n"))

        assertNotEquals(a.recoveryCodeSalt, b.recoveryCodeSalt)
        assertEquals(16, Base64.getDecoder().decode(a.recoveryCodeSalt).size)
    }
}
