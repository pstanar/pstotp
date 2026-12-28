package io.github.pstanar.pstotp.core.crypto

import io.github.pstanar.pstotp.core.model.api.Envelope
import io.github.pstanar.pstotp.core.model.api.RecoveryDto
import java.security.SecureRandom
import java.util.Base64

/**
 * A fresh set of recovery codes: the [codes] to show the user, and what the server stores instead of them
 * (their hashes, under a dedicated [salt] that is independent of the password's KDF salt).
 */
class RecoveryCodeSet internal constructor(
    val codes: List<String>,
    private val hashes: List<String>,
    private val salt: ByteArray,
) {
    /** The server's `RecoveryDto`: [envelope] (the vault key wrapped for recovery) plus the hashes of these codes. */
    fun toDto(envelope: Envelope) = RecoveryDto(
        recoveryEnvelopeCiphertext = envelope.ciphertext,
        recoveryEnvelopeNonce = envelope.nonce,
        recoveryEnvelopeVersion = envelope.version,
        recoveryCodeHashes = hashes,
        recoveryCodeSalt = Base64.getEncoder().encodeToString(salt),
    )
}

object RecoveryCodes {
    const val COUNT = 8
    const val LENGTH = 10
    private const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no I/O/0/1

    /**
     * Generates [COUNT] codes and hashes them under a fresh salt.
     *
     * @param hash how a code is hashed; Argon2id in production. Injectable because Argon2 is a native library that
     *   JVM unit tests cannot load.
     */
    suspend fun generate(hash: suspend (code: String, salt: ByteArray) -> ByteArray = Argon2::hashRecoveryCode): RecoveryCodeSet {
        val salt = KeyDerivation.generateSalt()
        val codes = (1..COUNT).map { generateCode() }
        val hashes = codes.map { Base64.getEncoder().encodeToString(hash(it, salt)) }
        return RecoveryCodeSet(codes, hashes, salt)
    }

    private fun generateCode(): String {
        val random = SecureRandom()
        return (1..LENGTH).map { ALPHABET[random.nextInt(ALPHABET.length)] }.joinToString("")
    }
}
