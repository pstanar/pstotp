package io.github.pstanar.pstotp.core.crypto

import com.lambdapioneer.argon2kt.Argon2Kt
import com.lambdapioneer.argon2kt.Argon2Mode

/**
 * Argon2id KDF wrapper with pinned parameters matching the web client.
 *
 * Parameters are non-configurable to ensure interop:
 * - Memory: 64 MB
 * - Iterations: 3
 * - Parallelism: 4
 * - Output: 32 bytes
 */
object Argon2 {
    /** The pinned parameters (public so that checks against them need no native library). */
    const val DEFAULT_MEMORY_MB = 64
    const val DEFAULT_ITERATIONS = 3
    const val DEFAULT_PARALLELISM = 4

    private const val MEMORY_KB = DEFAULT_MEMORY_MB * 1024
    private const val HASH_LENGTH = 32

    /**
     * Hash a password with Argon2id.
     *
     * @param password The password string
     * @param salt 16-byte salt
     * @return 32-byte hash
     */
    fun hash(password: String, salt: ByteArray): ByteArray {
        val argon2 = Argon2Kt()
        val result = argon2.hash(
            mode = Argon2Mode.ARGON2_ID,
            password = password.toByteArray(Charsets.UTF_8),
            salt = salt,
            tCostInIterations = DEFAULT_ITERATIONS,
            mCostInKibibyte = MEMORY_KB,
            parallelism = DEFAULT_PARALLELISM,
            hashLengthInBytes = HASH_LENGTH,
        )
        return result.rawHashAsByteArray()
    }

    /**
     * Hash a password with Argon2id using server-provided KDF parameters.
     * Enforces the range in [KdfBounds]: the floor against a compromised server or MITM
     * downgrading the cost on unauthenticated challenge endpoints, the ceiling against one exhausting the device.
     */
    fun hash(password: String, salt: ByteArray, memoryMb: Int, iterations: Int, parallelism: Int): ByteArray {
        KdfBounds.violation(memoryMb, iterations, parallelism)?.let { throw IllegalArgumentException(it) }

        val argon2 = Argon2Kt()
        val result = argon2.hash(
            mode = Argon2Mode.ARGON2_ID,
            password = password.toByteArray(Charsets.UTF_8),
            salt = salt,
            tCostInIterations = iterations,
            mCostInKibibyte = memoryMb * 1024,
            parallelism = parallelism,
            hashLengthInBytes = HASH_LENGTH,
        )
        return result.rawHashAsByteArray()
    }

    /**
     * Hash a recovery code with Argon2id (same parameters).
     * Used for recovery code verification.
     */
    fun hashRecoveryCode(code: String, salt: ByteArray): ByteArray {
        return hash(code, salt)
    }

    /**
     * Verify a recovery code against a stored hash.
     */
    fun verifyRecoveryCode(code: String, salt: ByteArray, expectedHash: ByteArray): Boolean {
        val computed = hashRecoveryCode(code, salt)
        return java.security.MessageDigest.isEqual(computed, expectedHash)
    }
}
