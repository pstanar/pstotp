package io.github.pstanar.pstotp.core.crypto

import com.lambdapioneer.argon2kt.Argon2Kt
import com.lambdapioneer.argon2kt.Argon2Mode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Argon2id KDF wrapper with pinned parameters matching the web client.
 *
 * Parameters are non-configurable to ensure interop:
 * - Memory: 64 MB
 * - Iterations: 3
 * - Parallelism: 4
 * - Output: 32 bytes
 *
 * A hash takes up to seconds on a slow phone. So it suspends and runs in the background, whatever thread it is called on.
 */
object Argon2 {
    /** The pinned parameters (public so that checks against them need no native library). */
    const val DEFAULT_MEMORY_MB = 64
    const val DEFAULT_ITERATIONS = 3
    const val DEFAULT_PARALLELISM = 4

    private const val MEMORY_KB = DEFAULT_MEMORY_MB * 1024
    private const val HASH_LENGTH = 32

    /** One hash at a time: each needs 64 MB or more. */
    private val oneAtATime = Mutex()

    /**
     * Hash a password with Argon2id.
     *
     * @param password The password string
     * @param salt 16-byte salt
     * @return 32-byte hash
     */
    suspend fun hash(password: String, salt: ByteArray): ByteArray =
        hashInBackground(password, salt, MEMORY_KB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM)

    /**
     * Hash a password with Argon2id using server-provided KDF parameters.
     * Enforces the range in [KdfBounds]: the floor against a compromised server or MITM
     * downgrading the cost on unauthenticated challenge endpoints, the ceiling against one exhausting the device.
     */
    suspend fun hash(password: String, salt: ByteArray, memoryMb: Int, iterations: Int, parallelism: Int): ByteArray {
        KdfBounds.violation(memoryMb, iterations, parallelism)?.let { throw IllegalArgumentException(it) }
        return hashInBackground(password, salt, memoryMb * 1024, iterations, parallelism)
    }

    private suspend fun hashInBackground(
        password: String,
        salt: ByteArray,
        memoryKb: Int,
        iterations: Int,
        parallelism: Int,
    ): ByteArray = oneAtATime.withLock {
        withContext(Dispatchers.Default) {
            Argon2Kt().hash(
                mode = Argon2Mode.ARGON2_ID,
                password = password.toByteArray(Charsets.UTF_8),
                salt = salt,
                tCostInIterations = iterations,
                mCostInKibibyte = memoryKb,
                parallelism = parallelism,
                hashLengthInBytes = HASH_LENGTH,
            ).rawHashAsByteArray()
        }
    }

    /**
     * Hash a recovery code with Argon2id (same parameters).
     * Used for recovery code verification.
     */
    suspend fun hashRecoveryCode(code: String, salt: ByteArray): ByteArray {
        return hash(code, salt)
    }
}
