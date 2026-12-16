package io.github.pstanar.pstotp.core.crypto

/**
 * The range of Argon2id parameters this client will derive a key with when the server supplies them.
 *
 * The floor stops a hostile or compromised server from downgrading the cost and then brute-forcing the captured
 * login proof; the ceiling stops it from asking for so much memory or time that signing in exhausts the device.
 * The ceilings match what the server itself accepts when parameters are written.
 */
object KdfBounds {
    const val MIN_MEMORY_MB = 32
    const val MAX_MEMORY_MB = 256
    const val MIN_ITERATIONS = 2
    const val MAX_ITERATIONS = 10
    const val MIN_PARALLELISM = 1
    const val MAX_PARALLELISM = 16

    /** A message for the first parameter that is out of range, or null when all are acceptable. */
    fun violation(memoryMb: Int, iterations: Int, parallelism: Int): String? = when {
        memoryMb !in MIN_MEMORY_MB..MAX_MEMORY_MB -> "KDF memory $memoryMb MB is outside $MIN_MEMORY_MB-$MAX_MEMORY_MB"
        iterations !in MIN_ITERATIONS..MAX_ITERATIONS -> "KDF iterations $iterations is outside $MIN_ITERATIONS-$MAX_ITERATIONS"
        parallelism !in MIN_PARALLELISM..MAX_PARALLELISM -> "KDF parallelism $parallelism is outside $MIN_PARALLELISM-$MAX_PARALLELISM"
        else -> null
    }
}
