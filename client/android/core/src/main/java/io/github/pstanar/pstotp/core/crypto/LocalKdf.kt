package io.github.pstanar.pstotp.core.crypto

/** Which password-hashing parameters the local (offline) password envelope uses. */
object LocalKdf {

    /** Whether an account's KDF parameters are the pinned ones that offline unlock always uses. */
    fun isPinnedDefault(memoryMb: Int, iterations: Int, parallelism: Int): Boolean =
        memoryMb == Argon2.DEFAULT_MEMORY_MB &&
            iterations == Argon2.DEFAULT_ITERATIONS &&
            parallelism == Argon2.DEFAULT_PARALLELISM
}
