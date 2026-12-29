package io.github.pstanar.pstotp

import io.github.pstanar.pstotp.core.crypto.ApprovalCode
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

/** Two of the vectors in device-identity-vectors.json, all the way through Argon2, which has no JVM version. */
class ApprovalCodeVectorTest {

    @Test
    fun theCodeIsTheOneTheWebClientShows() = runBlocking {
        val key = "BO6wtRkohf+0lom2J5OhEGhGnRCGzPVbg58y69+4vle/rfVjRFXdlVy1UKAEMefgtSBYpaqQsHtuKOGeYdy6+j8="

        assertEquals("PQ7T0CV3", ApprovalCode.compute(" Alice@example.com", key))
        assertEquals("R1VWH9R2", ApprovalCode.compute("jörg+totp@müller.example", key))
    }
}
