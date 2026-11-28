package io.github.pstanar.pstotp.core.api

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RejectedPasswordProofTest {

    @Test
    fun `a 401 from the server is a rejected password proof`() {
        assertTrue(ApiException(401, "Unauthorized").isRejectedPasswordProof())
    }

    @Test
    fun `an expired session is not mistaken for a wrong password`() {
        // SessionExpiredException is itself an ApiException(401): the client's own "log in again" signal.
        assertFalse(SessionExpiredException().isRejectedPasswordProof())
    }

    @Test
    fun `a 429 is throttling and nothing else is`() {
        assertTrue(ApiException(429, "Too many").isThrottled())
        assertFalse(ApiException(401, "Unauthorized").isThrottled())
        assertFalse(SessionExpiredException().isThrottled())
        assertFalse(NetworkException("offline").isThrottled())
    }

    @Test
    fun `other statuses and failures are not a rejected proof`() {
        assertFalse(ApiException(429, "Too many").isRejectedPasswordProof())
        assertFalse(ApiException(500, "Server error").isRejectedPasswordProof())
        assertFalse(ConflictException().isRejectedPasswordProof())
        assertFalse(NetworkException("offline").isRejectedPasswordProof())
        assertFalse(IllegalStateException("boom").isRejectedPasswordProof())
    }
}
