package io.github.pstanar.pstotp.core.api

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RefreshPolicyTest {

    @Test
    fun `a refusal of the refresh token ends the session`() {
        assertTrue(RefreshPolicy.endsSession(ApiException(400, "Bad request")))
        assertTrue(RefreshPolicy.endsSession(ApiException(401, "Unauthorized")))
        assertTrue(RefreshPolicy.endsSession(ApiException(403, "Forbidden")))
    }

    @Test
    fun `a passing server problem does not end the session`() {
        // These used to clear the tokens and force a sign-in.
        assertFalse(RefreshPolicy.endsSession(ApiException(500, "Server error")))
        assertFalse(RefreshPolicy.endsSession(ApiException(502, "Bad gateway")))
        assertFalse(RefreshPolicy.endsSession(ApiException(503, "Unavailable")))
        assertFalse(RefreshPolicy.endsSession(ApiException(504, "Timeout")))
        assertFalse(RefreshPolicy.endsSession(ApiException(429, "Too many requests")))
    }

    @Test
    fun `being offline does not end the session`() {
        assertFalse(RefreshPolicy.endsSession(NetworkException("Could not reach the server.")))
    }

    @Test
    fun `a response that cannot be read does not end the session`() {
        assertFalse(RefreshPolicy.endsSession(org.json.JSONException("not json")))
        assertFalse(RefreshPolicy.endsSession(IllegalStateException("boom")))
    }
}
