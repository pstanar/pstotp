package io.github.pstanar.pstotp.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PasswordChangeRulesTest {

    @Test
    fun `an acceptable change has no problem`() {
        assertNull(passwordChangeProblem("old-password", "new-password", "new-password", mustDiffer = true))
    }

    @Test
    fun `the confirmation has to match`() {
        assertEquals("Passwords do not match", passwordChangeProblem("old-password", "new-password", "other", mustDiffer = false))
    }

    @Test
    fun `the new password has a minimum length`() {
        assertEquals("Password must be at least 8 characters", passwordChangeProblem("old-password", "short", "short", mustDiffer = false))
    }

    /** The server only sees verifiers, so only the client can insist on this. */
    @Test
    fun `a forced change refuses the current password`() {
        assertEquals(
            "The new password must be different from the current one",
            passwordChangeProblem("old-password", "old-password", "old-password", mustDiffer = true),
        )
        assertNull(passwordChangeProblem("old-password", "old-password", "old-password", mustDiffer = false))
    }
}
