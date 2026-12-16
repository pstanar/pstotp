package io.github.pstanar.pstotp.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalKdfTest {

    @Test
    fun `the pinned parameters are recognised`() {
        assertTrue(LocalKdf.isPinnedDefault(64, 3, 4))
    }

    @Test
    fun `any other parameters are not, so a second key is derived for the local envelope`() {
        // 32 MB / 2 / 1 is the smallest the server (and the clients) accept: an account created that way
        // used to be locked out of its own offline unlock.
        assertFalse(LocalKdf.isPinnedDefault(32, 2, 1))
        assertFalse(LocalKdf.isPinnedDefault(64, 3, 1))
        assertFalse(LocalKdf.isPinnedDefault(64, 4, 4))
        assertFalse(LocalKdf.isPinnedDefault(128, 3, 4))
    }

    @Test
    fun `the pinned parameters are the documented ones`() {
        // They are part of the cross-client contract (the web and iOS clients register with the same).
        assertEquals(64, Argon2.DEFAULT_MEMORY_MB)
        assertEquals(3, Argon2.DEFAULT_ITERATIONS)
        assertEquals(4, Argon2.DEFAULT_PARALLELISM)
    }
}
