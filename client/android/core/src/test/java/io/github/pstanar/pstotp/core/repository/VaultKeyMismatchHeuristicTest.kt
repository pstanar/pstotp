package io.github.pstanar.pstotp.core.repository

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultKeyMismatchHeuristicTest {

    @Test
    fun `no unreadable entries is not a mismatch`() {
        assertFalse(isVaultKeyMismatch(emptyList(), readable = 0, known = emptySet()))
        assertFalse(isVaultKeyMismatch(emptyList(), readable = 100, known = emptySet()))
    }

    @Test
    fun `one entry that opens proves the key`() {
        assertFalse(isVaultKeyMismatch(listOf("a"), readable = 1, known = emptySet()))
        assertFalse(isVaultKeyMismatch(listOf("a", "b"), readable = 198, known = emptySet()))
        assertFalse(isVaultKeyMismatch(listOf("a", "b", "c"), readable = 1, known = emptySet()))
    }

    @Test
    fun `a key that opens nothing is a mismatch`() {
        assertTrue(isVaultKeyMismatch(listOf("a"), readable = 0, known = emptySet()))
        assertTrue(isVaultKeyMismatch(listOf("a", "b"), readable = 0, known = setOf("a")))
    }

    @Test
    fun `entries known to be unreadable do not make the key wrong`() {
        assertFalse(isVaultKeyMismatch(listOf("a", "b"), readable = 0, known = setOf("a", "b", "c")))
    }

    @Test
    fun `deleting is offered unless most entries do not open`() {
        assertTrue(mayDeleteUnreadable(unreadable = 1, readable = 1))
        assertTrue(mayDeleteUnreadable(unreadable = 2, readable = 198))
        assertFalse(mayDeleteUnreadable(unreadable = 2, readable = 1))
        assertFalse(mayDeleteUnreadable(unreadable = 1, readable = 0))
    }
}
