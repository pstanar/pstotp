package io.github.pstanar.pstotp.core.sync

import io.github.pstanar.pstotp.core.model.VaultEntry
import org.junit.Assert.assertEquals
import org.junit.Test

class ConflictNamesTest {

    private fun entry(issuer: String, account: String = "me") = VaultEntry("id", issuer, account, "SECRET")

    private fun rename(entry: VaultEntry, vararg existing: VaultEntry) =
        ConflictNames.rename(entry, existing.toList()).let { it.issuer to it.accountName }

    @Test
    fun `the issuer says that it is the other version`() {
        assertEquals("Bank (conflict)" to "me", rename(entry("Bank"), entry("Bank")))
    }

    @Test
    fun `without an issuer the account name says so`() {
        assertEquals("" to "me (conflict)", rename(entry(""), entry("")))
    }

    @Test
    fun `a name in use gets the next free number`() {
        assertEquals("Bank (conflict 3)" to "me", rename(entry("Bank"), entry("bank (conflict)"), entry("Bank (conflict 2)")))
    }

    @Test
    fun `another account at the same issuer does not count`() {
        assertEquals("Bank (conflict)" to "me", rename(entry("Bank"), entry("Bank (conflict)", "you")))
    }

    @Test
    fun `a conflict about such a copy does not add a second suffix`() {
        assertEquals("Bank (conflict 2)" to "me", rename(entry("Bank (conflict)"), entry("Bank (conflict)")))
        assertEquals("Bank (conflict)" to "me", rename(entry("Bank (conflict 12)")))
    }

    @Test
    fun `a message leaves out a missing name`() {
        assertEquals("Bank – me", ConflictNames.describe(entry("Bank")))
        assertEquals("me", ConflictNames.describe(entry("")))
        assertEquals("Bank", ConflictNames.describe(entry("Bank", "")))
    }
}
