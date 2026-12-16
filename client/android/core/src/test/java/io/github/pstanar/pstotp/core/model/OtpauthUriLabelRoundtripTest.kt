package io.github.pstanar.pstotp.core.model

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The label written by [OtpauthUri.build] must read back as the same issuer and account through
 * [OtpauthUri.resolveLabel], in particular for an account with a colon and no issuer: with nothing to anchor on, it
 * used to be split in two ("a:b" read back as issuer "a", account "b").
 */
class OtpauthUriLabelRoundtripTest {

    private fun roundTrip(issuer: String, account: String) =
        OtpauthUri.resolveLabel(OtpauthUri.labelFor(issuer, account), issuer.ifEmpty { null })

    @Test
    fun `an account with a colon and no issuer gets an empty issuer in front`() {
        assertEquals(":a:b", OtpauthUri.labelFor("", "a:b"))
    }

    @Test
    fun `accounts with colons survive with or without an issuer`() {
        val accounts = listOf("a:b", "bob: work", "a:b:c", "https://example.com:8080", "trailing:", "x:")
        for (account in accounts) {
            assertEquals("no issuer: $account", "" to account, roundTrip("", account))
            assertEquals("issuer: $account", "Corp" to account, roundTrip("Corp", account))
        }
    }

    @Test
    fun `every other label is written as it was`() {
        assertEquals("alice", OtpauthUri.labelFor("", "alice"))
        assertEquals("bob: work", OtpauthUri.labelFor("Corp", "bob: work"))
        assertEquals("", OtpauthUri.labelFor("", ""))
    }
}
