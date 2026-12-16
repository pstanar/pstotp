package io.github.pstanar.pstotp.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class EntryValidationTest {

    private fun entry(
        secret: String = "JBSWY3DPEHPK3PXP",
        algorithm: String = "SHA1",
        digits: Int = 6,
        period: Int = 30,
    ) = VaultEntryPlaintext(
        issuer = "Example", accountName = "alice", secret = secret,
        algorithm = algorithm, digits = digits, period = period,
    )

    private fun rejection(entry: VaultEntryPlaintext): String =
        assertThrows(IllegalArgumentException::class.java) { EntryValidation.validated(entry) }.message!!

    // --- validated ---

    @Test
    fun `a good entry passes and comes back normalised`() {
        val result = EntryValidation.validated(entry(secret = " jbsw y3dp ehpk 3pxp ", algorithm = "sha256"))

        assertEquals("JBSWY3DPEHPK3PXP", result.secret)
        assertEquals("SHA256", result.algorithm)
    }

    @Test
    fun `a secret is stored in the form every client can read`() {
        // Android's decoder tolerates "-" and padding, the web client's does not: store neither.
        assertEquals("JBSWY3DPEHPK3PXP", EntryValidation.validated(entry(secret = "JBSW-Y3DP-EHPK-3PXP")).secret)
        assertEquals("MFRGG", EntryValidation.validated(entry(secret = "mfrgg===")).secret)
        assertEquals("JBSWY3DPEHPK3PXP", EntryValidation.validated(entry(secret = "JBSWY3DP\tEHPK3PXP\n")).secret)
    }

    @Test
    fun `an empty secret is rejected`() {
        assertEquals("Secret key is required", rejection(entry(secret = "   ")))
    }

    @Test
    fun `a secret that is not Base32 is rejected instead of being stored`() {
        // This is what used to crash the card list on every render.
        assertEquals("Secret key is not valid Base32", rejection(entry(secret = "not*base32!")))
        assertEquals("Secret key is not valid Base32", rejection(entry(secret = "1890")))   // 0, 1, 8, 9 are not Base32
    }

    @Test
    fun `a secret that decodes to nothing is rejected`() {
        // One Base32 character is only 5 bits: not a whole byte.
        assertEquals("Secret key is not valid Base32", rejection(entry(secret = "A")))
    }

    @Test
    fun `a secret that is only padding counts as empty`() {
        assertEquals("Secret key is required", rejection(entry(secret = "====")))
    }

    @Test
    fun `digits outside 4 to 10 are rejected`() {
        assertEquals("Digits must be between 4 and 10", rejection(entry(digits = 3)))
        assertEquals("Digits must be between 4 and 10", rejection(entry(digits = 11)))
        assertEquals(4, EntryValidation.validated(entry(digits = 4)).digits)
        assertEquals(10, EntryValidation.validated(entry(digits = 10)).digits)
    }

    @Test
    fun `a period of zero or less is rejected`() {
        // period 0 divides by zero when the code is generated.
        assertEquals("Period must be a positive number", rejection(entry(period = 0)))
        assertEquals("Period must be a positive number", rejection(entry(period = -30)))
    }

    @Test
    fun `an unsupported algorithm is rejected`() {
        assertTrue(rejection(entry(algorithm = "MD5")).startsWith("Unsupported algorithm"))
    }

    // --- parseWholeNumber ---

    @Test
    fun `a missing parameter takes its default`() {
        assertEquals(6, EntryValidation.parseWholeNumber(null, 6, "Digits"))
    }

    @Test
    fun `a whole number is read`() {
        assertEquals(8, EntryValidation.parseWholeNumber("8", 6, "Digits"))
        assertEquals(60, EntryValidation.parseWholeNumber(" 60 ", 30, "Period"))
    }

    @Test
    fun `a value that is not a whole number is an error, not a silent default`() {
        for (bad in listOf("abc", "8x", "", "  ", "-6", "6.5", "1e1", "+6")) {
            val error = assertThrows(IllegalArgumentException::class.java) {
                EntryValidation.parseWholeNumber(bad, 6, "Digits")
            }
            assertEquals("Digits must be a whole number", error.message)
        }
    }

    @Test
    fun `a number too large for an int is an error`() {
        assertThrows(IllegalArgumentException::class.java) { EntryValidation.parseWholeNumber("99999999999", 30, "Period") }
    }

    // --- validatedImport ---

    @Test
    fun `an import with one bad account fails as a whole and names it`() {
        val good = entry()
        val bad = entry(secret = "nope!").copy(issuer = "GitHub", accountName = "bob")

        val error = assertThrows(IllegalArgumentException::class.java) {
            EntryValidation.validatedImport(listOf(good, bad))
        }

        assertEquals("GitHub / bob: Secret key is not valid Base32", error.message)
    }

    @Test
    fun `an import of good accounts is returned normalised`() {
        val result = EntryValidation.validatedImport(listOf(entry(secret = "jbswy3dpehpk3pxp"), entry(period = 60)))

        assertEquals(listOf("JBSWY3DPEHPK3PXP", "JBSWY3DPEHPK3PXP"), result.map { it.secret })
        assertEquals(listOf(30, 60), result.map { it.period })
    }
}
