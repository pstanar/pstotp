package io.github.pstanar.pstotp.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * The rules of [OtpauthUri.parse], tested on the JVM through [OtpauthUri.fromParts] (the `android.net.Uri` calls
 * around it are not available to unit tests). The label rules themselves are in [OtpauthUriLabelTest].
 */
class OtpauthUriRulesTest {

    private fun parts(
        scheme: String? = "otpauth",
        host: String? = "totp",
        secret: String? = "JBSWY3DPEHPK3PXP",
        label: String = "alice@example.com",
        issuerParam: String? = null,
        algorithmParam: String? = null,
        digitsParam: String? = null,
        periodParam: String? = null,
    ) = OtpauthUri.fromParts(scheme, host, secret, label, issuerParam, algorithmParam, digitsParam, periodParam)

    // --- the label and the issuer ---

    @Test
    fun `the issuer parameter is the issuer and the label is the account`() {
        val e = parts(label = "alice", issuerParam = "New")
        assertEquals("New", e.issuer)
        assertEquals("alice", e.accountName)
    }

    @Test
    fun `without an issuer parameter the label's prefix is the issuer`() {
        val e = parts(label = "Old:alice")
        assertEquals("Old", e.issuer)
        assertEquals("alice", e.accountName)
        assertEquals("", parts(label = "alice").issuer)
    }

    // --- what is accepted at all ---

    @Test
    fun `only otpauth totp links are accepted`() {
        assertThrows(IllegalArgumentException::class.java) { parts(scheme = "https") }
        assertThrows(IllegalArgumentException::class.java) { parts(scheme = null) }
        assertThrows(IllegalArgumentException::class.java) { parts(host = "hotp") }
        assertThrows(IllegalArgumentException::class.java) { parts(host = null) }
    }

    @Test
    fun `a missing secret is refused with its own message`() {
        val e = assertThrows(IllegalArgumentException::class.java) { parts(secret = null) }
        assertEquals("Missing secret parameter", e.message)
    }

    @Test
    fun `an empty or invalid secret is refused`() {
        assertThrows(IllegalArgumentException::class.java) { parts(secret = "") }
        assertThrows(IllegalArgumentException::class.java) { parts(secret = "not base32!") }
    }

    // --- defaults and normalisation ---

    @Test
    fun `missing parameters take the defaults`() {
        val e = parts()
        assertEquals("SHA1", e.algorithm)
        assertEquals(6, e.digits)
        assertEquals(30, e.period)
    }

    @Test
    fun `the secret is stored in its canonical form`() {
        assertEquals("JBSWY3DPEHPK3PXP", parts(secret = "jbsw y3dp-ehpk 3pxp==").secret)
    }

    @Test
    fun `the algorithm is case insensitive and normalised`() {
        assertEquals("SHA256", parts(algorithmParam = "sha256").algorithm)
        assertThrows(IllegalArgumentException::class.java) { parts(algorithmParam = "MD5") }
    }

    // --- digits and period ---

    @Test
    fun `digits and period are read as whole numbers`() {
        val e = parts(digitsParam = "8", periodParam = "60")
        assertEquals(8, e.digits)
        assertEquals(60, e.period)
    }

    @Test
    fun `a digits or period that is present but not a whole number is refused, not defaulted`() {
        for (bad in listOf("abc", "8x", "", "-6", "6.5", " ")) {
            assertThrows("digits=$bad", IllegalArgumentException::class.java) { parts(digitsParam = bad) }
            assertThrows("period=$bad", IllegalArgumentException::class.java) { parts(periodParam = bad) }
        }
    }

    @Test
    fun `digits and period outside their ranges are refused`() {
        assertThrows(IllegalArgumentException::class.java) { parts(digitsParam = "3") }
        assertThrows(IllegalArgumentException::class.java) { parts(digitsParam = "11") }
        assertThrows(IllegalArgumentException::class.java) { parts(periodParam = "0") }
        assertThrows(IllegalArgumentException::class.java) { parts(periodParam = "99999999999") }
        assertNull(runCatching { parts(digitsParam = "4") }.exceptionOrNull())
        assertNull(runCatching { parts(digitsParam = "10") }.exceptionOrNull())
    }
}
