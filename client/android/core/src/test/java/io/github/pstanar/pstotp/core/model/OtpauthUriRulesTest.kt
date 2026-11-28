package io.github.pstanar.pstotp.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * The rules of [OtpauthUri.parse], tested on the JVM through [OtpauthUri.fromParts] and [OtpauthUri.splitLabel]
 * (the `android.net.Uri` calls around them are not available to unit tests).
 */
class OtpauthUriRulesTest {

    private fun parts(
        scheme: String? = "otpauth",
        host: String? = "totp",
        secret: String? = "JBSWY3DPEHPK3PXP",
        pathIssuer: String? = null,
        accountName: String = "alice@example.com",
        issuerParam: String? = null,
        algorithmParam: String? = null,
        digitsParam: String? = null,
        periodParam: String? = null,
    ) = OtpauthUri.fromParts(scheme, host, secret, pathIssuer, accountName, issuerParam, algorithmParam, digitsParam, periodParam)

    // --- the label ---

    @Test
    fun `a label without a colon has no issuer`() {
        assertEquals(null to "alice", OtpauthUri.splitLabel("alice"))
    }

    @Test
    fun `a label splits at the first colon only`() {
        assertEquals("Example" to "alice@example.com", OtpauthUri.splitLabel("Example:alice@example.com"))
        assertEquals("Bank" to "bob: work", OtpauthUri.splitLabel("Bank:bob: work"))
    }

    @Test
    fun `an empty issuer or account is kept as empty`() {
        assertEquals("" to "alice", OtpauthUri.splitLabel(":alice"))
        assertEquals("Example" to "", OtpauthUri.splitLabel("Example:"))
        assertEquals(null to "", OtpauthUri.splitLabel(""))
    }

    // --- the issuer ---

    @Test
    fun `the issuer parameter beats the one in the label`() {
        assertEquals("New", parts(pathIssuer = "Old", issuerParam = "New").issuer)
    }

    @Test
    fun `the label issuer is used when there is no parameter, and the issuer may be absent`() {
        assertEquals("Old", parts(pathIssuer = "Old").issuer)
        assertEquals("", parts().issuer)
    }

    @Test
    fun `an empty issuer parameter still wins over the label`() {
        // Today's behaviour: only a missing parameter falls back to the label.
        assertEquals("", parts(pathIssuer = "Old", issuerParam = "").issuer)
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
