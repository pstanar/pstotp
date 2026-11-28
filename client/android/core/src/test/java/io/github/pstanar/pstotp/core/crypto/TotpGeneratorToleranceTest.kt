package io.github.pstanar.pstotp.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class TotpGeneratorToleranceTest {

    private val secret = "JBSWY3DPEHPK3PXP"

    @Test
    fun `a good entry gives the same code as generate`() {
        val expected = TotpGenerator.generate(secret, "SHA1", 6, 30, timestampSeconds = 1_700_000_000)

        assertEquals(expected, TotpGenerator.generateOrNull(secret, "SHA1", 6, 30, timestampSeconds = 1_700_000_000))
    }

    @Test
    fun `a secret that is not Base32 gives null instead of crashing`() {
        assertNull(TotpGenerator.generateOrNull("not*base32!"))
    }

    @Test
    fun `a period of zero gives null instead of dividing by zero`() {
        assertNull(TotpGenerator.generateOrNull(secret, period = 0))
        assertNull(TotpGenerator.generateOrNull(secret, period = -1))
    }

    @Test
    fun `unsupported digits or algorithm give null`() {
        assertNull(TotpGenerator.generateOrNull(secret, digits = 0))
        assertNull(TotpGenerator.generateOrNull(secret, digits = 11))
        // generate() would silently fall back to SHA1 and show a wrong code.
        assertNull(TotpGenerator.generateOrNull(secret, algorithm = "MD5"))
        assertNotNull(TotpGenerator.generateOrNull(secret, algorithm = "sha512"))
    }

    @Test
    fun `time remaining does not divide by zero for a bad period`() {
        assertEquals(0, TotpGenerator.timeRemaining(0))
        assertEquals(0, TotpGenerator.timeRemaining(-5))
    }
}
