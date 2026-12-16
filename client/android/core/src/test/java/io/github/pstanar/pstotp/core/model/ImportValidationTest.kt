package io.github.pstanar.pstotp.core.model

import io.github.pstanar.pstotp.core.model.VaultExport.ImportResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * File imports used to take secret, digits, period and algorithm as they were: an account with a bad secret or
 * `period: 0` was saved and then broke the card list on every render. An import now validates every account,
 * and one bad account fails the whole file by name instead of importing part of it.
 */
class ImportValidationTest {

    private fun plain(vararg entries: String) =
        """{"format":"pstotp-plain","entries":[${entries.joinToString(",")}]}"""

    private fun entry(issuer: String, secret: String, period: Int = 30, digits: Int = 6, algorithm: String = "SHA1") =
        """{"issuer":"$issuer","accountName":"alice","secret":"$secret","algorithm":"$algorithm","digits":$digits,"period":$period}"""

    private fun error(result: ImportResult): String {
        assertTrue("expected an error, got $result", result is ImportResult.Error)
        return (result as ImportResult.Error).message
    }

    @Test
    fun `a plain export of good accounts imports, with the secrets normalised`() {
        val result = VaultExport.importAutoDetect(plain(entry("GitHub", "jbswy3dpehpk3pxp")))

        assertTrue(result is ImportResult.Success)
        assertEquals("JBSWY3DPEHPK3PXP", (result as ImportResult.Success).entries.single().secret)
    }

    @Test
    fun `a plain export with a bad secret is refused and names the account`() {
        val message = error(VaultExport.importAutoDetect(plain(entry("GitHub", "JBSWY3DPEHPK3PXP"), entry("Broken", "nope!"))))

        assertTrue(message, message.contains("Broken") && message.contains("not valid Base32"))
    }

    @Test
    fun `a period of zero in a file is refused, not saved to crash the list later`() {
        val message = error(VaultExport.importAutoDetect(plain(entry("Zero", "JBSWY3DPEHPK3PXP", period = 0))))

        assertTrue(message, message.contains("Zero") && message.contains("Period"))
    }

    @Test
    fun `digits and algorithm in a file are checked too`() {
        assertTrue(error(VaultExport.importAutoDetect(plain(entry("A", "JBSWY3DPEHPK3PXP", digits = 99)))).contains("Digits"))
        assertTrue(error(VaultExport.importAutoDetect(plain(entry("B", "JBSWY3DPEHPK3PXP", algorithm = "MD5")))).contains("algorithm"))
    }

    @Test
    fun `an Aegis file with a bad secret is refused`() {
        val aegis = """{"header":{},"db":{"entries":[
            {"type":"totp","name":"alice","issuer":"Bad","info":{"secret":"zz-not-base32-99","algo":"SHA1","digits":6,"period":30}}
        ]}}"""

        val message = error(VaultExport.importAutoDetect(aegis))

        assertTrue(message, message.contains("Bad"))
    }
}
