package io.github.pstanar.pstotp.core.model

import io.github.pstanar.pstotp.core.model.VaultExport.ImportResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * File imports used to take secret, digits, period and algorithm as they were: an account with a bad secret or
 * `period: 0` was saved and then broke the card list on every render. An import validates every account, leaves out
 * the bad ones and says which and why, as the web client does.
 */
class ImportValidationTest {

    private val secret = "JBSWY3DPEHPK3PXP"

    private fun plain(vararg entries: String) =
        """{"format":"pstotp-plain","entries":[${entries.joinToString(",")}]}"""

    private fun entry(issuer: String, extra: String = "", secret: String = this.secret) =
        """{"issuer":"$issuer","accountName":"alice","secret":"$secret"$extra}"""

    private fun aegis(vararg entries: String) = """{"header":{},"db":{"entries":[${entries.joinToString(",")}]}}"""

    private fun twoFas(vararg services: String) = """{"schemaVersion":4,"services":[${services.joinToString(",")}]}"""

    /** Stands in for [OtpauthUri.parse], which needs Android's Uri. */
    private fun parseUri(line: String): VaultEntryPlaintext {
        require("totp/" in line) { "Only TOTP is supported (not HOTP)" }
        return VaultEntryPlaintext(line.substringAfter("totp/").substringBefore('?'), "alice", secret)
    }

    private fun import(content: String): ImportResult.Success {
        val result = VaultExport.importAutoDetect(content, ::parseUri)
        assertTrue("expected a success, got $result", result is ImportResult.Success)
        return result as ImportResult.Success
    }

    private fun issuers(result: ImportResult.Success) = result.entries.map { it.issuer }
    private fun reasons(result: ImportResult.Success) = result.skipped.map { "${it.name}: ${it.reason}" }

    /** A migration link for one account: secret "hello", the given name, algorithm and type (2 = TOTP). */
    private fun migration(name: String, algorithm: Int = 1, type: Int = 2): String {
        fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }
        val otp = bytes(0x0a, 5) + "hello".toByteArray() + bytes(0x12, name.length) + name.toByteArray() +
            bytes(0x20, algorithm, 0x30, type)
        val data = Base64.getEncoder().encodeToString(bytes(0x0a, otp.size) + otp)
        return "otpauth-migration://offline?data=" + data.replace("=", "%3D")
    }

    @Test
    fun `a plain export of good accounts imports, with the secrets normalised`() {
        val result = import(plain(entry("GitHub", secret = "jbswy3dpehpk3pxp")))

        assertEquals(secret, result.entries.single().secret)
        assertEquals(emptyList<String>(), reasons(result))
    }

    @Test
    fun `bad accounts are left out and listed, and the rest imported`() {
        val result = import(
            plain(
                entry("Good"),
                entry("Broken", secret = "nope!"),
                entry("Zero", ""","period":0"""),
                entry("Vague", ""","digits":"abc""""),
                """{"accountName":"nobody"}""",
            ),
        )

        assertEquals(listOf("Good"), issuers(result))
        assertEquals(
            listOf(
                "Broken / alice: Secret key is not valid Base32",
                "Zero / alice: Period must be between 1 and 86400 seconds",
                "Vague / alice: Digits must be between 4 and 10",
                "nobody: Secret key is required",
            ),
            reasons(result),
        )
    }

    @Test
    fun `a 2FAS file names the tokens that are not TOTP`() {
        val result = import(
            twoFas(
                """{"name":"Game","secret":"$secret","otp":{"tokenType":"STEAM"}}""",
                """{"name":"Bank","secret":"$secret","otp":{"tokenType":"HOTP","account":"bob"}}""",
                """{"name":"Mail","secret":"$secret","otp":{"tokenType":"TOTP"}}""",
                """{"name":"Old","secret":"$secret"}""",
                """{"name":"Empty","otp":{}}""",
            ),
        )

        assertEquals(listOf("Mail", "Old"), issuers(result))
        assertEquals(
            listOf(
                "Game: STEAM accounts are not supported",
                "Bank / bob: HOTP accounts are not supported",
                "Empty / Empty: Secret key is required",
            ),
            reasons(result),
        )
    }

    @Test
    fun `an empty algorithm in another app's file is SHA1`() {
        val fromAegis = import(aegis("""{"type":"totp","info":{"secret":"$secret","algo":""}}"""))
        val from2Fas = import(twoFas("""{"name":"Mail","secret":"$secret","otp":{"algorithm":""}}"""))

        assertEquals("SHA1", fromAegis.entries.single().algorithm)
        assertEquals("SHA1", from2Fas.entries.single().algorithm)
    }

    @Test
    fun `an Aegis file of only other token types is reported, not unrecognized`() {
        val result = import(aegis("""{"type":"steam","issuer":"Game","name":"bob","info":{"secret":"$secret"}}"""))

        assertEquals(emptyList<String>(), issuers(result))
        assertEquals(listOf("Game / bob: STEAM accounts are not supported"), reasons(result))
    }

    @Test
    fun `a Google export does not turn MD5, an unknown algorithm or HOTP into something else`() {
        val result = import(
            listOf(migration("md5", 4), migration("new", 9), migration("counter", type = 1), migration("good"))
                .joinToString("\r\n"),
        )

        assertEquals(listOf("good"), result.entries.map { it.accountName })
        assertEquals(
            listOf(
                "counter: HOTP accounts are not supported",
                "Unknown / md5: Unsupported algorithm: MD5",
                "Unknown / new: Unsupported algorithm: number 9",
            ),
            reasons(result),
        )
    }

    @Test
    fun `a file of links reads every line and names the ones it cannot use`() {
        val result = import(
            listOf(
                migration("first"), "", "otpauth://totp/second?secret=x", "otpauht://typo",
                "otpauth-migration://offline?data=%%%", "otpauth://hotp/third?secret=x", "otpauth-migration://offline",
            ).joinToString("\n"),
        )

        assertEquals(listOf("Unknown", "second"), issuers(result))
        assertEquals(
            listOf(
                "Link 3: Not an otpauth link",
                "Link 4: Damaged Google Authenticator link",
                "Link 5: Only TOTP is supported (not HOTP)",
                "Link 6: Damaged Google Authenticator link",
            ),
            reasons(result),
        )
    }

    @Test
    fun `a file with no accounts at all is an error`() {
        assertTrue(VaultExport.importAutoDetect(plain()) is ImportResult.Error)
    }
}
