package io.github.pstanar.pstotp

import io.github.pstanar.pstotp.core.model.VaultExport
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Android's org.json reads a JSON null as the text "null" where the one the JVM tests use gives the default, so these
 * run on a device.
 */
class ImportJsonNullTest {

    private fun import(content: String) = VaultExport.importAutoDetect(content) as VaultExport.ImportResult.Success

    private fun reasons(result: VaultExport.ImportResult.Success) = result.skipped.map { "${it.name}: ${it.reason}" }

    @Test
    fun aNullIn2FasIsAMissingValue() {
        val result = import(
            """{"schemaVersion":4,"services":[
                {"name":"Bank","secret":null,"otp":{}},
                {"name":"Mail","secret":"JBSWY3DPEHPK3PXP",
                 "otp":{"tokenType":null,"issuer":null,"account":null,"algorithm":null}}
            ]}""",
        )

        assertEquals(listOf("Mail Mail SHA1"), result.entries.map { "${it.issuer} ${it.accountName} ${it.algorithm}" })
        assertEquals(listOf("Bank / Bank: Secret key is required"), reasons(result))
    }

    @Test
    fun aNullInAegisIsAMissingValue() {
        val result = import(
            """{"header":{},"db":{"entries":[
                {"type":"totp","issuer":null,"name":null,"info":{"secret":"JBSWY3DPEHPK3PXP","algo":null}},
                {"type":"totp","issuer":"Bank","name":"me","info":{"secret":null}}
            ]}}""",
        )

        assertEquals(listOf("Unknown Account SHA1"), result.entries.map { "${it.issuer} ${it.accountName} ${it.algorithm}" })
        assertEquals(listOf("Bank / me: Secret key is required"), reasons(result))
    }
}
