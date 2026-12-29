package io.github.pstanar.pstotp.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/** The parts of the approval code that need no Argon2, with the shared vectors. ApprovalCodeVectorTest checks the rest. */
class ApprovalCodeTest {

    private val vectors = JSONObject(
        checkNotNull(javaClass.classLoader?.getResourceAsStream("device-identity-vectors.json")) { "vectors missing" }
            .bufferedReader().readText(),
    ).getJSONArray("approvalCodes").let { a -> (0 until a.length()).map(a::getJSONObject) }

    private fun decode(text: String) = Base64.getDecoder().decode(text)

    @Test
    fun `matches the shared vectors`() {
        assertEquals(4, vectors.size)
        for (v in vectors) {
            assertArrayEquals(decode(v.getString("salt")), ApprovalCode.saltFor(v.getString("email")))
            assertEquals(v.getString("code"), ApprovalCode.encode(decode(v.getString("hash"))))
        }
    }

    @Test
    fun `ignores case and spaces around the email`() {
        assertArrayEquals(ApprovalCode.saltFor("alice@example.com"), ApprovalCode.saltFor("  Alice@Example.COM "))
    }

    @Test
    fun `shows the code in two groups`() {
        assertEquals("7K3F-Q2MX", ApprovalCode.format("7K3FQ2MX"))
    }

    @Test
    fun `is found in a device name however it is written`() {
        for (name in listOf("Chrome (code 7K3F-Q2MX)", "7k3f q2mx", "x7.K_3/F:Q2MXx", "\uFF17K3FQ2MX")) {
            assertTrue(name, ApprovalCode.isIn(name, "7K3FQ2MX"))
        }
        assertFalse(ApprovalCode.isIn("PsTotp on Android", "7K3FQ2MX"))
        assertFalse(ApprovalCode.isIn("7K3F-Q2M", "7K3FQ2MX"))
    }

    @Test
    fun `reads a code as people type it`() {
        assertEquals("7K3FQ2MX", ApprovalCode.normalize(" 7k3f - q2mx "))
        assertEquals("0011", ApprovalCode.normalize("oOiL"))
    }
}
