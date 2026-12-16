package io.github.pstanar.pstotp.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanTest {

    // --- ScanDebouncer ---

    @Test
    fun `the first sight of a code is handled`() {
        assertTrue(ScanDebouncer().shouldHandle("otpauth://a", nowMillis = 0))
    }

    @Test
    fun `the same code on the next frames is ignored`() {
        val debouncer = ScanDebouncer(windowMillis = 2_000)
        assertTrue(debouncer.shouldHandle("otpauth://a", 0))

        assertFalse(debouncer.shouldHandle("otpauth://a", 100))
        assertFalse(debouncer.shouldHandle("otpauth://a", 1_999))
    }

    @Test
    fun `a rejected code can be tried again once the window has passed`() {
        // The scanner used to stop for good after one rejected code (a bad secret, an HOTP code).
        val debouncer = ScanDebouncer(windowMillis = 2_000)
        assertTrue(debouncer.shouldHandle("otpauth://bad", 0))

        assertTrue(debouncer.shouldHandle("otpauth://bad", 2_000))
    }

    @Test
    fun `a different code is handled at once`() {
        val debouncer = ScanDebouncer(windowMillis = 2_000)
        assertTrue(debouncer.shouldHandle("otpauth://a", 0))

        assertTrue(debouncer.shouldHandle("otpauth://b", 10))
        // ...and the first one is no longer "the last one", so it is handled again too.
        assertTrue(debouncer.shouldHandle("otpauth://a", 20))
    }

    @Test
    fun `nothing is handled after a code was accepted`() {
        // A slow add must never be followed by a second add of the same code once the window has passed.
        val debouncer = ScanDebouncer(windowMillis = 2_000)
        assertTrue(debouncer.shouldHandle("otpauth://a", 0))
        debouncer.markAccepted()

        assertFalse(debouncer.shouldHandle("otpauth://a", 5_000))
        assertFalse(debouncer.shouldHandle("otpauth://b", 5_001))
    }

    // --- OtpauthScan ---

    @Test
    fun `the account code is found even when another code comes first`() {
        val found = OtpauthScan.firstAccountCode(listOf("https://example.com/promo", "otpauth://totp/x?secret=ABC"))

        assertEquals("otpauth://totp/x?secret=ABC", found)
    }

    @Test
    fun `the first account code wins when there are several`() {
        assertEquals("otpauth://one", OtpauthScan.firstAccountCode(listOf(null, "otpauth://one", "otpauth://two")))
    }

    @Test
    fun `a google migration link is an account code too, and is told apart`() {
        val link = "otpauth-migration://offline?data=Ci4K"
        assertEquals(link, OtpauthScan.firstAccountCode(listOf("https://example.com", link)))
        assertEquals(true, OtpauthScan.isMigration(link))
        assertEquals(false, OtpauthScan.isMigration("otpauth://totp/x?secret=ABC"))
    }

    @Test
    fun `a migration link is counted, and a damaged one counts as none`() {
        // Two accounts (the vectors the iOS and web clients use too).
        val link = "otpauth-migration://offline?data=Ci4KCkhlbGxvId6tvu8SEWFsaWNlQGV4YW1wbGUuY29tGgdFeGFtcGxlIAEoATACChwKDWhlbGxvLCB3b3JsZCESA2JvYhoAIAIoAjACEAE%3D"
        assertEquals(2, OtpauthScan.migrationAccountCount(link))
        assertEquals(0, OtpauthScan.migrationAccountCount("otpauth-migration://offline?data=%%%not-base64"))
        assertEquals(0, OtpauthScan.migrationAccountCount("otpauth-migration://offline"))
        assertEquals(0, OtpauthScan.migrationAccountCount("otpauth://totp/x?secret=ABC"))
    }

    @Test
    fun `nothing is found when no value is an otpauth uri`() {
        assertNull(OtpauthScan.firstAccountCode(listOf(null, "hello", "https://otpauth://")))
        assertNull(OtpauthScan.firstAccountCode(emptyList()))
    }
}
