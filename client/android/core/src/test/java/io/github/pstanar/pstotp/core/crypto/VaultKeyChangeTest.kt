package io.github.pstanar.pstotp.core.crypto

import io.github.pstanar.pstotp.core.model.IconLibraryBlob
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultKeyChangeTest {

    private val oldKey = ByteArray(32) { 1 }
    private val newKey = ByteArray(32) { 2 }
    private val id = "9b2c1d3e-0000-4000-8000-000000000001"
    private val plaintext = """{"issuer":"GitHub","secret":"JBSWY3DPEHPK3PXP"}""".toByteArray()

    private fun encrypted(forId: String = id, key: ByteArray = oldKey) =
        AesGcm.encrypt(key, plaintext, forId.toByteArray(Charsets.UTF_8))

    // --- entries ---

    @Test
    fun `a re-encrypted entry opens with the new key and gives back the same plaintext`() {
        val moved = VaultKeyChange.reencryptEntry(id, encrypted(), oldKey, newKey)

        assertArrayEquals(plaintext, AesGcm.decrypt(newKey, moved, id.toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun `a re-encrypted entry no longer opens with the old key`() {
        // The point of the change: after connecting, the old key must not be what the entries need.
        val moved = VaultKeyChange.reencryptEntry(id, encrypted(), oldKey, newKey)

        assertThrows(Exception::class.java) { AesGcm.decrypt(oldKey, moved, id.toByteArray(Charsets.UTF_8)) }
    }

    @Test
    fun `an entry that was not encrypted under the old key is refused, not silently carried over`() {
        val someoneElses = encrypted(key = ByteArray(32) { 9 })

        assertThrows(Exception::class.java) { VaultKeyChange.reencryptEntry(id, someoneElses, oldKey, newKey) }
    }

    @Test
    fun `the entry id stays bound to the payload`() {
        val moved = VaultKeyChange.reencryptEntry(id, encrypted(), oldKey, newKey)

        // Moved to another id, the payload must not open: the id is the associated data.
        assertThrows(Exception::class.java) { AesGcm.decrypt(newKey, moved, "another-id".toByteArray(Charsets.UTF_8)) }
    }

    @Test
    fun `re-encrypting gives a fresh nonce`() {
        val original = encrypted()

        val moved = VaultKeyChange.reencryptEntry(id, original, oldKey, newKey)

        assertFalse(original.copyOfRange(0, 12).contentEquals(moved.copyOfRange(0, 12)))
    }

    // --- decryptsWith ---

    @Test
    fun `an entry is readable only with the key and id it was encrypted for`() {
        val payload = encrypted()

        assertTrue(VaultKeyChange.decryptsWith(id, payload, oldKey))
        assertFalse(VaultKeyChange.decryptsWith(id, payload, newKey))
        assertFalse(VaultKeyChange.decryptsWith("another-id", payload, oldKey))
        assertFalse(VaultKeyChange.decryptsWith(id, ByteArray(5), oldKey))
    }

    // --- icon library ---

    @Test
    fun `the icon library moves to the new key intact`() {
        val blob = IconLibraryBlob(icons = emptyList())
        val encryptedLibrary = IconLibraryCrypto.encrypt(oldKey, blob)

        val moved = VaultKeyChange.reencryptIconLibrary(encryptedLibrary, oldKey, newKey)

        assertEquals(blob, IconLibraryCrypto.decrypt(newKey, moved))
        assertThrows(Exception::class.java) { IconLibraryCrypto.decrypt(oldKey, moved) }
    }

    // --- biometric ---

    @Test
    fun `the biometric key is stale when the vault key changed`() {
        assertTrue(VaultKeyChange.biometricKeyIsStale(oldKey, newKey))
    }

    @Test
    fun `the biometric key is stale when the old key is not known`() {
        assertTrue(VaultKeyChange.biometricKeyIsStale(null, newKey))
    }

    @Test
    fun `the biometric key stays valid when the vault key did not change`() {
        assertFalse(VaultKeyChange.biometricKeyIsStale(oldKey.copyOf(), oldKey))
    }
}
