package io.github.pstanar.pstotp.core.crypto

/**
 * Re-encryption of locally stored data when the vault key changes.
 *
 * Connecting a device that already has local accounts to a server account replaces its vault key with the
 * account's. Everything encrypted under the old key has to move to the new one, or the local entries become
 * unreadable (and, once they sync, unreadable on every other device too).
 */
object VaultKeyChange {

    /** One entry's payload under a new vault key. The entry id is the AES-GCM associated data. */
    fun reencryptEntry(id: String, payload: ByteArray, oldKey: ByteArray, newKey: ByteArray): ByteArray {
        val associatedData = id.toByteArray(Charsets.UTF_8)
        return AesGcm.encrypt(newKey, AesGcm.decrypt(oldKey, payload, associatedData), associatedData)
    }

    /** The encrypted icon library under a new vault key. */
    fun reencryptIconLibrary(payload: ByteArray, oldKey: ByteArray, newKey: ByteArray): ByteArray =
        IconLibraryCrypto.encrypt(newKey, IconLibraryCrypto.decrypt(oldKey, payload))

    /** Whether [payload] is an entry payload that [key] can open. */
    fun decryptsWith(id: String, payload: ByteArray, key: ByteArray): Boolean =
        try {
            AesGcm.decrypt(key, payload, id.toByteArray(Charsets.UTF_8))
            true
        } catch (_: Exception) {
            false
        }

    /**
     * Whether the biometric copy of the vault key has to be thrown away after the device adopted [newKey].
     * A biometric unlock hands back whatever key it wrapped, so one left over from a different key would decrypt
     * to the wrong key and silently break every entry. When the old key is not known, assume it differs.
     */
    fun biometricKeyIsStale(oldKey: ByteArray?, newKey: ByteArray): Boolean =
        oldKey == null || !oldKey.contentEquals(newKey)
}
