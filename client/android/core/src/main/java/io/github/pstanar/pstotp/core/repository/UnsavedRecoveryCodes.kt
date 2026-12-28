package io.github.pstanar.pstotp.core.repository

import io.github.pstanar.pstotp.core.crypto.AesGcm
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import java.util.Base64

/**
 * New recovery codes that the user hasn't confirmed as saved yet, encrypted with the vault key. The server has only their
 * hashes and the old codes no longer work, so losing them would leave the account without a way to recover it.
 */
class UnsavedRecoveryCodes(db: AppDatabase) {

    private val settingsDao = db.settingsDao()

    /** Replaces earlier codes, which the server no longer accepts. */
    suspend fun store(codes: List<String>, vaultKey: ByteArray) {
        val encrypted = AesGcm.encrypt(vaultKey, codes.joinToString("\n").toByteArray(), CONTEXT)
        settingsDao.set(SettingsEntity(SettingsKeys.UNSAVED_RECOVERY_CODES, Base64.getEncoder().encodeToString(encrypted)))
    }

    /** Empty if there are none. Codes under another key belong to an account this device has left, so they don't count. */
    suspend fun load(vaultKey: ByteArray): List<String> {
        val stored = settingsDao.get(SettingsKeys.UNSAVED_RECOVERY_CODES) ?: return emptyList()
        return try {
            String(AesGcm.decrypt(vaultKey, Base64.getDecoder().decode(stored), CONTEXT)).split("\n")
        } catch (_: Exception) {
            emptyList()
        }
    }

    suspend fun clear() = settingsDao.delete(SettingsKeys.UNSAVED_RECOVERY_CODES)

    private companion object {
        /** Associated data, so that nothing else encrypted with the vault key can pass for the codes. */
        val CONTEXT = "unsaved-recovery-codes".toByteArray()
    }
}
