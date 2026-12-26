package io.github.pstanar.pstotp.core.repository

import androidx.room.withTransaction
import io.github.pstanar.pstotp.core.crypto.AesGcm
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.KeystoreHelper
import io.github.pstanar.pstotp.core.crypto.VaultKeyChange
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.util.Base64

/** What the local password envelope is built from. [authKey] is derived with the parameters that offline unlock uses. */
class LocalPassword(val salt: ByteArray, val authKey: ByteArray)

/** The account and server this device is signed in to. */
class SessionDetails(
    val serverUrl: String,
    val userId: String,
    val deviceId: String,
    val email: String,
    val recoveryOutdated: Boolean,
)

/** The account's vault key can't read the entries stored here, so nothing was changed. */
class AccountKeyMismatchException :
    Exception("This account's key does not open the accounts on this phone. Nothing was changed.")

/** Makes an account's vault key the one this device's stored data is encrypted with. */
class AccountKeyStore(private val db: AppDatabase) {

    private val settingsDao = db.settingsDao()
    private val entryDao = db.vaultEntryDao()

    /**
     * Moves everything stored under [oldKey] to [newKey] and stores the [password] envelope and the [session], all in
     * one transaction: if anything fails, nothing has changed. What was moved is queued for sync. The mode is
     * standalone afterwards, until [markConnected].
     *
     * Cancelling the caller doesn't stop it, and it doesn't throw once the transaction has committed.
     *
     * @param oldKey null if it isn't known. Then nothing is moved, and [newKey] has to open the entries as they are.
     * @param beforeCommit runs last in the transaction. An exception from it undoes the change and is passed on.
     * @throws AccountKeyMismatchException if the vault would not open with [newKey].
     */
    suspend fun replace(
        oldKey: ByteArray?,
        newKey: ByteArray,
        password: LocalPassword,
        session: SessionDetails,
        beforeCommit: () -> Unit,
    ) {
        val biometricKeyIsStale = VaultKeyChange.biometricKeyIsStale(oldKey, newKey)
        withContext(NonCancellable) {
            // Room's transaction coroutine may end a moment after the transaction. It needs a scope of its own to end in:
            // withContext would wait for it too, but then hand a cancelled caller an exception instead of the result.
            coroutineScope {
                db.withTransaction {
                    if (oldKey != null && !oldKey.contentEquals(newKey)) {
                        moveEntries(oldKey, newKey)
                        moveIconLibrary(oldKey, newKey)
                        // It counts the earlier account's library. Without it, the first push merges with the icons the
                        // new account already has, instead of replacing them.
                        settingsDao.delete(SettingsKeys.ICON_LIBRARY_SERVER_VERSION)
                    }
                    savePasswordEnvelope(password, newKey)
                    if (biometricKeyIsStale) clearBiometricSettings()
                    saveSession(session)
                    checkVaultOpens(newKey)
                    beforeCommit()
                }
            }
            // Only now: a rollback could not bring the Keystore key back. Without the settings cleared above, a key
            // that could not be deleted is of no use to anyone.
            if (biometricKeyIsStale) {
                try {
                    KeystoreHelper.deleteKey()
                } catch (_: Exception) {
                }
            }
        }
    }

    /** The last step of connecting, once the session's tokens are stored. */
    suspend fun markConnected() = set(SettingsKeys.MODE, SettingsKeys.MODE_CONNECTED)

    /**
     * Deleted entries are moved as well, since their deletion may still have to be synced. An entry that [oldKey]
     * can't read is left as it is and not queued: pushing it would only hand garbage to the other devices.
     */
    private suspend fun moveEntries(oldKey: ByteArray, newKey: ByteArray) {
        for (entity in entryDao.getAllIncludingDeleted()) {
            val moved = try {
                VaultKeyChange.reencryptEntry(entity.id, entity.encryptedPayload, oldKey, newKey)
            } catch (_: Exception) {
                continue
            }
            entryDao.upsert(entity.copy(encryptedPayload = moved, pendingSync = true))
        }
        set(SettingsKeys.PENDING_REORDER, "true")
    }

    /** A library that [oldKey] can't read is left as it is. */
    private suspend fun moveIconLibrary(oldKey: ByteArray, newKey: ByteArray) {
        val library = settingsDao.get(SettingsKeys.ICON_LIBRARY_CIPHERTEXT)
        if (library.isNullOrEmpty()) return
        val moved = try {
            VaultKeyChange.reencryptIconLibrary(Base64.getDecoder().decode(library), oldKey, newKey)
        } catch (_: Exception) {
            return
        }
        set(SettingsKeys.ICON_LIBRARY_CIPHERTEXT, base64(moved))
        set(SettingsKeys.ICON_LIBRARY_DIRTY, "true")
    }

    private suspend fun savePasswordEnvelope(password: LocalPassword, vaultKey: ByteArray) {
        val envelopeKey = KeyDerivation.deriveEnvelopeKey(password.authKey)
        set(SettingsKeys.KDF_SALT, base64(password.salt))
        set(SettingsKeys.PASSWORD_VERIFIER, base64(KeyDerivation.deriveVerifier(password.authKey)))
        set(SettingsKeys.ENCRYPTED_VAULT_KEY, base64(AesGcm.encrypt(envelopeKey, vaultKey)))
    }

    /** The wrapped key is the old one: a biometric unlock would bring it back, and no entry could be read. */
    private suspend fun clearBiometricSettings() {
        set(SettingsKeys.BIOMETRIC_ENABLED, "false")
        set(SettingsKeys.BIOMETRIC_IV, "")
        set(SettingsKeys.BIOMETRIC_ENCRYPTED_KEY, "")
    }

    private suspend fun saveSession(session: SessionDetails) {
        set(SettingsKeys.SERVER_URL, session.serverUrl)
        set(SettingsKeys.USER_ID, session.userId)
        set(SettingsKeys.DEVICE_ID, session.deviceId)
        set(SettingsKeys.EMAIL, session.email)
        set(SettingsKeys.RECOVERY_OUTDATED, session.recoveryOutdated.toString())
        set(SettingsKeys.MODE, SettingsKeys.MODE_STANDALONE)
    }

    private suspend fun checkVaultOpens(key: ByteArray) {
        try {
            VaultRepository(db).getAllEntries(key)
        } catch (_: VaultKeyMismatchException) {
            throw AccountKeyMismatchException()
        }
    }

    private suspend fun set(key: String, value: String) = settingsDao.set(SettingsEntity(key, value))

    private fun base64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
}
