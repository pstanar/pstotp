package io.github.pstanar.pstotp.core.repository

import androidx.room.withTransaction
import io.github.pstanar.pstotp.core.crypto.AesGcm
import io.github.pstanar.pstotp.core.crypto.Hash
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.KeystoreHelper
import io.github.pstanar.pstotp.core.crypto.VaultKeyChange
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import kotlinx.coroutines.Dispatchers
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
class AccountKeyMismatchException(
    message: String = "This account's key does not open the accounts on this phone. Nothing was changed.",
) : Exception(message)

/** Makes an account's vault key the one this device's stored data is encrypted with. */
class AccountKeyStore(private val db: AppDatabase) {

    private val settingsDao = db.settingsDao()
    private val entryDao = db.vaultEntryDao()
    private val repository = VaultRepository(db)

    /**
     * Moves everything stored under [oldKey] to [newKey], except deleted entries, and stores the [password] envelope
     * and the [session], all in one transaction: if anything fails, nothing has changed. What was moved is queued for
     * sync. The mode is standalone afterwards, until [markConnected].
     *
     * Cancelling the caller doesn't stop it, and it doesn't throw once the transaction has committed.
     *
     * @param oldKey null if it isn't known. Then nothing is moved, and [newKey] has to open the entries as they are.
     * @param recoveryCodes the account's new recovery codes, kept until the user has saved them; null if it has no new ones.
     * @param beforeCommit runs last in the transaction. An exception from it undoes the change and is passed on.
     * @throws AccountKeyMismatchException as [checkReplace].
     */
    suspend fun replace(
        oldKey: ByteArray?,
        newKey: ByteArray,
        password: LocalPassword,
        session: SessionDetails,
        recoveryCodes: List<String>? = null,
        beforeCommit: () -> Unit,
    ) {
        val biometricKeyIsStale = VaultKeyChange.biometricKeyIsStale(oldKey, newKey)
        // Also around the Keystore step after the transaction.
        withContext(NonCancellable) {
            inOneTransaction {
                checkReplace(oldKey, newKey)
                if (oldKey != null && !oldKey.contentEquals(newKey)) {
                    moveEntries(oldKey, newKey)
                    moveIconLibrary(oldKey, newKey)
                    // It counts the earlier account's library. Without it, the first push merges with the icons the
                    // new account already has, instead of replacing them.
                    settingsDao.delete(SettingsKeys.ICON_LIBRARY_SERVER_VERSION)
                }
                // Pushing them would only hand garbage to the other devices, and the account may have good copies.
                for (id in unreadable(oldKey, newKey)) entryDao.fetchAgain(id)
                savePasswordEnvelope(password, newKey)
                if (biometricKeyIsStale) clearBiometricSettings()
                saveSession(session)
                if (recoveryCodes != null) UnsavedRecoveryCodes(db).store(recoveryCodes, newKey)
                beforeCommit()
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

    /**
     * Stores the [session] of a sign-in whose [key] this device already uses, and changes nothing else. Where the key came
     * from is not proven, so it has to be the one in the local password envelope. That it opens the stored entries would
     * not be enough: sync stores what the server sends, so the server could have put them there.
     *
     * Transaction, cancelling, mode and [beforeCommit] are as in [replace].
     *
     * @throws AccountKeyMismatchException if [key] is not this device's, or if that isn't known yet after an upgrade.
     */
    suspend fun keep(key: ByteArray, session: SessionDetails, beforeCommit: () -> Unit) = inOneTransaction {
        if (settingsDao.get(SettingsKeys.VAULT_KEY_HASH) != Hash.sha256Hex(key)) throw AccountKeyMismatchException()
        checkReplace(key, key)
        saveSession(session)
        beforeCommit()
    }

    /**
     * Whether [replace] would accept these keys. To be asked before a request that the server can't undo.
     *
     * @throws AccountKeyMismatchException if the vault would not open with [newKey], or if entries could be lost: without
     *   [oldKey], those that [newKey] doesn't open may be fine under the key this device has now.
     */
    suspend fun checkReplace(oldKey: ByteArray?, newKey: ByteArray) {
        val unreadable = unreadable(oldKey, newKey)
        val couldBeLost = oldKey == null && !repository.knownUnreadable().containsAll(unreadable) &&
            settingsDao.get(SettingsKeys.VAULT_KEY_HASH) != Hash.sha256Hex(newKey)
        if (couldBeLost) {
            throw AccountKeyMismatchException(
                "This account's key does not open all the accounts on this phone. Nothing was changed. " +
                    "Unlock with this phone's password first, then connect in Settings.",
            )
        }
        if (repository.isWrongKey(unreadable, entryDao.getAll().size - unreadable.size)) throw AccountKeyMismatchException()
    }

    /** Whether this device has another vault key than [vaultKey] by now. False if that isn't known yet after an upgrade. */
    suspend fun isReplaced(vaultKey: ByteArray): Boolean {
        val current = settingsDao.get(SettingsKeys.VAULT_KEY_HASH)
        return current != null && current != Hash.sha256Hex(vaultKey)
    }

    /** The entries that neither key opens. */
    private suspend fun unreadable(oldKey: ByteArray?, newKey: ByteArray): List<String> {
        val stored = entryDao.getAll()
        return withContext(Dispatchers.Default) {
            stored.filter { it.decrypt(newKey) == null && (oldKey == null || it.decrypt(oldKey) == null) }.map { it.id }
        }
    }

    /** Makes [password] the one that opens the vault offline. The [vaultKey] has to be the one already in use. */
    suspend fun changePassword(password: LocalPassword, vaultKey: ByteArray) =
        inOneTransaction { savePasswordEnvelope(password, vaultKey) }

    /** The last step of connecting, once the session's tokens are stored. */
    suspend fun markConnected() = set(SettingsKeys.MODE, SettingsKeys.MODE_CONNECTED)

    /**
     * The new account may have entries with the same IDs, if this device was connected to it before. So nothing that
     * the earlier account's server said about an entry is taken along: with its version, a push could overwrite the new
     * account's copy, and a deletion would delete it there too.
     *
     * The IDs stay: with new ones, going back to an account would leave every entry in it twice.
     *
     * An entry that [oldKey] can't read is left as it is.
     */
    private suspend fun moveEntries(oldKey: ByteArray, newKey: ByteArray) {
        entryDao.forgetDeleted()
        for (entity in entryDao.getAll()) {
            val moved = try {
                VaultKeyChange.reencryptEntry(entity.id, entity.encryptedPayload, oldKey, newKey)
            } catch (_: Exception) {
                continue
            }
            entryDao.upsert(
                entity.copy(encryptedPayload = moved, pendingSync = true, entryVersion = 0, serverUpdatedAt = null),
            )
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
        set(SettingsKeys.VAULT_KEY_HASH, Hash.sha256Hex(vaultKey))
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

    /** Cancelling the caller doesn't stop it, and it doesn't throw once the transaction has committed. */
    private suspend fun inOneTransaction(block: suspend () -> Unit) = withContext(NonCancellable) {
        // Room's transaction coroutine may end a moment after the transaction. It needs a scope of its own to end in:
        // withContext would wait for it too, but then hand a cancelled caller an exception instead of the result.
        coroutineScope {
            db.withTransaction { block() }
        }
    }

    private suspend fun set(key: String, value: String) = settingsDao.set(SettingsEntity(key, value))

    private fun base64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
}
