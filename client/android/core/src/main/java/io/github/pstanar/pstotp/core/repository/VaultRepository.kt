package io.github.pstanar.pstotp.core.repository

import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import io.github.pstanar.pstotp.core.crypto.AesGcm
import io.github.pstanar.pstotp.core.crypto.Hash
import io.github.pstanar.pstotp.core.crypto.KeyDerivation
import io.github.pstanar.pstotp.core.crypto.KeystoreHelper
import javax.crypto.Cipher
import androidx.room.withTransaction
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.EntryUsageEntity
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.db.VaultEntryEntity
import io.github.pstanar.pstotp.core.model.VaultEntry
import io.github.pstanar.pstotp.core.model.VaultEntryPlaintext
import io.github.pstanar.pstotp.core.util.optStringOrNull
import org.json.JSONObject
import java.util.UUID

/** The entries the vault key opens, and the IDs of those it doesn't. */
class VaultContents(val entries: List<VaultEntry>, val unreadableIds: List<String>)

/** The entry's JSON, or null if [vaultKey] doesn't open it. */
internal fun VaultEntryEntity.decrypt(vaultKey: ByteArray): ByteArray? = try {
    AesGcm.decrypt(vaultKey, encryptedPayload, id.toByteArray(Charsets.UTF_8))
} catch (_: Exception) {
    null
}

/**
 * Decrypts and reads the entries, in the background: with icons they can be large.
 *
 * @return the vault, and how many entries [vaultKey] opened. That includes any that then can't be read.
 */
internal suspend fun List<VaultEntryEntity>.open(vaultKey: ByteArray): Pair<VaultContents, Int> =
    withContext(Dispatchers.Default) {
        val entries = mutableListOf<VaultEntry>()
        val unreadableIds = mutableListOf<String>()
        var opened = 0
        for (entity in this@open) {
            val json = entity.decrypt(vaultKey)
            if (json != null) opened++
            val entry = json?.let {
                try {
                    toEntry(entity, it)
                } catch (_: Exception) {
                    null // Not JSON. The key is right all the same.
                }
            }
            if (entry != null) entries.add(entry) else unreadableIds.add(entity.id)
        }
        VaultContents(entries, unreadableIds) to opened
    }

private fun toEntry(entity: VaultEntryEntity, json: ByteArray): VaultEntry {
    val plaintext = jsonToPlaintext(json)
    return VaultEntry(
        id = entity.id,
        issuer = plaintext.issuer,
        accountName = plaintext.accountName,
        secret = plaintext.secret,
        algorithm = plaintext.algorithm,
        digits = plaintext.digits,
        period = plaintext.period,
        icon = plaintext.icon,
        version = 1,
        sortOrder = entity.sortOrder,
    )
}

/** Fills in what an entry leaves out, as the web client does: its older imports stored whatever the file held. */
private fun jsonToPlaintext(json: ByteArray): VaultEntryPlaintext {
    val obj = JSONObject(String(json, Charsets.UTF_8))
    return VaultEntryPlaintext(
        issuer = obj.optStringOrNull("issuer").orEmpty(),
        accountName = obj.optStringOrNull("accountName").orEmpty(),
        secret = obj.optStringOrNull("secret").orEmpty(),
        algorithm = obj.optString("algorithm", "SHA1"),
        digits = obj.optInt("digits", 6),
        period = obj.optInt("period", 30),
        icon = obj.optStringOrNull("icon"),
    )
}

/**
 * Repository that handles vault encryption/decryption and persistence.
 *
 * Vault entries are stored as AES-256-GCM encrypted JSON payloads.
 * The entry ID is used as associated data (AD) to bind the ciphertext to the entry.
 */
class VaultRepository(private val db: AppDatabase) {

    private val entryDao = db.vaultEntryDao()
    private val settingsDao = db.settingsDao()
    private val entryUsageDao = db.entryUsageDao()

    // --- Setup & Unlock ---

    suspend fun isSetUp(): Boolean = settingsDao.isSetUp()

    suspend fun setupPassword(password: String): ByteArray {
        val result = KeyDerivation.setupPassword(password)

        // One transaction: isSetUp() keys off the verifier, so a crash after it but before the wrapped vault key
        // left a vault that reported itself set up but could never unlock.
        db.withTransaction {
            settingsDao.set(SettingsEntity(SettingsKeys.KDF_SALT, Base64.getEncoder().encodeToString(result.salt)))
            settingsDao.set(SettingsEntity(SettingsKeys.PASSWORD_VERIFIER, Base64.getEncoder().encodeToString(result.verifier)))
            settingsDao.set(SettingsEntity(SettingsKeys.ENCRYPTED_VAULT_KEY, Base64.getEncoder().encodeToString(result.encryptedVaultKey)))
            settingsDao.set(SettingsEntity(SettingsKeys.VAULT_KEY_HASH, Hash.sha256Hex(result.vaultKey)))
            settingsDao.set(SettingsEntity(SettingsKeys.MODE, SettingsKeys.MODE_STANDALONE))
        }

        return result.vaultKey
    }

    /**
     * Runs [block] as one database transaction: it all happens or none of it does. For multi-step writes such as a
     * file import, which used to leave a partial import behind when it failed half-way.
     */
    suspend fun <T> inTransaction(block: suspend () -> T): T = db.withTransaction { block() }

    /** The vault key from the local password envelope, or null if the [password] is wrong. */
    suspend fun unlockVault(password: String): ByteArray? {
        val saltB64 = settingsDao.get(SettingsKeys.KDF_SALT) ?: return null
        val verifierB64 = settingsDao.get(SettingsKeys.PASSWORD_VERIFIER) ?: return null
        val encKeyB64 = settingsDao.get(SettingsKeys.ENCRYPTED_VAULT_KEY) ?: return null

        val salt = Base64.getDecoder().decode(saltB64)
        val verifier = Base64.getDecoder().decode(verifierB64)
        val encKey = Base64.getDecoder().decode(encKeyB64)

        val vaultKey = KeyDerivation.unlockVault(password, salt, verifier, encKey) ?: return null
        // Set up by a version that didn't store the hash.
        if (settingsDao.get(SettingsKeys.VAULT_KEY_HASH) == null) {
            settingsDao.set(SettingsEntity(SettingsKeys.VAULT_KEY_HASH, Hash.sha256Hex(vaultKey)))
        }
        return vaultKey
    }

    // --- Vault CRUD ---

    /**
     * Decrypt all stored entries with the given vault key, and remember which
     * ones don't open (see [isVaultKeyMismatch]).
     *
     * Silent `mapNotNull`-style skipping has hidden a class of wrong-key bugs
     * several times (server-returned key was discarded by the UI and every
     * synced entry was silently dropped, user saw an empty vault with no
     * error). So the entries that don't open are listed apart, for the user to
     * be told about.
     *
     * @throws VaultKeyMismatchException if the key is not this vault's.
     */
    suspend fun readVault(vaultKey: ByteArray): VaultContents {
        val (vault, opened) = entryDao.getAll().open(vaultKey)
        if (isWrongKey(vault.unreadableIds, opened)) {
            throw VaultKeyMismatchException(vault.unreadableIds.size, vault.unreadableIds.size + vault.entries.size)
        }
        val unreadable = vault.unreadableIds.joinToString(",")
        if (unreadable != settingsDao.get(SettingsKeys.UNREADABLE_ENTRIES).orEmpty()) {
            settingsDao.set(SettingsEntity(SettingsKeys.UNREADABLE_ENTRIES, unreadable))
        }
        return vault
    }

    /** [readVault] for callers that have no use for the unreadable entries. */
    suspend fun getAllEntries(vaultKey: ByteArray): List<VaultEntry> = readVault(vaultKey).entries

    /** The entries that didn't open at the last [readVault]. */
    internal suspend fun knownUnreadable(): Set<String> =
        settingsDao.get(SettingsKeys.UNREADABLE_ENTRIES).orEmpty().split(",").toSet()

    /** [isVaultKeyMismatch] with the [knownUnreadable] entries. */
    internal suspend fun isWrongKey(unreadableIds: List<String>, readable: Int): Boolean =
        isVaultKeyMismatch(unreadableIds, readable, knownUnreadable())

    /** Makes the next pull replace those of the entries [ids] that [vaultKey] doesn't open. */
    suspend fun fetchUnreadableAgain(vaultKey: ByteArray, ids: Collection<String>) = db.withTransaction {
        for (id in readVault(vaultKey).unreadableIds) if (id in ids) entryDao.fetchAgain(id)
    }

    /**
     * Deletes those of the entries [ids] that [vaultKey] still doesn't open: a sync may have repaired some of them.
     *
     * @param onServer whether the next sync deletes them on the server too. If not, the next pull brings back those that
     *   the server has.
     * @throws IllegalStateException if they are too many, see [mayDeleteUnreadable].
     */
    suspend fun deleteUnreadable(vaultKey: ByteArray, ids: Collection<String>, onServer: Boolean): VaultContents =
        db.withTransaction {
            val vault = readVault(vaultKey)
            val stillUnreadable = vault.unreadableIds.filter { it in ids }
            check(stillUnreadable.isEmpty() || mayDeleteUnreadable(vault.unreadableIds.size, vault.entries.size))
            for (id in stillUnreadable) {
                deleteEntry(id)
                if (!onServer) entryDao.hardDelete(id)
            }
            readVault(vaultKey)
        }

    // Every write marks the entry (and a reorder marks the order) as not yet seen by the server, whatever the
    // mode: the flag means "the server has not seen this", not "this device is connected". It used to be set only
    // while connected, so anything changed after Disconnect (or before the first Connect) was never pushed when the
    // same account was connected again, and a newer edit from another device then overwrote it at the next pull.
    // Nothing pushes while standalone; connecting (or reconnecting) sends everything that is pending.
    suspend fun addEntry(vaultKey: ByteArray, plaintext: VaultEntryPlaintext): VaultEntry {
        val id = UUID.randomUUID().toString()
        val maxSort = entryDao.getMaxSortOrder() ?: -1
        val now = System.currentTimeMillis()

        val json = plaintextToJson(plaintext)
        val encrypted = AesGcm.encrypt(vaultKey, json, id.toByteArray(Charsets.UTF_8))

        val entity = VaultEntryEntity(
            id = id,
            encryptedPayload = encrypted,
            sortOrder = maxSort + 1,
            createdAt = now,
            updatedAt = now,
            pendingSync = true,
            changedHere = true,
        )
        entryDao.upsert(entity)

        return VaultEntry(
            id = id,
            issuer = plaintext.issuer,
            accountName = plaintext.accountName,
            secret = plaintext.secret,
            algorithm = plaintext.algorithm,
            digits = plaintext.digits,
            period = plaintext.period,
            icon = plaintext.icon,
            sortOrder = entity.sortOrder,
        )
    }

    /**
     * Stores [entry]. If a sync has deleted it meanwhile, it comes back. The server refuses it then, and the next sync keeps
     * it as a separate entry.
     */
    suspend fun updateEntry(vaultKey: ByteArray, entry: VaultEntry) {
        val json = plaintextToJson(entry.toPlaintext())
        val encrypted = AesGcm.encrypt(vaultKey, json, entry.id.toByteArray(Charsets.UTF_8))

        // One transaction, so that a sync can't change the entry in between.
        db.withTransaction {
            val existing = entryDao.getById(entry.id) ?: return@withTransaction
            entryDao.upsert(
                existing.copy(
                    encryptedPayload = encrypted,
                    updatedAt = System.currentTimeMillis(),
                    deletedAt = null,
                    pendingSync = true,
                    changedHere = true,
                )
            )
        }
    }

    /**
     * Stores what the user changed in a form, on top of the entry as it is now: a sync may have brought in another version
     * since the form was opened.
     *
     * @param opened the entry the form was filled in from.
     * @return the entry as stored.
     */
    suspend fun editEntry(vaultKey: ByteArray, opened: VaultEntry, edited: VaultEntry): VaultEntry = db.withTransaction {
        val stored = entryDao.getById(edited.id)?.takeIf { it.deletedAt == null }
        val current = stored?.let { listOf(it).open(vaultKey).first.entries.firstOrNull() }
        fun <T> pick(field: (VaultEntry) -> T): T =
            field(if (current == null || field(edited) != field(opened)) edited else current)

        val merged = edited.copy(
            issuer = pick { it.issuer },
            accountName = pick { it.accountName },
            secret = pick { it.secret },
            algorithm = pick { it.algorithm },
            digits = pick { it.digits },
            period = pick { it.period },
            icon = pick { it.icon },
            sortOrder = (current ?: edited).sortOrder,
        )
        updateEntry(vaultKey, merged)
        merged
    }

    suspend fun deleteEntry(id: String) {
        db.withTransaction {
            entryDao.softDelete(id)
            entryDao.markPendingSync(id)
            entryUsageDao.delete(id)
        }
    }

    // --- Usage tracking (local-only) ---

    suspend fun getAllUsage(): List<EntryUsageEntity> = entryUsageDao.getAll()

    suspend fun recordEntryUse(entryId: String) {
        entryUsageDao.recordUse(entryId, System.currentTimeMillis())
    }

    suspend fun reorderEntries(orderedIds: List<String>) {
        db.withTransaction {
            // All the positions and the pending flag together: a crash half-way left a half-applied order.
            orderedIds.forEachIndexed { index, id ->
                entryDao.updateSortOrder(id, index)
            }
            settingsDao.set(SettingsEntity(SettingsKeys.PENDING_REORDER, "true"))
        }
    }

    suspend fun isPendingReorder(): Boolean =
        settingsDao.get(SettingsKeys.PENDING_REORDER) == "true"

    suspend fun clearPendingReorder() {
        settingsDao.delete(SettingsKeys.PENDING_REORDER)
    }

    /** Get the encrypted payload as base64 for pushing to server. */
    suspend fun getEntryPayloadBase64(entryId: String): String? {
        val entity = entryDao.getById(entryId) ?: return null
        return Base64.getEncoder().encodeToString(entity.encryptedPayload)
    }

    /** Get the server entry version for an entry. */
    suspend fun getEntryVersion(entryId: String): Int {
        return entryDao.getById(entryId)?.entryVersion ?: 0
    }

    // --- Biometric ---

    suspend fun isBiometricEnabled(): Boolean =
        settingsDao.get(SettingsKeys.BIOMETRIC_ENABLED) == "true" && KeystoreHelper.hasValidKey()

    /**
     * Encrypt the vault key with the biometric-authenticated cipher and persist it.
     * Call this after a successful BiometricPrompt with an ENCRYPT-mode CryptoObject.
     */
    suspend fun storeBiometricKey(cipher: Cipher, vaultKey: ByteArray) {
        val encrypted = cipher.doFinal(vaultKey)
        val iv = cipher.iv

        settingsDao.set(SettingsEntity(SettingsKeys.BIOMETRIC_IV, Base64.getEncoder().encodeToString(iv)))
        settingsDao.set(SettingsEntity(SettingsKeys.BIOMETRIC_ENCRYPTED_KEY, Base64.getEncoder().encodeToString(encrypted)))
        settingsDao.set(SettingsEntity(SettingsKeys.BIOMETRIC_ENABLED, "true"))
    }

    /**
     * Get the IV needed to initialize the decrypt cipher for biometric unlock.
     * Returns null if biometric was never enrolled.
     */
    suspend fun getBiometricIv(): ByteArray? {
        val ivB64 = settingsDao.get(SettingsKeys.BIOMETRIC_IV) ?: return null
        return Base64.getDecoder().decode(ivB64)
    }

    /**
     * Decrypt the vault key with the biometric-authenticated cipher.
     * Call this after a successful BiometricPrompt with a DECRYPT-mode CryptoObject.
     */
    suspend fun unlockWithBiometric(cipher: Cipher): ByteArray? {
        val encB64 = settingsDao.get(SettingsKeys.BIOMETRIC_ENCRYPTED_KEY) ?: return null
        val encrypted = Base64.getDecoder().decode(encB64)
        return cipher.doFinal(encrypted)
    }

    /** Remove biometric key material and delete the Keystore key. */
    suspend fun disableBiometric() {
        KeystoreHelper.deleteKey()
        settingsDao.set(SettingsEntity(SettingsKeys.BIOMETRIC_ENABLED, "false"))
        settingsDao.set(SettingsEntity(SettingsKeys.BIOMETRIC_IV, ""))
        settingsDao.set(SettingsEntity(SettingsKeys.BIOMETRIC_ENCRYPTED_KEY, ""))
    }

    // --- Transactions ---

    /** Run a block inside a Room transaction for atomic multi-step persistence. */
    suspend fun <T> runInTransaction(block: suspend () -> T): T {
        return db.withTransaction { block() }
    }

    // --- Settings ---

    suspend fun getSetting(key: String): String? = settingsDao.get(key)

    fun observeSetting(key: String): Flow<String?> = settingsDao.observe(key)

    suspend fun setSetting(key: String, value: String) {
        settingsDao.set(SettingsEntity(key, value))
    }

    // --- Encryption helpers ---

    private fun plaintextToJson(plaintext: VaultEntryPlaintext): ByteArray {
        val obj = JSONObject().apply {
            put("issuer", plaintext.issuer)
            put("accountName", plaintext.accountName)
            put("secret", plaintext.secret)
            put("algorithm", plaintext.algorithm)
            put("digits", plaintext.digits)
            put("period", plaintext.period)
            if (plaintext.icon != null) put("icon", plaintext.icon)
        }
        return obj.toString().toByteArray(Charsets.UTF_8)
    }
}
