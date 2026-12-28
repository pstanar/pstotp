package io.github.pstanar.pstotp.core.repository

import androidx.room.withTransaction
import io.github.pstanar.pstotp.core.api.ApiException
import io.github.pstanar.pstotp.core.api.IconLibraryApi
import io.github.pstanar.pstotp.core.crypto.IconLibraryCrypto
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.model.IconLibraryBlob
import io.github.pstanar.pstotp.core.model.LibraryIcon
import io.github.pstanar.pstotp.core.model.MAX_LIBRARY_ICONS
import io.github.pstanar.pstotp.core.session.AccountGate
import io.github.pstanar.pstotp.core.session.VaultSession
import java.util.Base64
import java.util.UUID

/**
 * Local-first icon library:
 *   - Blob persists in SettingsDao as ciphertext so the on-disk shape
 *     matches what's on the server (same AEAD, same AD, same bytes).
 *   - In standalone mode the library lives only on this device.
 *   - In connected mode the caller uploads every mutation with [push]
 *     after storing it. If the server is unreachable the library stays
 *     dirty, and the next successful push catches up.
 *   - On sign-in / sync the caller invokes [pullFromServer] to adopt
 *     the server's copy; any local unpushed changes can be pushed
 *     afterwards (last-write-wins per project policy).
 */
class IconLibraryRepository(
    private val db: AppDatabase,
    private val session: VaultSession,
    private val gate: AccountGate = AccountGate.shared,
) {

    private val settingsDao = db.settingsDao()

    /** Read + decrypt the local blob. Returns empty when no library exists yet. */
    suspend fun loadLocal(vaultKey: ByteArray): IconLibraryBlob {
        val cipherB64 = localCiphertext() ?: return IconLibraryBlob()
        return try {
            decrypt(vaultKey, cipherB64)
        } catch (_: Exception) {
            // Wrong key / corrupted blob — treat as empty rather than crashing.
            // The caller should surface a warning if this matters.
            IconLibraryBlob()
        }
    }

    /** Null when no library exists yet. */
    private suspend fun localCiphertext(): String? =
        settingsDao.get(SettingsKeys.ICON_LIBRARY_CIPHERTEXT)?.ifEmpty { null }

    /** Throws if [vaultKey] can't read it. */
    private suspend fun decrypt(vaultKey: ByteArray, cipherB64: String): IconLibraryBlob {
        val blob = IconLibraryCrypto.decrypt(vaultKey, Base64.getDecoder().decode(cipherB64))
        // Backfill dataHash for legacy icons that predate content hashing
        // (in-memory; persisted on the next save). sourceHash can't be
        // recovered — the original pre-resize bytes are gone.
        return blob.copy(icons = IconDedup.backfillHashes(blob.icons))
    }

    /**
     * The local library [cipherB64], or null if it is lost: the vault's
     * current key can't read it, so no one can. Throws if [vaultKey] can't
     * read it but was replaced, or the vault is locked: then another key may.
     */
    private suspend fun decryptLocal(vaultKey: ByteArray, cipherB64: String): IconLibraryBlob? =
        try {
            decrypt(vaultKey, cipherB64)
        } catch (e: Exception) {
            if (!isCurrentKey(vaultKey)) throw e
            null
        }

    /**
     * Asks inside a [VaultSession.write], which waits for a key change to
     * finish: until then the old key is still the current one, although the
     * library is already stored under the new key.
     */
    private suspend fun isCurrentKey(vaultKey: ByteArray): Boolean =
        session.begin().use { ticket -> session.write(ticket) { it.contentEquals(vaultKey) } }

    /** Current server-acknowledged version, or 0 if the library hasn't been pushed. */
    suspend fun getServerVersion(): Int =
        settingsDao.get(SettingsKeys.ICON_LIBRARY_SERVER_VERSION)?.toIntOrNull() ?: 0

    suspend fun hasUnpushedChanges(): Boolean =
        settingsDao.get(SettingsKeys.ICON_LIBRARY_DIRTY) == "true"

    /**
     * Encrypt [icons] and write the ciphertext to local settings,
     * marking the library dirty. While connected, [push] comes next.
     *
     * This is a [VaultSession.write], so don't call it from one.
     */
    suspend fun save(
        ticket: VaultSession.Ticket,
        icons: List<LibraryIcon>,
    ): IconLibraryBlob {
        val blob = IconLibraryBlob(version = 1, icons = icons)
        session.write(ticket) { key ->
            val encrypted = Base64.getEncoder().encodeToString(IconLibraryCrypto.encrypt(key, blob))
            db.withTransaction {
                settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_CIPHERTEXT, encrypted))
                settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_DIRTY, "true"))
            }
        }
        return blob
    }

    /**
     * Upload what [save] stored, or a later version of it; on 409 refetch
     * + retry once, matching the web client's last-write-wins policy.
     * Doesn't throw: if it fails, the library stays dirty and the next
     * successful push catches up.
     *
     * Does nothing if the vault key was replaced since the [ticket]: then
     * the library may lack what the new account already has. It stays dirty,
     * and the next [pushIfDirty] brings the two together.
     */
    suspend fun push(ticket: VaultSession.Ticket, api: IconLibraryApi) {
        runCatching {
            gate.work {
                // Asked only here: the account may have changed while this waited.
                val sameKey = session.write(ticket) { key -> ticket.key.contentEquals(key) }
                if (!sameKey || !hasUnpushedChanges()) return@work
                localCiphertext()?.let { pushCiphertext(api, it) }
            }
        }
    }

    /**
     * Fetch the server's copy and replace local with it. Intended to
     * run on sign-in and/or sync. Returns the adopted blob.
     *
     * Throws, with nothing changed, if [vaultKey] can't read the library:
     * an unreadable one must not pass for an empty one, which the caller
     * would then save and push over the real one. Only a local library that
     * is lost for good (see [decryptLocal]) counts as empty.
     */
    suspend fun pullFromServer(vaultKey: ByteArray, api: IconLibraryApi): IconLibraryBlob = gate.work {
        val response = api.fetch()
        if (response.version == 0 || response.encryptedPayload.isEmpty()) {
            // Server has nothing yet — if we have local content, leave it
            // alone (it'll get pushed next save); otherwise just return empty.
            return@work localCiphertext()?.let { decryptLocal(vaultKey, it) } ?: IconLibraryBlob()
        }
        val blob = decrypt(vaultKey, response.encryptedPayload)
        settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_CIPHERTEXT, response.encryptedPayload))
        settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_SERVER_VERSION, response.version.toString()))
        settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_DIRTY, "false"))
        blob
    }

    /**
     * Push local changes if the dirty flag is set. Safe to call opportunistically
     * (e.g. after reconnecting, after a manual sync). Returns true when a push
     * actually happened.
     *
     * A library that is lost (see [decryptLocal]) is not pushed: no device
     * could read it. Throws if it is only [vaultKey] that can't read it.
     */
    suspend fun pushIfDirty(api: IconLibraryApi, vaultKey: ByteArray): Boolean = gate.work {
        if (!hasUnpushedChanges()) return@work false
        val cipherB64 = localCiphertext() ?: return@work false
        val local = decryptLocal(vaultKey, cipherB64) ?: return@work false

        // A device that has never synced the library (it was used standalone, or belonged to another account) is
        // dirty because of its own icons. Pushing them with the server's current version would replace the
        // account's library and delete the icons added on other devices: merge instead. If the server's copy
        // cannot be read, this throws and the local library stays dirty (never overwrite what cannot be seen).
        if (getServerVersion() == 0) {
            val server = api.fetch()
            if (server.version > 0 && server.encryptedPayload.isNotEmpty()) {
                val serverBlob = IconLibraryCrypto.decrypt(vaultKey, Base64.getDecoder().decode(server.encryptedPayload))
                val merged = IconDedup.merge(serverBlob.icons, local.icons)
                val mergedB64 = Base64.getEncoder().encodeToString(
                    IconLibraryCrypto.encrypt(vaultKey, IconLibraryBlob(version = 1, icons = merged)),
                )
                val result = api.update(mergedB64, server.version)
                settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_CIPHERTEXT, mergedB64))
                settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_SERVER_VERSION, result.version.toString()))
                settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_DIRTY, "false"))
                return@work true
            }
        }
        pushCiphertext(api, cipherB64)
        true
    }

    /**
     * Drop local state. Called on vault lock so the in-memory + on-disk
     * ciphertext stops shadowing the real data once the key is gone.
     * We don't actually remove the ciphertext — it's useless without
     * the vault key anyway, and keeping it avoids a round-trip to the
     * server on next unlock.
     */
    suspend fun clearDirtyFlag() {
        settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_DIRTY, "false"))
    }

    /**
     * Internal: PUT with the current server version; on 409 refetch the
     * current version and retry once. On success records the new
     * version and clears the dirty flag, unless the library was changed
     * meanwhile: a [save] doesn't wait for this.
     */
    private suspend fun pushCiphertext(api: IconLibraryApi, payloadB64: String) {
        val v1 = getServerVersion()
        val result = try {
            api.update(payloadB64, v1)
        } catch (e: Exception) {
            if (!isVersionConflict(e)) throw e
            val fresh = api.fetch()
            api.update(payloadB64, fresh.version)
        }
        db.withTransaction {
            settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_SERVER_VERSION, result.version.toString()))
            if (localCiphertext() == payloadB64) {
                settingsDao.set(SettingsEntity(SettingsKeys.ICON_LIBRARY_DIRTY, "false"))
            }
        }
    }

    private fun isVersionConflict(e: Exception): Boolean =
        e is ApiException && e.statusCode == 409

    // --- Content de-duplication ------------------------------------------

    /**
     * Add one icon with content de-dup. If an existing icon matches by either
     * hash, returns [current] unchanged (the caller keeps the existing icon).
     * Otherwise persists and returns the new list. Throws when the count or
     * byte cap would be exceeded.
     */
    suspend fun addIcon(
        ticket: VaultSession.Ticket,
        current: List<LibraryIcon>,
        label: String,
        dataUrl: String,
        sourceBytes: ByteArray?,
    ): List<LibraryIcon> {
        return when (val plan = IconDedup.planAdd(current, label, dataUrl, sourceBytes, { newIconId() }, { nowIso() })) {
            is IconDedup.AddPlan.Duplicate -> current
            is IconDedup.AddPlan.CountCapExceeded ->
                throw IllegalStateException("Icon library is full ($MAX_LIBRARY_ICONS max). Delete some icons first.")
            is IconDedup.AddPlan.ByteCapExceeded ->
                throw IllegalStateException("Icon library is full (size limit). Delete some icons first.")
            is IconDedup.AddPlan.Added -> save(ticket, plan.icons).icons
        }
    }

    /**
     * Add many icons in one persisted write. De-dups against [current] AND
     * within the batch; respects the count and byte caps, counting skipped
     * icons as overflow. Returns the resulting list and a tally.
     */
    suspend fun addIconsBatch(
        ticket: VaultSession.Ticket,
        current: List<LibraryIcon>,
        items: List<IconInput>,
    ): Pair<List<LibraryIcon>, BatchResult> {
        val (next, result) = IconDedup.planBatch(current, items, { newIconId() }, { nowIso() })
        if (result.added > 0) save(ticket, next)
        return next to result
    }

    /** One icon to add via [addIcon] / [addIconsBatch], before it gets an id. */
    class IconInput(val label: String, val dataUrl: String, val sourceBytes: ByteArray?)

    /** Outcome of [addIconsBatch], for user-facing reporting. */
    class BatchResult(val added: Int, val duplicates: Int, val overflow: Int)

    companion object {
        private fun nowIso(): String = java.time.Instant.now().toString()

        /** Generate a fresh library-icon id. Intentionally small wrapper so
         *  callers don't need to know we're using UUIDs. */
        fun newIconId(): String = UUID.randomUUID().toString()
    }
}
