package io.github.pstanar.pstotp.core.sync

import androidx.room.withTransaction
import io.github.pstanar.pstotp.core.api.ApiClient
import io.github.pstanar.pstotp.core.api.ApiException
import io.github.pstanar.pstotp.core.api.ConflictException
import io.github.pstanar.pstotp.core.api.SessionExpiredException
import io.github.pstanar.pstotp.core.api.VaultApi
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.db.VaultEntryEntity
import io.github.pstanar.pstotp.core.model.api.VaultEntryDto
import io.github.pstanar.pstotp.core.model.api.VaultEntryUpsertResponse
import io.github.pstanar.pstotp.core.model.api.VaultSyncResponse
import io.github.pstanar.pstotp.core.repository.VaultRepository
import io.github.pstanar.pstotp.core.repository.open
import io.github.pstanar.pstotp.core.session.AccountGate
import io.github.pstanar.pstotp.core.session.VaultSession
import java.util.Base64

/**
 * Vault sync service: pulls server state and pushes local changes.
 *
 * The server's entryPayload (base64) decodes to the same byte format as the
 * local encryptedPayload (nonce || ciphertext+tag, AAD = entry ID). No
 * re-encryption is needed — the vault key is the same across all devices.
 */
class SyncService(
    private val db: AppDatabase,
    private val apiClient: ApiClient,
    private val vaultApi: VaultApi,
    private val session: VaultSession,
    private val gate: AccountGate = AccountGate.shared,
) {
    private val repository = VaultRepository(db)
    private val entryDao = db.vaultEntryDao()
    private val settingsDao = db.settingsDao()

    /**
     * Full sync: push local changes first, then pull server state.
     * Push-before-pull avoids overwriting local changes with stale server data.
     *
     * Only while connected: a sign-in moves the vault to the account's key before it replaces an earlier account's
     * tokens. A sync started in between would send entries under the new key to the earlier account. One that is already
     * running stops before its next request, and the sign-in waits for that (see [AccountGate]).
     */
    suspend fun fullSync(): SyncResult = gate.work {
        val connected = settingsDao.get(SettingsKeys.MODE) == SettingsKeys.MODE_CONNECTED
        if (!connected || !apiClient.hasTokens()) return@work SyncResult.NotConnected

        try {
            val push = pushAllPending()
            val pull = pullVault(push.conflicts)
            if (pull.conflictCopies.isEmpty()) {
                SyncResult.Success(pull.pulled, push.pushed, describe(push.refused))
            } else {
                val copies = pushCopies()
                SyncResult.Success(
                    pull.pulled, push.pushed + copies.pushed, copies.failure, pull.conflictCopies, copies.sessionExpired,
                )
            }
        } catch (_: AccountChangingException) {
            SyncResult.Stopped
        } catch (_: SessionExpiredException) {
            SyncResult.SessionExpired
        } catch (e: Exception) {
            SyncResult.Error(e.message ?: "Sync failed")
        }
    }

    private class AccountChangingException : Exception()

    private fun stopIfAccountChanges() {
        if (gate.isChanging) throw AccountChangingException()
    }

    private class PushResult(val pushed: Int, val refused: List<ApiException>, val conflicts: Set<String>)

    private class CopiesResult(val pushed: Int, val failure: String?, val sessionExpired: Boolean = false)

    /**
     * Sends the copies a pull made, along with anything else that is still pending. They are stored by now, so a failure
     * must not keep the sync from reporting them.
     */
    private suspend fun pushCopies(): CopiesResult = try {
        val push = pushAllPending()
        CopiesResult(push.pushed, describe(push.refused))
    } catch (_: AccountChangingException) {
        CopiesResult(0, null)
    } catch (e: SessionExpiredException) {
        CopiesResult(0, e.message, sessionExpired = true)
    } catch (e: Exception) {
        CopiesResult(0, e.message ?: "Sync failed")
    }

    private fun describe(refused: List<ApiException>): String? {
        val first = refused.firstOrNull() ?: return null
        val accounts = if (refused.size == 1) "1 account" else "${refused.size} accounts"
        return "$accounts could not be synced: ${first.message}"
    }

    private class PullResult(val pulled: Int, val conflictCopies: List<String>)

    /**
     * Pull vault entries from the server and merge into the local database.
     *
     * @param conflicts the entries whose push was just refused, because the server has another version.
     */
    private suspend fun pullVault(conflicts: Set<String>): PullResult {
        stopIfAccountChanges()
        val response = vaultApi.fetchVault()
        // One transaction, so that no edit gets in between reading an entry and replacing it.
        return session.begin().use { ticket ->
            db.withTransaction { merge(response, conflicts, ticket.key) }
        }
    }

    /** @param vaultKey null while the vault is locked. Entries changed on both sides then wait for a later sync. */
    private suspend fun merge(response: VaultSyncResponse, conflicts: Set<String>, vaultKey: ByteArray?): PullResult {
        val localEntries = entryDao.getAllIncludingDeleted().associateBy { it.id }
        val replaced = mutableListOf<VaultEntryEntity>()
        val reorderPending = repository.isPendingReorder()
        var pulled = 0

        for (serverEntry in response.entries) {
            val localEntry = localEntries[serverEntry.id]

            val action = SyncDecisions.pullAction(
                local = localEntry?.let {
                    SyncDecisions.LocalEntryState(
                        deleted = it.deletedAt != null,
                        version = it.entryVersion,
                        pendingSync = it.pendingSync,
                        changedHere = it.changedHere,
                        conflict = it.id in conflicts,
                        sortOrder = it.sortOrder,
                    )
                },
                server = SyncDecisions.ServerEntryState(
                    deleted = serverEntry.deletedAt != null,
                    version = serverEntry.entryVersion,
                    sortOrder = serverEntry.sortOrder,
                ),
                localReorderPending = reorderPending,
            )

            when (action) {
                SyncDecisions.PullAction.SKIP -> Unit
                SyncDecisions.PullAction.SOFT_DELETE, SyncDecisions.PullAction.REPLACE -> {
                    entryDao.upsert(localEntry!!.replacedBy(serverEntry))
                    if (serverEntry.deletedAt == null) pulled++
                }
                SyncDecisions.PullAction.APPLY_SORT_ORDER -> entryDao.updateSortOrder(serverEntry.id, serverEntry.sortOrder)
                SyncDecisions.PullAction.INSERT -> {
                    entryDao.upsert(
                        VaultEntryEntity(
                            id = serverEntry.id,
                            encryptedPayload = serverEntry.payload(),
                            sortOrder = serverEntry.sortOrder,
                            createdAt = System.currentTimeMillis(),
                            updatedAt = System.currentTimeMillis(),
                            entryVersion = serverEntry.entryVersion,
                            serverUpdatedAt = serverEntry.updatedAt,
                        )
                    )
                    pulled++
                }
                SyncDecisions.PullAction.KEEP_BOTH -> if (vaultKey != null) {
                    entryDao.upsert(localEntry!!.replacedBy(serverEntry))
                    if (serverEntry.deletedAt == null) pulled++
                    replaced += localEntry
                }
            }
        }

        // Last, so that the copies go to the end and don't get a name that the server's versions have.
        val copies = if (vaultKey == null || replaced.isEmpty()) emptyList() else addCopies(vaultKey, replaced)

        settingsDao.set(SettingsEntity(SettingsKeys.LAST_SYNC_AT, response.serverTime))
        return PullResult(pulled, copies)
    }

    /**
     * Adds this device's versions that the server's have [replaced] as entries of their own. There is none if both are the
     * same: then the server had taken the change, and only its answer got lost. A version that can't be read is not worth
     * a copy.
     *
     * @return the names of the copies.
     */
    private suspend fun addCopies(vaultKey: ByteArray, replaced: List<VaultEntryEntity>): List<String> {
        val entries = entryDao.getAll().open(vaultKey).first.entries.toMutableList()
        val current = entries.associate { it.id to it.toPlaintext() }
        return replaced.open(vaultKey).first.entries
            .filter { it.toPlaintext() != current[it.id] }
            .map { mine ->
                val copy = repository.addEntry(vaultKey, ConflictNames.rename(mine, entries).toPlaintext())
                entries += copy
                ConflictNames.describe(copy)
            }
    }

    /**
     * Push all locally modified entries to the server. An entry that the server refuses stays pending and doesn't stop
     * the others.
     */
    private suspend fun pushAllPending(): PushResult {
        val pending = entryDao.getPendingSync()
        val refused = mutableListOf<ApiException>()
        val conflicts = mutableSetOf<String>()
        var pushed = 0

        for (entity in pending) {
            stopIfAccountChanges()
            try {
                if (pushEntry(entity)) pushed++ else conflicts += entity.id
            } catch (e: ApiException) {
                if (!SyncDecisions.concernsOnlyThisEntry(e)) throw e
                refused += e
            }
        }

        // Push sort order if entries were pushed or reorder is pending
        val reorderPending = repository.isPendingReorder()
        if (pushed > 0 || reorderPending) {
            stopIfAccountChanges()
            val allLocal = entryDao.getAll()
            vaultApi.reorderEntries(allLocal.map { it.id })
            repository.clearPendingReorder()
        }

        return PushResult(pushed, refused, conflicts)
    }

    /**
     * Push a single entry to the server.
     * Returns false if the server has another version. The entry then stays pending until the pull has settled that. Any
     * other failure is thrown, and the entry stays pending too.
     */
    private suspend fun pushEntry(entity: VaultEntryEntity): Boolean {
        val payloadB64 = Base64.getEncoder().encodeToString(entity.encryptedPayload)

        if (entity.deletedAt != null) {
            // The tombstone is only dropped once the server confirmed the deletion or has never heard of the entry:
            // without it, the entry would come back at the next pull.
            try {
                vaultApi.deleteEntry(entity.id)
            } catch (e: ApiException) {
                if (e.statusCode != 404) throw e
            }
            entryDao.hardDelete(entity.id)
            return true
        }

        val response = try {
            upsert(entity, payloadB64)
        } catch (_: ConflictException) {
            return false
        }
        // Clearing the pending flag of an entry that changed while the request was in flight would lose that change.
        db.withTransaction {
            if (changedSince(entity)) {
                entryDao.updateServerState(entity.id, response.entryVersion, response.updatedAt)
            } else {
                entryDao.markSynced(entity.id, response.entryVersion, response.updatedAt)
            }
        }
        return true
    }

    /**
     * A server that is behind the version this device had synced was restored from a backup. Its copy may hold an old
     * secret, so this device's copy replaces it.
     */
    private suspend fun upsert(entity: VaultEntryEntity, payload: String): VaultEntryUpsertResponse = try {
        vaultApi.upsertEntry(entity.id, payload, entity.entryVersion)
    } catch (e: ConflictException) {
        val serverVersion = e.currentVersion
        if (serverVersion == null || serverVersion >= entity.entryVersion) throw e
        stopIfAccountChanges()
        vaultApi.upsertEntry(entity.id, payload, serverVersion)
    }

    private suspend fun changedSince(pushed: VaultEntryEntity): Boolean =
        SyncDecisions.stillPendingAfterPush(pushed.toLocalVersion(), entryDao.getById(pushed.id)?.toLocalVersion())
}

private fun VaultEntryDto.payload(): ByteArray = Base64.getDecoder().decode(entryPayload)

/** The entry as the server has it: nothing is left to send. */
private fun VaultEntryEntity.replacedBy(server: VaultEntryDto): VaultEntryEntity {
    val now = System.currentTimeMillis()
    return copy(
        encryptedPayload = server.payload(),
        sortOrder = server.sortOrder,
        updatedAt = now,
        deletedAt = if (server.deletedAt != null) now else null,
        pendingSync = false,
        changedHere = false,
        entryVersion = server.entryVersion,
        serverUpdatedAt = server.updatedAt,
    )
}

private fun VaultEntryEntity.toLocalVersion() = SyncDecisions.LocalVersion(encryptedPayload, updatedAt, deletedAt)

sealed class SyncResult {
    /**
     * The server's state was fetched. [failure] says why some local changes could not be sent, if there are any.
     * [conflictCopies] names the accounts added for changes that the server had another version of. [sessionExpired]: only
     * after these were added.
     */
    data class Success(
        val pulled: Int,
        val pushed: Int = 0,
        val failure: String? = null,
        val conflictCopies: List<String> = emptyList(),
        val sessionExpired: Boolean = false,
    ) : SyncResult()
    data class Error(val message: String) : SyncResult()
    data object NotConnected : SyncResult()
    /** The account is changing. What was not synced yet stays pending. */
    data object Stopped : SyncResult()
    data object SessionExpired : SyncResult()
}
