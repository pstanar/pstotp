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
import io.github.pstanar.pstotp.core.model.api.VaultEntryUpsertResponse
import io.github.pstanar.pstotp.core.session.AccountGate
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
    private val repository: io.github.pstanar.pstotp.core.repository.VaultRepository? = null,
    private val gate: AccountGate = AccountGate.shared,
) {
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
            val pulled = pullVault()
            SyncResult.Success(pulled, push.pushed, describe(push.refused))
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

    private class PushResult(val pushed: Int, val refused: List<ApiException>)

    private fun describe(refused: List<ApiException>): String? {
        val first = refused.firstOrNull() ?: return null
        val accounts = if (refused.size == 1) "1 account" else "${refused.size} accounts"
        return "$accounts could not be synced: ${first.message}"
    }

    /**
     * Pull vault entries from the server and merge into the local database.
     * Returns the number of entries pulled.
     */
    private suspend fun pullVault(): Int {
        stopIfAccountChanges()
        val response = vaultApi.fetchVault()
        val localEntries = entryDao.getAllIncludingDeleted().associateBy { it.id }

        var pulled = 0

        val reorderPending = repository?.isPendingReorder() == true

        for (serverEntry in response.entries) {
            val localEntry = localEntries[serverEntry.id]
            val serverPayload = Base64.getDecoder().decode(serverEntry.entryPayload)

            val action = SyncDecisions.pullAction(
                local = localEntry?.let {
                    SyncDecisions.LocalEntryState(it.deletedAt != null, it.entryVersion, it.pendingSync, it.sortOrder)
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
                SyncDecisions.PullAction.SOFT_DELETE -> entryDao.softDelete(serverEntry.id)
                SyncDecisions.PullAction.APPLY_SORT_ORDER -> entryDao.updateSortOrder(serverEntry.id, serverEntry.sortOrder)
                SyncDecisions.PullAction.INSERT -> {
                    entryDao.upsert(
                        VaultEntryEntity(
                            id = serverEntry.id,
                            encryptedPayload = serverPayload,
                            sortOrder = serverEntry.sortOrder,
                            createdAt = System.currentTimeMillis(),
                            updatedAt = System.currentTimeMillis(),
                            entryVersion = serverEntry.entryVersion,
                            serverUpdatedAt = serverEntry.updatedAt,
                        )
                    )
                    pulled++
                }
                SyncDecisions.PullAction.REPLACE -> {
                    entryDao.upsert(
                        localEntry!!.copy(
                            encryptedPayload = serverPayload,
                            sortOrder = serverEntry.sortOrder,
                            updatedAt = System.currentTimeMillis(),
                            entryVersion = serverEntry.entryVersion,
                            serverUpdatedAt = serverEntry.updatedAt,
                            pendingSync = false,
                        )
                    )
                    pulled++
                }
            }
        }

        settingsDao.set(SettingsEntity(SettingsKeys.LAST_SYNC_AT, response.serverTime))
        return pulled
    }

    /**
     * Push all locally modified entries to the server. An entry that the server refuses stays pending and doesn't stop
     * the others.
     */
    private suspend fun pushAllPending(): PushResult {
        val pending = entryDao.getPendingSync()
        val refused = mutableListOf<ApiException>()
        var pushed = 0

        for (entity in pending) {
            stopIfAccountChanges()
            try {
                if (pushEntry(entity)) pushed++
            } catch (e: ApiException) {
                if (!SyncDecisions.concernsOnlyThisEntry(e)) throw e
                refused += e
            }
        }

        // Push sort order if entries were pushed or reorder is pending
        val reorderPending = repository?.isPendingReorder() == true
        if (pushed > 0 || reorderPending) {
            stopIfAccountChanges()
            val allLocal = entryDao.getAll()
            vaultApi.reorderEntries(allLocal.map { it.id })
            repository?.clearPendingReorder()
        }

        return PushResult(pushed, refused)
    }

    /**
     * Push a single entry to the server.
     * Returns false on a conflict that the server's copy won. Any other failure is thrown, and the entry stays pending.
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
            // The server's copy wins, also if this device moved here from an account with other versions. An entry that
            // changed while the request was in flight stays pending: it may have been deleted.
            db.withTransaction { if (!changedSince(entity)) entryDao.fetchAgain(entity.id) }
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

private fun VaultEntryEntity.toLocalVersion() = SyncDecisions.LocalVersion(encryptedPayload, updatedAt, deletedAt)

sealed class SyncResult {
    /** The server's state was fetched. [failure] says why some local changes could not be sent, if there are any. */
    data class Success(val pulled: Int, val pushed: Int = 0, val failure: String? = null) : SyncResult()
    data class Error(val message: String) : SyncResult()
    data object NotConnected : SyncResult()
    /** The account is changing. What was not synced yet stays pending. */
    data object Stopped : SyncResult()
    data object SessionExpired : SyncResult()
}
