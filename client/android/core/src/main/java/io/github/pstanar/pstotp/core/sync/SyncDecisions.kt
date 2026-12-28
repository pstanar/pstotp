package io.github.pstanar.pstotp.core.sync

import io.github.pstanar.pstotp.core.api.ApiException

/**
 * The decisions [SyncService] makes while merging with the server, as pure functions: the database and the
 * network are what make them hard to test, the rules themselves are not.
 */
object SyncDecisions {

    /**
     * Whether a failed push says something about that entry only, so that the others can still be pushed. A problem with
     * the session, the connection or the server's load would hit them all.
     */
    fun concernsOnlyThisEntry(failure: ApiException): Boolean =
        failure.statusCode !in setOf(401, 403, 429) && failure.statusCode <= 500

    /** What identifies a local entry's content: anything a local edit or delete changes. */
    class LocalVersion(val payload: ByteArray, val updatedAt: Long, val deletedAt: Long?) {
        fun sameAs(other: LocalVersion): Boolean =
            updatedAt == other.updatedAt && deletedAt == other.deletedAt && payload.contentEquals(other.payload)
    }

    /**
     * After a push succeeded: whether the entry must stay pending because it changed (was edited or deleted)
     * while the request was in flight. Clearing the flag then loses the newer change: it would never be sent.
     * An entry that vanished locally has nothing left to push.
     */
    fun stillPendingAfterPush(pushed: LocalVersion, current: LocalVersion?): Boolean =
        current != null && !current.sameAs(pushed)

    /**
     * @param changedHere see [io.github.pstanar.pstotp.core.db.VaultEntryEntity.changedHere].
     * @param conflict the server just refused this device's version, because it has another one.
     */
    class LocalEntryState(
        val deleted: Boolean,
        val version: Int,
        val pendingSync: Boolean,
        val changedHere: Boolean,
        val conflict: Boolean,
        val sortOrder: Int,
    )
    class ServerEntryState(val deleted: Boolean, val version: Int, val sortOrder: Int)

    enum class PullAction {
        /** Nothing to do. */
        SKIP,
        /** The server has an entry this device has never seen. */
        INSERT,
        /** The server deleted it. */
        SOFT_DELETE,
        /** The server's version counts and there is no local change to lose: take payload and order. */
        REPLACE,
        /** Changed here and on the server: the server's state counts, and this device's version becomes a second entry. */
        KEEP_BOTH,
        /** Same version, but another device reordered: take only the sort order. */
        APPLY_SORT_ORDER,
    }

    /**
     * What to do with one server entry when pulling.
     *
     * The server's reorder does not bump entry versions, so a pure reorder on another device arrives as the same
     * version with a different sort order: it is applied when this entry has no unsent change and this device has
     * no unsent reorder of its own (that one is pushed first and wins).
     */
    fun pullAction(local: LocalEntryState?, server: ServerEntryState, localReorderPending: Boolean): PullAction {
        if (local == null) return if (server.deleted) PullAction.SKIP else PullAction.INSERT
        // A local deletion that has not reached the server yet must not be undone by a pull.
        if (local.deleted) return PullAction.SKIP
        if (local.changedHere && (local.conflict || server.deleted)) return PullAction.KEEP_BOTH
        if (server.deleted) return PullAction.SOFT_DELETE
        // Whatever its version: this device may have moved here from an account with other versions.
        if (local.conflict) return PullAction.REPLACE
        if (local.pendingSync) return PullAction.SKIP
        if (server.version > local.version) return PullAction.REPLACE
        if (!localReorderPending && server.sortOrder != local.sortOrder) return PullAction.APPLY_SORT_ORDER
        return PullAction.SKIP
    }
}
