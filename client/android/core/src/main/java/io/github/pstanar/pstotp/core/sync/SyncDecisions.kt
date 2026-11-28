package io.github.pstanar.pstotp.core.sync

import io.github.pstanar.pstotp.core.api.ApiException

/**
 * The decisions [SyncService] makes while merging with the server, as pure functions: the database and the
 * network are what make them hard to test, the rules themselves are not.
 */
object SyncDecisions {

    /**
     * Whether the tombstone of a locally deleted entry may be dropped after trying to delete it on the server.
     *
     * Only when the server confirmed ([failure] null) or has never heard of the entry (404). Any other failure
     * (offline, a 5xx, a throttle) must keep it: dropping it means the deletion is never sent and the entry comes
     * back at the next pull.
     */
    fun tombstoneCanBeDropped(failure: Throwable?): Boolean =
        failure == null || (failure is ApiException && failure.statusCode == 404)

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

    class LocalEntryState(val deleted: Boolean, val version: Int, val pendingSync: Boolean, val sortOrder: Int)
    class ServerEntryState(val deleted: Boolean, val version: Int, val sortOrder: Int)

    enum class PullAction {
        /** Nothing to do. */
        SKIP,
        /** The server has an entry this device has never seen. */
        INSERT,
        /** The server deleted it. */
        SOFT_DELETE,
        /** The server has a newer version and there is no unsent local change: take payload and order. */
        REPLACE,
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
        if (server.deleted) {
            return if (local != null && !local.deleted) PullAction.SOFT_DELETE else PullAction.SKIP
        }
        if (local == null) return PullAction.INSERT
        // A local deletion that has not reached the server yet must not be undone by a pull.
        if (local.deleted) return PullAction.SKIP
        if (local.pendingSync) return PullAction.SKIP
        if (server.version > local.version) return PullAction.REPLACE
        if (!localReorderPending && server.sortOrder != local.sortOrder) return PullAction.APPLY_SORT_ORDER
        return PullAction.SKIP
    }
}
