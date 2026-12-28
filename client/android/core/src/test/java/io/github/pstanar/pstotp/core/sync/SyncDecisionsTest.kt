package io.github.pstanar.pstotp.core.sync

import io.github.pstanar.pstotp.core.api.ApiException
import io.github.pstanar.pstotp.core.api.SessionExpiredException
import io.github.pstanar.pstotp.core.sync.SyncDecisions.LocalEntryState
import io.github.pstanar.pstotp.core.sync.SyncDecisions.LocalVersion
import io.github.pstanar.pstotp.core.sync.SyncDecisions.PullAction
import io.github.pstanar.pstotp.core.sync.SyncDecisions.ServerEntryState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncDecisionsTest {

    // --- a refused push ---

    @Test
    fun `a push refused because of the entry itself does not concern the others`() {
        for (status in listOf(400, 404, 413, 500)) {
            assertTrue("$status", SyncDecisions.concernsOnlyThisEntry(ApiException(status, "")))
        }
    }

    @Test
    fun `a push that fails because of the session, the connection or the server's load concerns all entries`() {
        for (status in listOf(401, 403, 429, 502, 503, 504)) {
            assertFalse("$status", SyncDecisions.concernsOnlyThisEntry(ApiException(status, "")))
        }
        assertFalse(SyncDecisions.concernsOnlyThisEntry(SessionExpiredException()))
    }

    // --- edits during a push ---

    private fun version(payload: Int = 1, updatedAt: Long = 100, deletedAt: Long? = null) =
        LocalVersion(byteArrayOf(payload.toByte()), updatedAt, deletedAt)

    @Test
    fun `an entry untouched while it was pushed is no longer pending`() {
        assertFalse(SyncDecisions.stillPendingAfterPush(version(), version()))
    }

    @Test
    fun `an entry edited while its push was in flight stays pending`() {
        // Clearing the flag lost the newer edit: it was never sent.
        assertTrue(SyncDecisions.stillPendingAfterPush(pushed = version(payload = 1), current = version(payload = 2, updatedAt = 150)))
    }

    @Test
    fun `an edit that left the payload the same but changed the time still counts`() {
        assertTrue(SyncDecisions.stillPendingAfterPush(version(updatedAt = 100), version(updatedAt = 101)))
    }

    @Test
    fun `an entry deleted while its push was in flight stays pending`() {
        assertTrue(SyncDecisions.stillPendingAfterPush(version(), version(updatedAt = 150, deletedAt = 150)))
    }

    @Test
    fun `an entry that no longer exists has nothing left to push`() {
        assertFalse(SyncDecisions.stillPendingAfterPush(version(), null))
    }

    // --- pulling ---

    private fun local(
        deleted: Boolean = false,
        version: Int = 3,
        pending: Boolean = false,
        changed: Boolean = pending,
        conflict: Boolean = false,
        sort: Int = 0,
    ) = LocalEntryState(deleted, version, pending, changed, conflict, sort)

    private fun server(deleted: Boolean = false, version: Int = 3, sort: Int = 0) = ServerEntryState(deleted, version, sort)

    private fun action(l: LocalEntryState?, s: ServerEntryState, reorderPending: Boolean = false) =
        SyncDecisions.pullAction(l, s, reorderPending)

    @Test
    fun `an entry this device has never seen is inserted`() {
        assertEquals(PullAction.INSERT, action(null, server()))
    }

    @Test
    fun `an entry the server deleted is deleted here, once`() {
        assertEquals(PullAction.SOFT_DELETE, action(local(), server(deleted = true)))
        assertEquals(PullAction.SKIP, action(local(deleted = true), server(deleted = true)))
        assertEquals(PullAction.SKIP, action(null, server(deleted = true)))
    }

    @Test
    fun `a newer server version replaces a clean local entry`() {
        assertEquals(PullAction.REPLACE, action(local(version = 3), server(version = 4)))
    }

    @Test
    fun `a newer server version does not overwrite an unsent local edit`() {
        assertEquals(PullAction.SKIP, action(local(version = 3, pending = true), server(version = 4)))
    }

    @Test
    fun `a change that the server refused is kept next to the server's version`() {
        assertEquals(PullAction.KEEP_BOTH, action(local(pending = true, conflict = true), server(version = 4)))
        assertEquals(PullAction.KEEP_BOTH, action(local(pending = true, conflict = true), server(deleted = true)))
    }

    @Test
    fun `an unsent change survives a deletion on the server`() {
        assertEquals(PullAction.KEEP_BOTH, action(local(pending = true), server(deleted = true)))
    }

    @Test
    fun `an entry that is only pending because of a change of account gives way to the server's version`() {
        val moved = local(version = 0, pending = true, changed = false, conflict = true)
        assertEquals(PullAction.REPLACE, action(moved, server(version = 1)))
        assertEquals(PullAction.SOFT_DELETE, action(moved, server(deleted = true)))
    }

    @Test
    fun `a refused entry takes the server's version even if that is lower`() {
        assertEquals(PullAction.REPLACE, action(local(version = 7, pending = true, changed = false, conflict = true), server(version = 2)))
    }

    @Test
    fun `an entry deleted after its change was refused stays deleted`() {
        assertEquals(PullAction.SKIP, action(local(deleted = true, pending = true, conflict = true), server(version = 4)))
    }

    @Test
    fun `a pull never undoes a local deletion that has not been sent`() {
        assertEquals(PullAction.SKIP, action(local(deleted = true, version = 3), server(version = 4)))
    }

    @Test
    fun `a reorder on another device reaches this one even though the version did not change`() {
        // The server's reorder does not bump versions, so it used to be ignored forever.
        assertEquals(PullAction.APPLY_SORT_ORDER, action(local(version = 3, sort = 1), server(version = 3, sort = 5)))
    }

    @Test
    fun `an unsent local reorder wins over the server's order`() {
        assertEquals(PullAction.SKIP, action(local(sort = 1), server(sort = 5), reorderPending = true))
    }

    @Test
    fun `an entry with an unsent edit keeps its own position`() {
        assertEquals(PullAction.SKIP, action(local(sort = 1, pending = true), server(sort = 5)))
    }

    @Test
    fun `nothing changed means nothing to do`() {
        assertEquals(PullAction.SKIP, action(local(sort = 2), server(sort = 2)))
    }
}
