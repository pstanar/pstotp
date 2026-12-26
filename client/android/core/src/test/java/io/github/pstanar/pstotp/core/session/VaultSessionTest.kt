package io.github.pstanar.pstotp.core.session

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import kotlin.concurrent.thread

class VaultSessionTest {

    /** A deadlock fails the test instead of hanging the build. */
    @get:Rule
    val timeout: Timeout = Timeout.seconds(10)

    private val oldKey = ByteArray(32) { 1 }
    private val newKey = ByteArray(32) { 2 }
    private val wiped = ByteArray(32)
    private val session = VaultSession()

    private fun openWith(key: ByteArray) = assertTrue(session.open(session.begin(), key))

    private fun currentKey(): ByteArray? = session.begin().key

    /** Runs up to the first real suspension before returning, so the order of the steps is fixed. */
    private fun <T> CoroutineScope.start(block: suspend () -> T): Deferred<Result<T>> =
        async(start = CoroutineStart.UNDISPATCHED) { runCatching { block() } }

    private fun assertCancelled(result: Result<Unit>) {
        val error = result.exceptionOrNull()
        assertTrue("was $error", error is SignInCancelledException)
        assertEquals("The vault was locked, so connecting was cancelled.", error?.message)
    }

    private fun assertLocked(result: Result<*>) {
        val error = result.exceptionOrNull()
        assertTrue("was $error", error is VaultLockedException)
        assertEquals("Vault is locked", error?.message)
    }

    // --- tickets and lock ---

    @Test
    fun `a ticket's key survives a lock`() {
        openWith(oldKey)
        assertTrue(session.isUnlocked.value)
        val ticket = session.begin()

        session.lock()

        assertArrayEquals(oldKey, ticket.key)
        assertNull(currentKey())
        assertFalse(session.isUnlocked.value)
    }

    @Test
    fun `changing a copy does not change the session`() {
        val given = oldKey.copyOf()
        openWith(given)
        given.fill(0)
        assertArrayEquals(oldKey, currentKey())

        session.begin().key!!.fill(0)

        assertArrayEquals(oldKey, currentKey())
    }

    @Test
    fun `closing a ticket wipes its copy only`() {
        openWith(oldKey)
        val ticket = session.begin()
        val copy = ticket.key!!

        ticket.close()

        assertArrayEquals(wiped, copy)
        assertNull(ticket.key)
        assertArrayEquals(oldKey, currentKey())
    }

    @Test
    fun `a listener to isUnlocked does not hold up other threads`() = runBlocking {
        val seen = mutableListOf<Boolean>()
        val listener = launch(Dispatchers.Unconfined) {
            session.isUnlocked.collect {
                thread { session.begin() }.join()
                seen += it
            }
        }

        openWith(oldKey)
        session.lock()

        listener.cancel()
        assertEquals(listOf(false, true, false), seen)
    }

    // --- open ---

    @Test
    fun `open is refused after a lock`() {
        val ticket = session.begin()
        session.lock()

        assertFalse(session.open(ticket, oldKey))

        assertNull(currentKey())
        assertFalse(session.isUnlocked.value)
    }

    @Test
    fun `open is refused after the key was replaced`() = runBlocking {
        val unlocking = session.begin()
        session.adopt(session.begin(), newKey, cancelOnLock = true) { it() }

        assertFalse(session.open(unlocking, oldKey))

        assertArrayEquals(newKey, currentKey())
    }

    // --- write ---

    @Test
    fun `a save that began before a lock keeps its key`() = runBlocking {
        openWith(oldKey)
        val ticket = session.begin()
        session.lock()

        val used = session.write(ticket) { it.copyOf() }

        assertArrayEquals(oldKey, used)
    }

    @Test
    fun `unlocking with the same key does not count as a key change`() = runBlocking {
        openWith(oldKey)
        val ticket = session.begin()
        session.lock()
        openWith(oldKey)
        session.lock()

        assertArrayEquals(oldKey, session.write(ticket) { it.copyOf() })
    }

    @Test
    fun `a save that waited for a key change uses the new key`() = runBlocking {
        openWith(oldKey)
        val release = CompletableDeferred<Unit>()
        val adopting = start {
            session.adopt(session.begin(), newKey, cancelOnLock = true) { beforeCommit ->
                release.await()
                beforeCommit()
            }
        }
        var saved = false
        val saving = start {
            session.write(session.begin()) {
                saved = true
                it.copyOf()
            }
        }
        assertFalse(saved)

        release.complete(Unit)

        adopting.await().getOrThrow()
        assertArrayEquals(newKey, saving.await().getOrThrow())
    }

    @Test
    fun `a save is refused when the key was replaced and the vault is locked`() = runBlocking {
        openWith(oldKey)
        val ticket = session.begin()
        session.adopt(session.begin(), newKey, cancelOnLock = true) { it() }
        session.lock()
        var saved = false

        assertLocked(runCatching { session.write(ticket) { saved = true } })

        assertFalse(saved)
    }

    @Test
    fun `a closed ticket never encrypts with its wiped key`() = runBlocking {
        openWith(oldKey)
        val ticket = session.begin()
        ticket.close()

        assertArrayEquals(oldKey, session.write(ticket) { it.copyOf() })
        session.lock()
        assertLocked(runCatching { session.write(ticket) {} })
    }

    @Test
    fun `lock does not wait for a save`() = runBlocking {
        openWith(oldKey)
        val release = CompletableDeferred<Unit>()
        val saving = start {
            session.write(session.begin()) {
                release.await()
                it.copyOf()
            }
        }

        session.lock()

        assertFalse(session.isUnlocked.value)
        assertFalse(saving.isCompleted)
        release.complete(Unit)
        assertArrayEquals(oldKey, saving.await().getOrThrow())
    }

    // --- adopt ---

    @Test
    fun `a failed adopt keeps the old key`() = runBlocking {
        openWith(oldKey)
        val ticket = session.begin()
        val failure = IllegalStateException("disk full")

        val result = runCatching { session.adopt(ticket, newKey, cancelOnLock = true) { throw failure } }

        // With assertions on, coroutines rethrow a copy that has the original as its cause.
        val error = result.exceptionOrNull()
        assertTrue("was $error", error === failure || error?.cause === failure)
        assertArrayEquals(oldKey, currentKey())
        // The old key is still the vault's, so work that began before the attempt can go on, also after a lock.
        session.lock()
        assertArrayEquals(oldKey, session.write(ticket) { it.copyOf() })
    }

    @Test
    fun `a lock cancels a sign-in`() = runBlocking {
        openWith(oldKey)
        val ticket = session.begin()
        val release = CompletableDeferred<Unit>()
        var committed = false
        val adopting = start {
            session.adopt(ticket, newKey, cancelOnLock = true) { beforeCommit ->
                release.await()
                beforeCommit()
                committed = true
            }
        }

        session.lock()
        release.complete(Unit)

        assertCancelled(adopting.await())
        assertFalse(committed)
        assertNull(currentKey())
        assertArrayEquals(oldKey, session.write(ticket) { it.copyOf() })
    }

    @Test
    fun `a cancelled sign-in is not adopted when persist hides the refusal`() = runBlocking {
        openWith(oldKey)
        val ticket = session.begin()

        val result = runCatching {
            session.adopt(ticket, newKey, cancelOnLock = true) { beforeCommit ->
                session.lock()
                runCatching { beforeCommit() }
            }
        }

        assertCancelled(result)
        // Still the vault's key, so the change was not counted either.
        assertArrayEquals(oldKey, session.write(ticket) { it.copyOf() })
    }

    @Test
    fun `a lock before adopt starts cancels it`() = runBlocking {
        openWith(oldKey)
        val ticket = session.begin()
        session.lock()
        var persisted = false

        assertCancelled(runCatching { session.adopt(ticket, newKey, cancelOnLock = true) { persisted = true } })

        assertFalse(persisted)
    }

    @Test
    fun `a lock after the last check leaves the vault locked with the new key`() = runBlocking {
        openWith(oldKey)
        val ticket = session.begin()

        session.adopt(ticket, newKey, cancelOnLock = true) { beforeCommit ->
            beforeCommit()
            session.lock()
        }

        assertNull(currentKey())
        assertFalse(session.isUnlocked.value)
        assertLocked(runCatching { session.write(ticket) {} })
    }

    @Test
    fun `a registration finishes after a lock`() = runBlocking {
        openWith(oldKey)
        val ticket = session.begin()
        val release = CompletableDeferred<Unit>()
        var committed = false
        val adopting = start {
            session.adopt(ticket, newKey, cancelOnLock = false) { beforeCommit ->
                release.await()
                beforeCommit()
                committed = true
            }
        }

        session.lock()
        release.complete(Unit)

        adopting.await().getOrThrow()
        assertTrue(committed)
        assertNull(currentKey())
        assertFalse(session.isUnlocked.value)
        // The old key is no longer the vault's, even though the new one never reached memory.
        assertLocked(runCatching { session.write(ticket) {} })
    }

    @Test
    fun `an adopt from the lock screen opens the vault`() = runBlocking {
        val given = newKey.copyOf()

        session.adopt(session.begin(), given, cancelOnLock = true) { it() }
        given.fill(0)

        assertArrayEquals(newKey, currentKey())
        assertTrue(session.isUnlocked.value)
    }

    @Test
    fun `a vault reopened during a registration gets the new key`() = runBlocking {
        openWith(oldKey)
        val release = CompletableDeferred<Unit>()
        val adopting = start {
            session.adopt(session.begin(), newKey, cancelOnLock = false) { beforeCommit ->
                release.await()
                beforeCommit()
            }
        }
        session.lock()
        openWith(oldKey)

        release.complete(Unit)

        adopting.await().getOrThrow()
        assertArrayEquals(newKey, currentKey())
        assertTrue(session.isUnlocked.value)
    }

    @Test
    fun `leaving the screen does not stop an adopt`() = runBlocking {
        openWith(oldKey)
        val release = CompletableDeferred<Unit>()
        var committed = false
        val screen = launch(start = CoroutineStart.UNDISPATCHED) {
            session.adopt(session.begin(), newKey, cancelOnLock = true) { beforeCommit ->
                release.await()
                beforeCommit()
                committed = true
            }
        }

        screen.cancel()
        release.complete(Unit)
        screen.join()

        assertTrue(committed)
        assertArrayEquals(newKey, currentKey())
    }
}
