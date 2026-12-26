package io.github.pstanar.pstotp.core.session

import io.github.pstanar.pstotp.core.crypto.Hash
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * There is no key to save with: the vault is locked, and the work has no usable key of its own. Either the vault key was
 * replaced since the work began, or its ticket was taken while the vault was locked, or the ticket was already closed.
 */
class VaultLockedException : Exception("Vault is locked")

/** The vault was locked while a sign-in was replacing its key, so nothing was changed. */
class SignInCancelledException : Exception("The vault was locked, so connecting was cancelled.")

/**
 * The only owner of the vault key in memory. Everything else works with copies, taken when an operation begins (see
 * [begin]), so a lock can wipe the key at any moment without breaking work that is already running.
 *
 * Saves and key changes exclude each other, so nothing is encrypted with a key that is being replaced. A lock excludes
 * nothing and never waits.
 */
class VaultSession {

    /**
     * What an operation knew when it began. Close it when the operation ends, to wipe its copy of the key.
     */
    class Ticket internal constructor(
        key: ByteArray?,
        internal val lockCount: Int,
        internal val revision: Int,
    ) : AutoCloseable {

        /**
         * The ticket's own copy of the vault key; null if the vault was locked, or once the ticket is closed. Don't
         * modify the array, and don't keep it: [close] wipes it.
         */
        @Volatile
        var key: ByteArray? = key
            private set

        // Excludes close(), so a save can't pick up a half-wiped key.
        @Synchronized
        internal fun copyKey(): ByteArray? = key?.copyOf()

        @Synchronized
        override fun close() {
            key?.fill(0)
            key = null
        }
    }

    // Guards the four fields below. Held only to read or change them, never while other code runs: lock() needs it.
    private val stateLock = Any()
    private var key: ByteArray? = null

    /** Remembers which key was last in use, so that a change is noticed even while the vault is locked. */
    private var keyHash: String? = null
    private var lockCount = 0

    /** Goes up each time the vault key becomes a different one; locking and unlocking with the same key don't count. */
    private var revision = 0

    /** Held by a save or a key change from start to end. */
    private val changes = Mutex()

    private val _isUnlocked = MutableStateFlow(false)
    val isUnlocked: StateFlow<Boolean> = _isUnlocked.asStateFlow()

    /** Starts an operation that uses the key, or that will provide one. */
    fun begin(): Ticket = synchronized(stateLock) { Ticket(key?.copyOf(), lockCount, revision) }

    /** Wipes the key and returns at once. Work that has a ticket keeps its own copy. */
    fun lock() {
        synchronized(stateLock) {
            key?.fill(0)
            key = null
            lockCount++
        }
        publish()
    }

    /**
     * Unlocks the vault with [key], which is copied.
     *
     * @return false, with nothing changed, if since the [ticket] the vault was locked or its key was replaced. The first
     * would undo the lock, the second would bring back a key that no longer opens anything.
     */
    fun open(ticket: Ticket, key: ByteArray): Boolean {
        val hash = Hash.sha256Hex(key)
        val opened = synchronized(stateLock) {
            val current = ticket.lockCount == lockCount && ticket.revision == revision
            if (current) {
                noteKey(hash)
                putKey(key)
            }
            current
        }
        publish()
        return opened
    }

    /**
     * Runs one local save with the key it has to encrypt with. That is the ticket's own copy, also after a lock, unless
     * the vault key was replaced since: then it is the current key.
     *
     * The key is wiped when [block] ends. Keep network calls out of [block], since they would hold up other saves, and
     * don't call [write] or [adopt] from it: they would wait for each other forever.
     *
     * @throws VaultLockedException without running [block], if the ticket's key can't be used and the vault is locked.
     */
    suspend fun <T> write(ticket: Ticket, block: suspend (key: ByteArray) -> T): T = changes.withLock {
        val saveKey = keyFor(ticket) ?: throw VaultLockedException()
        try {
            block(saveKey)
        } finally {
            saveKey.fill(0)
        }
    }

    /**
     * Replaces the vault key: [persist] changes the stored data, then [newKey] (copied) takes over in memory. If
     * [persist] throws, the old key stays. Cancelling the caller stops neither step, because data that is already stored
     * under the new key must not be left with the old key in memory.
     *
     * A vault that was locked meanwhile stays locked. If it was also reopened, it gets the new key.
     *
     * @param cancelOnLock a lock since the [ticket] cancels the change, as long as [persist] has not committed.
     * @param persist must call `beforeCommit` as the last step before it commits and let its exception through, so that
     * the stored data is rolled back. Must not throw once it has committed: the old key would stay in memory while the
     * data is already stored under the new one. Must not call [write] or [adopt].
     * @throws SignInCancelledException if a lock cancelled the change.
     */
    suspend fun adopt(
        ticket: Ticket,
        newKey: ByteArray,
        cancelOnLock: Boolean,
        persist: suspend (beforeCommit: () -> Unit) -> Unit,
    ) {
        val adopted = newKey.copyOf()
        try {
            withContext(NonCancellable) {
                changes.withLock {
                    val hash = Hash.sha256Hex(adopted)
                    var cancelled = false
                    val checkNotLocked = {
                        if (cancelOnLock && wasLockedSince(ticket)) {
                            cancelled = true
                            throw SignInCancelledException()
                        }
                    }
                    checkNotLocked()
                    persist(checkNotLocked)
                    // Also when persist caught the exception instead of letting it through.
                    if (cancelled) throw SignInCancelledException()
                    synchronized(stateLock) {
                        noteKey(hash)
                        if (key != null || ticket.lockCount == lockCount) putKey(adopted)
                    }
                    publish()
                }
            }
        } finally {
            adopted.fill(0)
        }
    }

    private fun wasLockedSince(ticket: Ticket): Boolean =
        synchronized(stateLock) { ticket.lockCount != lockCount }

    /** A copy of the key a save has to use, or null if there is none. */
    private fun keyFor(ticket: Ticket): ByteArray? = synchronized(stateLock) {
        val own = if (ticket.revision == revision) ticket.copyKey() else null
        own ?: key?.copyOf()
    }

    /** Call with [stateLock] held. */
    private fun noteKey(hash: String) {
        if (hash == keyHash) return
        keyHash = hash
        revision++
    }

    /** Call with [stateLock] held. */
    private fun putKey(newKey: ByteArray) {
        key?.fill(0)
        key = newKey.copyOf()
    }

    /**
     * Brings [isUnlocked] up to date. Listeners may run inside the assignment, so it is made without [stateLock]; the
     * check afterwards corrects a value that another thread has overtaken.
     */
    private fun publish() {
        do {
            val unlocked = hasKey()
            _isUnlocked.value = unlocked
        } while (unlocked != hasKey())
    }

    private fun hasKey(): Boolean = synchronized(stateLock) { key != null }

    companion object {
        /** The app's one session, used by everything that needs the vault key. */
        val shared: VaultSession = VaultSession()
    }
}
