package io.github.pstanar.pstotp.core.session

import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Keeps work for the signed-in account and a change of that account apart. Requests are sent with whatever tokens the
 * device has at that moment, and their answers are stored for whatever account it is in by then. So a sync that is
 * still running when the account changes could write one account's data to the other.
 *
 * Don't call [work] or [change] from inside either: they would wait for each other forever.
 */
class AccountGate {

    private val mutex = Mutex()
    private val waitingChanges = AtomicInteger()

    /** Whether the account is about to change. Long work should stop between two requests then. */
    val isChanging: Boolean get() = waitingChanges.get() > 0

    /** Runs requests for the signed-in account, and stores their answers. */
    suspend fun <T> work(block: suspend () -> T): T = mutex.withLock { block() }

    /** Signs in or out, once the [work] that is running has ended. */
    suspend fun <T> change(block: suspend () -> T): T {
        waitingChanges.incrementAndGet()
        try {
            return mutex.withLock { block() }
        } finally {
            waitingChanges.decrementAndGet()
        }
    }

    companion object {
        /** The app's one gate: two open windows of the app use the same account. */
        val shared: AccountGate = AccountGate()
    }
}
