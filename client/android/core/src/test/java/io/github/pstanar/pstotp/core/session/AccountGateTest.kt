package io.github.pstanar.pstotp.core.session

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AccountGateTest {

    private val gate = AccountGate()
    private val events = mutableListOf<String>()

    @Test
    fun `a change waits for the work that is running, which can see it coming`() = runBlocking {
        val answer = CompletableDeferred<Unit>()
        val work = launch(start = CoroutineStart.UNDISPATCHED) {
            gate.work {
                assertFalse(gate.isChanging)
                answer.await()
                assertTrue(gate.isChanging)
                events += "work"
            }
        }
        val change = launch(start = CoroutineStart.UNDISPATCHED) { gate.change { events += "change" } }
        assertTrue(events.isEmpty())

        answer.complete(Unit)
        work.join()
        change.join()

        assertEquals(listOf("work", "change"), events)
        assertFalse(gate.isChanging)
    }

    @Test
    fun `work waits for a change that is running`() = runBlocking {
        val stored = CompletableDeferred<Unit>()
        val change = launch(start = CoroutineStart.UNDISPATCHED) {
            gate.change {
                stored.await()
                events += "change"
            }
        }
        val work = launch(start = CoroutineStart.UNDISPATCHED) { gate.work { events += "work" } }

        stored.complete(Unit)
        change.join()
        work.join()

        assertEquals(listOf("change", "work"), events)
    }

    @Test
    fun `a change that fails or is cancelled is over`() = runBlocking {
        runCatching { gate.change { error("refused") } }
        val answer = CompletableDeferred<Unit>()
        val work = launch(start = CoroutineStart.UNDISPATCHED) { gate.work { answer.await() } }
        val change = launch(start = CoroutineStart.UNDISPATCHED) { gate.change { } }
        change.cancel()
        change.join()

        assertFalse(gate.isChanging)
        answer.complete(Unit)
        work.join()
    }
}
