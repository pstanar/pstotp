package io.github.pstanar.pstotp.core.util

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.concurrent.CountDownLatch

class LocalNetworkGateTest {

    private val events = mutableListOf<String>()
    private var missing = true
    private var refused = false

    private fun CoroutineScope.gate(limitMs: Long = 3_000, isLocal: (String) -> Boolean) =
        LocalNetworkGate(this, { missing }, { refused }, limitMs, isLocal).apply { ask = { events += "ask" } }

    private suspend fun awaitEvents(count: Int) = withTimeout(5_000) { while (events.size < count) delay(5) }

    @Test
    fun `runs at once when the permission is there or not needed`() = runBlocking {
        missing = false
        gate { throw AssertionError("looked up") }.run("url") { events += "run" }
        assertEquals(listOf("run"), events)
    }

    @Test
    fun `asks first for a local server, and runs once answered`() = runBlocking {
        val gate = gate { true }
        gate.run("url") { events += "run" }
        awaitEvents(1)
        assertEquals(listOf("ask"), events)
        gate.resume()
        gate.resume()
        assertEquals(listOf("ask", "run"), events)
    }

    @Test
    fun `runs without asking for a server that is not local`() = runBlocking {
        gate { false }.run("url") { events += "run" }
        awaitEvents(1)
        assertEquals(listOf("run"), events)
    }

    @Test
    fun `after a refusal only the user's own actions ask again`() = runBlocking {
        refused = true
        val gate = gate { true }
        gate.run("url", automatic = true) { events += "sync" }
        assertEquals(listOf("sync"), events)
        gate.run("url") { events += "tap" }
        awaitEvents(2)
        assertEquals(listOf("sync", "ask"), events)
    }

    @Test
    fun `a tap during a slow lookup takes over, for its own server`() = runBlocking {
        val slow = CountDownLatch(1)
        val gate = gate { url -> if (url == "slow") slow.await(); url == "slow" }
        gate.run("slow", automatic = true) { events += "sync" }
        delay(50)
        gate.run("public") { events += "tap" }
        try {
            awaitEvents(1)
        } finally {
            slow.countDown()
        }
        delay(100)
        assertEquals(listOf("tap"), events)
    }

    @Test
    fun `automatic work does not replace a waiting tap, and a double tap runs once`() = runBlocking {
        val gate = gate { Thread.sleep(50); false }
        gate.run("url") { events += "tap" }
        gate.run("url") { events += "tap" }
        gate.run("url", automatic = true) { events += "sync" }
        awaitEvents(1)
        delay(150)
        assertEquals(listOf("tap"), events)
    }

    @Test
    fun `a lookup that hangs does not hold the action back`() = runBlocking {
        val hung = CountDownLatch(1)
        gate(limitMs = 50) { hung.await(); true }.run("url") { events += "run" }
        try {
            withTimeout(2_000) { while (events.isEmpty()) delay(5) }
        } finally {
            hung.countDown()
        }
        delay(50)
        assertEquals(listOf("run"), events)
    }
}
