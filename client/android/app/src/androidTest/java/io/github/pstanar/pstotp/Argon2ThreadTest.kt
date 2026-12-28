package io.github.pstanar.pstotp

import io.github.pstanar.pstotp.ViewModelTests.onMain
import io.github.pstanar.pstotp.core.crypto.Argon2
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/** A hash takes long enough to freeze the app, and registering makes nine. */
class Argon2ThreadTest {

    private val salt = ByteArray(16)

    @Test
    fun hashingWithThePinnedParametersLeavesTheMainThread() =
        assertLeavesTheMainThread { Argon2.hash("password", salt) }

    @Test
    fun hashingWithTheServersParametersLeavesTheMainThread() =
        assertLeavesTheMainThread { Argon2.hash("password", salt, 64, 3, 4) }

    private fun assertLeavesTheMainThread(hash: suspend () -> ByteArray) {
        lateinit var job: Job
        var size = 0
        var doneAtOnce = true
        onMain {
            job = CoroutineScope(Dispatchers.Main.immediate).launch { size = hash().size }
            // On the main thread, it would be finished when launch returns.
            doneAtOnce = job.isCompleted
        }
        runBlocking { job.join() }

        assertFalse("it ran on the main thread", doneAtOnce)
        assertEquals(32, size)
    }
}
