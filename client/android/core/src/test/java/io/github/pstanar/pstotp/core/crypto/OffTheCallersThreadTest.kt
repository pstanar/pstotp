package io.github.pstanar.pstotp.core.crypto

import io.github.pstanar.pstotp.core.db.VaultEntryEntity
import io.github.pstanar.pstotp.core.model.IconLibraryBlob
import io.github.pstanar.pstotp.core.model.LibraryIcon
import io.github.pstanar.pstotp.core.repository.open
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Slow work that screens wait for must not run on their thread. Argon2 has its own test in the app: it needs a device. */
class OffTheCallersThreadTest {

    private val key = KeyDerivation.generateVaultKey()
    private val library = IconLibraryBlob(
        version = 1,
        icons = listOf(LibraryIcon("1", "Logo", "data:image/png;base64,AAAA", "2026-01-01T00:00:00Z")),
    )

    @Test
    fun `encrypting the icon library`() = assertLeavesTheThread { IconLibraryCrypto.encrypt(key, library) }

    @Test
    fun `decrypting the icon library`() {
        val encrypted = runBlocking { IconLibraryCrypto.encrypt(key, library) }

        assertLeavesTheThread { IconLibraryCrypto.decrypt(key, encrypted) }
    }

    @Test
    fun `reading the entries`() {
        val entry = VaultEntryEntity(
            id = "1", encryptedPayload = AesGcm.encrypt(key, "{}".toByteArray(), "1".toByteArray()),
            sortOrder = 0, createdAt = 0, updatedAt = 0,
        )

        assertLeavesTheThread { listOf(entry).open(key) }
    }

    /** Every background thread is kept busy meanwhile, so only work done on the calling thread can finish. */
    private fun assertLeavesTheThread(work: suspend () -> Unit) = runBlocking {
        val threads = Runtime.getRuntime().availableProcessors().coerceAtLeast(2) // As many as Dispatchers.Default has.
        val busy = CountDownLatch(threads)
        val release = CountDownLatch(1)
        repeat(threads) {
            launch(Dispatchers.Default) {
                busy.countDown()
                release.await()
            }
        }
        var done = false
        val job = try {
            assertTrue(busy.await(30, TimeUnit.SECONDS))
            launch(start = CoroutineStart.UNDISPATCHED) {
                work()
                done = true
            }.also { assertFalse("it ran on the caller's thread", done) }
        } finally {
            release.countDown()
        }
        job.join()
        assertTrue(done)
    }
}
