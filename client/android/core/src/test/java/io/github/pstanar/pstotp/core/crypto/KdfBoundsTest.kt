package io.github.pstanar.pstotp.core.crypto

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class KdfBoundsTest {

    @Test
    fun `the pinned defaults and both ends of the range are accepted`() {
        assertNull(KdfBounds.violation(64, 3, 4))
        assertNull(KdfBounds.violation(KdfBounds.MIN_MEMORY_MB, KdfBounds.MIN_ITERATIONS, KdfBounds.MIN_PARALLELISM))
        assertNull(KdfBounds.violation(KdfBounds.MAX_MEMORY_MB, KdfBounds.MAX_ITERATIONS, KdfBounds.MAX_PARALLELISM))
    }

    @Test
    fun `too weak is refused`() {
        assertNotNull(KdfBounds.violation(KdfBounds.MIN_MEMORY_MB - 1, 3, 4))
        assertNotNull(KdfBounds.violation(64, KdfBounds.MIN_ITERATIONS - 1, 4))
        assertNotNull(KdfBounds.violation(64, 3, 0))
    }

    @Test
    fun `too expensive is refused`() {
        assertNotNull(KdfBounds.violation(KdfBounds.MAX_MEMORY_MB + 1, 3, 4))
        assertNotNull(KdfBounds.violation(Int.MAX_VALUE, 3, 4))
        assertNotNull(KdfBounds.violation(64, KdfBounds.MAX_ITERATIONS + 1, 4))
        assertNotNull(KdfBounds.violation(64, 3, KdfBounds.MAX_PARALLELISM + 1))
    }
}
