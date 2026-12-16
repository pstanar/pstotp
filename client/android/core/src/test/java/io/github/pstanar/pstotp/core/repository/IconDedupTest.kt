package io.github.pstanar.pstotp.core.repository

import io.github.pstanar.pstotp.core.model.LibraryIcon
import io.github.pstanar.pstotp.core.model.MAX_LIBRARY_ICONS
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IconDedupTest {

    private var counter = 0
    private fun ids(): String = "id-${counter++}"
    private fun now(): String = "2026-01-01T00:00:00.000Z"

    private fun input(label: String, dataUrl: String, source: ByteArray? = null) =
        IconLibraryRepository.IconInput(label, dataUrl, source)

    // --- merge (first connect of a device that has its own icons) ---

    private fun icon(id: String, data: String, source: ByteArray? = null): LibraryIcon {
        val fp = IconDedup.fingerprint(data, source)
        return LibraryIcon(id, "L-$id", data, now(), dataHash = fp.dataHash, sourceHash = fp.sourceHash)
    }

    @Test
    fun `merge keeps every server icon and adds the local ones the server lacks`() {
        val server = listOf(icon("s1", "data:S1"), icon("s2", "data:S2"))
        val local = listOf(icon("l1", "data:L1"), icon("l2", "data:L2"))

        val merged = IconDedup.merge(server, local)

        // The server's icons first and untouched (icons added on other devices must not be lost), then ours.
        assertEquals(listOf("s1", "s2", "l1", "l2"), merged.map { it.id })
    }

    @Test
    fun `merge does not add a local icon the server already has by id`() {
        val merged = IconDedup.merge(listOf(icon("same", "data:A")), listOf(icon("same", "data:B")))

        assertEquals(listOf("same"), merged.map { it.id })
        assertEquals("data:A", merged.single().data)
    }

    @Test
    fun `merge does not add a local icon the server already has by content`() {
        val merged = IconDedup.merge(listOf(icon("s1", "data:A")), listOf(icon("l1", "data:A")))

        assertEquals(listOf("s1"), merged.map { it.id })
    }

    @Test
    fun `merge matches by source hash too`() {
        val src = byteArrayOf(1, 2, 3)
        val merged = IconDedup.merge(listOf(icon("s1", "data:ONE", src)), listOf(icon("l1", "data:TWO", src)))

        assertEquals(listOf("s1"), merged.map { it.id })
    }

    @Test
    fun `merge backfills hashes for legacy icons before comparing`() {
        val legacyServer = LibraryIcon("s1", "L", "data:A", now())   // no hashes: predates content hashing
        val merged = IconDedup.merge(listOf(legacyServer), listOf(icon("l1", "data:A")))

        assertEquals(listOf("s1"), merged.map { it.id })
    }

    @Test
    fun `merge respects the icon count cap`() {
        val server = (1..MAX_LIBRARY_ICONS - 1).map { icon("s$it", "data:S$it") }

        val merged = IconDedup.merge(server, listOf(icon("l1", "data:L1"), icon("l2", "data:L2")))

        assertEquals(MAX_LIBRARY_ICONS, merged.size)
        assertEquals("l1", merged.last().id)
    }

    @Test
    fun `merge of an empty library is the other side`() {
        assertEquals(listOf("l1"), IconDedup.merge(emptyList(), listOf(icon("l1", "data:L1"))).map { it.id })
        assertEquals(listOf("s1"), IconDedup.merge(listOf(icon("s1", "data:S1")), emptyList()).map { it.id })
    }

    @Test
    fun `findDuplicate matches by dataHash`() {
        val fp = IconDedup.fingerprint("data:image/png;base64,AAA", null)
        val existing = listOf(
            LibraryIcon("x", "L", "data:image/png;base64,AAA", now(), dataHash = fp.dataHash),
        )
        assertNotNull(IconDedup.findDuplicate(existing, fp))
    }

    @Test
    fun `findDuplicate matches by sourceHash even when data differs`() {
        val src = byteArrayOf(9, 8, 7)
        val stored = IconDedup.fingerprint("data:image/png;base64,ONE", src)
        val existing = listOf(
            LibraryIcon("x", "L", "data:image/png;base64,ONE", now(), dataHash = stored.dataHash, sourceHash = stored.sourceHash),
        )
        val incoming = IconDedup.fingerprint("data:image/png;base64,TWO", src)
        assertNotNull(IconDedup.findDuplicate(existing, incoming))
    }

    @Test
    fun `absent hashes never match`() {
        val legacy = listOf(LibraryIcon("x", "L", "data:image/png;base64,AAA", now()))
        val fp = IconDedup.fingerprint("data:image/png;base64,BBB", null)
        assertNull(IconDedup.findDuplicate(legacy, fp))
    }

    @Test
    fun `backfillHashes fills dataHash and leaves sourceHash null`() {
        val legacy = listOf(LibraryIcon("x", "L", "data:image/png;base64,LEG", now()))
        val filled = IconDedup.backfillHashes(legacy)
        assertNotNull(filled[0].dataHash)
        assertNull(filled[0].sourceHash)
    }

    @Test
    fun `planBatch dedups within batch and against existing`() {
        val existingFp = IconDedup.fingerprint("data:image/png;base64,EXIST", null)
        val existing = listOf(
            LibraryIcon("e", "existing", "data:image/png;base64,EXIST", now(), dataHash = existingFp.dataHash),
        )
        val (icons, result) = IconDedup.planBatch(
            existing,
            listOf(
                input("new1", "data:image/png;base64,N1"),
                input("dup-of-new1", "data:image/png;base64,N1"),
                input("dup-existing", "data:image/png;base64,EXIST"),
                input("new2", "data:image/png;base64,N2"),
            ),
            ::ids,
            ::now,
        )
        assertEquals(2, result.added)
        assertEquals(2, result.duplicates)
        assertEquals(0, result.overflow)
        assertEquals(3, icons.size)
    }

    @Test
    fun `planBatch counts items beyond the count cap as overflow`() {
        val items = (0 until MAX_LIBRARY_ICONS + 5).map {
            input("icon-$it", "data:image/png;base64,UNIQUE$it")
        }
        val (icons, result) = IconDedup.planBatch(emptyList(), items, ::ids, ::now)
        assertEquals(MAX_LIBRARY_ICONS, result.added)
        assertEquals(5, result.overflow)
        assertEquals(MAX_LIBRARY_ICONS, icons.size)
    }

    @Test
    fun `planAdd returns Duplicate for an identical data URL`() {
        val fp = IconDedup.fingerprint("data:image/png;base64,AAA", null)
        val existing = listOf(
            LibraryIcon("x", "L", "data:image/png;base64,AAA", now(), dataHash = fp.dataHash),
        )
        val plan = IconDedup.planAdd(existing, "again", "data:image/png;base64,AAA", null, ::ids, ::now)
        assertTrue(plan is IconDedup.AddPlan.Duplicate)
    }

    @Test
    fun `planAdd appends a fresh icon with both hashes`() {
        val plan = IconDedup.planAdd(emptyList(), "logo", "data:image/png;base64,AAA", byteArrayOf(1, 2, 3), ::ids, ::now)
        assertTrue(plan is IconDedup.AddPlan.Added)
        val icon = (plan as IconDedup.AddPlan.Added).icons.single()
        assertNotNull(icon.dataHash)
        assertNotNull(icon.sourceHash)
    }
}
