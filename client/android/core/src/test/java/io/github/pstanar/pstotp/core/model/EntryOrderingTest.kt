package io.github.pstanar.pstotp.core.model

import org.junit.Assert.assertEquals
import org.junit.Test

class EntryOrderingTest {

    private val all = listOf("a", "b", "c", "d", "e")

    @Test
    fun `reordering everything is the new order`() {
        assertEquals(listOf("e", "d", "c", "b", "a"), EntryOrdering.reordered(all, listOf("e", "d", "c", "b", "a")))
    }

    @Test
    fun `reordering the visible ones keeps the hidden ones where they were`() {
        // A search shows b, d and e; the user drags e to the top of those. a and c are hidden and must not move.
        assertEquals(listOf("a", "e", "c", "b", "d"), EntryOrdering.reordered(all, listOf("e", "b", "d")))
    }

    @Test
    fun `hidden entries are not sent to the end`() {
        // The old behaviour sorted the full list by the visible positions and pushed everything hidden last.
        val result = EntryOrdering.reordered(all, listOf("d", "b"))

        assertEquals(listOf("a", "d", "c", "b", "e"), result)
    }

    @Test
    fun `an unchanged visible order changes nothing`() {
        assertEquals(all, EntryOrdering.reordered(all, listOf("b", "d")))
    }

    @Test
    fun `nothing visible changes nothing`() {
        assertEquals(all, EntryOrdering.reordered(all, emptyList()))
    }

    @Test
    fun `the result is always a permutation of all`() {
        val result = EntryOrdering.reordered(all, listOf("c", "zzz", "a", "c", "e"))

        assertEquals(all.sorted(), result.sorted())
        assertEquals(all.size, result.size)
    }

    @Test
    fun `unknown and repeated ids are ignored`() {
        assertEquals(listOf("c", "b", "a", "d", "e"), EntryOrdering.reordered(all, listOf("c", "zzz", "b", "c", "a")))
    }
}
