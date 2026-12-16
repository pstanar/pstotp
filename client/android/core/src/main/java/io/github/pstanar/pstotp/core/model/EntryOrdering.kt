package io.github.pstanar.pstotp.core.model

object EntryOrdering {

    /**
     * The complete manual order after the user reordered only what they could see.
     *
     * [visibleNewOrder] is the visible subset (the search results, say) in its new order. Those entries are written
     * back, in that order, into the slots the visible entries already occupied; entries that were hidden keep
     * their slots. Sorting the whole list by the visible positions instead sent every hidden entry to the end,
     * reshuffling entries the user could not see.
     *
     * Ids in [visibleNewOrder] that are not in [all], and repeats, are ignored.
     */
    fun reordered(all: List<String>, visibleNewOrder: List<String>): List<String> {
        val known = all.toSet()
        val wanted = visibleNewOrder.filter { it in known }.distinct()
        val visible = wanted.toSet()
        val next = wanted.iterator()
        return all.map { id -> if (id in visible && next.hasNext()) next.next() else id }
    }
}
