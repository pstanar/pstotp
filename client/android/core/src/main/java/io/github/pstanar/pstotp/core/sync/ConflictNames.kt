package io.github.pstanar.pstotp.core.sync

import io.github.pstanar.pstotp.core.model.VaultEntry

/** Names for the second version of an account that was changed on two devices. */
object ConflictNames {

    private val SUFFIX = Regex(""" \(conflict(?: \d+)?\)$""")

    /** [entry] with "(conflict)" added to its name, and a number if one of the [existing] accounts already has that name. */
    fun rename(entry: VaultEntry, existing: List<VaultEntry>): VaultEntry {
        val taken = existing.map { nameOf(it) }.toSet()
        return generateSequence(1) { it + 1 }
            .map { number -> withSuffix(entry, if (number == 1) " (conflict)" else " (conflict $number)") }
            .first { nameOf(it) !in taken }
    }

    /** What to call the account in a message. */
    fun describe(entry: VaultEntry): String =
        listOf(entry.issuer, entry.accountName).filter { it.isNotBlank() }.joinToString(" – ")

    /** The suffix goes where the list shows the name: some accounts have no issuer. */
    private fun withSuffix(entry: VaultEntry, suffix: String): VaultEntry =
        if (entry.issuer.isBlank()) {
            entry.copy(accountName = entry.accountName.replace(SUFFIX, "") + suffix)
        } else {
            entry.copy(issuer = entry.issuer.replace(SUFFIX, "") + suffix)
        }

    private fun nameOf(entry: VaultEntry) = entry.issuer.lowercase() to entry.accountName.lowercase()
}
