package io.github.pstanar.pstotp.core.model

/**
 * Action to take for a duplicate entry during import.
 */
enum class ImportAction {
    /** Overwrite the existing entry with imported data. */
    OVERWRITE,
    /** Add as a new entry with a deduplicated name. */
    ADD_COPY,
    /** Skip this entry entirely. */
    SKIP,
}

/**
 * An imported entry paired with its conflict resolution state.
 * Built by comparing parsed entries against the existing vault.
 */
data class ImportCandidate(
    val imported: VaultEntryPlaintext,
    val existingMatch: VaultEntry?,
    val action: ImportAction,
) {
    val isDuplicate: Boolean get() = existingMatch != null

    /** Whether the matched entry gives the same codes as the imported one. */
    val hasSameCodes: Boolean get() = existingMatch != null && sameCodes(existingMatch, imported)

    companion object {
        /**
         * Pairs each imported entry with the vault entry it duplicates: same issuer and account name, ignoring case.
         * Each vault entry is matched once, those with the same codes first. What has the same codes is skipped by
         * default; what differs is added beside the existing entry, so that the defaults never replace a secret.
         * The same rules as the web client's `buildCandidates`.
         */
        fun buildCandidates(
            imported: List<VaultEntryPlaintext>,
            existing: List<VaultEntry>,
        ): List<ImportCandidate> {
            val matches = arrayOfNulls<VaultEntry>(imported.size)
            val claimed = mutableSetOf<String>()
            val passes = listOf<(VaultEntry, VaultEntryPlaintext) -> Boolean>(
                { e, i -> sameLabel(e, i) && sameCodes(e, i) },
                { e, i -> namedAsCopy(e, i) && sameCodes(e, i) },
                ::sameLabel,
            )

            for (matcher in passes) {
                imported.forEachIndexed { index, entry ->
                    if (matches[index] != null) return@forEachIndexed
                    val match = existing.find { it.id !in claimed && matcher(it, entry) } ?: return@forEachIndexed
                    matches[index] = match
                    claimed.add(match.id)
                }
            }

            return imported.mapIndexed { index, entry ->
                val match = matches[index]
                val action = if (match != null && sameCodes(match, entry)) ImportAction.SKIP else ImportAction.ADD_COPY
                ImportCandidate(entry, match, action)
            }
        }

        /**
         * The account name for an added entry. Numbered when the vault had the name before the import; two accounts
         * that share a name only within the imported file keep it.
         */
        fun copyName(entry: VaultEntryPlaintext, vaultBefore: List<VaultEntry>, vaultNow: List<VaultEntry>): String {
            if (vaultBefore.none { sameLabel(it, entry) }) return entry.accountName
            return makeUniqueName(entry.accountName, entry.issuer, vaultNow)
        }

        /**
         * What overwriting [match] stores. The entry keeps its account name, which may be that of a numbered copy, and
         * a source without icons doesn't remove the one it has.
         */
        fun overwritten(match: VaultEntry, imported: VaultEntryPlaintext): VaultEntry = match.copy(
            issuer = imported.issuer,
            secret = imported.secret,
            algorithm = imported.algorithm,
            digits = imported.digits,
            period = imported.period,
            icon = imported.icon ?: match.icon,
        )

        /**
         * Generate a unique account name by appending (2), (3), etc.
         */
        fun makeUniqueName(name: String, issuer: String, existing: List<VaultEntry>): String {
            val taken = existing
                .filter { it.issuer.equals(issuer, ignoreCase = true) }
                .map { it.accountName.lowercase() }
                .toSet()
            if (name.lowercase() !in taken) return name
            var i = 2
            while (true) {
                val candidate = "$name ($i)"
                if (candidate.lowercase() !in taken) return candidate
                i++
            }
        }

        private fun sameLabel(existing: VaultEntry, imported: VaultEntryPlaintext): Boolean =
            existing.issuer.equals(imported.issuer, ignoreCase = true) &&
                existing.accountName.equals(imported.accountName, ignoreCase = true)

        private fun sameCodes(existing: VaultEntry, imported: VaultEntryPlaintext): Boolean =
            EntryValidation.normalizedSecret(existing.secret) == EntryValidation.normalizedSecret(imported.secret) &&
                existing.algorithm == imported.algorithm &&
                existing.digits == imported.digits &&
                existing.period == imported.period

        private val COPY_NUMBER = Regex(""" \(\d+\)""")

        /** Whether the entry is named like a copy of the imported one, "name (2)". */
        private fun namedAsCopy(existing: VaultEntry, imported: VaultEntryPlaintext): Boolean =
            existing.issuer.equals(imported.issuer, ignoreCase = true) &&
                existing.accountName.startsWith(imported.accountName, ignoreCase = true) &&
                COPY_NUMBER.matches(existing.accountName.substring(imported.accountName.length))
    }
}
