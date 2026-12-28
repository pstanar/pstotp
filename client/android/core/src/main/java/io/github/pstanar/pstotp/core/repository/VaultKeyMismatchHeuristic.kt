package io.github.pstanar.pstotp.core.repository

/**
 * Whether a key belongs to another vault, as opposed to some entries being damaged. One entry that opens proves the key.
 * If none does, the key is only accepted when all of them are [known] to be unreadable from when it still opened others:
 * the user may have deleted those since.
 */
internal fun isVaultKeyMismatch(unreadableIds: Collection<String>, readable: Int, known: Set<String>): Boolean =
    readable == 0 && !known.containsAll(unreadableIds)

/**
 * Whether the user may be offered to delete the entries that don't open. If they are the majority, the vault key is more
 * likely wrong than the entries damaged, and deleting would remove good entries from the server.
 */
fun mayDeleteUnreadable(unreadable: Int, readable: Int): Boolean = unreadable <= readable
