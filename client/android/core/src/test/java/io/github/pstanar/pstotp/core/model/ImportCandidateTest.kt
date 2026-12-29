package io.github.pstanar.pstotp.core.model

import io.github.pstanar.pstotp.core.model.ImportAction.ADD_COPY
import io.github.pstanar.pstotp.core.model.ImportAction.SKIP
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The same cases as the web client's `ImportCandidates.test.ts`. */
class ImportCandidateTest {

    private val secret = "JBSWY3DPEHPK3PXP"
    private val other = "MFRGGZDFMZTWQ2LK"

    private fun imported(issuer: String, account: String, secret: String = this.secret) =
        VaultEntryPlaintext(issuer, account, secret)

    private var ids = 0
    private fun existing(issuer: String, account: String, secret: String = this.secret) =
        VaultEntry("id-${ids++}", issuer, account, secret)

    private fun build(rows: List<VaultEntryPlaintext>, vault: List<VaultEntry>) =
        ImportCandidate.buildCandidates(rows, vault)

    @Test
    fun `skips what the vault already has and adds what is new`() {
        val vault = listOf(existing("GitHub", "alice"))

        val (dup, fresh) = build(listOf(imported("GitHub", "alice"), imported("GitHub", "bob")), vault)

        assertEquals(vault[0], dup.existingMatch)
        assertEquals(SKIP, dup.action)
        assertNull(fresh.existingMatch)
        assertEquals(ADD_COPY, fresh.action)
    }

    @Test
    fun `matches issuer and account ignoring case, and the secret however it is written`() {
        val vault = listOf(existing("GitHub", "Alice@Example.com"))

        val (c) = build(listOf(imported("github", "alice@example.com", "jbsw y3dp-ehpk 3pxp===")), vault)

        assertEquals(vault[0], c.existingMatch)
        assertEquals(SKIP, c.action)
    }

    @Test
    fun `adds a copy when the account has another secret or other codes`() {
        val vault = listOf(existing("GitHub", "alice"))
        val same = imported("GitHub", "alice")

        for (row in listOf(
            same.copy(secret = other), same.copy(algorithm = "SHA256"), same.copy(digits = 8), same.copy(period = 60),
        )) {
            val (c) = build(listOf(row), vault)
            assertEquals(row.toString(), vault[0], c.existingMatch)
            assertEquals(row.toString(), ADD_COPY, c.action)
        }
    }

    @Test
    fun `matches two accounts with one label each to their own secret`() {
        val vault = listOf(existing("Unknown", "", secret), existing("Unknown", "", other))

        val candidates = build(listOf(imported("Unknown", "", other), imported("Unknown", "", secret)), vault)

        assertEquals(listOf(vault[1], vault[0]), candidates.map { it.existingMatch })
        assertEquals(listOf(SKIP, SKIP), candidates.map { it.action })
    }

    @Test
    fun `matches each vault entry at most once, the one with the same secret first`() {
        val vault = listOf(existing("GitHub", "alice"))

        val candidates = build(listOf(imported("GitHub", "alice", other), imported("GitHub", "alice")), vault)

        assertEquals(listOf(null, vault[0]), candidates.map { it.existingMatch })
        assertEquals(listOf(ADD_COPY, SKIP), candidates.map { it.action })
    }

    @Test
    fun `recognises the copy an earlier import added`() {
        val vault = listOf(existing("GitHub", "alice"), existing("GitHub", "alice (2)", other))

        val (c) = build(listOf(imported("GitHub", "alice", other)), vault)

        assertEquals(vault[1], c.existingMatch)
        assertEquals(SKIP, c.action)
    }

    @Test
    fun `numbers an added account whose name the vault had before the import`() {
        val vault = listOf(existing("GitHub", "alice"))

        assertEquals("alice (2)", ImportCandidate.copyName(imported("GitHub", "alice"), vault, vault))
    }

    @Test
    fun `leaves two accounts of the file with one label as they are`() {
        val added = listOf(existing("GitHub", "alice"))

        assertEquals("alice", ImportCandidate.copyName(imported("GitHub", "alice", other), emptyList(), added))
    }

    @Test
    fun `overwriting leaves a numbered copy its name`() {
        val match = existing("GitHub", "alice (2)")

        assertEquals("alice (2)", ImportCandidate.overwritten(match, imported("GitHub", "alice")).accountName)
    }

    @Test
    fun `overwriting keeps the icon when the imported account has none, and the entry's identity`() {
        val match = existing("GitHub", "alice").copy(icon = "data:image/png;base64,AA==", version = 3, sortOrder = 5)

        val result = ImportCandidate.overwritten(match, imported("GitHub", "alice", other))

        assertEquals(match.copy(secret = other), result)
    }
}
