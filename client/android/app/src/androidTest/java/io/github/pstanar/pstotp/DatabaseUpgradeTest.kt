package io.github.pstanar.pstotp

import android.database.sqlite.SQLiteDatabase
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.core.db.AppDatabase
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test

/** The database of the released app has to open with this version. */
class DatabaseUpgradeTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Before
    @After
    fun deleteDatabase() {
        context.deleteDatabase(NAME)
    }

    /** Version 3 is that of 0.9.2 and 0.9.3. It didn't say why an entry is pending, so all of those count as changed here. */
    @Test
    fun pendingEntriesOfVersion3CountAsChangedHere() = runBlocking {
        context.getDatabasePath(NAME).parentFile!!.mkdirs()
        SQLiteDatabase.openOrCreateDatabase(context.getDatabasePath(NAME), null).use { old ->
            old.execSQL("CREATE TABLE `vault_entries` (`id` TEXT NOT NULL, `encryptedPayload` BLOB NOT NULL, `sortOrder` INTEGER NOT NULL, `createdAt` INTEGER NOT NULL, `updatedAt` INTEGER NOT NULL, `deletedAt` INTEGER, `pendingSync` INTEGER NOT NULL, `entryVersion` INTEGER NOT NULL, `serverUpdatedAt` TEXT, PRIMARY KEY(`id`))")
            old.execSQL("CREATE TABLE `settings` (`key` TEXT NOT NULL, `value` TEXT NOT NULL, PRIMARY KEY(`key`))")
            old.execSQL("CREATE TABLE `entry_usage` (`entryId` TEXT NOT NULL, `lastUsedAt` INTEGER NOT NULL, `useCount` INTEGER NOT NULL, PRIMARY KEY(`entryId`))")
            old.execSQL("INSERT INTO vault_entries VALUES ('pending', x'01', 0, 1, 1, NULL, 1, 2, NULL), ('synced', x'01', 1, 1, 1, NULL, 0, 2, NULL)")
            old.version = 3
        }

        val db = AppDatabase.build(context, NAME)
        val entries = db.vaultEntryDao().getAll()
        db.close()

        assertEquals(mapOf("pending" to true, "synced" to false), entries.associate { it.id to it.changedHere })
    }

    private companion object {
        const val NAME = "upgrade-test.db"
    }
}
